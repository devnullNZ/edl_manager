"""Threat Intelligence admin pages. Same session, CSRF and CSP rules as the rest of /admin. Stored secrets
are never rendered."""
import json
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..admin import Authed, _actor, _flash, _ip, redirect, render, require_admin
from ..db import get_db
from . import health, sources
from .models import IntelList, IntelSource, IntelSourceRun
from .scheduler import intel_engine
from .validation import DEFAULT_MIN_PREFIX_V4, DEFAULT_MIN_PREFIX_V6

router = APIRouter(prefix="/admin/intel", include_in_schema=False)
Db = Annotated[Session, Depends(get_db)]
View = [Depends(require_admin)]

_TEXT = ("name", "description", "feed_url", "feed_format", "auth_type", "auth_username", "auth_header_name")
_NUMBERS = ("refresh_interval_seconds", "connect_timeout", "read_timeout", "max_response_bytes")
_OPTIONAL = ("min_indicators", "max_indicators")
_PREFIXES = ("min_prefix_v4", "min_prefix_v6")
_FLAGS = ("enabled", "verify_tls", "allow_http", "allow_private", "allow_empty")


def _audit(db, request, action, target, detail=""):
    audit.record(db, actor=_actor(), action=action, target=target, detail=detail, ip=_ip(request))


def _get(db: Session, model, item_id: int):
    row = db.get(model, item_id)
    if row is None:
        raise HTTPException(404, "not found")
    return row


@router.get("", dependencies=View)
def overview_page(request: Request, db: Db):
    return render(request, "intel/overview.html", active="intel", stats=health.overview(db),
                  capacity=health.capacity(db),
                  engine=intel_engine.status)


def _feed(db: Session, source_id: int) -> IntelSource:
    row = _get(db, IntelSource, source_id)
    if row.source_type == "dnsbl":
        raise HTTPException(404, "this is a DNSBL provider")
    return row


def _sources_page(request, db, status_code=200, **ctx):
    q = select(IntelSource).where(IntelSource.source_type != "dnsbl").order_by(IntelSource.name)
    rows = [sources.serialise_source(db, s) for s in db.scalars(q)]
    return render(request, "intel/sources.html", status_code=status_code, active="intel-sources", sources=rows, **ctx)


def _form_page(request, db, source, values, status_code=200, errors=()):
    lists = list(db.scalars(select(IntelList).order_by(IntelList.name)))
    return render(request, "intel/source_form.html", status_code=status_code, active="intel-sources",
                  source=source, v=values, lists=lists, errors=list(errors))


def _values(data: dict) -> dict:
    cfg = data.get("format_config") or {}
    checked = data.get("change_protection")          # a bool when echoing a form; the API's text otherwise
    if not isinstance(checked, bool):
        checked = data.get("max_change_percent") is not None
    return {**data, "change_protection": checked, "csv_column": cfg.get("column", ""), "csv_delimiter": cfg.get("delimiter", ","),
            "csv_has_header": cfg.get("has_header", True), "json_path": cfg.get("path", ""),
            "json_field": cfg.get("field", "")}


def _from_form(form) -> tuple[dict, list[str]]:
    errors: list[str] = []
    data: dict = {k: str(form.get(k, "")).strip() for k in _TEXT}
    data.update({k: k in form for k in _FLAGS})
    for key in _NUMBERS:
        data[key] = str(form.get(key, "")).strip()
    for key in _OPTIONAL:
        data[key] = str(form.get(key, "")).strip() or None
    for key in _PREFIXES:          # blank keeps the source's current value (or the default when adding)
        if value := str(form.get(key, "")).strip():
            data[key] = value
    percent = str(form.get("max_change_percent", "")).strip()
    data["max_change_percent"] = None
    if "change_protection" in form:
        if not percent:
            errors.append("max_change_percent: enter a percentage, or switch change protection off")
        data["max_change_percent"] = percent or None
    elif percent:
        errors.append("max_change_percent: switch change protection on, or clear the percentage")
    data["list_ids"] = [int(x) for x in form.getlist("list_ids") if str(x).isdigit()]
    fmt, cfg = data["feed_format"], {}
    if fmt == "csv":
        column = str(form.get("csv_column", "")).strip()
        cfg["has_header"] = "csv_has_header" in form
        if column:
            cfg["column"] = column if cfg["has_header"] or not column.isdigit() else int(column)
        cfg["delimiter"] = str(form.get("csv_delimiter", "")) or ","
    elif fmt == "json":
        cfg = {k: v for k in ("path", "field") if (v := str(form.get(f"json_{k}", "")).strip())}
    data["format_config"] = cfg
    if secret := str(form.get("auth_secret", "")):
        data["auth_secret"] = secret
    headers = str(form.get("headers", "")).strip()
    if headers:
        parsed = {}
        for line in headers.splitlines():
            name, sep, value = line.partition(":")
            if not sep:
                errors.append("headers: write one 'Name: value' per line")
                break
            parsed[name.strip()] = value.strip()
        data["headers"] = parsed
    elif "clear_headers" in form:
        data["headers"] = {}
    return data, errors


@router.get("/sources", dependencies=View)
def sources_page(request: Request, db: Db):
    return _sources_page(request, db)


@router.get("/sources/new", dependencies=View)
def source_new(request: Request, db: Db):
    defaults = {"feed_format": "txt", "auth_type": "none", "enabled": True, "verify_tls": True,
                "refresh_interval_seconds": 3600, "connect_timeout": 10, "read_timeout": 60,
                "max_response_bytes": 20 * 1024 * 1024, "lists": [], "max_change_percent": None,
                "min_prefix_v4": DEFAULT_MIN_PREFIX_V4, "min_prefix_v6": DEFAULT_MIN_PREFIX_V6}
    return _form_page(request, db, None, _values(defaults))


@router.get("/sources/{source_id}", dependencies=View)
def source_edit(source_id: int, request: Request, db: Db):
    src = _feed(db, source_id)
    return _form_page(request, db, src, _values(sources.serialise_source(db, src)))


async def _save(request: Request, db: Session, src: IntelSource | None):
    form = await request.form()
    data, errors = _from_form(form)
    if not errors:
        try:
            if src is None:
                src = sources.create_source(db, data)
                _audit(db, request, "intel.source.create", src.name)
            elif changed := sources.update_source(db, src, data):
                _audit(db, request, "intel.source.update", src.name, sources.describe_changes(src, changed))
            intel_engine.wake()
            _flash(request, "ok", f"Source {src.name} saved.")
            return redirect("/intel/sources")
        except sources.ServiceError as exc:
            db.rollback()
            errors = exc.errors
    echo = {k: v for k, v in data.items() if k not in ("auth_secret", "headers")}
    echo["change_protection"] = "change_protection" in form
    echo["max_change_percent"] = str(form.get("max_change_percent", ""))
    echo["lists"] = [{"id": i} for i in data["list_ids"]]
    return _form_page(request, db, src, _values(echo), status_code=422, errors=errors)


@router.post("/sources", dependencies=Authed)
async def source_create(request: Request, db: Db):
    return await _save(request, db, None)


@router.post("/sources/{source_id}", dependencies=Authed)
async def source_save(source_id: int, request: Request, db: Db):
    return await _save(request, db, _feed(db, source_id))


@router.post("/sources/{source_id}/toggle", dependencies=Authed)
def source_toggle(source_id: int, request: Request, db: Db):
    src = _feed(db, source_id)
    try:
        sources.update_source(db, src, {"enabled": not src.enabled})
    except sources.ServiceError as exc:
        db.rollback()
        _flash(request, "err", f"{src.name}: {exc}")
        return redirect("/intel/sources")
    _audit(db, request, "intel.source.enable" if src.enabled else "intel.source.disable", src.name)
    intel_engine.wake()
    _flash(request, "ok", f"Source {src.name} {'enabled' if src.enabled else 'disabled'}.")
    return redirect("/intel/sources")


@router.post("/sources/{source_id}/fetch", dependencies=Authed)
def source_fetch(source_id: int, request: Request, db: Db):
    src = _feed(db, source_id)
    sources.request_fetch(db, src)
    _audit(db, request, "intel.source.fetch", src.name)
    intel_engine.wake()
    _flash(request, "ok", f"Refresh of {src.name} queued. See Processing history.")
    return redirect("/intel/sources")


@router.post("/sources/{source_id}/delete", dependencies=Authed)
def source_delete(source_id: int, request: Request, db: Db):
    src = _feed(db, source_id)
    name = src.name
    try:
        sources.delete_source(db, src)
    except sources.ServiceError as exc:
        _flash(request, "err", str(exc))
        return redirect("/intel/sources")
    _audit(db, request, "intel.source.delete", name)
    intel_engine.wake()
    _flash(request, "ok", f"Source {name} deleted.")
    return redirect("/intel/sources")


def _lists_page(request, db, status_code=200, **ctx):
    rows = [sources.serialise_list(db, x) for x in db.scalars(select(IntelList).order_by(IntelList.name))]
    all_sources = list(db.scalars(select(IntelSource).order_by(IntelSource.name)))
    return render(request, "intel/lists.html", status_code=status_code, active="intel-lists", lists=rows,
                  all_sources=all_sources, capacity=health.capacity(db), **ctx)


@router.get("/lists", dependencies=View)
def lists_page(request: Request, db: Db):
    return _lists_page(request, db)


@router.post("/lists", dependencies=Authed)
async def list_create(request: Request, db: Db):
    form = await request.form()
    data = {k: str(form.get(k, "")).strip() for k in ("name", "description", "category", "address_family")}
    data["source_ids"] = [int(x) for x in form.getlist("source_ids") if str(x).isdigit()]
    try:
        lst = sources.create_list(db, data)
    except sources.ServiceError as exc:
        return _lists_page(request, db, status_code=422, errors=exc.errors)
    _audit(db, request, "intel.list.create", lst.name)
    intel_engine.wake()
    _flash(request, "ok", f"List {lst.name} created.")
    return redirect("/intel/lists")


@router.post("/lists/{list_id}", dependencies=Authed)
async def list_save(list_id: int, request: Request, db: Db):
    lst = _get(db, IntelList, list_id)
    form = await request.form()
    data = {"description": str(form.get("description", "")).strip(), "category": str(form.get("category", "")).strip(),
            "enabled": "enabled" in form,
            "source_ids": [int(x) for x in form.getlist("source_ids") if str(x).isdigit()]}
    try:
        changed = sources.update_list(db, lst, data)
    except sources.ServiceError as exc:
        db.rollback()
        return _lists_page(request, db, status_code=422, errors=exc.errors)
    if changed:
        _audit(db, request, "intel.list.update", lst.name, "changed: " + ", ".join(changed))
        intel_engine.wake()
    _flash(request, "ok", f"List {lst.name} saved.")
    return redirect("/intel/lists")


@router.get("/history", dependencies=View)
def history_page(request: Request, db: Db, page: int = 1, source: int | None = None):
    page, size = max(page, 1), 50
    q = select(IntelSourceRun, IntelSource.name).join(IntelSource, IntelSource.id == IntelSourceRun.source_id)
    if source is not None:
        q = q.where(IntelSourceRun.source_id == source)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.execute(q.order_by(IntelSourceRun.id.desc()).limit(size).offset((page - 1) * size)).all()
    return render(request, "intel/history.html", active="intel-history", rows=rows, page=page, source=source,
                  pages=max(1, -(-total // size)))
