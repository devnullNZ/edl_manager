"""Threat Intelligence admin pages for TAXII sources. Stored secrets are never rendered."""
from fastapi import APIRouter, Request
from sqlalchemy import select

from ...admin import Authed, _actor, _flash, _ip, redirect, render
from ..admin import Db, View, _audit, _from_form
from ..models import IntelList
from ..scheduler import intel_engine
from ..validation import DEFAULT_MIN_PREFIX_V4, DEFAULT_MIN_PREFIX_V6
from . import service

router = APIRouter(prefix="/admin/intel/taxii", include_in_schema=False)
_SETTINGS = tuple(service.TaxiiSettings.model_fields)


def _data(form) -> tuple[dict, list[str]]:
    data, errors = _from_form(form)
    for key in ("feed_format", "format_config"):
        data.pop(key, None)
    for key in _SETTINGS:
        if key in form:            # an absent field keeps its value (or default)
            data[key] = str(form.get(key, "")).strip()
    if data.get("max_withdrawal_percent") == "":
        data["max_withdrawal_percent"] = None                                    # blank: no limit
    return data, errors


def _form_page(request, db, source, values, status_code=200, errors=(), result=None, withdrawn=None):
    lists = list(db.scalars(select(IntelList).order_by(IntelList.name)))
    return render(request, "intel/taxii_form.html", status_code=status_code, active="intel-taxii",
                  source=source, v=values, lists=lists, errors=list(errors), result=result, withdrawn=withdrawn)


def _page(request, db, source_id: int, **kw):
    source = service.serialise(db, source_id)
    values = {**source, "change_protection": source["max_change_percent"] is not None}
    return _form_page(request, db, source, values, **kw)


@router.get("", dependencies=View)
def sources_page(request: Request, db: Db):
    return render(request, "intel/taxii.html", active="intel-taxii",
                  sources=[service.serialise(db, i) for i in service.all_ids(db)])


@router.get("/new", dependencies=View)
def source_new(request: Request, db: Db):
    defaults = {k: f.get_default(call_default_factory=True) for k, f in service.TaxiiSettings.model_fields.items()}
    defaults.update(auth_type="none", enabled=False, verify_tls=True, refresh_interval_seconds=3600,
                    connect_timeout=10, read_timeout=60, max_response_bytes=20 * 1024 * 1024, lists=[],
                    max_change_percent=None, change_protection=False, min_prefix_v4=DEFAULT_MIN_PREFIX_V4,
                    min_prefix_v6=DEFAULT_MIN_PREFIX_V6)
    return _form_page(request, db, None, defaults)


@router.get("/{source_id}", dependencies=View)
def source_edit(source_id: int, request: Request, db: Db):
    try:
        return _page(request, db, source_id)
    except service.ServiceError:
        return redirect("/intel/taxii")


async def _save(request: Request, db, source_id: int | None):
    form = await request.form()
    data, errors = _data(form)
    if not errors:
        try:
            if source_id is None:
                src = service.create(db, data)
                _audit(db, request, "intel.taxii.create", src.name)
            else:
                changed = service.update(db, source_id, data)
                src = service.get(db, source_id)[0]
                if changed:
                    _audit(db, request, "intel.taxii.update", src.name,
                           service.describe_changes(db, source_id, changed))
            intel_engine.wake()
            _flash(request, "ok", f"Source {src.name} saved.")
            return redirect(f"/intel/taxii/{src.id}")
        except service.ServiceError as exc:
            db.rollback()
            errors = exc.errors
    echo = {k: v for k, v in data.items() if k not in ("auth_secret", "headers")}
    echo.update(change_protection="change_protection" in form, max_change_percent=str(form.get("max_change_percent", "")),
                lists=[{"id": i} for i in data["list_ids"]])
    source = service.serialise(db, source_id) if source_id else None
    return _form_page(request, db, source, echo, status_code=422, errors=errors)


@router.post("", dependencies=Authed)
async def source_create(request: Request, db: Db):
    return await _save(request, db, None)


@router.post("/{source_id}", dependencies=Authed)
async def source_save(source_id: int, request: Request, db: Db):
    return await _save(request, db, source_id)


@router.get("/{source_id}/withdrawals/{run_id}", dependencies=View)
def source_withdrawals(source_id: int, run_id: int, request: Request, db: Db):
    try:
        return _page(request, db, source_id, withdrawn=service.withdrawals(db, source_id, run_id, 1000, 0))
    except service.ServiceError as exc:
        _flash(request, "err", str(exc))
        return redirect("/intel/taxii")


@router.post("/{source_id}/accept/{run_id}", dependencies=Authed)
def source_accept(source_id: int, run_id: int, request: Request, db: Db):
    try:
        service.accept_withdrawal(db, source_id, run_id, actor=_actor(), ip=_ip(request))
    except service.ServiceError as exc:
        db.rollback()
        _flash(request, "err", str(exc))
        return redirect("/intel/taxii")
    intel_engine.wake()
    _flash(request, "ok", "Withdrawal accepted; the reviewed retrieval is queued to be applied.")
    return redirect("/intel/taxii")


@router.post("/{source_id}/{action}", dependencies=Authed)
def source_action(source_id: int, action: str, request: Request, db: Db):
    probes = {"test": service.test_connection, "discover": service.discover, "test-retrieval": service.test_retrieval}
    try:
        src = service.get(db, source_id)[0]
        name = src.name
        if action in probes:
            _audit(db, request, f"intel.taxii.{action.replace('-', '_')}", name)
            return _page(request, db, source_id, result={"action": action, "data": probes[action](db, source_id)})
        if action == "toggle":
            service.update(db, source_id, {"enabled": not src.enabled})
            message = f"Source {name} updated."
        elif action in ("sync", "resync"):
            service.request_sync(db, source_id, full=action == "resync")
            message = f"{'Full resynchronisation' if action == 'resync' else 'Synchronisation'} of {name} queued."
        elif action == "delete":
            service.delete(db, source_id)
            message = f"Source {name} deleted."
        else:
            return redirect("/intel/taxii")
    except service.ServiceError as exc:
        db.rollback()
        _flash(request, "err", str(exc))
        return redirect("/intel/taxii")
    _audit(db, request, f"intel.taxii.{action}", name)
    intel_engine.wake()
    _flash(request, "ok", message)
    return redirect("/intel/taxii")
