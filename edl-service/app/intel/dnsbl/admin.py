"""Admin pages for DNSBL providers. Same session, CSRF and CSP rules as the rest of /admin."""
from fastapi import APIRouter, Request
from sqlalchemy import select

from ...admin import Authed, _actor, _flash, _ip, redirect, render
from .. import sources
from ..admin import Db, View, _audit
from ..models import IntelList
from ..scheduler import intel_engine
from . import service

router = APIRouter(prefix="/admin/intel/dnsbl", include_in_schema=False)

_TEXT = ("name", "description", "zone")
_NUMBERS = ("refresh_interval_seconds", "query_timeout", "max_concurrency", "queries_per_second", "positive_ttl",
            "negative_ttl", "error_retry")
_FLAGS = ("enabled", "ipv4", "ipv6", "nodata_is_negative", "query_txt", "test_point_v4", "test_point_v6")
_CODES = ("positive_codes", "negative_codes", "test_codes")


def _from_form(form) -> dict:
    data = {k: str(form.get(k, "")).strip() for k in _TEXT}
    data.update({k: str(form.get(k, "")).strip() for k in _NUMBERS})
    data.update({k: k in form for k in _FLAGS})
    data.update({k: str(form.get(k, "")).replace(",", " ").split() for k in _CODES})
    if "health_check" in form:
        data["health_check"] = str(form["health_check"])
    if "max_withdrawal_percent" in form:                       # sent blank: no limit
        data["max_withdrawal_percent"] = str(form["max_withdrawal_percent"]).strip() or None
    data["list_ids"] = [int(x) for x in form.getlist("list_ids") if str(x).isdigit()]
    return data


def _form_page(request, db, provider, values, status_code=200, errors=(), test=None, withdrawn=None):
    lists = list(db.scalars(select(IntelList).order_by(IntelList.name)))
    return render(request, "intel/dnsbl_form.html", status_code=status_code, active="intel-dnsbl",
                  provider=provider, v=values, lists=lists, errors=list(errors), test=test,
                  withdrawn=withdrawn)


def _page(request, db, provider_id: int, **kw):
    provider = service.serialise(db, provider_id)
    values = {**provider, "selected": [x["id"] for x in provider["lists"]]}
    return _form_page(request, db, provider, values, **kw)


@router.get("", dependencies=View)
def providers_page(request: Request, db: Db):
    return render(request, "intel/dnsbl.html", active="intel-dnsbl",
                  providers=[service.serialise(db, i) for i in service.all_ids(db)])


@router.get("/new", dependencies=View)
def provider_new(request: Request, db: Db):
    defaults = {k: f.get_default(call_default_factory=True) for k, f in service.ProviderIn.model_fields.items()
                if not f.is_required()}
    return _form_page(request, db, None, {**defaults, "positive_codes": ["127.0.0.2"], "selected": []})


@router.get("/{provider_id}", dependencies=View)
def provider_edit(provider_id: int, request: Request, db: Db):
    try:
        return _page(request, db, provider_id)
    except service.ServiceError:
        return redirect("/intel/dnsbl")


async def _save(request: Request, db, provider_id: int | None):
    data = _from_form(await request.form())
    try:
        if provider_id is None:
            src = service.create(db, data)
            _audit(db, request, "intel.dnsbl.create", src.name)
        else:
            changed = service.update(db, provider_id, data)
            src = service.get(db, provider_id)[0]
            if changed:
                _audit(db, request, "intel.dnsbl.update", src.name,
                       service.describe_changes(db, provider_id, changed))
    except service.ServiceError as exc:
        db.rollback()
        provider = service.serialise(db, provider_id) if provider_id else None
        return _form_page(request, db, provider, {**data, "selected": data["list_ids"]}, status_code=422,
                          errors=exc.errors)
    intel_engine.wake()
    _flash(request, "ok", f"Provider {src.name} saved.")
    return redirect("/intel/dnsbl")


@router.post("", dependencies=Authed)
async def provider_create(request: Request, db: Db):
    return await _save(request, db, None)


@router.post("/{provider_id}", dependencies=Authed)
async def provider_save(provider_id: int, request: Request, db: Db):
    return await _save(request, db, provider_id)


def _action(request, db, provider_id: int, action: str, fn, message: str):
    try:
        src = service.get(db, provider_id)[0]
        name = src.name
        fn(src)
    except service.ServiceError as exc:
        db.rollback()
        _flash(request, "err", str(exc))
        return redirect("/intel/dnsbl")
    _audit(db, request, f"intel.dnsbl.{action}", name)
    intel_engine.wake()
    _flash(request, "ok", message.format(name=name))
    return redirect("/intel/dnsbl")


@router.post("/{provider_id}/toggle", dependencies=Authed)
def provider_toggle(provider_id: int, request: Request, db: Db):
    return _action(request, db, provider_id, "toggle",
                   lambda src: service.update(db, src.id, {"enabled": not src.enabled}), "Provider {name} updated.")


@router.post("/{provider_id}/refresh", dependencies=Authed)
def provider_refresh(provider_id: int, request: Request, db: Db):
    return _action(request, db, provider_id, "refresh", lambda src: service.request_scan(db, src.id),
                   "Scan of {name} queued. See Processing history.")


@router.post("/{provider_id}/delete", dependencies=Authed)
def provider_delete(provider_id: int, request: Request, db: Db):
    return _action(request, db, provider_id, "delete", lambda src: sources.delete_source(db, src),
                   "Provider {name} deleted.")


@router.post("/{provider_id}/accept/{run_id}", dependencies=Authed)
def provider_accept(provider_id: int, run_id: int, request: Request, db: Db):
    try:
        service.accept_withdrawal(db, provider_id, run_id, actor=_actor(), ip=_ip(request))
    except service.ServiceError as exc:
        db.rollback()
        _flash(request, "err", str(exc))
        return redirect("/intel/dnsbl")
    intel_engine.wake()
    _flash(request, "ok", "Withdrawal accepted; a scan is queued to apply it.")
    return redirect("/intel/dnsbl")


@router.get("/{provider_id}/withdrawals/{run_id}", dependencies=View)
def provider_withdrawals(provider_id: int, run_id: int, request: Request, db: Db):
    try:
        return _page(request, db, provider_id, withdrawn=service.withdrawals(db, provider_id, run_id, 1000, 0))
    except service.ServiceError as exc:
        _flash(request, "err", str(exc))
        return redirect("/intel/dnsbl")


@router.post("/{provider_id}/test", dependencies=Authed)
async def provider_test(provider_id: int, request: Request, db: Db):
    address = str((await request.form()).get("address", ""))
    try:
        result = service.test_query(db, provider_id, address)
    except service.ServiceError as exc:
        db.rollback()
        return _page(request, db, provider_id, status_code=exc.status, errors=exc.errors)
    _audit(db, request, "intel.dnsbl.test", service.get(db, provider_id)[0].name,
           f"{result['address']}: {result['state']}")
    return _page(request, db, provider_id, test=result)
