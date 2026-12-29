"""/v1/intel/dnsbl (X-API-Key)."""
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, Request
from pydantic import BaseModel, Field

from ...auth import require_api_key
from .. import sources
from ..api import Db, Limit, Offset, _audit, _call, _schema, source_runs
from ..scheduler import intel_engine
from . import service

router = APIRouter(prefix="/v1/intel/dnsbl", tags=["threat intelligence: DNSBL"],
                   dependencies=[Depends(require_api_key)])


class TestQuery(BaseModel):
    address: str = Field(max_length=64)


@router.get("")
def list_providers(db: Db):
    return {"providers": [service.serialise(db, i) for i in service.all_ids(db)]}


@router.post("", status_code=201, openapi_extra=_schema(service.ProviderIn))
def create_provider(body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    src = _call(service.create, db, body)
    _audit(db, request, "intel.dnsbl.create", src.name)
    intel_engine.wake()
    return service.serialise(db, src.id)


@router.get("/{provider_id}")
def get_provider(provider_id: int, db: Db):
    return _call(service.serialise, db, provider_id)


def _change(db, request, provider_id: int, data: dict, action: str) -> dict:
    changed = _call(service.update, db, provider_id, data)
    if changed:
        name = service.get(db, provider_id)[0].name
        _audit(db, request, action, name, service.describe_changes(db, provider_id, changed))
        intel_engine.wake()
    return service.serialise(db, provider_id)


@router.patch("/{provider_id}", openapi_extra=_schema(service.ProviderIn))
def patch_provider(provider_id: int, body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    return _change(db, request, provider_id, body, "intel.dnsbl.update")


@router.post("/{provider_id}/enable")
def enable_provider(provider_id: int, request: Request, db: Db):
    return _change(db, request, provider_id, {"enabled": True}, "intel.dnsbl.enable")


@router.post("/{provider_id}/disable")
def disable_provider(provider_id: int, request: Request, db: Db):
    return _change(db, request, provider_id, {"enabled": False}, "intel.dnsbl.disable")


@router.delete("/{provider_id}")
def delete_provider(provider_id: int, request: Request, db: Db):
    src = _call(service.get, db, provider_id)[0]
    name = src.name
    _call(sources.delete_source, db, src)
    _audit(db, request, "intel.dnsbl.delete", name)
    intel_engine.wake()
    return {"deleted": provider_id}


@router.post("/{provider_id}/test")
def test_query(provider_id: int, body: TestQuery, request: Request, db: Db):
    result = _call(service.test_query, db, provider_id, body.address)
    _audit(db, request, "intel.dnsbl.test", service.get(db, provider_id)[0].name, f"{result['address']}: {result['state']}")
    return result


@router.post("/{provider_id}/refresh", status_code=202)
def refresh_provider(provider_id: int, request: Request, db: Db):
    src = _call(service.request_scan, db, provider_id)
    _audit(db, request, "intel.dnsbl.refresh", src.name)
    intel_engine.wake()
    return {"queued": provider_id, "running": service.serialise(db, provider_id)["running"]}


@router.get("/{provider_id}/runs")
def provider_runs(provider_id: int, db: Db, limit: Limit = 50, offset: Offset = 0):
    _call(service.get, db, provider_id)
    return source_runs(provider_id, db, limit, offset)


@router.get("/{provider_id}/runs/{run_id}/withdrawals")
def run_withdrawals(provider_id: int, run_id: int, db: Db, limit: Limit = 100, offset: Offset = 0):
    return _call(service.withdrawals, db, provider_id, run_id, limit, offset)


@router.post("/{provider_id}/runs/{run_id}/accept", status_code=202)
def accept_withdrawal(provider_id: int, run_id: int, request: Request, db: Db):
    """Accept exactly what one rejected scan would withdraw. Audited with every address."""
    accepted = _call(service.accept_withdrawal, db, provider_id, run_id, actor="api-key",
                     ip=request.client.host if request.client else None)
    intel_engine.wake()
    return {"accepted": accepted}


@router.get("/{provider_id}/cache")
def provider_cache(provider_id: int, db: Db, state: Literal["positive", "negative", "unknown"] | None = None,
                   errors: bool = False, limit: Limit = 100, offset: Offset = 0):
    _call(service.get, db, provider_id)
    return {"summary": service.cache_stats(db, provider_id),
            **service.cache_entries(db, provider_id, state, errors, limit, offset)}


@router.get("/{provider_id}/health")
def provider_health(provider_id: int, db: Db):
    return service.health(db, _call(service.get, db, provider_id)[0])
