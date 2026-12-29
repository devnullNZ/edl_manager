"""/v1/intel/taxii (X-API-Key)."""
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, Request

from ...auth import require_api_key
from ..api import Db, Limit, Offset, _audit, _call, _schema, source_runs
from ..scheduler import intel_engine
from . import service

router = APIRouter(prefix="/v1/intel/taxii", tags=["threat intelligence: TAXII"],
                   dependencies=[Depends(require_api_key)])


@router.get("")
def list_sources(db: Db):
    return {"sources": [service.serialise(db, i) for i in service.all_ids(db)]}


@router.post("", status_code=201, openapi_extra=_schema(service.TaxiiIn))
def create_source(body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    src = _call(service.create, db, body)
    _audit(db, request, "intel.taxii.create", src.name)
    intel_engine.wake()
    return service.serialise(db, src.id)


@router.get("/{source_id}")
def get_source(source_id: int, db: Db):
    return _call(service.serialise, db, source_id)


def _change(db, request, source_id: int, data: dict, action: str) -> dict:
    changed = _call(service.update, db, source_id, data)
    if changed:
        _audit(db, request, action, service.get(db, source_id)[0].name,
               service.describe_changes(db, source_id, changed))
        intel_engine.wake()
    return service.serialise(db, source_id)


@router.patch("/{source_id}", openapi_extra=_schema(service.TaxiiIn))
def patch_source(source_id: int, body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    return _change(db, request, source_id, body, "intel.taxii.update")


@router.post("/{source_id}/enable")
def enable_source(source_id: int, request: Request, db: Db):
    return _change(db, request, source_id, {"enabled": True}, "intel.taxii.enable")


@router.post("/{source_id}/disable")
def disable_source(source_id: int, request: Request, db: Db):
    return _change(db, request, source_id, {"enabled": False}, "intel.taxii.disable")


@router.delete("/{source_id}")
def delete_source(source_id: int, request: Request, db: Db):
    name = _call(service.delete, db, source_id)
    _audit(db, request, "intel.taxii.delete", name)
    intel_engine.wake()
    return {"deleted": source_id}


def _probe(db, request, source_id: int, action: str, fn):
    name = _call(service.get, db, source_id)[0].name
    _audit(db, request, f"intel.taxii.{action}", name)
    return _call(fn, db, source_id)


@router.post("/{source_id}/test")
def test_connection(source_id: int, request: Request, db: Db):
    return _probe(db, request, source_id, "test", service.test_connection)


@router.post("/{source_id}/discover")
def discover(source_id: int, request: Request, db: Db):
    return _probe(db, request, source_id, "discover", service.discover)


@router.post("/{source_id}/test-retrieval")
def test_retrieval(source_id: int, request: Request, db: Db):
    return _probe(db, request, source_id, "test_retrieval", service.test_retrieval)


def _queue(db, request, source_id: int, full: bool, action: str) -> dict:
    src = _call(service.request_sync, db, source_id, full=full)
    _audit(db, request, f"intel.taxii.{action}", src.name)
    intel_engine.wake()
    return {"queued": source_id, "full": full}


@router.post("/{source_id}/sync", status_code=202)
def sync_now(source_id: int, request: Request, db: Db):
    return _queue(db, request, source_id, False, "sync")


@router.post("/{source_id}/resync", status_code=202)
def full_resync(source_id: int, request: Request, db: Db):
    return _queue(db, request, source_id, True, "resync")


@router.get("/{source_id}/runs")
def runs(source_id: int, db: Db, limit: Limit = 50, offset: Offset = 0):
    _call(service.get, db, source_id)
    return source_runs(source_id, db, limit, offset)


@router.get("/{source_id}/runs/{run_id}/withdrawals")
def run_withdrawals(source_id: int, run_id: int, db: Db, limit: Limit = 100, offset: Offset = 0):
    return _call(service.withdrawals, db, source_id, run_id, limit, offset)


@router.post("/{source_id}/runs/{run_id}/accept", status_code=202)
def accept_withdrawal(source_id: int, run_id: int, request: Request, db: Db):
    """Accept exactly what one held retrieval would withdraw. Audited with every address."""
    accepted = _call(service.accept_withdrawal, db, source_id, run_id, actor="api-key",
                     ip=request.client.host if request.client else None)
    intel_engine.wake()
    return {"accepted": accepted}


@router.get("/{source_id}/objects")
def objects(source_id: int, db: Db, status: Literal["ok", "unsupported", "invalid", "revoked"] | None = None,
            limit: Limit = 100, offset: Offset = 0):
    return _call(service.objects, db, source_id, status, limit, offset)


@router.get("/{source_id}/health")
def health(source_id: int, db: Db):
    src, cfg = _call(service.get, db, source_id)
    return service.health(db, src, cfg)
