"""Management API (/v1/intel, X-API-Key) and the IP EDL feeds (/edl/ip/<list>)."""
import ipaddress
import json
from datetime import timezone
from email.utils import format_datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import edl_auth, require_api_key
from ..config import get_settings
from ..db import get_db
from . import publication, sources
from .aggregation import member_ids
from .models import (IntelDnsblResult, IntelIndicator, IntelList, IntelListSource, IntelSource, IntelSourceGeneration,
                     IntelSourceIndicator, IntelSourceRun, IntelTaxiiObject, IntelTaxiiValue, aware)
from .scheduler import intel_engine
from .schemas import ListIn, ListPatch, SourceIn
from .taxii import service as taxii_service

router = APIRouter(prefix="/v1/intel", tags=["threat intelligence"], dependencies=[Depends(require_api_key)])
feed_router = APIRouter(tags=["threat intelligence"])

Db = Annotated[Session, Depends(get_db)]
Limit = Annotated[int, Query(ge=1, le=1000)]
Offset = Annotated[int, Query(ge=0)]


def _schema(model) -> dict:
    """Bodies are validated by the service (so errors never echo secrets); document them anyway."""
    return {"requestBody": {"content": {"application/json": {"schema": model.model_json_schema()}}}}


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except sources.ServiceError as exc:
        raise HTTPException(exc.status, detail={"errors": exc.errors}) from None


def _audit(db: Session, request: Request, action: str, target: str, detail: str = "") -> None:
    audit.record(db, actor="api-key", action=action, target=target, detail=detail,
                 ip=request.client.host if request.client else None)


def _get(db: Session, model, item_id: int, what: str):
    row = db.get(model, item_id)
    if row is None:
        raise HTTPException(404, detail={"errors": [f"no such {what}"]})
    return row


def _feed(db: Session, source_id: int) -> IntelSource:
    """An HTTP feed source; other types are managed under /v1/intel/dnsbl and /v1/intel/taxii."""
    row = _get(db, IntelSource, source_id, "source")
    if row.source_type != "http":
        raise HTTPException(404, detail={"errors": [f"this is a {row.source_type} source: use /v1/intel/{row.source_type}"]})
    return row


# ---------------------------------------------------------------- sources
@router.get("/sources")
def list_sources(db: Db):
    rows = db.scalars(select(IntelSource).where(IntelSource.source_type == "http").order_by(IntelSource.name))
    return {"sources": [sources.serialise_source(db, s) for s in rows]}


@router.post("/sources", status_code=201, openapi_extra=_schema(SourceIn))
def create_source(body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    src = _call(sources.create_source, db, body)
    _audit(db, request, "intel.source.create", src.name)
    intel_engine.wake()
    return sources.serialise_source(db, src)


@router.get("/sources/{source_id}")
def get_source(source_id: int, db: Db):
    return sources.serialise_source(db, _feed(db, source_id))


@router.patch("/sources/{source_id}", openapi_extra=_schema(SourceIn))
def patch_source(source_id: int, body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    src = _feed(db, source_id)
    changed = _call(sources.update_source, db, src, body)
    if changed:
        _audit(db, request, "intel.source.update", src.name, sources.describe_changes(src, changed))
        intel_engine.wake()
    return sources.serialise_source(db, src)


@router.delete("/sources/{source_id}")
def remove_source(source_id: int, request: Request, db: Db):
    src = _feed(db, source_id)
    name = src.name
    _call(sources.delete_source, db, src)
    _audit(db, request, "intel.source.delete", name)
    intel_engine.wake()
    return {"deleted": source_id}


@router.post("/sources/{source_id}/fetch", status_code=202)
def fetch_now(source_id: int, request: Request, db: Db):
    """Queue an immediate refresh; follow it under .../runs."""
    src = _feed(db, source_id)
    sources.request_fetch(db, src)
    _audit(db, request, "intel.source.fetch", src.name)
    intel_engine.wake()
    # if a run is in progress, the requested refresh starts when it finishes
    return {"queued": source_id, "running": sources.serialise_source(db, src)["running"]}


RUN_FIELDS = ("id", "source_id", "status", "http_status", "response_size", "indicators_received",
              "indicators_valid", "indicators_invalid", "indicators_too_broad", "indicators_duplicate", "indicators_added",
              "indicators_removed", "generation_id", "error_message", "duration_ms", "dnsbl_candidates",
              "dnsbl_queried", "dnsbl_positive", "dnsbl_negative", "dnsbl_unknown", "dnsbl_baseline",
              "dnsbl_withdrawn", "dnsbl_withdrawn_absent", "dnsbl_accepted_run", "taxii_stats")


@router.get("/sources/{source_id}/runs")
def source_runs(source_id: int, db: Db, limit: Limit = 50, offset: Offset = 0):
    _get(db, IntelSource, source_id, "source")
    q = select(IntelSourceRun).where(IntelSourceRun.source_id == source_id)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.scalars(q.order_by(IntelSourceRun.id.desc()).limit(limit).offset(offset))
    return {"total": total, "runs": [{**{k: getattr(r, k) for k in RUN_FIELDS}, "started_at": aware(r.started_at),
                                      "completed_at": aware(r.completed_at),
                                      "taxii_stats": json.loads(r.taxii_stats) if r.taxii_stats else None} for r in rows]}


@router.get("/sources/{source_id}/generations")
def source_generations(source_id: int, db: Db):
    src = _get(db, IntelSource, source_id, "source")
    rows = db.scalars(select(IntelSourceGeneration).where(IntelSourceGeneration.source_id == source_id)
                      .order_by(IntelSourceGeneration.generation_number.desc()))
    return {"generations": [
        {"id": g.id, "generation_number": g.generation_number, "status": g.status,
         "active": g.id == src.active_generation_id, "indicator_count": g.indicator_count,
         "content_hash": g.content_hash, "run_id": g.run_id, "created_at": aware(g.created_at),
         "activated_at": aware(g.activated_at)} for g in rows]}


# ---------------------------------------------------------------- lists
@router.get("/lists")
def list_lists(db: Db):
    return {"lists": [sources.serialise_list(db, x) for x in db.scalars(select(IntelList).order_by(IntelList.name))]}


@router.post("/lists", status_code=201, openapi_extra=_schema(ListIn))
def create_list(body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    lst = _call(sources.create_list, db, body)
    _audit(db, request, "intel.list.create", lst.name)
    intel_engine.wake()
    return sources.serialise_list(db, lst)


@router.get("/lists/{list_id}")
def get_list(list_id: int, db: Db):
    return sources.serialise_list(db, _get(db, IntelList, list_id, "list"))


@router.patch("/lists/{list_id}", openapi_extra=_schema(ListPatch))
def patch_list(list_id: int, body: Annotated[dict[str, Any], Body()], request: Request, db: Db):
    lst = _get(db, IntelList, list_id, "list")
    changed = _call(sources.update_list, db, lst, body)
    if changed:
        _audit(db, request, "intel.list.update", lst.name, "changed: " + ", ".join(changed))
        intel_engine.wake()
    return sources.serialise_list(db, lst)


# ---------------------------------------------------------------- indicators
def _provenance(db: Session, ids: list[int]) -> dict[int, list[dict]]:
    """Active-generation reports of each indicator, in one query."""
    out: dict[int, list[dict]] = {}
    q = select(IntelSourceIndicator, IntelSource.name, IntelSource.enabled).join(
        IntelSource, IntelSource.active_generation_id == IntelSourceIndicator.generation_id
    ).where(IntelSourceIndicator.indicator_id.in_(ids)).order_by(IntelSource.name)
    for m, name, enabled in db.execute(q):
        out.setdefault(m.indicator_id, []).append(
            {"source_id": m.source_id, "source": name, "enabled": enabled, "generation_id": m.generation_id,
             "first_seen_at": aware(m.first_seen_at), "last_seen_at": aware(m.last_seen_at)})
    answers = {(r.source_id, r.indicator_id): r for r in db.scalars(
        select(IntelDnsblResult).where(IntelDnsblResult.indicator_id.in_(ids)))}
    for indicator_id, reports in out.items():
        for report in reports:
            if r := answers.get((report["source_id"], indicator_id)):
                report["dnsbl"] = {"response_code": r.response_code, "txt": r.txt,
                                   "confirmed_at": aware(r.confirmed_at), "last_error": r.last_error}
    stored = db.execute(select(IntelTaxiiValue.value, IntelTaxiiObject).join(
        IntelTaxiiObject, (IntelTaxiiObject.source_id == IntelTaxiiValue.source_id)
        & (IntelTaxiiObject.stix_id == IntelTaxiiValue.stix_id))
        .join(IntelIndicator, IntelIndicator.canonical_value == IntelTaxiiValue.value)
        .where(IntelIndicator.id.in_(ids)).order_by(IntelTaxiiObject.stix_id))
    by_value: dict[tuple[str, int], list] = {}
    for value, row in stored:
        by_value.setdefault((value, row.source_id), []).append(taxii_service.describe(row))
    if by_value:
        names = dict(db.execute(select(IntelIndicator.id, IntelIndicator.canonical_value)
                                .where(IntelIndicator.id.in_(ids))).all())
        for indicator_id, reports in out.items():
            for report in reports:
                if found := by_value.get((names[indicator_id], report["source_id"])):
                    report["stix_objects"] = found[:20]
    return out


def _indicator(row: IntelIndicator, reports: list[dict]) -> dict:
    return {"value": row.canonical_value, "address_family": f"ipv{row.address_family}", "type": row.indicator_type,
            "first_seen_at": aware(row.first_seen_at), "last_seen_at": aware(row.last_seen_at), "sources": reports}


@router.get("/indicators")
def list_indicators(db: Db, family: Literal["ipv4", "ipv6"] | None = None, list_id: int | None = None,
                    source_id: int | None = None, q: Annotated[str, Query(max_length=64)] = "",
                    limit: Limit = 100, offset: Offset = 0):
    """Indicators currently contributed by enabled sources. ``q`` is a prefix of the canonical value."""
    ids = member_ids(list_id)
    if source_id is not None:
        ids = ids.where(IntelSource.id == source_id)
    query = select(IntelIndicator).where(IntelIndicator.id.in_(ids))
    if list_id is not None:
        query = query.where(IntelIndicator.address_family == _get(db, IntelList, list_id, "list").address_family)
    if family:
        query = query.where(IntelIndicator.address_family == int(family[-1]))
    if q:
        query = query.where(IntelIndicator.canonical_value.startswith(q.lower(), autoescape=True))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = list(db.scalars(query.order_by(IntelIndicator.address_family, IntelIndicator.sort_key)
                           .limit(limit).offset(offset)))
    reports = _provenance(db, [r.id for r in rows])
    return {"total": total, "indicators": [_indicator(r, reports.get(r.id, [])) for r in rows]}


@router.get("/indicators/{value:path}")
def get_indicator(value: str, db: Db):
    """Full provenance of one address or CIDR, including which lists publish it."""
    try:
        net = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError:
        raise HTTPException(422, detail={"errors": ["not an IP address or CIDR"]}) from None
    canonical = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    row = db.scalar(select(IntelIndicator).where(IntelIndicator.canonical_value == canonical))
    if row is None:
        raise HTTPException(404, detail={"errors": ["no such indicator"]})
    reports = _provenance(db, [row.id]).get(row.id, [])
    active = [r["source_id"] for r in reports if r["enabled"]]
    lists = db.scalars(select(IntelList.name).join(IntelListSource, IntelListSource.list_id == IntelList.id)
                       .where(IntelListSource.source_id.in_(active), IntelList.enabled.is_(True),
                              IntelList.address_family == row.address_family).distinct().order_by(IntelList.name))
    return {**_indicator(row, reports), "lists": list(lists)}


# ---------------------------------------------------------------- the feeds
def _unavailable(text: str, retry: int) -> PlainTextResponse:
    return PlainTextResponse(text + "\n", status_code=503, headers={"Retry-After": str(retry)})


@feed_router.get("/edl/ip/{list_name}", response_class=Response, dependencies=[Depends(edl_auth)])
def get_ip_edl(list_name: str, request: Request, db: Db):
    """IP feed for a Palo Alto External Dynamic List (type: IP List). Serves the last good snapshot."""
    s = get_settings()
    lst = db.scalar(select(IntelList).where(IntelList.name == list_name))
    if lst is None:
        return PlainTextResponse("no such list\n", status_code=404)
    if not s.edl_publishing_enabled:
        return _unavailable("EDL publishing is disabled", 300)
    if not lst.enabled:
        return _unavailable("this list is disabled", 300)
    snap = publication.latest_snapshot(db, lst.id)
    if snap is None:
        return _unavailable("feed unavailable: nothing has been published yet", 60)
    if snap.indicator_count == 0 and s.edl_empty_behaviour == "return-error":
        return _unavailable("no valid entries", 300)
    generated = aware(snap.generated_at).astimezone(timezone.utc)
    headers = {"ETag": f'"{snap.etag}"', "Last-Modified": format_datetime(generated, usegmt=True),
               "Cache-Control": "no-cache"}
    wanted = [t.strip().removeprefix("W/") for t in request.headers.get("if-none-match", "").split(",")]
    if headers["ETag"] in wanted:
        return Response(status_code=304, headers=headers)
    return Response(content=publication.snapshot_bytes(db, snap), media_type="text/plain; charset=utf-8",
                    headers=headers)
