"""Figures for the overview page."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_bootstrap
from .aggregation import member_ids
from .models import IntelIndicator, IntelList, IntelSnapshot, IntelSource, IntelSourceRun

PANOS_IP_LIMITS = (50_000, 150_000)   # total EDL IP addresses per firewall, by model (PAN-OS 11.1)


def capacity(db: Session) -> dict:
    """Published sizes of the enabled lists against the configured firewall capacity. Lists are never
    truncated; this only reports."""
    limit = get_bootstrap().intel_firewall_ip_capacity
    newest = select(func.max(IntelSnapshot.id)).group_by(IntelSnapshot.list_id)
    rows = db.execute(select(IntelList.name, IntelSnapshot.indicator_count, IntelSnapshot.retained)
                      .join(IntelSnapshot, IntelSnapshot.list_id == IntelList.id)
                      .where(IntelList.enabled.is_(True), IntelSnapshot.id.in_(newest))
                      .order_by(IntelList.name)).all()
    total = sum(n for _, n, _ in rows)
    return {"limit": limit, "total": total, "total_exceeds": total > limit,
            "over": [(name, n) for name, n, _ in rows if n > limit],
            "empty": [name for name, n, _ in rows if n == 0],
            "retained": [name for name, _, kept in rows if kept], "panos_limits": PANOS_IP_LIMITS}


def overview(db: Session) -> dict:
    unique = dict(db.execute(select(IntelIndicator.address_family, func.count())
                             .where(IntelIndicator.id.in_(member_ids()))
                             .group_by(IntelIndicator.address_family)).all())
    count = lambda *w, model=IntelSource: db.scalar(select(func.count()).select_from(model).where(*w))  # noqa: E731
    successes = db.execute(select(IntelSource.name, IntelSource.last_success_at)
                           .where(IntelSource.last_success_at.is_not(None))
                           .order_by(IntelSource.last_success_at.desc()).limit(10)).all()
    failures = db.execute(select(IntelSourceRun, IntelSource.name)
                          .join(IntelSource, IntelSource.id == IntelSourceRun.source_id)
                          .where(IntelSourceRun.status.in_(("failed", "rejected")))
                          .order_by(IntelSourceRun.id.desc()).limit(10)).all()
    return {"unique_ipv4": unique.get(4, 0), "unique_ipv6": unique.get(6, 0), "sources": count(),
            "enabled_sources": count(IntelSource.enabled.is_(True)),
            "failing_sources": count(IntelSource.last_status.in_(("failed", "rejected"))),
            "lists": count(model=IntelList), "published_lists": count(IntelList.enabled.is_(True), model=IntelList),
            "recent_successes": successes, "recent_failures": failures}
