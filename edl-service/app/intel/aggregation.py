"""Union aggregation: an indicator belongs to a list when at least one ENABLED source associated with the
list has it in its ACTIVE generation and it is of the list's address family. Future policies (weighting,
overrides) belong here; they do not change how generations work."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import IntelIndicator, IntelList, IntelListSource, IntelSource, IntelSourceIndicator


def member_ids(list_id: int | None = None):
    """Subquery of indicator ids currently contributed (to one list, or to any)."""
    q = select(IntelSourceIndicator.indicator_id).join(
        IntelSource, IntelSource.active_generation_id == IntelSourceIndicator.generation_id
    ).where(IntelSource.enabled.is_(True))
    if list_id is not None:
        q = q.join(IntelListSource, IntelListSource.source_id == IntelSource.id) \
             .where(IntelListSource.list_id == list_id)
    return q


def build_body(db: Session, lst: IntelList) -> tuple[str, int]:
    """(body, count): canonical values, unique by construction, in numeric address order."""
    rows = db.scalars(select(IntelIndicator.canonical_value)
                      .where(IntelIndicator.address_family == lst.address_family,
                             IntelIndicator.id.in_(member_ids(lst.id)))
                      .order_by(IntelIndicator.sort_key)
                      .execution_options(yield_per=20000))
    values = list(rows)
    if any((":" in v) != (lst.address_family == 6) for v in values):
        raise RuntimeError("address family mismatch in aggregation")
    return "".join(v + "\n" for v in values), len(values)
