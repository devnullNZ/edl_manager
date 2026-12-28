"""Re-encrypt feed source secrets (URL, authentication secret, custom headers) under the current
ENCRYPTION_KEY. Safe to repeat. A source with any value that cannot be decrypted is not modified at all.
Results carry counts and source names only, never values."""
from dataclasses import dataclass, field

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import settings_store
from .models import IntelSource

FIELDS = ("feed_url", "auth_secret", "headers")


@dataclass
class Report:
    states: dict[tuple[str, str], str] = field(default_factory=dict)  # (source, field) -> current-key | ...
    reencrypted: int = 0
    failed: int = 0       # unreadable, or changed by someone else while being re-encrypted
    untouched: int = 0    # readable old-key values left alone because their source has a failure


def examine(db: Session) -> Report:
    return _run(db, write=False)


def reencrypt(db: Session) -> Report:
    return _run(db, write=True)


def _run(db: Session, *, write: bool) -> Report:
    report = Report()
    rows = db.execute(select(IntelSource.id, IntelSource.name, IntelSource.feed_url, IntelSource.auth_secret,
                             IntelSource.headers).order_by(IntelSource.id)).all()
    for row in rows:
        stored = {f: getattr(row, f) for f in FIELDS if getattr(row, f)}
        plain = {f: settings_store.decrypt(v) for f, v in stored.items()}
        for f, (value, index) in plain.items():
            report.states[(row.name, f)] = "unreadable" if value is None else \
                ("current-key" if index == 0 else "older-key")
        older = {f: value for f, (value, index) in plain.items() if value is not None and index > 0}
        unreadable = sum(value is None for value, _ in plain.values())
        report.failed += unreadable
        if not write:
            continue
        if unreadable:
            report.untouched += len(older)
            continue
        if not older:
            continue
        # compare-and-swap: a concurrent edit by an administrator wins
        won = db.execute(update(IntelSource).where(
            IntelSource.id == row.id, *[getattr(IntelSource, f) == stored[f] for f in older]
        ).values({f: settings_store.encrypt(v) for f, v in older.items()})).rowcount
        db.commit()
        if won == 1:
            report.reencrypted += len(older)
            report.states.update({(row.name, f): "current-key" for f in older})
        else:
            report.failed += len(older)
    return report
