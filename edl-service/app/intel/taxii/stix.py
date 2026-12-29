"""Read one STIX 2.1 object. Nothing is evaluated: a pattern is accepted only if it is, in full, an IP address
equality (or, when the source allows it, several joined by OR). Everything else is classified, never guessed."""
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from ..normalise import InvalidIndicator, Parsed, normalise
from ..validation import ValidationPolicy

OK, UNSUPPORTED, INVALID = "ok", "unsupported", "invalid"
SINGLE, OR_LIST = "single", "or_list"
MAX_PATTERN = 20_000
MAX_VALUES = 100                       # default limit of addresses in one object
# Times are held inside this range, so that no date arithmetic or database time zone can overflow.
EARLIEST = datetime(1900, 1, 2, tzinfo=timezone.utc)
LATEST = datetime(9000, 1, 1, tzinfo=timezone.utc)
_ID = re.compile(r"^[a-z][a-z0-9-]{1,48}--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")
_TERM = re.compile(r"\s*(ipv4|ipv6)-addr:value\s*=\s*'([^'\\]{1,64})'\s*")
_OR = re.compile(r"OR(?![A-Za-z0-9_-])")
_OBJECT_PATH = re.compile(r"([a-z0-9-]+):")


@dataclass
class StixIndicator:
    stix_id: str
    status: str
    reason: str | None = None
    revoked: bool = False
    created: datetime | None = None
    modified: datetime | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    confidence: int | None = None
    name: str | None = None
    labels: str = "[]"
    external_references: str = "[]"
    values: tuple[Parsed, ...] = ()


def timestamp(value) -> datetime | None:
    """A STIX timestamp (RFC 3339, UTC, "Z"), or None."""
    if not isinstance(value, str) or not _TIME.fullmatch(value):
        return None
    head, _, fraction = value[:-1].partition(".")
    try:
        return datetime.fromisoformat(f"{head}.{fraction[:6] or 0:0<6}+00:00")
    except ValueError:
        return None


def _held(value: datetime | None) -> datetime | None:
    return None if value is None else min(max(value, EARLIEST), LATEST)


def parse_pattern(pattern: str, handling: str, limit: int = MAX_VALUES) -> list[tuple[int, str]]:
    """[(family, literal)] or ValueError(why the pattern is not supported)."""
    if len(pattern) > MAX_PATTERN:
        raise ValueError("pattern too long")
    text, pos, out = pattern.strip(), 0, []
    while True:                                    # observation expressions
        if not text.startswith("[", pos):
            break
        pos += 1
        while True:                                # comparisons inside one observation
            term = _TERM.match(text, pos)
            if term is None:
                raise ValueError(_why(text))
            if len(out) >= limit:                  # stop before reading any further
                raise ValueError(f"more than {limit} addresses in one object")
            out.append((4 if term[1] == "ipv4" else 6, term[2]))
            pos = term.end()
            if not (joined := _OR.match(text, pos)):
                break
            pos = joined.end()
        if not text.startswith("]", pos):
            raise ValueError(_why(text))
        pos += 1
        rest = text[pos:].lstrip()
        if not rest:
            if len(out) > 1 and handling != OR_LIST:
                raise ValueError("compound expression (OR lists are not enabled for this source)")
            return out
        if not (joined := _OR.match(rest)):
            break
        pos = len(text) - len(rest[joined.end():].lstrip())
    raise ValueError(_why(text))


def _why(pattern: str) -> str:
    kinds = set(_OBJECT_PATH.findall(pattern))
    for kind, label in (("domain-name", "domain"), ("url", "URL"), ("file", "file"), ("email-addr", "email"),
                        ("email-message", "email")):
        if kind in kinds:
            return f"{label} indicator"
    if kinds - {"ipv4-addr", "ipv6-addr"}:
        return "unsupported object path"
    return "unsupported or compound expression"


def _text(value, limit: int) -> str | None:
    """Server text is untrusted: printable characters only, bounded."""
    if not isinstance(value, str):
        return None
    return "".join(c if c.isprintable() else " " for c in value[:limit]).strip() or None


def _references(value) -> str:
    out = []
    for item in value[:10] if isinstance(value, list) else []:
        if isinstance(item, dict):
            kept = {k: _text(item.get(k), 500) for k in ("source_name", "url", "external_id")}
            out.append({k: v for k, v in kept.items() if v})
    return json.dumps(out)


def read_object(obj, handling: str, policy: ValidationPolicy, max_values: int = MAX_VALUES) -> StixIndicator | str:
    """A StixIndicator, or the reason the object is not one we can track ("ignored:<type>" / "invalid")."""
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
        return INVALID
    if obj["type"] != "indicator":
        return "ignored"
    stix_id = obj.get("id")
    if not isinstance(stix_id, str) or not _ID.fullmatch(stix_id) or not stix_id.startswith("indicator--"):
        return INVALID
    confidence = obj.get("confidence")
    labels = obj.get("labels") if isinstance(obj.get("labels"), list) else []
    out = StixIndicator(
        stix_id=stix_id, status=OK, revoked=obj.get("revoked") not in (None, False),
        created=timestamp(obj.get("created")), modified=timestamp(obj.get("modified")),
        valid_from=timestamp(obj.get("valid_from")), valid_until=timestamp(obj.get("valid_until")),
        confidence=confidence if type(confidence) is int and 0 <= confidence <= 100 else None,
        name=_text(obj.get("name"), 256), labels=json.dumps([t for x in labels[:20] if (t := _text(x, 100))]),
        external_references=_references(obj.get("external_references")))

    def refuse(status: str, reason: str) -> StixIndicator:
        out.status, out.reason = status, reason
        return out

    def finish(status: str, reason: str) -> StixIndicator:
        """Refusals are stored too, with the times held in range."""
        out.created, out.valid_from, out.valid_until = _held(out.created), _held(out.valid_from), _held(out.valid_until)
        return refuse(status, reason)

    if out.modified is not None and not EARLIEST <= out.modified <= LATEST:
        out.modified = None
        return finish(INVALID, "modified is implausible")
    if obj.get("spec_version") != "2.1":
        return finish(UNSUPPORTED, "not a STIX 2.1 object")
    if out.modified is None:
        return finish(INVALID, "modified is missing or not a UTC timestamp")
    if out.valid_from is None:
        return finish(INVALID, "valid_from is missing or not a UTC timestamp")
    if obj.get("valid_until") is not None:
        if out.valid_until is None:
            return finish(INVALID, "valid_until is not a UTC timestamp")
        if out.valid_until <= out.valid_from:
            return finish(INVALID, "valid_until is not after valid_from")
    if obj.get("pattern_type") != "stix" or not isinstance(obj.get("pattern"), str):
        return finish(UNSUPPORTED, "not a STIX pattern")
    try:
        terms = parse_pattern(obj["pattern"], handling, max_values)
    except ValueError as exc:
        return finish(UNSUPPORTED, str(exc))
    values = {}
    for family, literal in terms:                  # all or nothing: never publish part of a pattern
        try:
            parsed = normalise(literal, policy)
        except InvalidIndicator as exc:
            return finish(INVALID, str(exc)[:128])
        if parsed.family != family:
            return finish(INVALID, "address family does not match the object path")
        values[parsed.value] = parsed
    out.values = tuple(values.values())
    out.created, out.valid_from, out.valid_until = _held(out.created), _held(out.valid_from), _held(out.valid_until)
    return out
