"""A mocked DNSBL: no live provider is ever queried."""
import ipaddress
import threading

import dns.exception
import dns.resolver
import pytest
from sqlalchemy import select, update

from app import db as dbmod
from app.db import utcnow
from app.intel.dnsbl import query, scan
from app.intel.models import IntelDnsblResult, IntelIndicator
from intel_helpers import api, make_source, refresh

ZONE = "bl.example.org"


def address_of(name: str) -> str:
    labels = name.removesuffix(f".{ZONE}.").split(".")[::-1]
    if len(labels) == 4:
        return ".".join(labels)
    ip = ipaddress.IPv6Address(int("".join(labels), 16))
    return f"::ffff:{ip.ipv4_mapped}" if ip.ipv4_mapped else str(ip)


class _Record:
    def __init__(self, text):
        self.text, self.strings = text, [text.encode()]

    def to_text(self):
        return self.text


class FakeDNSBL:
    """``listed``: address -> A record. ``broken``: address -> exception class or A record.
    ``mode``: None (working) | "timeout" | "servfail" | "nxdomain" (a dead zone) for every query."""

    def __init__(self):
        self.listed, self.broken, self.txt, self.mode = {}, {}, {}, None
        self.cached: dict[str, str] = {}      # what the recursive resolver still remembers
        self.queries: list[str] = []
        self.hook = None
        self._lock = threading.Lock()

    def resolve(self, name, rdtype, search=False, authoritative=False):
        probe = name.startswith("hc-")
        address = None if probe else address_of(name)
        if not authoritative and address in self.cached:
            return [_Record(self.cached[address])]
        if rdtype == "A" and not probe:
            with self._lock:
                self.queries.append(address)
        if self.hook:
            self.hook(address)
        if self.mode == "timeout":
            raise dns.exception.Timeout()
        if self.mode == "servfail":
            raise dns.resolver.NoNameservers()
        if rdtype == "TXT":
            if address not in self.txt:
                raise dns.resolver.NoAnswer()
            return [_Record(self.txt[address])]
        if self.mode != "nxdomain":
            if address in self.broken:
                item = self.broken[address]
                if isinstance(item, str):
                    return [_Record(item)]
                raise item()
            if address in ("127.0.0.2", "::ffff:127.0.0.2"):
                return [_Record("127.0.0.2")]
            if address in self.listed:
                return [_Record(self.listed[address])]
        raise dns.resolver.NXDOMAIN()

    def authority(self, address, rules, throttle=None):
        """The zone's own servers: nothing cached."""
        fake = type("Direct", (), {"resolve": lambda _, *a, **k: self.resolve(*a, **k, authoritative=True)})()
        return query.lookup(fake, address, ZONE, rules, throttle=throttle)

    def asked(self):
        """Addresses queried since the last call, health checks left out."""
        out = sorted(a for a in self.queries if a and not a.startswith(("127.", "::ffff:127.")))
        self.queries.clear()
        return out


@pytest.fixture
def bl(monkeypatch):
    fake = FakeDNSBL()
    monkeypatch.setattr(scan, "resolver_for", lambda provider: fake)
    monkeypatch.setattr(scan, "authority_for", lambda provider, resolver, throttle:
                        (lambda address, rules: fake.authority(address, rules, throttle))
                        if provider.health_check == "authoritative" else None)
    return fake


def make_provider(c, name="bl", lists=(), **kw):
    body = {"name": name, "zone": ZONE, "enabled": True, "positive_codes": ["127.0.0.2"], "list_ids": list(lists),
            "queries_per_second": 10000, "max_withdrawal_percent": None, **kw}
    return c.post("/v1/intel/dnsbl", json=body, headers={"X-API-Key": "k"}).json()["id"]


def feed_source(c, feeds, name, addresses, lists=()):
    """An HTTP source (the candidate pool), refreshed."""
    feeds.routes[f"/{name}"] = "".join(a + "\n" for a in addresses)
    sid = make_source(c, name, lists)
    assert refresh(c, sid)[sid] == "success"
    return sid


def set_feed(c, feeds, sid, name, addresses):
    feeds.routes[f"/{name}"] = "".join(a + "\n" for a in addresses)
    assert refresh(c, sid)[sid] == "success"


def rescan(c, pid):
    """One worker pass with a manual refresh of the provider. Returns its run status."""
    api(c, "POST", f"/dnsbl/{pid}/refresh", expect=202)
    from app.intel.scheduler import intel_engine
    return intel_engine.run_once()[pid]


def expire(pid):
    with dbmod.SessionLocal() as db:
        db.execute(update(IntelDnsblResult).where(IntelDnsblResult.source_id == pid).values(expires_at=utcnow()))
        db.commit()


def cache(pid) -> dict[str, IntelDnsblResult]:
    with dbmod.SessionLocal() as db:
        rows = db.execute(select(IntelIndicator.canonical_value, IntelDnsblResult)
                          .join(IntelDnsblResult, IntelDnsblResult.indicator_id == IntelIndicator.id)
                          .where(IntelDnsblResult.source_id == pid)).all()
    return {value: row for value, row in rows}
