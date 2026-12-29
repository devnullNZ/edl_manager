"""Query names, DNS lookups and interpretation of the answers.

Only three outcomes exist. POSITIVE and NEGATIVE are confirmations; everything else (timeout, SERVFAIL,
REFUSED, malformed or unexpected answers) is UNKNOWN and must never be treated as "not listed"."""
import ipaddress
import re
import secrets
import threading
import time
from dataclasses import dataclass

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

from ..validation import DEFAULT_POLICY

POSITIVE, NEGATIVE, UNKNOWN = "positive", "negative", "unknown"
_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
_ERROR_CODES = ipaddress.ip_network("127.255.255.0/24")    # by convention "your query was refused"
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_SPECIAL = ("arpa", "local", "localhost", "internal", "invalid", "onion")
MAX_ZONE = 253 - 64                                        # an IPv6 name adds 32 nibbles and 32 dots

TEST_LISTED = {4: "127.0.0.2", 6: "::ffff:127.0.0.2"}      # RFC 5782 section 5
TEST_UNLISTED = {4: "127.0.0.1", 6: "::ffff:127.0.0.1"}


def check_zone(zone: str) -> str:
    """Canonical zone name, or ValueError."""
    zone = zone.strip().lower().removesuffix(".")
    labels = zone.split(".")
    if not zone or len(zone) > MAX_ZONE or len(labels) < 2 or not all(_LABEL.match(x) for x in labels) \
            or labels[-1].isdigit() or labels[-1] in _SPECIAL:
        raise ValueError("not a valid DNSBL zone name")
    return zone


def reverse_name(address: str, zone: str) -> str:
    """IPv4: reversed octets; IPv6: all 32 nibbles reversed; then the zone. Single addresses only."""
    if "/" in address or "%" in address:
        raise ValueError("DNSBL queries are for single addresses")
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        labels = str(ip).split(".")
    else:
        labels = list(ip.exploded.replace(":", ""))
    return ".".join(reversed(labels)) + "." + check_zone(zone) + "."


def public_host(address: str) -> bool:
    try:
        net = ipaddress.ip_network(address)
    except ValueError:
        return False
    return net.prefixlen == net.max_prefixlen and DEFAULT_POLICY.rejection(net) is None


def parse_codes(values) -> tuple[ipaddress.IPv4Network, ...]:
    """Response codes are A records inside 127.0.0.0/8, given as addresses or CIDRs."""
    out = []
    for value in values:
        try:
            net = ipaddress.ip_network(str(value).strip())
        except ValueError:
            raise ValueError(f"response code {str(value)[:32]!r} is not an IPv4 address or CIDR") from None
        if net.version != 4 or not net.subnet_of(_LOOPBACK):
            raise ValueError("response codes must be inside 127.0.0.0/8")
        out.append(net)
    return tuple(out)


@dataclass(frozen=True, slots=True)
class Result:
    state: str
    code: str | None = None
    txt: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class Rules:
    positive: tuple
    negative: tuple = ()
    nodata_is_negative: bool = False


def interpret(answers: list[str], rules: Rules) -> Result:
    """Judge the A records of a successful answer."""
    code = ",".join(sorted(answers))[:255]
    try:
        addresses = [ipaddress.IPv4Address(a) for a in answers]
    except ValueError:
        return Result(UNKNOWN, code, error="malformed answer")
    if not addresses or any(a not in _LOOPBACK for a in addresses):
        return Result(UNKNOWN, code, error="unexpected answer outside 127.0.0.0/8")
    if any(a in _ERROR_CODES for a in addresses):
        return Result(UNKNOWN, code, error="the provider returned an error code (query refused or over limit)")
    if any(a in net for a in addresses for net in rules.positive):
        return Result(POSITIVE, code)
    if rules.negative and all(any(a in net for net in rules.negative) for a in addresses):
        return Result(NEGATIVE, code)
    return Result(UNKNOWN, code, error="unexpected response code")


def clean_text(value: str) -> str:
    """Provider text is untrusted: printable ASCII only, bounded."""
    return "".join(c if " " <= c <= "~" else " " for c in value)[:500].strip()


def make_resolver(nameservers: str, timeout: float) -> dns.resolver.Resolver:
    servers = [s.strip() for s in nameservers.split(",") if s.strip()]
    resolver = dns.resolver.Resolver(configure=not servers)
    if servers:
        resolver.nameservers = [str(ipaddress.ip_address(s)) for s in servers]
    resolver.timeout = timeout          # one attempt
    resolver.lifetime = timeout         # the whole query
    resolver.cache = None               # our own cache decides when to ask again
    return resolver


class RateLimiter:
    """At most ``rate`` query starts per second, across threads. ``wait`` returns False when stopping."""

    def __init__(self, rate: float):
        self.interval, self._next, self._lock = 1.0 / rate, 0.0, threading.Lock()

    def wait(self, stop: threading.Event) -> bool:
        with self._lock:
            now = time.monotonic()
            slot = max(self._next, now)
            self._next = slot + self.interval
        return not stop.wait(slot - now) if slot > now else not stop.is_set()


_limiters: dict[int, tuple[float, RateLimiter]] = {}
_limiters_lock = threading.Lock()


def limiter_for(provider_id: int, rate: float) -> RateLimiter:
    """One limiter per provider, so scans and test queries in this process share its capacity."""
    with _limiters_lock:
        current = _limiters.get(provider_id)
        if current is None or current[0] != rate:
            current = _limiters[provider_id] = (rate, RateLimiter(rate))
        return current[1]


class Stopped(Exception):
    """The application is stopping: the request was not sent."""


def _take(throttle) -> None:
    """Call before EVERY DNS request. ``throttle`` blocks for a slot and returns False when stopping."""
    if throttle is not None and not throttle():
        raise Stopped()


def lookup(resolver, address: str, zone: str, rules: Rules, *, want_txt: bool = False, throttle=None) -> Result:
    """Query one address. Raises nothing for anything the network or the provider does; ``Stopped`` only."""
    name = reverse_name(address, zone)
    _take(throttle)
    try:
        answer = resolver.resolve(name, "A", search=False)
        result = interpret([r.to_text() for r in answer], rules)
    except dns.resolver.NXDOMAIN:
        return Result(NEGATIVE)
    except dns.resolver.NoAnswer:
        return Result(NEGATIVE) if rules.nodata_is_negative else Result(UNKNOWN, error="empty answer (NODATA)")
    except dns.exception.Timeout:
        return Result(UNKNOWN, error="timeout")
    except dns.resolver.NoNameservers as exc:
        detail = str(exc)        # contains the query name: only the response code leaves this function
        rcode = next((r for r in ("SERVFAIL", "REFUSED") if r in detail), "no usable response")
        return Result(UNKNOWN, error=rcode)
    except Exception as exc:  # noqa: BLE001 - anything else (malformed reply, socket error) is unknown
        return Result(UNKNOWN, error=f"query failed ({type(exc).__name__})")
    if result.state == POSITIVE and want_txt:
        _take(throttle)
        try:
            records = resolver.resolve(name, "TXT", search=False)
            text = " ".join(b"".join(r.strings).decode("ascii", "replace") for r in records)
            result = Result(result.state, result.code, txt=clean_text(text) or None)
        except Exception:  # noqa: BLE001 - the explanation is optional
            pass
    return result


def probe(resolver, zone: str, rules: Rules, *, throttle=None) -> Result:
    """Ask for a name nobody can have cached. A working zone says it does not exist (or gives a negative
    code); unreachable or broken servers cannot be hidden by the resolver's cache, and a wildcard shows up."""
    name = f"hc-{secrets.token_hex(8)}.{check_zone(zone)}."
    _take(throttle)
    try:
        answer = resolver.resolve(name, "A", search=False)
        return interpret([r.to_text() for r in answer], rules)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return Result(NEGATIVE)
    except dns.exception.Timeout:
        return Result(UNKNOWN, error="timeout")
    except dns.resolver.NoNameservers as exc:
        detail = str(exc)
        return Result(UNKNOWN, error=next((r for r in ("SERVFAIL", "REFUSED") if r in detail), "no usable response"))
    except Exception as exc:  # noqa: BLE001
        return Result(UNKNOWN, error=f"query failed ({type(exc).__name__})")


def authoritative_servers(resolver, zone: str, *, throttle=None) -> list[str]:
    """Addresses of the name servers of the zone that holds ``zone`` (the closest name with NS records)."""
    labels = check_zone(zone).split(".")
    names: list[str] = []
    for start in range(len(labels)):
        _take(throttle)
        try:
            names = sorted(r.to_text() for r in resolver.resolve(".".join(labels[start:]) + ".", "NS", search=False))
            break
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except Exception as exc:  # noqa: BLE001
            raise LookupError(f"name server lookup failed ({type(exc).__name__})") from None
    servers: list[str] = []
    for name in names[:4]:
        for rdtype in ("A", "AAAA"):
            _take(throttle)
            try:
                found = [r.to_text() for r in resolver.resolve(name, rdtype, search=False)]
            except Exception:  # noqa: BLE001
                continue
            # private addresses are allowed (an internal mirror); these never are
            ips = [ipaddress.ip_address(a) for a in found]
            servers += [str(a) for a in ips
                        if not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)]
            break
    if not servers:
        raise LookupError("no authoritative name server found")
    return servers[:4]


def authoritative_lookup(servers: list[str], address: str, zone: str, rules: Rules, timeout: float, *,
                         throttle=None, port: int = 53) -> Result:
    """Ask the zone's own servers, bypassing every recursive cache. Only an authoritative reply counts.
    The next server is tried only when one gives no usable reply, never to look for a different answer."""
    question = dns.message.make_query(reverse_name(address, zone), "A")
    question.flags &= ~dns.flags.RD
    result = Result(UNKNOWN, error="no authoritative name server")
    for server in servers:
        _take(throttle)
        try:
            reply = dns.query.udp(question, server, timeout=timeout, port=port)
        except dns.exception.Timeout:
            result = Result(UNKNOWN, error="timeout")
            continue
        except Exception as exc:  # noqa: BLE001
            result = Result(UNKNOWN, error=f"query failed ({type(exc).__name__})")
            continue
        rcode = reply.rcode()
        if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            result = Result(UNKNOWN, error=dns.rcode.to_text(rcode))
        elif not reply.flags & dns.flags.AA:
            result = Result(UNKNOWN, error="the reply was not authoritative")
        elif rcode == dns.rcode.NXDOMAIN:
            return Result(NEGATIVE)
        else:
            answers = [r.to_text() for rrset in reply.answer if rrset.rdtype == dns.rdatatype.A for r in rrset]
            if answers:
                return interpret(answers, rules)
            return Result(NEGATIVE) if rules.nodata_is_negative else Result(UNKNOWN, error="empty answer (NODATA)")
    return result
