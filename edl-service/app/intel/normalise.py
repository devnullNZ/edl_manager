"""Canonical form of an IP indicator (standard ``ipaddress`` module only).

A host is written as a bare address (``x/32`` and ``x/128`` are the same set of addresses, so they share one
identity); a network keeps its prefix. A CIDR with host bits set is refused, never "corrected"."""
import ipaddress
from dataclasses import dataclass

from .validation import DEFAULT_POLICY, ValidationPolicy


class InvalidIndicator(ValueError):
    pass


class TooBroad(InvalidIndicator):
    """A valid public network that the source's minimum prefix length refuses."""


@dataclass(frozen=True, slots=True)
class Parsed:
    value: str
    family: int
    type: str       # host | network
    sort_key: str


def normalise(candidate: str, policy: ValidationPolicy = DEFAULT_POLICY) -> Parsed:
    text = candidate.strip()
    if not text or len(text) > 64 or "%" in text:
        raise InvalidIndicator("not an IP address or CIDR")
    address, slash, prefix = text.partition("/")
    if slash and not (prefix.isascii() and prefix.isdigit()):   # no netmask notation, no URL paths
        raise InvalidIndicator("not an IP address or CIDR")
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise InvalidIndicator("not an IP address or CIDR (or host bits are set)") from None
    reason = policy.rejection(net)
    if reason:
        raise InvalidIndicator(f"refused: {reason}")
    if reason := policy.too_broad(net):
        raise TooBroad(f"refused: {reason}")
    host = net.prefixlen == net.max_prefixlen
    return Parsed(value=str(net.network_address) if host else str(net), family=net.version,
                  type="host" if host else "network",
                  sort_key=f"{int(net.network_address):0{net.max_prefixlen // 4}x}{net.prefixlen:03d}")
