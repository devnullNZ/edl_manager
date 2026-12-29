"""Which canonical networks may be published.

A candidate is refused if it OVERLAPS a special-purpose range (so 0.0.0.0/0, or a prefix that merely
contains private space, is refused too). ``ValidationPolicy.exceptions`` is the hook for future
configured exceptions: a candidate wholly inside an exception is accepted."""
import ipaddress
from dataclasses import dataclass

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_V4 = {
    "0.0.0.0/8": "unspecified / this-network", "10.0.0.0/8": "private", "100.64.0.0/10": "shared (CGNAT)",
    "127.0.0.0/8": "loopback", "169.254.0.0/16": "link-local", "172.16.0.0/12": "private",
    "192.0.0.0/24": "IETF protocol assignments", "192.0.2.0/24": "documentation",
    "192.88.99.0/24": "deprecated 6to4 relay", "192.168.0.0/16": "private", "198.18.0.0/15": "benchmarking",
    "198.51.100.0/24": "documentation", "203.0.113.0/24": "documentation", "224.0.0.0/4": "multicast",
    "240.0.0.0/4": "reserved",
}
# IPv6: only global unicast (2000::/3) is publishable, minus the special blocks inside it.
_V6 = {"2001::/23": "IETF protocol assignments", "2001:db8::/32": "documentation", "3fff::/20": "documentation"}
_V6_GLOBAL = ipaddress.ip_network("2000::/3")

_TABLE = {
    family: [(int(n.network_address), int(n.broadcast_address), why)
             for n, why in ((ipaddress.ip_network(k), v) for k, v in raw.items())]
    for family, raw in ((4, _V4), (6, _V6))
}


@dataclass(frozen=True)
class ValidationPolicy:
    exceptions: tuple[Network, ...] = ()
    min_prefix_v4: int = 0      # shortest prefix accepted; 0 = no limit. Hosts always pass.
    min_prefix_v6: int = 0

    def too_broad(self, net: Network) -> str | None:
        minimum = self.min_prefix_v4 if net.version == 4 else self.min_prefix_v6
        return f"broader than the minimum prefix /{minimum}" if net.prefixlen < minimum else None

    def rejection(self, net: Network) -> str | None:
        if any(net.version == e.version and net.subnet_of(e) for e in self.exceptions):
            return None
        first, last = int(net.network_address), int(net.broadcast_address)
        if net.version == 6:
            if net.is_multicast:
                return "multicast"
            if first == 0:
                return "unspecified or other special-purpose"
            if not net.subnet_of(_V6_GLOBAL):
                return "not global unicast (special-purpose)"
        for lo, hi, why in _TABLE[net.version]:
            if first <= hi and last >= lo:
                return why
        return None


DEFAULT_POLICY = ValidationPolicy()

# What a new source starts with. The values are stored on each source (there is no global setting to
# inherit); an administrator overrides them per source.
DEFAULT_MIN_PREFIX_V4 = 16
DEFAULT_MIN_PREFIX_V6 = 32
