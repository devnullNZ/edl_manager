"""Query construction, zone and code validation, interpretation, and the real dnspython error paths
against a throw-away DNS server on the loopback interface."""
import socket
import threading

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from app import config
from app.intel.dnsbl import query, scan
from app.intel.scheduler import intel_engine
from dnsbl_helpers import cache, feed_source, make_provider
from intel_helpers import feeds, make_list, values  # noqa: F401
from app.intel.dnsbl.query import NEGATIVE, POSITIVE, UNKNOWN, Rules, interpret, lookup, reverse_name

RULES = Rules(query.parse_codes(["127.0.0.2", "127.0.1.0/24"]))
ZONE = "bl.example.org"


def test_ipv4_reverses_the_octets():
    assert reverse_name("93.184.216.34", ZONE) == "34.216.184.93.bl.example.org."
    assert reverse_name("1.2.3.4", "Zen.Example.ORG.") == "4.3.2.1.zen.example.org."


def test_ipv6_expands_to_32_reversed_nibbles():
    assert reverse_name("2606:4700::1", ZONE) == \
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.6.0.6.2." + ZONE + "."
    assert len(reverse_name("2606:4700::1", ZONE).removesuffix(ZONE + ".").split(".")) == 33   # 32 + ''


@pytest.mark.parametrize("value", ["93.184.216.0/24", "2606:4700::/32", "93.184.216.34/32", "nonsense", "",
                                   "1.2.3.4.evil.test", "fe80::1%eth0", "999.1.1.1"])
def test_only_single_valid_addresses(value):
    with pytest.raises(ValueError):
        reverse_name(value, ZONE)


@pytest.mark.parametrize("zone", ["", "org", "bl..example.org", "-bl.example.org", "bl.example.org/x", "a b.org",
                                  "1.2.3.4", "10.in-addr.arpa", "printer.local", "db.internal", "x" * 64 + ".org",
                                  ".".join(["abcdefgh"] * 24) + ".org", "bl.example.org\nevil.org"])
def test_bad_zones_are_refused(zone):
    with pytest.raises(ValueError):
        query.check_zone(zone)


@pytest.mark.parametrize("codes", [["8.8.8.8"], ["127.0.0.0/7"], ["::1"], ["listed"]])
def test_codes_must_be_loopback(codes):
    with pytest.raises(ValueError):
        query.parse_codes(codes)


@pytest.mark.parametrize("address,public", [
    ("93.184.216.34", True), ("2606:4700::1", True), ("10.0.0.1", False), ("127.0.0.2", False),
    ("169.254.169.254", False), ("224.0.0.1", False), ("fe80::1", False), ("fd00::1", False), ("::1", False),
    ("93.184.216.0/24", False)])
def test_prohibited_addresses(address, public):
    assert query.public_host(address) is public


@pytest.mark.parametrize("answers,state", [
    (["127.0.0.2"], POSITIVE), (["127.0.1.9"], POSITIVE), (["127.0.0.99", "127.0.0.2"], POSITIVE),
    (["127.0.0.3"], UNKNOWN), (["127.255.255.254"], UNKNOWN), (["127.0.0.2", "127.255.255.252"], UNKNOWN),
    (["93.184.216.34"], UNKNOWN), (["127.0.0.2", "1.1.1.1"], UNKNOWN), (["rubbish"], UNKNOWN), ([], UNKNOWN)])
def test_interpretation(answers, state):
    assert interpret(answers, RULES).state == state


def test_provider_error_codes_stay_unknown_even_if_configured_as_positive():
    assert interpret(["127.255.255.254"], Rules(query.parse_codes(["127.0.0.0/8"]))).state == UNKNOWN


def test_configured_negative_code():
    rules = Rules(query.parse_codes(["127.0.0.2"]), query.parse_codes(["127.0.0.255"]))
    assert interpret(["127.0.0.255"], rules).state == NEGATIVE
    assert interpret(["127.0.0.255", "127.0.0.7"], rules).state == UNKNOWN


# ------------------------------------------------------------------ real dnspython, local server
@pytest.fixture
def server():
    """Behaviour is chosen by the first label of the reversed address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.1)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(4096)
            except OSError:
                continue
            q = dns.message.from_wire(data)
            question = q.question[0]
            case = question.name.labels[0].decode()
            r = dns.message.make_response(q)
            r.flags |= dns.flags.RA | dns.flags.AA
            kind = dns.rdatatype.to_text(question.rdtype)
            if question.name.to_text().startswith("2.0.0.127."):        # the RFC 5782 "listed" entry
                r.answer.append(dns.rrset.from_text(question.name, 60, "IN", "A", "127.0.0.2"))
            elif question.name.to_text().startswith("1.0.0.127."):
                r.set_rcode(dns.rcode.NXDOMAIN)
            elif case in ("1", "7"):
                value = "127.0.0.2" if kind == "A" else '"Listed: see https://bl.example.org/q\x07"'
                r.answer.append(dns.rrset.from_text(question.name, 60, "IN", kind, value))
            elif case == "2":
                r.set_rcode(dns.rcode.NXDOMAIN)
            elif case == "3":
                r.set_rcode(dns.rcode.SERVFAIL)
            elif case == "4":
                r.set_rcode(dns.rcode.REFUSED)
            elif case == "5":
                continue                                        # no reply: timeout
            elif case == "6":
                sock.sendto(data[:2] + b"\x81\x80\x00\x01\x00\x05garbage", peer)
                continue
            # case 8: NOERROR without records
            sock.sendto(r.to_wire(), peer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    resolver = query.make_resolver("127.0.0.1", 0.5)
    resolver.port = sock.getsockname()[1]
    yield resolver
    stop.set()
    thread.join()
    sock.close()


@pytest.mark.parametrize("last_octet,state,error", [
    (1, POSITIVE, None), (2, NEGATIVE, None), (3, UNKNOWN, "SERVFAIL"), (4, UNKNOWN, "REFUSED"),
    (5, UNKNOWN, "timeout"), (6, UNKNOWN, ""), (8, UNKNOWN, "NODATA")])
def test_wire_responses(server, last_octet, state, error):
    got = lookup(server, f"93.184.216.{last_octet}", ZONE, RULES)
    assert got.state == state, got
    assert got.error is None if error is None else error in got.error
    assert "216" not in (got.error or "") and ZONE not in (got.error or "")    # no query names in errors


def test_nodata_can_be_declared_negative(server):
    assert lookup(server, "93.184.216.8", ZONE, Rules(RULES.positive, nodata_is_negative=True)).state == NEGATIVE


def test_txt_explanation_is_cleaned(server):
    got = lookup(server, "93.184.216.7", ZONE, RULES, want_txt=True)
    assert got.state == POSITIVE and got.txt == "Listed: see https://bl.example.org/q"
    assert lookup(server, "93.184.216.7", ZONE, RULES).txt is None


def test_resolver_setup():
    r = query.make_resolver("192.0.2.53, 2001:db8::53", 2.0)
    assert r.nameservers == ["192.0.2.53", "2001:db8::53"] and r.lifetime == 2.0 and r.cache is None
    with pytest.raises(ValueError):
        query.make_resolver("not-an-ip", 2.0)


def test_a_whole_scan_through_the_real_resolver(client, feeds, server, monkeypatch):
    lid = make_list(client, "bad")
    feed_source(client, feeds, "f", [f"93.184.216.{i}" for i in (1, 2, 3, 5)])
    monkeypatch.setattr(scan, "resolver_for", lambda provider: server)
    pid = make_provider(client, lists=[lid], health_check="resolver")     # this server has no NS records
    assert intel_engine.run_once() == {pid: "success"}
    assert values(client, "bad") == ["93.184.216.1"]
    got = {v: (r.state, r.last_error) for v, r in cache(pid).items()}
    assert got == {"93.184.216.1": ("positive", None), "93.184.216.2": ("negative", None),
                   "93.184.216.3": ("unknown", "SERVFAIL"), "93.184.216.5": ("unknown", "timeout")}


def test_a_bad_resolver_setting_stops_startup():
    with pytest.raises(ValueError):
        config.Settings(intel_dnsbl_resolvers="dns.example.org")


# ------------------------------------------------------------------ authoritative health lookups
@pytest.mark.parametrize("last_octet,state,error", [
    (1, POSITIVE, None), (2, NEGATIVE, None), (3, UNKNOWN, "SERVFAIL"), (4, UNKNOWN, "REFUSED"),
    (5, UNKNOWN, "timeout"), (8, UNKNOWN, "NODATA")])
def test_authoritative_responses(server, last_octet, state, error):
    got = query.authoritative_lookup(["127.0.0.1"], f"93.184.216.{last_octet}", ZONE, RULES, 0.5, port=server.port)
    assert got.state == state, got
    assert got.error is None if error is None else error in got.error


def test_a_cache_reply_is_not_accepted_as_authoritative(monkeypatch):
    def cached(q, *a, **k):
        assert not q.flags & dns.flags.RD                              # recursion is not asked for
        return dns.message.make_response(q)
    monkeypatch.setattr(query.dns.query, "udp", cached)
    got = query.authoritative_lookup(["192.0.2.1"], "127.0.0.2", ZONE, RULES, 0.5)
    assert got.state == UNKNOWN and "not authoritative" in got.error


class _Names:
    def __init__(self, records):
        self.records, self.asked = records, []

    def resolve(self, name, rdtype, search=False):
        self.asked.append((name, rdtype))
        if (name, rdtype) not in self.records:
            raise query.dns.resolver.NoAnswer()
        return [type("R", (), {"to_text": lambda s, v=v: v})() for v in self.records[name, rdtype]]


def test_name_server_discovery_walks_up_and_counts_every_request():
    names = _Names({("example.org.", "NS"): ["ns1.example.net.", "ns2.example.net."],
                    ("ns1.example.net.", "A"): ["192.0.2.1", "127.0.0.1", "169.254.1.1"],
                    ("ns2.example.net.", "AAAA"): ["2001:db8::53"]})
    slots = []
    got = query.authoritative_servers(names, "bl.example.org", throttle=lambda: slots.append(1) or True)
    assert got == ["192.0.2.1", "2001:db8::53"] and len(slots) == len(names.asked) == 5


def test_no_name_server_is_an_error():
    with pytest.raises(LookupError):
        query.authoritative_servers(_Names({}), ZONE)


def test_stopping_sends_nothing():
    names = _Names({})
    with pytest.raises(query.Stopped):
        query.lookup(names, "93.184.216.1", ZONE, RULES, throttle=lambda: False)
    assert names.asked == []


def test_the_scan_authority_takes_a_slot_for_discovery_and_each_query(monkeypatch):
    names = _Names({("bl.example.org.", "NS"): ["ns1.example.net."], ("ns1.example.net.", "A"): ["192.0.2.1"]})
    sent, slots = [], []

    def reply(q, *a, **k):
        sent.append(q)
        r = dns.message.make_response(q)
        r.flags |= dns.flags.AA
        r.set_rcode(dns.rcode.NXDOMAIN)
        return r
    monkeypatch.setattr(query.dns.query, "udp", reply)
    provider = type("P", (), {"health_check": "authoritative", "zone": ZONE, "timeout": 1.0})()
    ask = scan.authority_for(provider, names, lambda: slots.append(1) or True)
    for _ in range(3):
        assert ask("127.0.0.1", RULES).state == NEGATIVE
    assert len(slots) == len(names.asked) + len(sent) == 2 + 3       # discovery once per scan
    provider.health_check = "resolver"
    assert scan.authority_for(provider, names, None) is None
