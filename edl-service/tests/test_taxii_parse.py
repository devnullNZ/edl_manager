"""STIX objects and patterns: only what is wholly understood is accepted."""
import pytest

from app.intel.taxii import stix
from app.intel.validation import ValidationPolicy
from taxii_helpers import indicator

POLICY = ValidationPolicy(min_prefix_v4=16, min_prefix_v6=32)


def read(obj, handling="single"):
    return stix.read_object(obj, handling, POLICY)


@pytest.mark.parametrize("pattern, value", [
    ("[ipv4-addr:value = '93.184.216.34']", "93.184.216.34"),
    ("[ipv4-addr:value = '93.184.216.34/32']", "93.184.216.34"),
    ("[ipv4-addr:value = '93.184.216.0/24']", "93.184.216.0/24"),
    ("[ipv6-addr:value = '2606:4700::1111']", "2606:4700::1111"),
    ("[ipv6-addr:value = '2606:4700::/32']", "2606:4700::/32"),
    ("  [ ipv4-addr:value='93.184.216.34' ]  ", "93.184.216.34"),
])
def test_supported_patterns(pattern, value):
    got = read(indicator(1, pattern=pattern))
    assert (got.status, [v.value for v in got.values]) == ("ok", [value])


@pytest.mark.parametrize("pattern, reason", [
    ("[domain-name:value = 'bad.example.com']", "domain indicator"),
    ("[url:value = 'http://bad.example.com/x']", "URL indicator"),
    ("[file:hashes.'SHA-256' = 'ab']", "file indicator"),
    ("[email-addr:value = 'a@example.com']", "email indicator"),
    ("[ipv4-addr:value = '93.184.216.34' AND ipv4-addr:value = '93.184.216.35']", "compound"),
    ("[ipv4-addr:value != '93.184.216.34']", "compound"),
    ("[NOT ipv4-addr:value = '93.184.216.34']", "compound"),
    ("[ipv4-addr:value ISSUBSET '93.184.216.0/24']", "compound"),
    ("[ipv4-addr:value = '93.184.216.34'] WITHIN 5 SECONDS", "compound"),
    ("[ipv4-addr:value = '93.184.216.34'] FOLLOWEDBY [ipv4-addr:value = '93.184.216.35']", "compound"),
    ("[ipv4-addr:value = '93.184.216.34' OR domain-name:value = 'x.example.com']", "domain indicator"),
    ("[ipv4-addr:value = '93.184.216.34' OR ipv4-addr:value = '93.184.216.35']", "not enabled"),
    ("[ipv4-addr:value = '93.184.216.34'] OR [ipv4-addr:value = '93.184.216.35']", "not enabled"),
    ("[network-traffic:dst_ref.value = '93.184.216.34']", "object path"),
    ("ipv4-addr:value = '93.184.216.34'", "compound"),
    ("", "compound"),
    ("[" * 30000, "too long"),
])
def test_unsupported_patterns_are_classified_never_partly_read(pattern, reason):
    got = read(indicator(1, pattern=pattern))
    assert got.status == "unsupported" and reason in got.reason and got.values == ()


def test_or_lists_when_the_source_allows_them():
    pattern = ("[ipv4-addr:value = '93.184.216.34' OR ipv6-addr:value = '2606:4700::1'] "
               "OR [ipv4-addr:value = '93.184.216.35']")
    got = read(indicator(1, pattern=pattern), "or_list")
    assert [v.value for v in got.values] == ["93.184.216.34", "2606:4700::1", "93.184.216.35"]
    # anything else in the list still refuses the whole pattern
    assert read(indicator(1, pattern=pattern + " AND [ipv4-addr:value = '93.184.216.36']"), "or_list").values == ()
    bad = "[ipv4-addr:value = '93.184.216.34' OR ipv4-addr:value = '10.0.0.1']"
    got = read(indicator(1, pattern=bad), "or_list")
    assert (got.status, got.values) == ("invalid", ())


@pytest.mark.parametrize("value", ["10.0.0.1", "192.0.2.10", "127.0.0.1", "0.0.0.0/0", "93.0.0.0/8",
                                   "2001:db8::1", "93.184.216.34/24", "nonsense", "2606:4700::/16"])
def test_addresses_go_through_the_usual_safeguards(value):
    got = read(indicator(1, pattern=f"[{'ipv6' if ':' in value else 'ipv4'}-addr:value = '{value}']"))
    assert (got.status, got.values) == ("invalid", ())


def test_family_must_match_the_object_path():
    assert read(indicator(1, pattern="[ipv4-addr:value = '2606:4700::1']")).status == "invalid"


@pytest.mark.parametrize("change, status", [
    ({"modified": None}, "invalid"), ({"valid_from": None}, "invalid"),
    ({"valid_from": "2026-01-01 00:00:00"}, "invalid"), ({"valid_from": "2026-13-01T00:00:00Z"}, "invalid"),
    ({"valid_until": "soon"}, "invalid"), ({"valid_until": "2026-01-01T00:00:00Z"}, "invalid"),
    ({"spec_version": "2.0"}, "unsupported"), ({"pattern_type": "snort"}, "unsupported"),
    ({"pattern": 5}, "unsupported"),
])
def test_missing_or_inconsistent_fields(change, status):
    assert read(indicator(1, "93.184.216.34", **change)).status == status


def test_untrackable_and_other_objects():
    assert read({"type": "malware", "id": "malware--x"}) == "ignored"
    for bad in (None, [], {"id": "x"}, indicator(1, "93.184.216.34", id="nope"),
                indicator(1, "93.184.216.34", id="indicator--00000000-0000-0000-0000-000000000001\n"),
                indicator(1, "93.184.216.34", id="malware--00000000-0000-0000-0000-000000000001")):
        assert read(bad) == "invalid"


def test_metadata_is_bounded_and_cleaned():
    got = read(indicator(1, "93.184.216.34", confidence=250, name="a\x00b" + "x" * 5000, labels=["l"] * 100,
                         external_references=[{"source_name": "s", "url": "u" * 9000, "extra": "no"}, "junk"]))
    assert got.confidence is None and len(got.name) <= 256 and "\x00" not in got.name
    assert len(got.labels) < 200 and "extra" not in got.external_references and len(got.external_references) < 700
