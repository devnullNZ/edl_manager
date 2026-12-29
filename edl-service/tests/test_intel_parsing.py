"""Normalisation, validation and the three feed adapters."""
import io
import ipaddress

import pytest

from app.intel.adapters import FeedError, ParseStats, adapter_for
from app.intel.normalise import InvalidIndicator, normalise
from app.intel.staging import read_candidate
from app.intel.validation import ValidationPolicy


@pytest.mark.parametrize("raw,value,family,kind", [
    ("1.2.3.4", "1.2.3.4", 4, "host"), (" 8.8.8.0/24 ", "8.8.8.0/24", 4, "network"),
    ("1.2.3.4/32", "1.2.3.4", 4, "host"), ("2606:4700:0000::0001", "2606:4700::1", 6, "host"),
    ("2606:4700::/32", "2606:4700::/32", 6, "network"), ("2606:4700::1/128", "2606:4700::1", 6, "host"),
    ("2606:4700:AbCd::", "2606:4700:abcd::", 6, "host"),
])
def test_canonical_forms(raw, value, family, kind):
    p = normalise(raw)
    assert (p.value, p.family, p.type) == (value, family, kind)


@pytest.mark.parametrize("raw", [
    "", "example.com", "http://1.2.3.4/", "1.2.3.4/path", "1.2.3.256", "1.2.3", "01.2.3.4", "1.2.3.4/33",
    "8.8.8.8/24", "8.8.8.0/255.255.255.0", "8.8.8.8:80", "2606:4700::g", "2606:4700::/129", "fe80::1%eth0",
    "1.2.3.4-1.2.3.9", "16909060",
])
def test_invalid_rejected(raw):
    with pytest.raises(InvalidIndicator):
        normalise(raw)


@pytest.mark.parametrize("raw", [
    "224.0.0.1", "239.0.0.0/8", "ff02::1", "0.0.0.0", "0.0.0.0/0", "::", "::/0", "127.0.0.1", "::1",
    "10.1.2.3", "8.0.0.0/6", "172.16.0.0/12", "192.168.1.1", "169.254.1.1", "100.64.0.1", "192.0.2.1",
    "198.51.100.7", "203.0.113.9", "198.18.0.1", "240.0.0.1", "255.255.255.255", "fc00::1", "fe80::1",
    "2001:db8::1", "::ffff:8.8.8.8", "64:ff9b::808:808", "2000::/3",
])
def test_special_purpose_rejected(raw):
    with pytest.raises(InvalidIndicator, match="refused"):
        normalise(raw)


def test_policy_exceptions_are_possible_without_model_changes():
    policy = ValidationPolicy(exceptions=(ipaddress.ip_network("10.0.0.0/8"),))
    assert normalise("10.1.0.0/16", policy).value == "10.1.0.0/16"
    with pytest.raises(InvalidIndicator):
        normalise("192.168.0.1", policy)


def test_sort_key_orders_numerically():
    raw = ["9.0.0.1", "100.0.0.1", "9.0.0.0/24", "9.0.0.0", "20.0.0.0/8"]
    assert [p.value for p in sorted(map(normalise, raw), key=lambda p: p.sort_key)] == [
        "9.0.0.0/24", "9.0.0.0", "9.0.0.1", "20.0.0.0/8", "100.0.0.1"]


def parse(fmt, data, config=None):
    stats = ParseStats()
    out = list(adapter_for(fmt, config).parse(io.BytesIO(data.encode() if isinstance(data, str) else data), stats))
    return out, stats


def test_txt_comments_blank_lines_bom_and_crlf():
    out, stats = parse("txt", "\ufeff# head\r\n\r\n 1.1.1.1 \r\n2.2.2.2 # note\n   # x\n3.3.3.3")
    assert out == ["1.1.1.1", "2.2.2.2", "3.3.3.3"] and stats.candidates == 3 and stats.skipped == 3


def test_csv_header_name_and_index():
    data = "# c\nfirst,ip,type\na,1.1.1.1,x\n\nb,,x\nshort\nc,\"2.2.2.2\",y\n"
    for column in ("ip", 1, "1"):
        out, stats = parse("csv", data, {"column": column})
        assert out == ["1.1.1.1", "2.2.2.2"] and stats.malformed == 1 and stats.skipped == 2


def test_csv_without_header_and_delimiter():
    out, _ = parse("csv", "x;1.1.1.1\ny;2.2.2.2\n", {"has_header": False, "column": 1, "delimiter": ";"})
    assert out == ["1.1.1.1", "2.2.2.2"]


def test_csv_failures():
    with pytest.raises(FeedError, match="no column"):
        parse("csv", "a,b\n1,2\n", {"column": "ip"})
    with pytest.raises(FeedError, match="unterminated"):
        parse("csv", 'ip\n"1.1.1.1\n2.2.2.2\n', {"column": "ip"})
    out, stats = parse("csv", 'ip\n"1.1.1.1"x\n2.2.2.2\n', {"column": "ip"})
    assert out == ["2.2.2.2"] and stats.malformed == 1
    with pytest.raises(ValueError):
        adapter_for("csv", {"has_header": False, "column": "ip"})
    with pytest.raises(ValueError):
        adapter_for("txt", {"column": 1})


def test_json_shapes():
    assert parse("json", '["1.1.1.1", " 2.2.2.2 ", ""]')[0] == ["1.1.1.1", "2.2.2.2"]
    out, stats = parse("json", '[{"ip":"1.1.1.1"},{"other":1},{"ip":5}, "3.3.3.3"]', {"field": "ip"})
    assert out == ["1.1.1.1"] and stats.malformed == 3
    doc = '{"data":{"items":[{"net":{"ip":"1.1.1.1"}}]}}'
    assert parse("json", doc, {"path": "data.items", "field": "net.ip"})[0] == ["1.1.1.1"]


@pytest.mark.parametrize("data,config,message", [
    ("[1,", None, "malformed JSON"), ("<html>", None, "malformed JSON"), ('{"a":1}', None, "expected an array"),
    ('"1.1.1.1"', None, "expected an array"), ('[{"ip":"1.1.1.1"}]', None, "configure the field"),
    ('{"a":[]}', {"path": "b"}, "not found"), ("[" * 100000, None, "malformed JSON"),
])
def test_json_failures(data, config, message):
    with pytest.raises(FeedError, match=message):
        parse("json", data, config)


def test_candidate_counts_duplicates_and_invalid():
    c = read_candidate(adapter_for("txt"), io.BytesIO(
        b"1.1.1.1\n1.1.1.1/32\nbad\n10.0.0.1\n2606:4700::1\n2606:4700:0::1\n\xff\xfe\n"))
    assert (c.received, len(c.indicators), c.duplicate, c.invalid) == (7, 2, 2, 3)
