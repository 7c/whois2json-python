"""Cross-language conformance test suite for Python — replays ALL shared static
fixtures (tests/conformance/{whois,rdap,ip,asn,format}) + verify verdict matrix.
"""

from __future__ import annotations

import json
from pathlib import Path

from whois2json.engine import RuleEngine, WhoisError
from whois2json.format import format_output
from whois2json.rdap import (
    error_kind_429,
    is_blocked_rdap_404,
    map_asn,
    map_domain,
    map_ip,
    parse_retry_after_header,
    rate_limited_result,
)
from whois2json.verify import (
    NOTE_CONFIRMED,
    NOTE_FREE_CONFLICT,
    NOTE_FREE_OK,
    NOTE_NO_NS,
    verdict,
)

REPO = Path(__file__).resolve().parents[1]


def _canon(v: object) -> str:
    return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def test_whois_conformance() -> None:
    eng = RuleEngine.from_file(REPO / "dsl" / "rules.generated.json")
    base = REPO / "tests" / "conformance" / "whois"
    total = 0
    failures: list[str] = []
    for tld_dir in sorted(p for p in base.iterdir() if p.is_dir()):
        tld = tld_dir.name
        for f in sorted(tld_dir.iterdir()):
            if not f.is_file():
                continue
            fix = json.loads(f.read_text(encoding="utf-8"))
            total += 1
            try:
                actual: object = eng.run(fix["domain"], tld, fix["whoisServer"], fix["raw"])
            except WhoisError:
                actual = {"threw": True}
            if _canon(fix["expected"]) != _canon(actual):
                if len(failures) < 15:
                    failures.append(f".{tld} {fix['domain']}\n  expected: {_canon(fix['expected'])}\n  got:      {_canon(actual)}")
    assert total > 0
    assert not failures, f"WHOIS conformance mismatches ({total} checked):\n" + "\n".join(failures)


def test_rdap_conformance() -> None:
    eng = RuleEngine.from_file(REPO / "dsl" / "rules.generated.json")
    base = REPO / "tests" / "conformance" / "rdap"
    total = 0
    failures: list[str] = []
    for tld_dir in sorted(p for p in base.iterdir() if p.is_dir()):
        for f in sorted(tld_dir.iterdir()):
            if not f.is_file():
                continue
            fix = json.loads(f.read_text(encoding="utf-8"))
            total += 1
            actual = map_domain(fix["domain"], fix["tld"], fix["rdapServer"], fix["rdap"], eng.status_codes)
            if _canon(fix["expected"]) != _canon(actual):
                failures.append(f".{fix['tld']} {fix['domain']}\n  expected: {_canon(fix['expected'])}\n  got:      {_canon(actual)}")
    assert total > 0
    assert not failures, "\n".join(failures)


def test_ip_asn_conformance() -> None:
    for kind, fn in (("ip", map_ip), ("asn", map_asn)):
        d = REPO / "tests" / "conformance" / kind
        total = 0
        for f in sorted(d.iterdir()):
            if not f.is_file():
                continue
            fix = json.loads(f.read_text(encoding="utf-8"))
            total += 1
            actual = fn(fix["query"], fix["raw"])
            assert _canon(fix["expected"]) == _canon(actual), f"{kind} mismatch for {fix['query']}"
        assert total > 0


def test_format_conformance() -> None:
    d = REPO / "tests" / "conformance" / "format"
    rows = json.loads((d / "input.json").read_text(encoding="utf-8"))
    for fmt in ("json", "yaml", "xml", "md", "text", "ndjson", "compact", "csv"):
        want = (d / f"{fmt}.txt").read_text(encoding="utf-8")
        got = format_output(rows, fmt, False)
        assert got == want, f"format {fmt} mismatch"


def test_verify_verdict_matrix() -> None:
    assert verdict("free", ["ns1.example.com"]) == {
        "method": "dns-ns",
        "nsFound": True,
        "conflict": True,
        "note": NOTE_FREE_CONFLICT,
        "ns": ["ns1.example.com"],
    }
    assert verdict("free", []) == {
        "method": "dns-ns",
        "nsFound": False,
        "conflict": False,
        "note": NOTE_FREE_OK,
    }
    assert verdict("registered", ["ns1.example.com"])["note"] == NOTE_CONFIRMED
    assert verdict("registered", [])["note"] == NOTE_NO_NS
    assert verdict("free", [], True, "timeout")["note"] == "dns lookup inconclusive: timeout"


def test_no_rule_guesses_and_safety_guards() -> None:
    bundle = json.loads((REPO / "dsl" / "rules.generated.json").read_text(encoding="utf-8"))
    eng = RuleEngine(bundle)
    garbage = [
        "Too many requests, please try again later.\n",
        "502 Bad Gateway\n",
        "Too busy server\n",
        "-\n",
        "",
    ]
    for tld, rule in bundle["whois"].items():
        srv = rule.get("expectWhoisServer") or f"whois.nic.{tld}"
        for raw in garbage:
            try:
                res = eng.run(f"example.{tld}", tld, srv, raw)
                assert res.get("outcome") not in ("free", "registered"), f".{tld} guessed {res} on {raw!r}"
            except WhoisError:
                pass

    # A6/A7: Arabic-Indic digits & non-ASCII date bytes reject cleanly.
    for tld, srv, raw in (
        ("kr", "whois.kr", "Domain Name : a.kr\nRegistered Date : ٢٠٠٦. ٠٤. ٠٣.\n"),
        ("at", "whois.nic.at", "domain: a.at\nchanged: 2024111é 19:36:02\n"),
    ):
        try:
            eng.run(f"a.{tld}", tld, srv, raw)
            raise AssertionError(f"expected WhoisError for .{tld}")
        except WhoisError:
            pass

    # A13 / B6: Domain names containing marker words & terms-of-use boilerplate must stay registered.
    for dom, tld, srv, raw in (
        ("globalblock.ac", "ac", "whois.nic.ac", "Domain Name: globalblock.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n"),
        ("55000000002.de", "de", "whois.denic.de", "Domain: 55000000002.de\nStatus: connect\n"),
        ("exceeded.kr", "kr", "whois.kr", "Domain Name                 : exceeded.kr\nRegistered Date             : 2020. 01. 01.\n"),
        ("timeout.tr", "tr", "whois.trabis.gov.tr", "** Domain Name: timeout.tr\r\nCreated on..............: 2020-Jan-01.\r\n"),
        ("invalid.tw", "tw", "whois.twnic.net.tw", "Domain Name: invalid.tw\r\nRecord created on 2020-01-01 00:00:00 (UTC+8)\r\n"),
        ("erreur.tn", "tn", "whois.ati.tn", "Domain name.........: erreur.tn\nCreation date.......: 01-01-2020 00:00:00 GMT+1\n"),
        ("example.dk", "dk", "whois.punktum.dk", "Domain: example.dk\nStatus: Active\n# Terms: sending too many queries or exceeding rate limit is forbidden.\n"),
        ("example.ro", "ro", "whois.rotld.ro", "Domain Name: example.ro\nDomain Status: OK\n% Too many queries may result in a block.\n"),
        ("example.mx", "mx", "whois.mx", "Domain Name: example.mx\nCreated On: 2020-01-01\n% Too many queries may be rate limited.\n"),
    ):
        res = eng.run(dom, tld, srv, raw)
        assert res.get("outcome") == "registered", f"A13/B6 regression for {dom}: {res}"

    # A3: WHOIS answer for a different domain must never be classified as registered.
    for dom, tld, srv, raw in (
        ("a.ac", "ac", "whois.nic.ac", "Domain Name: b.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n"),
        ("a.de", "de", "whois.denic.de", "Domain: b.de\nStatus: connect\n"),
        ("a.tr", "tr", "whois.trabis.gov.tr", "** Domain Name: b.tr\r\nCreated on..............: 2020-Jan-01.\r\n"),
        ("a.jp", "jp", "whois.jprs.jp", "[Domain Name]                   B.JP\n"),
        ("a.cl", "cl", "whois.nic.cl", "Domain name: b.cl\nCreation date: 2020-01-01 00:00:00 CLST\n"),
        ("a.gg", "gg", "whois.gg", "Domain:\n     b.gg\n\nDomain Status:\n     Active\n"),
        ("a.kg", "kg", "whois.kg", "Domain B.KG (ACTIVE)\n"),
        ("other.xn--90a3ac", "xn--90a3ac", "whois.rnids.rs", "Domain name: 656.срб\n"),
    ):
        try:
            res = eng.run(dom, tld, srv, raw)
            assert res.get("outcome") != "registered", f"A3 regression for {dom}: {res}"
        except WhoisError:
            pass
    assert eng.run("656.xn--90a3ac", "xn--90a3ac", "whois.rnids.rs", "Domain name: 656.срб\n").get("outcome") == "registered"

    # A4: RDAP 404 GlobalBlock classification.
    assert is_blocked_rdap_404({
        "errorCode": 404,
        "notices": [{"title": "Blocked Domain", "description": ["This name has been blocked by a GlobalBlock service."]}],
    })
    assert not is_blocked_rdap_404({"errorCode": 404, "title": "Not Found"})

    # B9: Offline HTTP 429 attribution & result builder.
    assert error_kind_429('{"title":"Too Many Requests","description":["We are currently experiencing a high volume of requests. Please try again later."]}') == "registry"
    assert error_kind_429('{"description":["Server is busy now, please try again later."]}') == "registry"
    assert error_kind_429('{"title":"Rate limit exceeded"}') == "caller"
    assert error_kind_429('{"description":["Too many requests from your IP address. Please try again later."]}') == "caller"
    assert error_kind_429("") == "caller"
    assert parse_retry_after_header("0") == 0
    assert parse_retry_after_header("3600") == 3600
    assert parse_retry_after_header("bad") is None
    busy = rate_limited_result('{"description":["Server is busy now, please try again later."]}', 0)
    assert busy["errorKind"] == "registry"
    assert busy["retryAfter"] == 0
