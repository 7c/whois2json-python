"""Cross-language conformance test suite for Python — replays ALL shared static
fixtures (tests/conformance/{whois,rdap,ip,asn,format}) + verify verdict matrix.
"""

from __future__ import annotations

import json
from pathlib import Path

from whois2json.engine import RuleEngine, WhoisError
from whois2json.format import format_output
from whois2json.rdap import is_blocked_rdap_404, map_asn, map_domain, map_ip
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

    # A4: RDAP 404 GlobalBlock classification.
    assert is_blocked_rdap_404({
        "errorCode": 404,
        "notices": [{"title": "Blocked Domain", "description": ["This name has been blocked by a GlobalBlock service."]}],
    })
    assert not is_blocked_rdap_404({"errorCode": 404, "title": "Not Found"})
