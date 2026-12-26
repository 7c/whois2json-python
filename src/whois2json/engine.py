"""Declarative per-TLD WHOIS rule engine + .uk strategies (Python port of
ts/src/engine/whoisEngine.ts and go/engine/engine.go).
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class WhoisError(Exception):
    """Parse error equivalent to TS throwing / Go whoisErr."""


_RE_CACHE: dict[str, re.Pattern[str]] = {}


def _re(pat: str, flags: int = 0) -> re.Pattern[str]:
    key = f"{flags}:{pat}"
    compiled = _RE_CACHE.get(key)
    if compiled is None:
        compiled = re.compile(pat, flags)
        _RE_CACHE[key] = compiled
    return compiled


_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
_UK_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _fmt_iso(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc)
    ms = utc.microsecond // 1000
    return utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"


# ----------------------------- .uk strategies -----------------------------


def _uk_lines(raw: str) -> list[str]:
    return [l.strip() for l in raw.split("\n") if l.strip() and not l.strip().startswith("--")]


def _index_prefix(lines: list[str], prefix: str) -> int:
    for i, line in enumerate(lines):
        if line.startswith(prefix):
            return i
    return -1


def _parse_uk_date(s: str) -> str:
    parts = s.split("-")
    if len(parts) != 3:
        raise WhoisError(f"uk: bad date {s}")
    mon = _UK_MONTHS.get(parts[1])
    if mon is None:
        raise WhoisError(f"uk: unknown month {parts[1]}")
    try:
        day = int(parts[0])
        year = int(parts[2])
        dt = datetime(year, mon, day, tzinfo=timezone.utc)
    except ValueError as e:
        raise WhoisError(f"uk: invalid date {s}") from e
    return _fmt_iso(dt)


def _uk_date(raw: str, spec: dict[str, Any]) -> str | None:
    field = spec.get("field", "")
    want = {"registered": "Registered on", "expiry": "Expiry date", "lastUpdated": "Last updated"}.get(field, "")
    lines = _uk_lines(raw)
    start = _index_prefix(lines, "Relevant dates:")
    if start == -1:
        return None
    pat = _re(r"^(Registered on|Expiry date|Last updated):(.*)$")
    for line in lines[start + 1 :]:
        if line.startswith("Registration status:") or line.startswith("Name servers:"):
            break
        m = pat.match(line)
        if not m or m.group(1).strip() != want:
            continue
        date_str = m.group(2).strip()
        if date_str.lower() == "before aug-1996":
            if field == "registered":
                return None
            raise WhoisError('uk: unexpected "before aug-1996"')
        return _parse_uk_date(date_str)
    return None


def _uk_status(raw: str, status_codes: set[str]) -> list[str] | None:
    lines = _uk_lines(raw)
    start = _index_prefix(lines, "Registration status:")
    if start == -1:
        return None
    items: list[str] = []
    line_re = _re(r"^Registration status:\s*(.*)$")
    for line in lines[start + 1 :]:
        if line.startswith("Name servers:") or line.startswith("Registrar:"):
            break
        if "*** This registration has been SUSPENDED. ***" in line:
            items.append("serverHold")
            continue
        m = line_re.match(line)
        if not m:
            continue
        text = m.group(1).strip()
        if text == "Registered until expiry date.":
            items.append("ok")
        elif text == "No longer required":
            items.append("pendingDelete")
        elif text in ("Renewal required.", "No registration status listed."):
            pass
        elif text in status_codes:
            items.append(text)
        else:
            raise WhoisError(f'uk: unrecognized registration status "{text}"')

    header_text = _re(r"^Registration status:\s*").sub("", lines[start]).strip()
    if header_text == "Registered until expiry date.":
        items.insert(0, "ok")
    elif header_text == "No longer required":
        items.insert(0, "pendingDelete")
    elif "SUSPENDED" in header_text:
        items.insert(0, "serverHold")

    seen: set[str] = set()
    codes: list[str] = []
    for c in items:
        if c not in seen:
            seen.add(c)
            codes.append(c)
    return codes if codes else None


def _uk_nameservers(raw: str) -> list[str] | None:
    lines = _uk_lines(raw)
    start = _index_prefix(lines, "Name servers:")
    if start == -1:
        return None
    out: list[str] = []
    ns_re = _re(r"^([\w.-]+)\s*(.*)?$")
    for line in lines[start + 1 :]:
        if line.startswith("WHOIS lookup made at"):
            break
        m = ns_re.match(line)
        if m and m.group(1):
            out.append(m.group(1).strip())
    return out if out else None


def _uk_registrar(raw: str) -> dict[str, Any] | None:
    lines = _uk_lines(raw)
    i = _index_prefix(lines, "Registrar:")
    if i == -1 or "No registrar listed" in lines[i]:
        return None
    m = _re(r"^Registrar:\s*(.*)$").match(lines[i])
    if not m or not m.group(1):
        return None
    name = m.group(1).strip()
    reg_id: str | None = None
    tag = _re(r"\[Tag\s*=\s*([\w-]+)\]$").search(name)
    if tag:
        reg_id = tag.group(1)
        name = name.replace(tag.group(0), "", 1).strip()
    url: str | None = None
    if i + 1 < len(lines):
        um = _re(r"^URL:\s*(.*)$").match(lines[i + 1])
        if um and um.group(1).strip():
            url = um.group(1).strip()
    return {"name": name, "url": url, "id": reg_id, "email": None, "phone": None}


# ----------------------------- primitives -----------------------------


def _kv_pattern(key: str) -> re.Pattern[str]:
    return _re(r"^[^\S\r\n]*" + re.escape(key) + r"[^\S\r\n]*:[^\S\r\n]*(.+)$", re.IGNORECASE | re.MULTILINE)


def _kv(raw: str, key: str) -> str | None:
    m = _kv_pattern(key).search(raw)
    if not m:
        return None
    v = m.group(1).strip()
    return v if v else None


def _kv_multi(raw: str, key: str) -> list[str]:
    out: list[str] = []
    for m in _kv_pattern(key).finditer(raw):
        v = m.group(1).strip()
        if v:
            out.append(v)
    return out


def _transform(v: str, transforms: list[str] | None) -> str:
    x = v
    for t in transforms or []:
        if t == "trim":
            x = x.strip()
        elif t == "lower":
            x = x.lower()
        elif t == "upper":
            x = x.upper()
        elif t == "firstToken":
            parts = x.split()
            if parts:
                x = parts[0]
        elif t == "stripTrailingDot":
            x = x[:-1] if x.endswith(".") else x
        elif t == "stripTrailingComma":
            x = x[:-1] if x.endswith(",") else x
    return x


def _section_lines(raw: str, sec: dict[str, Any]) -> list[str]:
    lines = _re(r"\r?\n").split(raw)
    start = str(sec.get("start", ""))
    mm = _re(r"^/(.*)/([a-z]*)$").match(start)
    start_idx = -1
    if mm:
        flags = re.IGNORECASE if "i" in mm.group(2) else 0
        pat = _re(mm.group(1), flags)
        for idx, l in enumerate(lines):
            if pat.search(l):
                start_idx = idx
                break
    else:
        for idx, l in enumerate(lines):
            if start in l:
                start_idx = idx
                break
    if start_idx < 0:
        return []

    end_mode = sec.get("end") or "blank"
    end_re = _re(end_mode) if end_mode not in ("blank", "dedent") else None
    out: list[str] = []
    for line in lines[start_idx + 1 :]:
        if line.strip() == "":
            break
        if end_mode == "dedent" and line and line[0] not in (" ", "\t"):
            break
        if end_re and end_re.search(line):
            break
        out.append(line)
    return out


_MONTH_MAP = {
    "jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3, "apr": 4, "april": 4,
    "may": 5, "jun": 6, "june": 6, "jul": 7, "july": 7, "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9, "oct": 10, "october": 10, "nov": 11, "november": 11, "dec": 12, "december": 12,
}
_NAMED_TZ_MINS = {
    "JST": 540, "KST": 540, "CLST": -180, "CLT": -240, "EEST": 180, "EET": 120,
    "CEST": 120, "CET": 60, "BRT": -180, "MSK": 180, "IST": 330,
}


def _trailing_tz_minutes(tail: str) -> int:
    if not tail:
        return 0
    m = _re(r"(?:GMT|UTC)\s*([+-])([0-9]{1,2})(?::([0-9]{2}))?", re.IGNORECASE).search(tail)
    if m:
        sign = -1 if m.group(1) == "-" else 1
        return sign * (int(m.group(2)) * 60 + int(m.group(3) or 0))
    m = _re(r"([+-])([0-9]{2}):?([0-9]{2})\b").search(tail)
    if m:
        sign = -1 if m.group(1) == "-" else 1
        return sign * (int(m.group(2)) * 60 + int(m.group(3)))
    m = _re(r"\b(JST|KST|CLST|CLT|EEST|EET|CEST|CET|BRT|MSK|IST)\b", re.IGNORECASE).search(tail)
    if m:
        return _NAMED_TZ_MINS.get(m.group(1).upper(), 0)
    return 0


def _date_value(raw: str, spec: dict[str, Any]) -> str | None:
    scope = "\n".join(_section_lines(raw, spec["section"])) if spec.get("section") else raw
    if spec.get("kv"):
        return _kv(scope, spec["kv"])
    if spec.get("regex"):
        m = _re(spec["regex"], re.IGNORECASE | re.MULTILINE).search(scope)
        if m and m.lastindex and m.lastindex >= 1:
            v = m.group(1).strip()
            return v if v else None
    return None


def _parse_date(v: str, fmt: str) -> str:
    if fmt == "ymd-mon":
        m = _re(r"^([0-9]{4})-([A-Za-z]{3})-([0-9]{2})").match(v)
        mo = _MONTHS.index(m.group(2).lower()) + 1 if (m and m.group(2).lower() in _MONTHS) else -1
        if not m or mo < 0:
            raise WhoisError(f"invalid ymd-mon date {v}")
        return _fmt_iso(datetime(int(m.group(1)), mo, int(m.group(3)), tzinfo=timezone.utc))
    if fmt == "ymdhms-tz":
        m = _re(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}).*\(UTC([+-]?[0-9]{1,2})\)").match(v)
        if not m:
            raise WhoisError(f"invalid ymdhms-tz date {v}")
        dt = datetime(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4)), int(m.group(5)), int(m.group(6)),
            tzinfo=timezone.utc,
        )
        return _fmt_iso(dt - timedelta(hours=int(m.group(7))))
    if fmt == "iso":
        s = v.strip()
        try:
            if len(s) == 10 and s[4] == "-" and s[7] == "-":
                return _fmt_iso(datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc))
            iso_s = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
            dt = datetime.fromisoformat(iso_s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return _fmt_iso(dt)
        except ValueError as e:
            raise WhoisError(f"invalid date {v}") from e
    if fmt == "ymdhms":
        m = _re(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})(.*)$").match(v)
        if not m:
            raise WhoisError(f"invalid ymdhms date {v}")
        tz_min = _trailing_tz_minutes(m.group(7))
        try:
            dt = datetime(
                int(m.group(1)), int(m.group(2)), int(m.group(3)),
                int(m.group(4)), int(m.group(5)), int(m.group(6)),
                tzinfo=timezone.utc,
            ) - timedelta(minutes=tz_min)
            return _fmt_iso(dt)
        except ValueError as e:
            raise WhoisError(f"invalid ymdhms date {v}") from e
    if fmt == "ymd-compact":
        m = _re(r"^([0-9]{4})([0-9]{2})([0-9]{2})").match(v)
        if not m:
            raise WhoisError(f"invalid ymd-compact date {v}")
        try:
            dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
            return _fmt_iso(dt)
        except ValueError as e:
            raise WhoisError(f"invalid ymd-compact date {v}") from e
    if fmt == "ymd-dot":
        m = _re(r"^([0-9]{4})\.\s*([0-9]{2})\.\s*([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?").match(v)
        if not m:
            raise WhoisError(f"invalid ymd-dot date {v}")
        dt = datetime(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0),
            tzinfo=timezone.utc,
        )
        return _fmt_iso(dt)
    if fmt == "dmy":
        m = _re(r"^([0-9]{2})[./-]([0-9]{2})[./-]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$").match(v)
        if not m:
            raise WhoisError(f"invalid dmy date {v}")
        tz_min = _trailing_tz_minutes(m.group(7)) if m.group(4) else 0
        dt = datetime(
            int(m.group(3)), int(m.group(2)), int(m.group(1)),
            int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0),
            tzinfo=timezone.utc,
        ) - timedelta(minutes=tz_min)
        return _fmt_iso(dt)
    if fmt == "dmy-mon":
        m = _re(r"^([0-9]{1,2})[-\s]([A-Za-z]{3})[-\s]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?").match(v)
        mo = _MONTHS.index(m.group(2).lower()) + 1 if (m and m.group(2).lower() in _MONTHS) else -1
        if not m or mo < 0:
            raise WhoisError(f"invalid dmy-mon date {v}")
        dt = datetime(
            int(m.group(3)), mo, int(m.group(1)),
            int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0),
            tzinfo=timezone.utc,
        )
        return _fmt_iso(dt)
    if fmt == "ymd-slash":
        m = _re(r"^([0-9]{4})/([0-9]{2})/([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$").match(v)
        if not m:
            raise WhoisError(f"invalid ymd-slash date {v}")
        tz_min = _trailing_tz_minutes(m.group(7)) if m.group(4) else 0
        dt = datetime(
            int(m.group(1)), int(m.group(2)), int(m.group(3)),
            int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0),
            tzinfo=timezone.utc,
        ) - timedelta(minutes=tz_min)
        return _fmt_iso(dt)
    if fmt == "en-date":
        m1 = _re(r"^(?:[A-Za-z]{3},?\s+)?([A-Za-z]{3,9})\s+([0-9]{1,2})(?:st|nd|rd|th)?,?\s+(?:([0-9]{2}):([0-9]{2}):([0-9]{2})\s+)?([0-9]{4})").match(v)
        if m1 and m1.group(1).lower() in _MONTH_MAP:
            dt = datetime(
                int(m1.group(6)), _MONTH_MAP[m1.group(1).lower()], int(m1.group(2)),
                int(m1.group(3) or 0), int(m1.group(4) or 0), int(m1.group(5) or 0),
                tzinfo=timezone.utc,
            )
            return _fmt_iso(dt)
        m2 = _re(r"^(?:[A-Za-z]{3,9},?\s+)?([0-9]{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\s+([0-9]{4})(?:\s+(?:at\s+)?([0-9]{2}):([0-9]{2}):([0-9]{2}))?").match(v)
        if m2 and m2.group(2).lower() in _MONTH_MAP:
            dt = datetime(
                int(m2.group(3)), _MONTH_MAP[m2.group(2).lower()], int(m2.group(1)),
                int(m2.group(4) or 0), int(m2.group(5) or 0), int(m2.group(6) or 0),
                tzinfo=timezone.utc,
            )
            return _fmt_iso(dt)
        raise WhoisError(f"invalid en-date {v}")
    raise WhoisError(f"unsupported date format {fmt}")


_REDACTED_EXACT = frozenset({
    "n/a", "none", "-", "private", "private person", "private company",
    "redacted", "hidden", "hidden!", "not disclosed", "not applicable",
})
_REDACTED_SUBSTR = (
    "redacted", "not disclosed", "statutory masking", "gdpr masked", "data protected", "hidden personal data",
)


def clean_non_redacted(v: Any) -> str | None:
    if not isinstance(v, str):
        return None
    s = v.strip()
    if not s:
        return None
    low = s.lower()
    if low in _REDACTED_EXACT:
        return None
    if any(sub in low for sub in _REDACTED_SUBSTR):
        return None
    return s


def _field_registrant(raw: str, spec: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(spec, dict):
        return None

    def get_f(key: str) -> str | None:
        s = spec.get(key)
        if not isinstance(s, dict) or not s.get("kv"):
            return None
        return clean_non_redacted(_kv(raw, s["kv"]))

    org, country, state = get_f("org"), get_f("country"), get_f("state")
    if org is None and country is None and state is None:
        return None
    return {"org": org, "country": country, "state": state}


_DNSSEC_TRUE = frozenset({
    "signeddelegation", "signed delegation", "signed", "yes", "active", "true", "delegationsigned", "서명",
})
_DNSSEC_FALSE = frozenset({
    "unsigned", "unsigned delegation", "unsigneddelegation", "no", "inactive", "false", "not signed", "미서명",
})


def _field_dnssec(raw: str, spec: dict[str, Any] | None) -> bool | None:
    if not spec or not spec.get("kv"):
        return None
    v = _kv(raw, spec["kv"])
    if v is None:
        return None
    low = v.strip().lower()
    if low in _DNSSEC_TRUE:
        return True
    if low in _DNSSEC_FALSE:
        return False
    return None


def _domain_value_matches(actual_raw: str, domain: str) -> bool:
    parts = actual_raw.strip().split()
    if not parts:
        return False
    a = parts[0].strip(".").lower()
    d = domain.strip().rstrip(".").lower()
    if not a or not d:
        return False
    if a == d:
        return True
    a_labels = a.split(".")
    d_labels = d.split(".")
    if len(a_labels) != len(d_labels) or len(a_labels) < 2:
        return False
    for al, dl in zip(a_labels, d_labels):
        if al == dl:
            continue
        if not al.isascii() and dl.startswith("xn--"):
            continue
        if not dl.isascii() and al.startswith("xn--"):
            continue
        return False
    return True


def _eval_pred(p: dict[str, Any], raw: str, domain: str) -> bool:
    def sub(s: str) -> str:
        return s.replace("{domain}", domain)

    if "contains" in p:
        return sub(str(p["contains"])).lower() in raw.lower()
    if "containsAny" in p:
        low = raw.lower()
        return any(sub(str(s)).lower() in low for s in p["containsAny"])
    if "matches" in p:
        return bool(_re(str(p["matches"]), re.IGNORECASE | re.MULTILINE).search(raw))
    if "keyExists" in p:
        return _kv(raw, str(p["keyExists"])) is not None
    if "keyMatchesDomain" in p:
        actual = _kv(raw, str(p["keyMatchesDomain"]))
        return actual is not None and _domain_value_matches(actual, domain)
    if "keyEquals" in p:
        ke = p["keyEquals"]
        actual = _kv(raw, str(ke["key"]))
        if actual is None:
            return False
        expected = sub(str(ke["value"]))
        return actual.lower() == expected.lower() if ke.get("ci") else actual == expected
    if "allOf" in p:
        return all(_eval_pred(x, raw, domain) for x in p["allOf"])
    if "anyOf" in p:
        return any(_eval_pred(x, raw, domain) for x in p["anyOf"])
    raise WhoisError(f"unknown predicate: {p}")


class RuleEngine:
    """Interprets compiled `rules.generated.json` per-TLD WHOIS rules."""

    def __init__(self, compiled: dict[str, Any]) -> None:
        st = compiled.get("status", {})
        self.status_codes: set[str] = set(st.get("codes", []))
        self.status_maps: dict[str, dict[str, str]] = st.get("maps", {})
        self.whois_rules: dict[str, dict[str, Any]] = compiled.get("whois", {})
        self.overrides: dict[str, dict[str, Any]] = {
            k.lower(): v for k, v in (compiled.get("overrides") or {}).items()
        }

    def find_override(self, domain: str) -> dict[str, Any] | None:
        labels = domain.strip().rstrip(".").lower().split(".")
        for i in range(0, len(labels)):
            suffix = ".".join(labels[i:])
            if suffix in self.overrides:
                return self.overrides[suffix]
        return None

    @classmethod
    def from_file(cls, path: str | Path) -> RuleEngine:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def has_rule(self, tld: str) -> bool:
        return tld in self.whois_rules

    def run(self, domain: str, tld: str, whois_server: str, raw: str) -> dict[str, Any]:
        rule = self.whois_rules.get(tld)
        if not rule:
            raise WhoisError(f"no rule for {tld}")
        exp_srv = rule.get("expectWhoisServer")
        if exp_srv and exp_srv != whois_server:
            raise WhoisError("unexpected whois server")
        for must in rule.get("requireContains") or []:
            if must not in raw:
                raise WhoisError("missing required marker")

        outcome, message, error_kind, fixed = self._detect(rule, raw, domain)
        if outcome in ("free", "reserved", "premium", "invalid"):
            return {"outcome": outcome}
        if outcome == "error":
            out = {"outcome": "error", "error": message or "server error"}
            if error_kind:
                out["errorKind"] = error_kind
            return out
        if outcome == "registered":
            return self._build_registered(rule, raw, fixed)
        raise WhoisError(f"unhandled outcome {outcome}")

    def _detect(self, rule: dict[str, Any], raw: str, domain: str) -> tuple[str, str, str | None, list[str] | None]:
        for step in rule.get("detect") or []:
            if "default" in step:
                if step["default"] == "throw":
                    break
                return step["default"], step.get("message", ""), step.get("errorKind"), step.get("status")
            if _eval_pred(step["when"], raw, domain):
                return step["outcome"], step.get("message", ""), step.get("errorKind"), step.get("status")
        raise WhoisError("unrecognized WHOIS format")

    def _call_strategy(self, raw: str, spec: dict[str, Any]) -> Any:
        name = spec.get("strategy")
        if name == "uk-dates":
            return _uk_date(raw, spec)
        if name == "uk-status":
            return _uk_status(raw, self.status_codes)
        if name == "uk-nameservers":
            return _uk_nameservers(raw)
        if name == "uk-registrar":
            return _uk_registrar(raw)
        raise WhoisError(f"unknown strategy {name}")

    def _build_registered(
        self, rule: dict[str, Any], raw: str, fixed: list[str] | None
    ) -> dict[str, Any]:
        ex = rule.get("extract") or {}
        out: dict[str, Any] = {"outcome": "registered"}
        for k in ("created", "updated", "expiration"):
            out[k] = self._field_date(raw, ex.get(k))

        ns = self._field_nameservers(raw, ex.get("nameservers"))
        out["nameservers"] = [s.lower() for s in ns] if ns else None

        if fixed is not None:
            for c in fixed:
                if c not in self.status_codes:
                    raise WhoisError(f"unknown status code {c}")
            out["status"] = list(fixed) if fixed else None
        else:
            out["status"] = self._field_status(raw, ex.get("status"))

        out["registrar"] = self._field_registrar(raw, ex.get("registrar"))

        if ex.get("handle"):
            out["handle"] = _kv(raw, ex["handle"]["kv"]) if ex["handle"].get("kv") else None
        if ex.get("dnssec"):
            out["dnssec"] = _field_dnssec(raw, ex["dnssec"])
        if ex.get("transferred"):
            out["transferred"] = self._field_date(raw, ex.get("transferred"))
        if ex.get("registrant"):
            out["registrant"] = _field_registrant(raw, ex["registrant"])

        if (ex.get("created") or {}).get("required") and out["created"] is None:
            raise WhoisError("missing Creation Date")
        if (ex.get("expiration") or {}).get("required") and out["expiration"] is None:
            raise WhoisError("missing Expiry Date")
        if ((ex.get("registrar") or {}).get("name") or {}).get("required") and out["registrar"] is None:
            raise WhoisError("missing Registrar")
        return out

    def _field_date(self, raw: str, spec: dict[str, Any] | None) -> str | None:
        if not spec:
            return None
        if spec.get("strategy"):
            return self._call_strategy(raw, spec)
        v = _date_value(raw, spec)
        if v is None:
            return None
        return _parse_date(v, spec.get("date", ""))

    def _field_nameservers(self, raw: str, spec: dict[str, Any] | None) -> list[str] | None:
        if not spec:
            return None
        if spec.get("strategy"):
            return self._call_strategy(raw, spec)
        trans = spec.get("transform")
        ns: list[str] = []
        if spec.get("section"):
            for l in _section_lines(raw, spec["section"]):
                v = _transform(l.strip(), trans)
                if v:
                    ns.append(v)
        elif spec.get("regex"):
            for m in _re(spec["regex"], re.IGNORECASE | re.MULTILINE).finditer(raw):
                if m.lastindex and m.lastindex >= 1:
                    v = _transform(m.group(1).strip(), trans)
                    if v:
                        ns.append(v)
        elif spec.get("kvMulti"):
            for v in _kv_multi(raw, spec["kvMulti"]):
                ns.append(_transform(v, trans))
        return ns if ns else None

    def _field_status(self, raw: str, spec: dict[str, Any] | None) -> list[str] | None:
        if not spec:
            return None
        if spec.get("strategy"):
            return self._call_strategy(raw, spec)
        if spec.get("regex"):
            values = [
                m.group(1).strip()
                for m in _re(spec["regex"], re.IGNORECASE | re.MULTILINE).finditer(raw)
                if m.lastindex and m.lastindex >= 1 and m.group(1).strip()
            ]
        elif spec.get("kvMulti"):
            values = _kv_multi(raw, spec["kvMulti"])
        else:
            values = []
        if spec.get("split"):
            split_vals: list[str] = []
            for v in values:
                split_vals.extend(v.split(spec["split"]))
            values = split_vals
        trans = spec.get("transform")
        map_name = spec.get("map") or "epp"
        m = self.status_maps.get(map_name, {})
        items: list[str] = []
        for t in values:
            tok = _transform(t, trans)
            canon = m.get(tok, tok) if m else tok
            if canon in self.status_codes:
                items.append(canon)
        return items if items else None

    def _field_registrar(self, raw: str, spec: dict[str, Any] | None) -> dict[str, Any] | None:
        if not spec:
            return None
        if spec.get("strategy"):
            return self._call_strategy(raw, spec)
        scope = raw
        if spec.get("section"):
            lines = _section_lines(raw, spec["section"])
            if spec.get("firstLine"):
                for l in lines:
                    t = l.strip()
                    if t:
                        return {"name": t, "url": None, "id": None, "email": None, "phone": None}
                return None
            scope = "\n".join(lines)

        def get_f(key: str) -> str | None:
            s = spec.get(key)
            if not isinstance(s, dict) or not s.get("kv"):
                return None
            return _kv(scope, s["kv"])

        n, u, reg_id, e, p, ws = (
            get_f("name"), get_f("url"), get_f("id"), get_f("email"), get_f("phone"), get_f("whoisServer")
        )
        if n is None and u is None and reg_id is None and e is None and p is None and ws is None:
            return None
        out_r: dict[str, Any] = {"name": n, "url": u, "id": reg_id, "email": e, "phone": p}
        if ws is not None:
            out_r["whoisServer"] = ws
        return out_r
