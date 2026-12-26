"""Standardized RDAP (RFC 7483) mappers for Domain, IP network, and ASN objects."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

_IGNORED_STATUS = {
    "reserved", "associated", "obscured", "private", "removed",
    "ds automation disabled", "ns automation disabled",
}
_RE_SCHEME = re.compile(r"^(tel|mailto|fax):", re.IGNORECASE)
_RE_IANA = re.compile(r"iana", re.IGNORECASE)


def _fmt_iso(raw_date: str) -> str | None:
    s = raw_date.strip()
    if not s:
        return None
    try:
        iso_s = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
        dt = datetime.fromisoformat(iso_s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        utc = dt.astimezone(timezone.utc)
        ms = utc.microsecond // 1000
        return utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
    except ValueError:
        return None


def _to_camel(s: str) -> str:
    words = s.strip().lower().split()
    if not words:
        return ""
    return words[0] + "".join(w[:1].upper() + w[1:] for w in words[1:])


def _map_statuses(raw: Any, canonical_codes: set[str]) -> list[str] | None:
    if not isinstance(raw, list):
        return None
    by_lower = {c.lower(): c for c in canonical_codes}
    seen: set[str] = set()
    out: list[str] = []
    for x in raw:
        if not isinstance(x, str):
            continue
        norm = x.strip().lower()
        if norm in _IGNORED_STATUS:
            continue
        code = "ok" if norm == "active" else _to_camel(x)
        if code not in canonical_codes:
            code = by_lower.get(code.lower(), code)
        if not code or code in seen or code not in canonical_codes:
            continue
        seen.add(code)
        out.append(code)
    return out if out else None


def _vcard_field(entity: dict[str, Any], field: str) -> str | None:
    va = entity.get("vcardArray")
    if not isinstance(va, list) or len(va) < 2 or not isinstance(va[1], list):
        return None
    for pr in va[1]:
        if isinstance(pr, list) and len(pr) >= 4 and pr[0] == field:
            if isinstance(pr[3], str) and pr[3]:
                return pr[3]
            if isinstance(pr[3], list):
                parts = [x for x in pr[3] if isinstance(x, str) and x]
                if parts:
                    return ", ".join(parts)
            return None
    return None


def _find_entity_by_role(entities: list[Any], role: str) -> dict[str, Any] | None:
    for e in entities:
        if not isinstance(e, dict):
            continue
        roles = e.get("roles")
        if isinstance(roles, list) and role in roles:
            return e
        nested = e.get("entities")
        if isinstance(nested, list):
            found = _find_entity_by_role(nested, role)
            if found is not None:
                return found
    return None


def _entity_name(e: dict[str, Any]) -> str | None:
    return _vcard_field(e, "fn") or _vcard_field(e, "org") or (e.get("handle") if isinstance(e.get("handle"), str) else None)


def _strip_scheme(v: str | None) -> str | None:
    if not isinstance(v, str):
        return None
    clean = _RE_SCHEME.sub("", v).strip()
    return clean if clean else None


_BLOCKED_404_MARKERS = (
    "blocked domain",
    "globalblock",
    "blocked by",
    "reserved domain",
    "domain is reserved",
    "prohibited string",
)


def is_blocked_rdap_404(doc: dict[str, Any] | None) -> bool:
    """Inspect an RDAP HTTP 404 JSON body for registry-blocked / reserved notices."""
    if not isinstance(doc, dict):
        return False
    texts: list[str] = []
    if isinstance(doc.get("title"), str):
        texts.append(doc["title"])
    desc = doc.get("description")
    if isinstance(desc, list):
        texts.extend(d for d in desc if isinstance(d, str))
    notices = doc.get("notices")
    if isinstance(notices, list):
        for n in notices:
            if not isinstance(n, dict):
                continue
            if isinstance(n.get("title"), str):
                texts.append(n["title"])
            nd = n.get("description")
            if isinstance(nd, list):
                texts.extend(d for d in nd if isinstance(d, str))
    joined = "\n".join(texts).lower()
    return any(m in joined for m in _BLOCKED_404_MARKERS)


_CALLER_429_MARKERS = (
    "your ip", "rate limit", "quota", "too many requests from", "client limit", "per-ip", "single ip",
)
_REGISTRY_429_MARKERS = (
    "high volume of requests", "server is busy", "temporarily unavailable", "service unavailable", "overloaded", "try again later",
)


def parse_retry_after_header(hdr: str | None) -> int | None:
    """Parse a numeric HTTP Retry-After header value (seconds)."""
    if not hdr:
        return None
    s = hdr.strip()
    return int(s) if s.isascii() and s.isdigit() else None


def extract_429_detail(raw_body: str) -> str:
    """Extract a concise human-readable message from an RDAP HTTP 429 body."""
    trimmed = raw_body.strip()
    if not trimmed:
        return ""
    try:
        doc = json.loads(trimmed)
        if isinstance(doc, dict):
            parts: list[str] = []
            t = doc.get("title")
            if isinstance(t, str) and t.strip():
                parts.append(t.strip())
            desc = doc.get("description")
            if isinstance(desc, list):
                parts.extend(d.strip() for d in desc if isinstance(d, str) and d.strip())
            if not parts and isinstance(doc.get("notices"), list):
                for n in doc["notices"]:
                    if not isinstance(n, dict):
                        continue
                    nt = n.get("title")
                    if isinstance(nt, str) and nt.strip():
                        parts.append(nt.strip())
                    nd = n.get("description")
                    if isinstance(nd, list):
                        parts.extend(d.strip() for d in nd if isinstance(d, str) and d.strip())
            if parts:
                return " ".join(" — ".join(parts).split())[:200]
    except Exception:
        pass
    low = trimmed.lower()
    if low.startswith(("<!doctype", "<html", "<head")):
        return ""
    first_line = trimmed.replace("\r\n", "\n").split("\n", 1)[0]
    return " ".join(first_line.split())[:200]


def error_kind_429(raw_body: str) -> str:
    """Offline HTTP 429 attribution: 'registry' for server-wide busyness, else 'caller'."""
    detail = extract_429_detail(raw_body)
    low = (detail or raw_body).lower()
    if any(m in low for m in _CALLER_429_MARKERS):
        return "caller"
    if any(m in low for m in _REGISTRY_429_MARKERS):
        return "registry"
    return "caller"


def rate_limited_result(raw_body: str = "", retry_after: int | None = None) -> dict[str, Any]:
    """Build a structured RDAP HTTP 429 error result preserving body, Retry-After, and errorKind."""
    detail = extract_429_detail(raw_body)
    error_kind = error_kind_429(raw_body)
    if detail:
        prefix = "registry busy (HTTP 429)" if error_kind == "registry" else "rate limited (HTTP 429)"
        msg = f"{prefix}: {detail}"
    else:
        msg = "rate limited (HTTP 429)"
    out: dict[str, Any] = {
        "outcome": "error",
        "error": msg,
        "errorKind": error_kind,
        "raw": raw_body if raw_body.strip() else '{"status":429}',
    }
    if retry_after is not None:
        out["retryAfter"] = retry_after
    return out


def _event_date(rdap: dict[str, Any], action: str) -> str | None:
    evs = rdap.get("events")
    if not isinstance(evs, list):
        return None
    for e in evs:
        if isinstance(e, dict) and e.get("eventAction") == action:
            d = e.get("eventDate")
            return _fmt_iso(d) if isinstance(d, str) else None
    return None


def _map_registrar(rdap: dict[str, Any]) -> dict[str, Any] | None:
    ents = rdap.get("entities")
    if not isinstance(ents, list):
        return None
    reg = _find_entity_by_role(ents, "registrar")
    if reg is None:
        return None
    reg_id: Any = None
    pids = reg.get("publicIds")
    if isinstance(pids, list):
        for p in pids:
            if isinstance(p, dict) and isinstance(p.get("type"), str) and _RE_IANA.search(p["type"]):
                reg_id = p.get("identifier")
                break
    if reg_id is None and isinstance(reg.get("handle"), str):
        reg_id = reg["handle"]

    url = _vcard_field(reg, "url")
    if url is None and isinstance(reg.get("links"), list):
        for l in reg["links"]:
            if isinstance(l, dict) and l.get("rel") in ("about", "self"):
                url = l.get("href")
                break

    src = _find_entity_by_role([reg], "abuse") or reg
    out_r: dict[str, Any] = {
        "name": _entity_name(reg),
        "url": url,
        "id": reg_id,
        "email": _strip_scheme(_vcard_field(src, "email")),
        "phone": _strip_scheme(_vcard_field(src, "tel")),
    }
    p43 = rdap.get("port43") or reg.get("port43")
    if isinstance(p43, str) and p43.strip():
        out_r["whoisServer"] = p43.strip()
    return out_r


def _map_registrant(rdap: dict[str, Any]) -> dict[str, Any] | None:
    from .engine import clean_non_redacted

    ents = rdap.get("entities")
    if not isinstance(ents, list):
        return None
    ent = _find_entity_by_role(ents, "registrant")
    if ent is None:
        return None
    org = clean_non_redacted(_vcard_field(ent, "org"))
    country: str | None = None
    state: str | None = None
    va = ent.get("vcardArray")
    if isinstance(va, list) and len(va) >= 2 and isinstance(va[1], list):
        for pr in va[1]:
            if isinstance(pr, list) and len(pr) >= 4 and pr[0] == "adr":
                params = pr[1]
                if isinstance(params, dict) and isinstance(params.get("cc"), str):
                    country = clean_non_redacted(params["cc"])
                val = pr[3]
                if isinstance(val, list):
                    if country is None and len(val) > 6:
                        country = clean_non_redacted(val[6])
                    if len(val) > 4:
                        state = clean_non_redacted(val[4])
                break
    if org is None and country is None and state is None:
        return None
    return {"org": org, "country": country, "state": state}


_RESERVED_REMARK_MARKERS = (
    "domain reserved by",
    "reserved by the registry",
    "reserved name",
    "domain is reserved",
)


def _remarks_indicate_reserved(rdap: dict[str, Any]) -> bool:
    if rdap.get("events") or rdap.get("nameservers"):
        return False
    remarks = rdap.get("remarks")
    if not isinstance(remarks, list):
        return False
    texts: list[str] = []
    for r in remarks:
        if not isinstance(r, dict):
            continue
        if isinstance(r.get("title"), str):
            texts.append(r["title"])
        desc = r.get("description")
        if isinstance(desc, list):
            texts.extend(d for d in desc if isinstance(d, str))
    joined = "\n".join(texts).lower()
    return any(m in joined for m in _RESERVED_REMARK_MARKERS)


def map_domain(
    domain: str,
    tld: str,
    rdap_server: str,
    rdap: dict[str, Any],
    canonical_codes: set[str],
) -> dict[str, Any]:
    raw_st = rdap.get("status")
    if (isinstance(raw_st, list) and any(isinstance(s, str) and s.lower() == "reserved" for s in raw_st)) or _remarks_indicate_reserved(rdap):
        return {"outcome": "reserved"}

    ns_list = [
        n["ldhName"].lower()
        for n in (rdap.get("nameservers") or [])
        if isinstance(n, dict) and isinstance(n.get("ldhName"), str) and n["ldhName"]
    ]
    sd = rdap.get("secureDNS")
    dnssec = bool(sd.get("delegationSigned")) if isinstance(sd, dict) else None
    handle = rdap.get("handle") if isinstance(rdap.get("handle"), str) else None
    red_arr = rdap.get("redacted")
    redacted = (len(red_arr) > 0) if isinstance(red_arr, list) else None

    return {
        "outcome": "registered",
        "status": _map_statuses(raw_st, canonical_codes),
        "nameservers": ns_list if ns_list else None,
        "created": _event_date(rdap, "registration"),
        "updated": _event_date(rdap, "last changed"),
        "expiration": _event_date(rdap, "expiration"),
        "transferred": _event_date(rdap, "transfer"),
        "registrar": _map_registrar(rdap),
        "registrant": _map_registrant(rdap),
        "handle": handle,
        "dnssec": dnssec,
        "redacted": redacted,
    }


def _str_or_none(v: Any) -> str | None:
    return v if isinstance(v, str) else None


def _num_or_none(v: Any) -> int | float | None:
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _status_array(v: Any) -> list[str] | None:
    if not isinstance(v, list):
        return None
    return [x for x in v if isinstance(x, str)]


def _map_contacts(raw: dict[str, Any]) -> list[dict[str, Any]]:
    ents = raw.get("entities")
    if not isinstance(ents, list):
        return []
    out: list[dict[str, Any]] = []
    for e in ents:
        if not isinstance(e, dict):
            continue
        src = _find_entity_by_role([e], "abuse") or e
        roles = [r for r in (e.get("roles") or []) if isinstance(r, str)]
        out.append({
            "handle": _str_or_none(e.get("handle")),
            "name": _entity_name(e),
            "email": _strip_scheme(_vcard_field(src, "email")),
            "phone": _strip_scheme(_vcard_field(src, "tel")),
            "roles": roles,
        })
    return out


def _map_events(raw: dict[str, Any]) -> list[dict[str, Any]]:
    evs = raw.get("events")
    if not isinstance(evs, list):
        return []
    out: list[dict[str, Any]] = []
    for e in evs:
        if not isinstance(e, dict):
            continue
        d = e.get("eventDate")
        out.append({
            "action": e.get("eventAction"),
            "date": _fmt_iso(d) if isinstance(d, str) else None,
        })
    return out


def _ip_cidr(raw: dict[str, Any]) -> str | None:
    arr = raw.get("cidr0_cidrs")
    if not isinstance(arr, list) or not arr or not isinstance(arr[0], dict):
        return None
    c = arr[0]
    prefix = c.get("v4prefix") if isinstance(c.get("v4prefix"), str) else (
        c.get("v6prefix") if isinstance(c.get("v6prefix"), str) else ""
    )
    length = c.get("length")
    len_s = str(int(length)) if isinstance(length, (int, float)) and not isinstance(length, bool) else ""
    return f"{prefix}/{len_s}"


def map_ip(query: str, raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "objectType": "ip",
        "source": "rdap",
        "query": query,
        "handle": _str_or_none(raw.get("handle")),
        "startAddress": _str_or_none(raw.get("startAddress")),
        "endAddress": _str_or_none(raw.get("endAddress")),
        "cidr": _ip_cidr(raw),
        "ipVersion": _str_or_none(raw.get("ipVersion")),
        "name": _str_or_none(raw.get("name")),
        "type": _str_or_none(raw.get("type")),
        "country": _str_or_none(raw.get("country")),
        "parentHandle": _str_or_none(raw.get("parentHandle")),
        "status": _status_array(raw.get("status")),
        "contacts": _map_contacts(raw),
        "events": _map_events(raw),
    }


def map_asn(query: str, raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "objectType": "asn",
        "source": "rdap",
        "query": query,
        "handle": _str_or_none(raw.get("handle")),
        "startAutnum": _num_or_none(raw.get("startAutnum")),
        "endAutnum": _num_or_none(raw.get("endAutnum")),
        "name": _str_or_none(raw.get("name")),
        "type": _str_or_none(raw.get("type")),
        "country": _str_or_none(raw.get("country")),
        "status": _status_array(raw.get("status")),
        "contacts": _map_contacts(raw),
        "events": _map_events(raw),
    }
