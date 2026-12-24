"""Network lookup, eTLD+1/IDN reduction, --dry planning, RDAP-first + port-43 WHOIS fallback."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .dataset import load_rules_data, load_tlds_data
from .engine import RuleEngine
from .proxy import (
    ProxyConfig,
    connect_via_proxy,
    get_parsed_proxy,
    get_proxy,
    parse_proxy,
    proxied_http_get,
    resolve_proxy,
    set_proxy,
    split_host_port,
)
from .rdap import is_blocked_rdap_404, map_asn, map_domain, map_ip

_RE_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def host_from_query(q: str) -> str:
    s = q.strip()
    if "://" in s:
        try:
            u = urllib.parse.urlsplit(s)
            if u.hostname:
                return u.hostname
        except ValueError:
            pass
    for sep in ("/", "?", "#"):
        idx = s.find(sep)
        if idx >= 0:
            s = s[:idx]
    if ":" in s and "::" not in s and s.count(":") == 1:
        s = s[: s.rfind(":")]
    return s


def query_type(q: str) -> str:
    try:
        ipaddress.ip_address(q)
        return "ip"
    except ValueError:
        pass
    s = q.strip().upper()
    if s.startswith("AS") and s[2:].isdigit():
        return "asn"
    if s.isdigit():
        return "asn"
    return "domain"


def _valid_hostname(s: str) -> bool:
    if not s or len(s) > 253 or s.endswith("."):
        return False
    labels = s.split(".")
    if len(labels) < 2:
        return False
    return all(bool(_RE_LABEL.match(l)) for l in labels)


def _extract_tld(domain: str) -> str:
    return domain.rstrip(".").lower().rsplit(".", 1)[-1]


_NETWORK_TIMEOUT = 15.0


def set_timeout_ms(ms: int) -> None:
    """Configure per-query network timeout for RDAP HTTP and WHOIS TCP lookups."""
    global _NETWORK_TIMEOUT
    if ms > 0:
        _NETWORK_TIMEOUT = ms / 1000.0


def _rdap_get(url: str, proxy: ProxyConfig | None = None) -> tuple[dict[str, Any] | None, int]:
    effective_proxy = proxy if proxy is not None else get_parsed_proxy()
    last_err: Exception | None = None
    for attempt in range(2):
        if effective_proxy is not None:
            try:
                code, body = proxied_http_get(url, effective_proxy, _NETWORK_TIMEOUT)
                if code == 429:
                    if attempt == 0:
                        time.sleep(1.0)
                        continue
                    return None, 429
                if code >= 500:
                    last_err = RuntimeError(f"rdap {url}: HTTP {code}")
                    if attempt == 0:
                        time.sleep(1.0)
                    continue
                if code == 404:
                    trimmed = body.lstrip().lower()
                    if trimmed.startswith(("<!doctype", "<html", "<head")):
                        raise RuntimeError(f"rdap {url}: HTML 404 (server misconfigured)")
                    try:
                        doc = json.loads(body)
                        return (doc if isinstance(doc, dict) else None), 404
                    except Exception:
                        return None, 404
                if code != 200:
                    return None, code
                obj = json.loads(body)
                if not isinstance(obj, dict):
                    raise ValueError("rdap response is not an object")
                return obj, 200
            except Exception as e:
                last_err = e
                continue

        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "whois2json/3"})
        try:
            with urllib.request.urlopen(req, timeout=_NETWORK_TIMEOUT) as resp:
                code = resp.status
                body = resp.read().decode("utf-8", errors="replace")
                if code == 404:
                    trimmed = body.lstrip().lower()
                    if trimmed.startswith(("<!doctype", "<html", "<head")):
                        raise RuntimeError(f"rdap {url}: HTML 404 (server misconfigured)")
                    try:
                        doc = json.loads(body)
                        return (doc if isinstance(doc, dict) else None), 404
                    except Exception:
                        return None, 404
                if code != 200:
                    return None, code
                obj = json.loads(body)
                if not isinstance(obj, dict):
                    raise ValueError("rdap response is not an object")
                return obj, 200
        except urllib.error.HTTPError as e:
            if e.code == 429:
                if attempt == 0:
                    time.sleep(1.0)
                    continue
                return None, 429
            if e.code >= 500:
                last_err = RuntimeError(f"rdap {url}: HTTP {e.code}")
                if attempt == 0:
                    time.sleep(1.0)
                continue
            if e.code == 404:
                raw_body = e.read().decode("utf-8", errors="replace")
                trimmed = raw_body.lstrip().lower()
                if trimmed.startswith(("<!doctype", "<html", "<head")):
                    raise RuntimeError(f"rdap {url}: HTML 404 (server misconfigured)")
                try:
                    doc = json.loads(raw_body)
                    return (doc if isinstance(doc, dict) else None), 404
                except Exception:
                    return None, 404
            return None, e.code
        except Exception as e:
            last_err = e
            continue
    raise last_err or RuntimeError(f"rdap request failed for {url}")


def _whois_lookup(domain: str, server: str, proxy: ProxyConfig | None = None) -> str:
    dial_timeout = min(_NETWORK_TIMEOUT, 10.0)
    host, port = split_host_port(server, 43)
    effective_proxy = proxy if proxy is not None else get_parsed_proxy()
    sock = (
        connect_via_proxy(effective_proxy, host, port, dial_timeout)
        if effective_proxy is not None
        else socket.create_connection((host, port), timeout=dial_timeout)
    )
    with sock:
        sock.settimeout(_NETWORK_TIMEOUT)
        sock.sendall((domain + "\r\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _annotate(r: dict[str, Any], domain: str, tld: str, server: str, source: str) -> dict[str, Any]:
    r["domain"] = domain
    r["tld"] = tld
    r["whoisServer"] = server
    r["source"] = source
    return r


def _rate_limited_result() -> dict[str, Any]:
    return {
        "outcome": "error",
        "error": "rate limited (HTTP 429)",
        "errorKind": "caller",
        "raw": '{"status":429}',
    }


def _free_result() -> dict[str, Any]:
    return {"outcome": "free", "raw": '{"notFound":true}'}


def _not_found_result(obj: dict[str, Any] | None) -> dict[str, Any]:
    if is_blocked_rdap_404(obj):
        return {"outcome": "reserved", "raw": json.dumps(obj, ensure_ascii=False, separators=(",", ":"))}
    return _free_result()


def perform_ip(ip: str, proxy: str | ProxyConfig | None = None) -> dict[str, Any]:
    obj, code = _rdap_get(f"https://rdap.org/ip/{ip}", resolve_proxy(proxy))
    if code != 200 or obj is None:
        raise RuntimeError(f"rdap ip lookup failed ({code}) for {ip}")
    r = map_ip(ip, obj)
    r["raw"] = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return r


def perform_asn(asn: str, proxy: str | ProxyConfig | None = None) -> dict[str, Any]:
    num = asn.strip().upper().removeprefix("AS")
    obj, code = _rdap_get(f"https://rdap.org/autnum/{num}", resolve_proxy(proxy))
    if code != 200 or obj is None:
        raise RuntimeError(f"rdap asn lookup failed ({code}) for {asn}")
    r = map_asn(asn, obj)
    r["raw"] = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return r


class LookupContext:
    """Holds compiled WHOIS rules and slim TLD server/suffix dataset."""

    def __init__(self, data_dir: str | None = None, proxy: str | ProxyConfig | None = None) -> None:
        self.engine = RuleEngine(load_rules_data(data_dir))
        self.proxy: ProxyConfig | None = parse_proxy(proxy) if isinstance(proxy, str) and proxy.strip() else (proxy if isinstance(proxy, ProxyConfig) else None)
        tlds_ds = load_tlds_data()
        self.tlds: dict[str, dict[str, Any]] = tlds_ds.get("tlds", {})
        self._suffixes: dict[str, set[str]] = {
            tld: set(rec["suffixes"])
            for tld, rec in self.tlds.items()
            if isinstance(rec.get("suffixes"), list)
        }

    def registrable_domain(self, host: str) -> tuple[str, str] | None:
        trimmed = host.strip()
        parts = trimmed.split(".")
        if len(parts) < 2:
            return None
        last1 = parts[-1].lower()
        sufs = self._suffixes.get(last1)
        if sufs is None:
            return None
        last2 = f"{parts[-2]}.{last1}".lower()

        if len(parts) > 3:
            last3 = f"{parts[-3]}.{last2}".lower()
            if last3 in sufs:
                cand = f"{parts[-4]}.{parts[-3]}.{last2}"
            elif last2 in sufs:
                cand = f"{parts[-3]}.{last2}"
            else:
                cand = last2
        elif len(parts) > 2 and last2 in sufs:
            cand = f"{parts[-3]}.{last2}"
        elif last2 in sufs:
            return None
        else:
            cand = last2

        try:
            ascii_dom = cand.lower() if cand.isascii() else cand.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None

        if not _valid_hostname(ascii_dom):
            return None
        if ascii_dom.startswith("xn--"):
            try:
                ascii_dom.encode("ascii").decode("idna")
            except UnicodeError:
                return None
        return ascii_dom, last1

    def plan(self, query: str) -> dict[str, Any]:
        host = host_from_query(query)
        qt = query_type(host)
        if qt in ("ip", "asn"):
            return {"query": query, "kind": qt, "host": host, "source": "rdap"}
        parsed = self.registrable_domain(host)
        if parsed is None:
            return {"query": query, "kind": "invalid", "host": host}
        dom, tld = parsed
        p: dict[str, Any] = {"query": query, "kind": "domain", "host": host, "domain": dom, "tld": tld}
        ov = self.engine.find_override(dom)
        if ov:
            if ov.get("rdapServer"):
                p["source"] = "rdap"
                p["server"] = ov["rdapServer"]
                return p
            rk = ov.get("rule") or tld
            if ov.get("whoisServer") and self.engine.has_rule(rk):
                p["source"] = "whois"
                p["server"] = ov["whoisServer"]
                return p
        td = self.tlds.get(tld) or {}
        rdap_srvs = td.get("rdapServers") or []
        whois_srvs = td.get("whoisServer") or []
        if rdap_srvs:
            p["source"] = "rdap"
            p["server"] = rdap_srvs[0]
        elif whois_srvs and self.engine.has_rule(tld):
            p["source"] = "whois"
            p["server"] = whois_srvs[0]
        else:
            p["source"] = "none"
        return p

    def tld_record(self, tld: str) -> dict[str, Any] | None:
        td = self.tlds.get(tld)
        if td is None:
            return None
        return {
            "tld": tld,
            "whoisServer": td.get("whoisServer", []),
            "rdapServers": td.get("rdapServers", []),
            "type": td.get("type", ""),
            "isIDN": bool(td.get("isIDN", False)),
        }

    def perform(self, domain: str) -> dict[str, Any]:
        tld = _extract_tld(domain)
        td = self.tlds.get(tld)
        if td is None:
            raise RuntimeError(f"unknown tld: {tld}")

        ov = self.engine.find_override(domain)
        if ov:
            ov_rate_limited_base: str | None = None
            if ov.get("rdapServer"):
                base = ov["rdapServer"]
                try:
                    obj, code = _rdap_get(f"{base.rstrip('/')}/domain/{domain}", self.proxy)
                    if code == 200 and obj is not None:
                        r = map_domain(domain, tld, base, obj, self.engine.status_codes)
                        r["raw"] = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
                        return _annotate(r, domain, tld, base, "rdap")
                    if code == 404:
                        return _annotate(_not_found_result(obj), domain, tld, base, "rdap")
                    if code == 429:
                        ov_rate_limited_base = base
                except Exception:
                    pass
            rk = ov.get("rule") or tld
            if ov.get("whoisServer") and self.engine.has_rule(rk):
                ws = ov["whoisServer"]
                try:
                    raw = _whois_lookup(domain, ws, self.proxy)
                    r = self.engine.run(domain, rk, ws, raw)
                    r["raw"] = raw
                    return _annotate(r, domain, tld, ws, "whois")
                except Exception:
                    if ov_rate_limited_base:
                        return _annotate(_rate_limited_result(), domain, tld, ov_rate_limited_base, "rdap")
                    raise
            if ov_rate_limited_base:
                return _annotate(_rate_limited_result(), domain, tld, ov_rate_limited_base, "rdap")

        rdap_rate_limited_base: str | None = None
        rdap_srvs = td.get("rdapServers") or []
        if rdap_srvs:
            base = rdap_srvs[0]
            try:
                obj, code = _rdap_get(f"{base.rstrip('/')}/domain/{domain}", self.proxy)
                if code == 200 and obj is not None:
                    r = map_domain(domain, tld, base, obj, self.engine.status_codes)
                    r["raw"] = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
                    return _annotate(r, domain, tld, base, "rdap")
                if code == 404:
                    return _annotate(_not_found_result(obj), domain, tld, base, "rdap")
                if code == 429:
                    rdap_rate_limited_base = base
            except Exception:
                pass  # transient → fall through to WHOIS

        whois_srvs = td.get("whoisServer") or []
        if whois_srvs and self.engine.has_rule(tld):
            ws = whois_srvs[0]
            try:
                raw = _whois_lookup(domain, ws, self.proxy)
                r = self.engine.run(domain, tld, ws, raw)
                r["raw"] = raw
                return _annotate(r, domain, tld, ws, "whois")
            except Exception:
                if rdap_rate_limited_base:
                    return _annotate(_rate_limited_result(), domain, tld, rdap_rate_limited_base, "rdap")
                raise
        if rdap_rate_limited_base:
            return _annotate(_rate_limited_result(), domain, tld, rdap_rate_limited_base, "rdap")
        raise RuntimeError(f"no RDAP/WHOIS support for: {domain}")

    def perform_server(self, domain: str, server: str) -> dict[str, Any]:
        tld = _extract_tld(domain)
        if server.startswith(("http://", "https://")):
            obj, code = _rdap_get(f"{server.rstrip('/')}/domain/{domain}", self.proxy)
            if code == 404:
                return _annotate(_not_found_result(obj), domain, tld, server, "rdap")
            if code == 429:
                return _annotate(_rate_limited_result(), domain, tld, server, "rdap")
            if code != 200 or obj is None:
                raise RuntimeError(f"rdap lookup failed ({code}) for {domain}")
            r = map_domain(domain, tld, server, obj, self.engine.status_codes)
            r["raw"] = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            return _annotate(r, domain, tld, server, "rdap")
        if not self.engine.has_rule(tld):
            raise RuntimeError(f"no WHOIS rule for .{tld} (cannot parse {domain})")
        raw = _whois_lookup(domain, server, self.proxy)
        r = self.engine.run(domain, tld, server, raw)
        r["raw"] = raw
        return _annotate(r, domain, tld, server, "whois")
