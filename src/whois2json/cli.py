"""whois2json (Python) CLI — full flag, format, and exit-code parity with TS, Go, and Rust."""

from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .format import format_output, pick_format
from .lookup import LookupContext, host_from_query, perform_asn, perform_ip, query_type, set_timeout_ms
from .proxy import get_parsed_proxy, set_proxy
from .verify import verify


def render_usage() -> str:
    """Render colorful CLI help matching TS/Go/Rust (disabled when NO_COLOR is set)."""
    no_color = bool(os.environ.get("NO_COLOR"))

    def c(code: str, s: str) -> str:
        return s if no_color else f"\x1b[{code}m{s}\x1b[0m"

    title = lambda s: c("1;36", s)
    head = lambda s: c("1;33", s)
    flag = lambda s: c("32", s)
    cmd = lambda s: c("36", s)
    dim = lambda s: c("2", s)

    def ex(line: str) -> str:
        if "#" in line:
            left, right = line.split("#", 1)
            return f"  {cmd(left.rstrip())} {dim('#' + right)}"
        return f"  {cmd(line.strip())}"

    return (
        f"{title('whois2json')} {dim('— registration data as JSON, RDAP-first (Python)')}\n\n"
        f"{head('DESCRIPTION')}\n"
        "  Resolves domains, IP addresses and ASNs to structured JSON. Each argument is\n"
        "  auto-detected and routed:\n\n"
        f"    {flag('domain')}   queried over RDAP first; falls back to classic port-43 WHOIS when\n"
        "             the TLD has no RDAP server or RDAP fails transiently. A 404 means\n"
        '             the domain is available ("free"). ~1200 TLDs are covered via RDAP,\n'
        "             plus 188 via the declarative WHOIS engine for the fallback path.\n"
        f"    {flag('IPv4/v6')}  queried over RDAP (RIR data: network range, type, country, abuse).\n"
        f"    {flag('ASN')}      queried over RDAP (\"AS15169\" or bare \"15169\").\n\n"
        "  Output is JSON: a single object for one argument, or an array for several.\n"
        '  Every successful result carries a "source" field: "rdap" or "whois".\n\n'
        f"{head('USAGE')}\n"
        f"  {cmd('whois2json <query> [more ...] [--yaml|--xml|--md|--text|--csv|--compact|--ndjson]')}\n"
        f"  {cmd('whois2json --tld <tld>')}      {dim('show the TLD record (whois + RDAP servers, type, IDN)')}\n"
        f"  {cmd('whois2json --help')}\n\n"
        f"{head('ARGUMENTS')}\n"
        f"  {flag('<query>')}   one or more of: domain (example.com), IPv4 (8.8.8.8),\n"
        "            IPv6 (2001:4860:4860::8888), or ASN (AS15169 / 15169)\n\n"
        f"{head('OPTIONS')}\n"
        f"  {flag('--server <uri>')}  override the server: http(s) URL → RDAP base, else WHOIS host\n"
        f"  {flag('--tld <tld>')}     print the TLD record (whois/RDAP servers, type, IDN)\n"
        f"  {flag('--data <dir>')}    load rules.generated.json from this dir (default: embedded)\n"
        f"  {flag('--color')}         colorize JSON output (keys, values, outcome/source)\n"
        f"  {flag('--raw')}           include the raw RDAP/WHOIS payload under \"raw\"\n"
        f"  {flag('--verify')}        cross-check outcome against DNS NS delegation\n"
        f"  {flag('--dry')}           print resolved operation per query without network I/O\n"
        f"  {flag('--stdin')}         read queries from stdin (auto-enabled when piped; ignores # comments)\n"
        f"  {flag('-j, --concurrency <N>')} run up to N lookups concurrently (default: 1, streams --ndjson)\n"
        f"  {flag('--only <csv>')}    filter results by outcome, EPP status, kind, or source\n"
        f"  {flag('--expiring <days>')} annotate ageDays/expiresInDays/expiringSoon; exit 4 if any <= days\n"
        f"  {flag('--timeout <ms>')}  per-query network timeout in ms (default: 15000, range 500..120000)\n"
        f"  {flag('--cache <dir>')}   on-disk shared JSON cache dir (reusable across TS/Go/Rust/Python CLIs)\n"
        f"  {flag('--cache-ttl <sec>')} cache TTL in seconds (default: 3600)\n"
        f"  {flag('--proxy <url>')}   route RDAP & WHOIS via socks4/socks4a/socks5/socks5h/http/https proxy\n"
        f"  {flag('--stats')}         print a 1-line colored batch summary to stderr\n"
        f"  {flag('--json')}          output JSON, pretty-printed (default)\n"
        f"  {flag('--compact|-c')}    output JSON, single line (minified)\n"
        f"  {flag('--ndjson|--jsonl')}  output newline-delimited JSON\n"
        f"  {flag('--csv')}           output CSV\n"
        f"  {flag('--yaml|--yml')}    output YAML\n"
        f"  {flag('--xml')}           output XML\n"
        f"  {flag('--md|--markdown')} output Markdown\n"
        f"  {flag('--text|--txt')}    output plain indented text\n"
        f"  {flag('-h, --help')}      show this help\n\n"
        f"{head('EXIT CODES')}\n"
        f"  {flag('0')}  all lookups succeeded\n"
        f"  {flag('1')}  partial — some queries succeeded, some errored\n"
        f"  {flag('2')}  usage error (no arguments, unknown --tld)\n"
        f"  {flag('3')}  all queries errored\n"
        f"  {flag('4')}  expiry alert — one or more domains expire within --expiring <days>\n\n"
        f"{head('OUTPUT FIELDS')}\n"
        f"  {flag('domain')}   outcome (registered|reserved|free|premium|invalid|error), status[],\n"
        "           nameservers[], created/updated/expiration, registrar{...}, source,\n"
        "           and for RDAP: handle, dnssec\n"
        f"  {flag('ip')}       handle, startAddress/endAddress, cidr, ipVersion, name, type,\n"
        "           country, status[], contacts[], events[]\n"
        f"  {flag('asn')}      handle, startAutnum/endAutnum, name, type, status[], contacts[], events[]\n\n"
        f"{head('EXAMPLES')}\n"
        + "\n".join([
            ex("whois2json example.com                  # one domain (RDAP)"),
            ex("whois2json nic.shop                     # RDAP-only TLD"),
            ex("whois2json google.de                    # no RDAP → WHOIS engine fallback"),
            ex("whois2json 8.8.8.8                      # IPv4 network"),
            ex("whois2json 2001:4860:4860::8888         # IPv6 network"),
            ex("whois2json AS15169                      # ASN"),
            ex("whois2json --yaml nic.shop              # YAML output"),
            ex("whois2json --verify example.com         # DNS NS cross-check"),
        ])
        + "\n"
    )


def _read_stdin_queries() -> list[str]:
    out: list[str] = []
    for line in sys.stdin.read().splitlines():
        clean = line.split("#", 1)[0].strip()
        if clean:
            out.append(clean)
    return out


def _matches_only(rec: dict[str, Any], only: set[str]) -> bool:
    if not only:
        return True
    for k in ("outcome", "kind", "source"):
        v = rec.get(k)
        if isinstance(v, str) and v.lower() in only:
            return True
    if "error" in rec and "error" in only:
        return True
    st = rec.get("status")
    if isinstance(st, list):
        for s in st:
            if isinstance(s, str) and s.lower() in only:
                return True
    return False


def _parse_iso_utc(s: str) -> datetime | None:
    try:
        iso_s = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
        dt = datetime.fromisoformat(iso_s)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _apply_expiring(rec: dict[str, Any], threshold_days: int, now: datetime) -> bool:
    if rec.get("outcome") != "registered":
        return False
    exp_str = rec.get("expiration")
    if not isinstance(exp_str, str) or not exp_str:
        return False
    exp_dt = _parse_iso_utc(exp_str)
    if exp_dt is None:
        return False
    expires_in_days = math.floor((exp_dt - now).total_seconds() / 86400.0)
    cr_str = rec.get("created")
    if isinstance(cr_str, str) and cr_str:
        cr_dt = _parse_iso_utc(cr_str)
        if cr_dt is not None:
            rec["ageDays"] = math.floor((now - cr_dt).total_seconds() / 86400.0)
    rec["expiresInDays"] = expires_in_days
    soon = expires_in_days <= threshold_days
    rec["expiringSoon"] = soon
    if soon:
        dom = rec.get("domain", "")
        if expires_in_days < 0:
            print(f"expiring: {dom} — EXPIRED {-expires_in_days}d ago ({exp_str})", file=sys.stderr)
        else:
            print(f"expiring: {dom} — expires in {expires_in_days}d ({exp_str})", file=sys.stderr)
    return soon


def _cache_hash(query: str, server: str, raw: bool, do_verify: bool) -> str:
    key = f"v1|{query.strip().lower()}|{server}|{'1' if raw else '0'}|{'1' if do_verify else '0'}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _cache_read(cache_dir: str, h: str, ttl_sec: int) -> dict[str, Any] | None:
    p = Path(cache_dir) / f"{h}.json"
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        cached_at = doc.get("cachedAt")
        res = doc.get("result")
        if isinstance(cached_at, (int, float)) and (int(time.time()) - int(cached_at) <= ttl_sec) and isinstance(res, dict):
            return dict(res)
    except Exception:
        pass
    return None


def _cache_write(cache_dir: str, h: str, ttl_sec: int, result: dict[str, Any]) -> None:
    try:
        Path(cache_dir).mkdir(parents=True, exist_ok=True)
        p = Path(cache_dir) / f"{h}.json"
        p.write_text(
            json.dumps({"cachedAt": int(time.time()), "ttlSec": ttl_sec, "result": result}, ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        pass


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    queries: list[str] = []
    data_dir: str | None = None
    server: str | None = None
    tld_flag: str | None = None
    color = False
    raw = False
    do_verify = False
    dry = False
    use_stdin = False
    stats = False
    concurrency = 1
    only_raw = ""
    expiring_days: int | None = None
    timeout_ms = 15000
    cache_dir: str | None = None
    cache_ttl = 3600
    proxy_url: str | None = None
    show_help = False
    fmt_flags: dict[str, bool] = {}

    def parse_conc(v: str) -> int:
        try:
            n = int(v)
            if 1 <= n <= 64:
                return n
        except ValueError:
            pass
        print(f"Invalid --concurrency/-j value: {v} (must be integer 1..64)", file=sys.stderr)
        sys.exit(2)

    def parse_exp(v: str) -> int:
        try:
            n = int(v)
            if n >= 0:
                return n
        except ValueError:
            pass
        print(f"Invalid --expiring value: {v} (must be integer >= 0)", file=sys.stderr)
        sys.exit(2)

    def parse_to(v: str) -> int:
        try:
            n = int(v)
            if 500 <= n <= 120000:
                return n
        except ValueError:
            pass
        print(f"Invalid --timeout value: {v} (must be integer 500..120000)", file=sys.stderr)
        sys.exit(2)

    def parse_ttl(v: str) -> int:
        try:
            n = int(v)
            if n >= 1:
                return n
        except ValueError:
            pass
        print(f"Invalid --cache-ttl value: {v} (must be integer >= 1)", file=sys.stderr)
        sys.exit(2)

    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-h", "--help"):
            show_help = True
        elif a == "--color":
            color = True
        elif a == "--raw":
            raw = True
        elif a == "--verify":
            do_verify = True
        elif a == "--dry":
            dry = True
        elif a in ("--stdin", "-"):
            use_stdin = True
        elif a == "--stats":
            stats = True
        elif a == "--json":
            fmt_flags["json"] = True
        elif a in ("--yaml", "--yml"):
            fmt_flags["yaml"] = True
        elif a == "--xml":
            fmt_flags["xml"] = True
        elif a in ("--md", "--markdown"):
            fmt_flags["md"] = True
        elif a in ("--text", "--txt"):
            fmt_flags["text"] = True
        elif a in ("--ndjson", "--jsonl"):
            fmt_flags["ndjson"] = True
        elif a in ("--compact", "-c"):
            fmt_flags["compact"] = True
        elif a == "--csv":
            fmt_flags["csv"] = True
        elif a in ("--data", "--server", "--tld", "-j", "--concurrency", "--only", "--expiring", "--timeout", "--cache", "--cache-ttl", "--proxy"):
            i += 1
            if i >= len(args):
                print(f"missing value for {a}", file=sys.stderr)
                sys.exit(2)
            if a == "--data":
                data_dir = args[i]
            elif a == "--server":
                server = args[i]
            elif a == "--tld":
                tld_flag = args[i]
            elif a in ("-j", "--concurrency"):
                concurrency = parse_conc(args[i])
            elif a == "--only":
                only_raw = args[i]
            elif a == "--expiring":
                expiring_days = parse_exp(args[i])
            elif a == "--timeout":
                timeout_ms = parse_to(args[i])
            elif a == "--cache":
                cache_dir = args[i].strip() or None
            elif a == "--cache-ttl":
                cache_ttl = parse_ttl(args[i])
            elif a == "--proxy":
                proxy_url = args[i]
        elif a.startswith("--data="):
            data_dir = a.split("=", 1)[1]
        elif a.startswith("--server="):
            server = a.split("=", 1)[1]
        elif a.startswith("--tld="):
            tld_flag = a.split("=", 1)[1]
        elif a.startswith("--concurrency="):
            concurrency = parse_conc(a.split("=", 1)[1])
        elif a.startswith("--only="):
            only_raw = a.split("=", 1)[1]
        elif a.startswith("--expiring="):
            expiring_days = parse_exp(a.split("=", 1)[1])
        elif a.startswith("--timeout="):
            timeout_ms = parse_to(a.split("=", 1)[1])
        elif a.startswith("--cache="):
            cache_dir = a.split("=", 1)[1].strip() or None
        elif a.startswith("--cache-ttl="):
            cache_ttl = parse_ttl(a.split("=", 1)[1])
        elif a.startswith("--proxy="):
            proxy_url = a.split("=", 1)[1]
        elif a.startswith("-"):
            print(f"unknown flag: {a}", file=sys.stderr)
            sys.exit(2)
        else:
            queries.append(a)
        i += 1

    if show_help:
        print(render_usage(), end="")
        sys.exit(0)

    only_set = {s.strip().lower() for s in only_raw.split(",") if s.strip()}

    if proxy_url is not None and proxy_url.strip():
        try:
            set_proxy(proxy_url)
        except Exception as e:
            print(f"Invalid --proxy value: {e}", file=sys.stderr)
            sys.exit(2)

    try:
        ctx = LookupContext(data_dir)
    except Exception as e:
        print(f"init: {e}", file=sys.stderr)
        sys.exit(2)

    out_fmt = pick_format(fmt_flags)

    if tld_flag is not None:
        tld = tld_flag.strip().lstrip(".").lower()
        rec = ctx.tld_record(tld)
        if rec is None:
            print(f"Unknown TLD: {tld}", file=sys.stderr)
            sys.exit(2)
        print(format_output([rec], out_fmt, color))
        sys.exit(0)

    if use_stdin or (not queries and not sys.stdin.isatty()):
        queries.extend(_read_stdin_queries())

    if not queries:
        print(render_usage(), end="", file=sys.stderr)
        sys.exit(2)

    set_timeout_ms(timeout_ms)
    started = time.monotonic()
    stream_ndjson = out_fmt == "ndjson"
    total = len(queries)
    results: list[dict[str, Any] | None] = [None] * total
    lock = threading.Lock()
    errs = 0
    expiring_hits = 0
    cache_hits = 0
    shown_count = 0

    def process_one(idx: int, q: str) -> None:
        nonlocal errs, expiring_hits, cache_hits, shown_count
        is_err = False
        exp_hit = False
        was_cached = False
        if dry:
            rec: dict[str, Any] = ctx.plan(q)
            p_cfg = get_parsed_proxy()
            if p_cfg is not None:
                rec["proxy"] = p_cfg.redacted_url()
        else:
            now = datetime.now(timezone.utc)
            srv_str = server or ""
            h = _cache_hash(q, srv_str, raw, do_verify) if cache_dir else ""
            cached = _cache_read(cache_dir, h, cache_ttl) if cache_dir else None
            if cached is not None:
                was_cached = True
                rec = cached
                if expiring_days is not None:
                    exp_hit = _apply_expiring(rec, expiring_days, now)
            else:
                now_iso = now.strftime("%Y-%m-%dT%H:%M:%S") + f".{now.microsecond // 1000:03d}Z"
                try:
                    host = host_from_query(q)
                    qt = query_type(host)
                    if qt == "ip":
                        rec = perform_ip(host)
                    elif qt == "asn":
                        rec = perform_asn(host)
                    else:
                        parsed = ctx.registrable_domain(host)
                        if parsed is None:
                            raise ValueError(f"invalid domain: {q}")
                        dom, _tld = parsed
                        rec = ctx.perform_server(dom, server) if server else ctx.perform(dom)
                        if do_verify:
                            v = verify(dom, str(rec.get("outcome", "")))
                            rec["verify"] = v
                            if v.get("conflict"):
                                print(f"verify: {dom} — {v.get('note')}", file=sys.stderr)
                    if not raw:
                        rec.pop("raw", None)
                    rec["time"] = now_iso
                    if cache_dir and rec.get("outcome") != "error":
                        _cache_write(cache_dir, h, cache_ttl, rec)
                    if expiring_days is not None:
                        exp_hit = _apply_expiring(rec, expiring_days, now)
                except Exception as e:
                    is_err = True
                    rec = {"query": q, "error": str(e)}

        with lock:
            if is_err:
                errs += 1
            if exp_hit:
                expiring_hits += 1
            if was_cached:
                cache_hits += 1
            results[idx] = rec
            if stream_ndjson and _matches_only(rec, only_set):
                shown_count += 1
                print(format_output([rec], "ndjson", color), flush=True)

    workers = min(concurrency, total)
    if workers <= 1:
        for idx, q in enumerate(queries):
            process_one(idx, q)
    else:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(lambda pair: process_one(pair[0], pair[1]), enumerate(queries)))

    final_results: list[dict[str, Any]] = [r for r in results if r is not None]
    if not stream_ndjson:
        filtered = [r for r in final_results if _matches_only(r, only_set)]
        shown_count = len(filtered)
        if filtered:
            print(format_output(filtered, out_fmt, color))
        elif out_fmt in ("json", "compact"):
            print("[]")

    if stats:
        counts: dict[str, int] = {}
        for r in final_results:
            k = str(r.get("outcome") or r.get("kind") or ("error" if "error" in r else "ok"))
            counts[k] = counts.get(k, 0) + 1
        breakdown = " ".join(f"{k}:{counts[k]}" for k in sorted(counts))
        parts = [f"{total} queried ({breakdown})"]
        if only_set:
            parts.append(f"{shown_count} shown")
        if cache_dir:
            parts.append(f"{cache_hits} cached")
        if expiring_days is not None:
            parts.append(f"{expiring_hits} expiring <={expiring_days}d")
        parts.append(f"{int((time.monotonic() - started) * 1000)}ms")
        lbl = "stats:" if os.environ.get("NO_COLOR") else "\x1b[1;33mstats:\x1b[0m"
        print(f"{lbl} {' · '.join(parts)}", file=sys.stderr)

    if errs == 0:
        sys.exit(4 if expiring_hits > 0 else 0)
    elif errs == total:
        sys.exit(3)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
