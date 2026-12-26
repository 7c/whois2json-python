# whois2json (Python) — Library Guide & API Examples

← Back to [README.md](README.md) · See also [CLI.md](CLI.md) · [CAPABILITIES.md](CAPABILITIES.md)

## Installation

```bash
pip install git+https://github.com/7c/whois2json-python
# or pin a release tag:
pip install git+https://github.com/7c/whois2json-python@v3.11.0
# or with uv:
uv add git+https://github.com/7c/whois2json-python
```

> **Zero third-party runtime dependencies** — pure Python 3.11+ stdlib with embedded `rules.generated.json` and `tlds.json` inside the wheel.

## 1. Domain, IP & ASN Lookups (RDAP-first + WHOIS Fallback)

```python
from whois2json import LookupContext, perform_ip, perform_asn
from whois2json.lookup import set_timeout_ms

# Configure per-query network timeout (ms) and optional native proxy (socks4/4a/5/5h/http/https):
set_timeout_ms(10_000)
# from whois2json import set_proxy
# set_proxy("socks5://user:pass@127.0.0.1:1080")

# Or pass proxy per LookupContext instance:
# ctx = LookupContext(proxy="http://127.0.0.1:8080")
ctx = LookupContext()

# 1. Domain lookup (RDAP-first, automatic WHOIS fallback for ccTLDs like .de):
dom = ctx.perform("nic.de")
print(dom["outcome"], dom["source"], dom["status"])

# 2. Force a specific WHOIS server or RDAP base URL:
forced = ctx.perform_server("example.com", "whois.verisign-grs.com")
print(forced["source"], forced["expiration"])

# 3. IPv4 / IPv6 and ASN lookups (RDAP):
ip = perform_ip("8.8.8.8")
asn = perform_asn("AS15169")
print(ip["cidr"], ip["country"], asn["name"])
```

## 2. Dry-Run Planning, URL Reduction, TLD Info & DNS Verification

```python
from whois2json import LookupContext, host_from_query, query_type, verify

ctx = LookupContext()

host = host_from_query("https://www.bbc.co.uk/news")
print(ctx.registrable_domain(host))   # ('bbc.co.uk', 'uk')
print(query_type("AS15169"))          # 'asn'

# Zero-network dispatch plan:
print(ctx.plan("https://www.bbc.co.uk/news"))
# {'query': ..., 'kind': 'domain', 'host': 'www.bbc.co.uk', 'domain': 'bbc.co.uk', 'tld': 'uk', 'source': 'rdap', 'server': ...}

# Inspect TLD metadata:
print(ctx.tld_record("de"))

# DNS NS cross-check (detects false-free when NS records are delegated):
check = verify("example.com", "free")
print(check["conflict"], check["note"], check.get("ns"))
```

## 3. Offline Parsing (WHOIS DSL Engine & RDAP Mappers — Zero Network)

```python
from whois2json import RuleEngine, format_output, map_domain, map_ip, map_asn
from whois2json.dataset import load_rules_data

eng = RuleEngine(load_rules_data())

if eng.has_rule("de"):
    parsed = eng.run("nic.de", "de", "whois.denic.de", "Domain: nic.de\nStatus: connect\n")
    # Render in canonical field order (json|compact|ndjson|csv|yaml|xml|md|text):
    print(format_output([parsed], "yaml", color=False))

# Offline RFC 7483 RDAP mapping:
# dom = map_domain("example.com", "com", "https://rdap.verisign.com/com/v1/", raw_rdap_dict, eng.status_codes)
# ip  = map_ip("8.8.8.8", raw_ip_dict)
# asn = map_asn("AS15169", raw_asn_dict)
```

## Package Export Reference

| Symbol | Purpose |
| --- | --- |
| `LookupContext` | High-level resolver (`perform`, `perform_server`, `plan`, `registrable_domain`, `tld_record`) |
| `perform_ip`, `perform_asn` | RDAP IPv4/IPv6 and ASN lookups |
| `host_from_query`, `query_type` | URL/host extraction and domain/IP/ASN classifier |
| `whois2json.lookup.set_timeout_ms` | Configure global socket & HTTP timeout in ms |
| `RuleEngine`, `WhoisError` | Offline declarative WHOIS rule engine (`from_file`, `has_rule`, `run`) |
| `map_domain`, `map_ip`, `map_asn` | Offline RFC 7483 JSON → canonical dict mappers |
| `verify`, `verdict` | Opt-in DNS NS delegation cross-check |
| `format_output`, `pick_format`, `FORMATS` | Byte-identical multi-format output emitters |

## Canonical Result Schema

All 4 language implementations produce byte-identical JSON structures conforming to `spec/output.schema.json`:

- **Domain outcomes:** `registered`, `free`, `reserved`, `premium`, `invalid`, `error`
- **Core domain fields:** `domain`, `tld`, `outcome`, `source` (`"rdap"` | `"whois"`), `whoisServer` / `rdapServer`, `status[]` (canonical RFC 8056 EPP codes), `nameservers[]`, `created`, `updated`, `expiration`, `registrar {name, url, id, email, phone, whoisServer}`
- **Extended fields (#1–#5, omitted when unavailable):** `dnssec` (bool), `handle` (registry ROID), `registrant {org, country, state}`, `registrar.whoisServer`, `transferred` (ISO-8601), `redacted` (bool)
- **IP network fields:** `objectType: "ip"`, `query`, `handle`, `name`, `cidr`, `startAddress`, `endAddress`, `ipVersion`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`
- **ASN fields:** `objectType: "asn"`, `query`, `handle`, `name`, `startAutnum`, `endAutnum`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`
