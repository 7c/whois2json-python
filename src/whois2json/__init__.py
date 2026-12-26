"""whois2json (Python) — RDAP-first domain/IP/ASN lookup library + CLI."""

from .engine import RuleEngine, WhoisError
from .format import FORMATS, format_output, pick_format
from .lookup import LookupContext, host_from_query, perform_asn, perform_ip, query_type, set_timeout_ms
from .proxy import ProxyConfig, connect_via_proxy, get_proxy, parse_proxy, set_proxy
from .rdap import (
    error_kind_429,
    extract_429_detail,
    is_blocked_rdap_404,
    map_asn,
    map_domain,
    map_ip,
    parse_retry_after_header,
    rate_limited_result,
)
from .verify import verdict, verify

__all__ = [
    "FORMATS",
    "LookupContext",
    "ProxyConfig",
    "RuleEngine",
    "WhoisError",
    "connect_via_proxy",
    "error_kind_429",
    "extract_429_detail",
    "format_output",
    "get_proxy",
    "host_from_query",
    "is_blocked_rdap_404",
    "map_asn",
    "map_domain",
    "map_ip",
    "parse_proxy",
    "parse_retry_after_header",
    "perform_asn",
    "perform_ip",
    "pick_format",
    "query_type",
    "rate_limited_result",
    "set_proxy",
    "set_timeout_ms",
    "verdict",
    "verify",
]
