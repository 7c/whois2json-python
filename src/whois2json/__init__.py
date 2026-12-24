"""whois2json (Python) — RDAP-first domain/IP/ASN lookup library + CLI."""

from .engine import RuleEngine, WhoisError
from .format import FORMATS, format_output, pick_format
from .lookup import LookupContext, host_from_query, perform_asn, perform_ip, query_type, set_timeout_ms
from .proxy import ProxyConfig, connect_via_proxy, get_proxy, parse_proxy, set_proxy
from .rdap import map_asn, map_domain, map_ip
from .verify import verdict, verify

__all__ = [
    "FORMATS",
    "LookupContext",
    "ProxyConfig",
    "RuleEngine",
    "WhoisError",
    "connect_via_proxy",
    "format_output",
    "get_proxy",
    "host_from_query",
    "map_asn",
    "map_domain",
    "map_ip",
    "parse_proxy",
    "perform_asn",
    "perform_ip",
    "pick_format",
    "query_type",
    "set_proxy",
    "set_timeout_ms",
    "verdict",
    "verify",
]
