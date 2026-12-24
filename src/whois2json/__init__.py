"""whois2json (Python) — RDAP-first domain/IP/ASN lookup library + CLI."""

from .engine import RuleEngine, WhoisError
from .format import FORMATS, format_output, pick_format
from .lookup import LookupContext, host_from_query, perform_asn, perform_ip, query_type
from .rdap import map_asn, map_domain, map_ip
from .verify import verdict, verify

__all__ = [
    "FORMATS",
    "LookupContext",
    "RuleEngine",
    "WhoisError",
    "format_output",
    "host_from_query",
    "map_asn",
    "map_domain",
    "map_ip",
    "perform_asn",
    "perform_ip",
    "pick_format",
    "query_type",
    "verdict",
    "verify",
]
