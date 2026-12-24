"""DNS NS cross-check (--verify) — pure verdict matrix matching TS, Go, and Rust,
backed by a minimal stdlib RFC 1035 UDP DNS NS lookup (zero external deps).
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Any

NOTE_FREE_CONFLICT = "free but NS-delegated — likely registered"
NOTE_FREE_OK = "consistent — no NS delegation"
NOTE_CONFIRMED = "confirmed — NS-delegated"
NOTE_NO_NS = "no NS delegation (parked/hold/new — DNS cannot confirm)"


def verdict(outcome: str, ns: list[str], inconclusive: bool = False, err_msg: str = "") -> dict[str, Any]:
    if inconclusive:
        return {
            "method": "dns-ns",
            "nsFound": False,
            "conflict": False,
            "note": f"dns lookup inconclusive: {err_msg}",
        }
    ns_found = len(ns) > 0
    conflict = outcome == "free" and ns_found
    if conflict:
        note = NOTE_FREE_CONFLICT
    elif outcome == "free":
        note = NOTE_FREE_OK
    elif ns_found:
        note = NOTE_CONFIRMED
    else:
        note = NOTE_NO_NS
    out: dict[str, Any] = {
        "method": "dns-ns",
        "nsFound": ns_found,
        "conflict": conflict,
        "note": note,
    }
    if ns_found:
        out["ns"] = ns
    return out


def _system_nameserver() -> str:
    try:
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s.startswith("nameserver"):
                parts = s.split()
                if len(parts) >= 2:
                    return parts[1]
    except OSError:
        pass
    return "1.1.1.1"


def _encode_ns_query(domain: str, txid: int = 0x4277) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.rstrip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 2, 1)


def _read_dns_name(pkt: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end_offset = 0
    for _ in range(64):
        if offset >= len(pkt):
            raise ValueError("truncated dns name")
        length = pkt[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            return ".".join(labels), end_offset
        if (length & 0xC0) == 0xC0:
            ptr = ((length & 0x3F) << 8) | pkt[offset + 1]
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(pkt[offset : offset + length].decode("ascii", errors="replace").lower())
        offset += length
    raise ValueError("dns pointer loop")


def resolve_ns(domain: str) -> list[str]:
    server = _system_nameserver()
    af = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(af, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5.0)
        sock.sendto(_encode_ns_query(domain), (server, 53))
        pkt, _ = sock.recvfrom(4096)
    if len(pkt) < 12:
        raise ValueError("short DNS response")
    rcode = pkt[3] & 0x0F
    if rcode == 3:
        return []
    if rcode != 0:
        raise RuntimeError(f"DNS RCODE {rcode}")
    qdcount, ancount = struct.unpack("!HH", pkt[4:8])
    off = 12
    for _ in range(qdcount):
        _, nxt = _read_dns_name(pkt, off)
        off = nxt + 4
    ns: list[str] = []
    for _ in range(ancount):
        _, nxt = _read_dns_name(pkt, off)
        if nxt + 10 > len(pkt):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", pkt[nxt : nxt + 10])
        rdata_off = nxt + 10
        if rtype == 2:
            host, _ = _read_dns_name(pkt, rdata_off)
            ns.append(host.rstrip(".").lower())
        off = rdata_off + rdlen
    return sorted(set(ns))


def verify(domain: str, outcome: str) -> dict[str, Any]:
    try:
        ns = resolve_ns(domain)
        return verdict(outcome, ns, False, "")
    except Exception as e:
        return verdict(outcome, [], True, str(e))
