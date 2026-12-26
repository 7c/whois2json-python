"""Native zero-dependency proxy transport for Python (pure stdlib).

Supports:
  - socks4://[user@]host[:port]
  - socks4a://[user@]host[:port]
  - socks5://[user:pass@]host[:port]
  - socks5h://[user:pass@]host[:port]
  - http://[user:pass@]host[:port]
  - https://[user:pass@]host[:port]

Used uniformly by BOTH port-43 WHOIS (TCP tunnel) and RDAP (HTTP/HTTPS).
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import socket
import ssl
import struct
import threading
import urllib.parse
from dataclasses import dataclass

VALID_SCHEMES = frozenset({"socks4", "socks4a", "socks5", "socks5h", "http", "https"})


def _default_port(scheme: str) -> int:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return 1080


@dataclass(frozen=True)
class ProxyConfig:
    scheme: str
    host: str
    port: int
    username: str | None
    password: str | None
    raw_url: str

    @property
    def has_auth(self) -> bool:
        return self.username is not None or self.password is not None

    def redacted_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


def parse_proxy(raw: str) -> ProxyConfig:
    """Parse and strictly validate a proxy URL across socks4/4a/5/5h/http/https."""
    trimmed = raw.strip()
    if not trimmed:
        raise ValueError("proxy URL cannot be empty")
    if "://" not in trimmed:
        raise ValueError(
            f'invalid proxy URL "{raw}": missing scheme (expected socks4://, socks4a://, socks5://, socks5h://, http://, or https://)'
        )
    u = urllib.parse.urlsplit(trimmed)
    scheme = u.scheme.lower()
    if scheme not in VALID_SCHEMES:
        raise ValueError(
            f'unsupported proxy scheme "{scheme}" (expected socks4, socks4a, socks5, socks5h, http, https)'
        )
    host = u.hostname or ""
    if not host:
        raise ValueError(f'invalid proxy URL "{raw}": missing host')
    try:
        port = u.port if u.port is not None else _default_port(scheme)
    except ValueError as e:
        raise ValueError(f'invalid proxy port in "{raw}": {e}') from e
    if not (1 <= port <= 65535):
        raise ValueError(f'invalid proxy port {port} in "{raw}" (must be 1..65535)')
    username = urllib.parse.unquote(u.username) if u.username is not None else None
    password = urllib.parse.unquote(u.password) if u.password is not None else None
    return ProxyConfig(
        scheme=scheme,
        host=host,
        port=port,
        username=username,
        password=password,
        raw_url=trimmed,
    )


_PROXY_LOCK = threading.RLock()
_GLOBAL_PROXY: ProxyConfig | None = None


def set_proxy(url: str | None) -> None:
    """Configure the process-wide default proxy URL (pass None or '' to clear)."""
    global _GLOBAL_PROXY
    with _PROXY_LOCK:
        if not url or not url.strip():
            _GLOBAL_PROXY = None
        else:
            _GLOBAL_PROXY = parse_proxy(url)


def get_proxy() -> str | None:
    with _PROXY_LOCK:
        return _GLOBAL_PROXY.raw_url if _GLOBAL_PROXY is not None else None


def get_parsed_proxy() -> ProxyConfig | None:
    with _PROXY_LOCK:
        return _GLOBAL_PROXY


def resolve_proxy(override: str | ProxyConfig | None = None) -> ProxyConfig | None:
    if isinstance(override, ProxyConfig):
        return override
    if isinstance(override, str):
        return parse_proxy(override) if override.strip() else None
    return get_parsed_proxy()


def split_host_port(addr: str, fallback_port: int = 43) -> tuple[str, int]:
    s = addr.strip()
    if s.startswith("["):
        end = s.find("]")
        if end > 0:
            host = s[1:end]
            rest = s[end + 1 :]
            if rest.startswith(":"):
                try:
                    p = int(rest[1:])
                    if 1 <= p <= 65535:
                        return host, p
                except ValueError:
                    pass
            return host, fallback_port
    if ":" in s and s.count(":") == 1:
        h, pstr = s.rsplit(":", 1)
        try:
            p = int(pstr)
            if 1 <= p <= 65535:
                return h, p
        except ValueError:
            pass
    return s, fallback_port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("proxy connection closed unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def _recv_http_head(sock: socket.socket, max_bytes: int = 16384) -> bytes:
    buf = bytearray()
    while len(buf) < max_bytes:
        b = sock.recv(1)
        if not b:
            raise ConnectionError("proxy closed connection before HTTP headers completed")
        buf.extend(b)
        if buf.endswith(b"\r\n\r\n"):
            return bytes(buf)
    raise ValueError("proxy HTTP response header too large")


def _proxy_auth_header(p: ProxyConfig) -> str | None:
    if not p.has_auth:
        return None
    creds = f"{p.username or ''}:{p.password or ''}".encode("utf-8")
    return "Basic " + base64.b64encode(creds).decode("ascii")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _dial_proxy_transport(p: ProxyConfig, timeout: float) -> socket.socket:
    dial_timeout = min(timeout, 10.0)
    sock = socket.create_connection((p.host, p.port), timeout=dial_timeout)
    sock.settimeout(timeout)
    if p.scheme == "https":
        ctx = ssl.create_default_context()
        try:
            sock = ctx.wrap_socket(sock, server_hostname=p.host)
        except Exception:
            sock.close()
            raise
    return sock


def _handshake_socks4(sock: socket.socket, p: ProxyConfig, dest_host: str, dest_port: int) -> None:
    use_4a = p.scheme == "socks4a"
    ip_bytes: bytes | None = None
    try:
        addr = ipaddress.ip_address(dest_host)
        if isinstance(addr, ipaddress.IPv4Address):
            ip_bytes = addr.packed
            use_4a = False
        else:
            use_4a = True
    except ValueError:
        if not use_4a:
            try:
                infos = socket.getaddrinfo(dest_host, dest_port, socket.AF_INET, socket.SOCK_STREAM)
                if infos:
                    ip_bytes = socket.inet_aton(infos[0][4][0])
            except OSError:
                pass
            if ip_bytes is None:
                use_4a = True

    req = bytearray([0x04, 0x01])
    req.extend(struct.pack("!H", dest_port))
    req.extend(b"\x00\x00\x00\x01" if (use_4a or ip_bytes is None) else ip_bytes)
    if p.username:
        req.extend(p.username.encode("utf-8"))
    req.append(0x00)
    if use_4a or ip_bytes is None:
        req.extend(dest_host.encode("utf-8"))
        req.append(0x00)

    sock.sendall(req)
    resp = _recv_exact(sock, 8)
    if resp[0] != 0x00 or resp[1] != 0x5A:
        raise ConnectionError(f"SOCKS4 proxy rejected connection (code 0x{resp[1]:02x})")


def _handshake_socks5(sock: socket.socket, p: ProxyConfig, dest_host: str, dest_port: int) -> None:
    methods = bytes([0x05, 0x02, 0x00, 0x02] if p.has_auth else [0x05, 0x01, 0x00])
    sock.sendall(methods)
    mresp = _recv_exact(sock, 2)
    if mresp[0] != 0x05:
        raise ConnectionError(f"invalid SOCKS5 version reply: {mresp[0]}")
    chosen = mresp[1]
    if chosen == 0xFF:
        raise ConnectionError("SOCKS5 proxy rejected authentication methods")
    if chosen == 0x02:
        u = (p.username or "").encode("utf-8")
        pw = (p.password or "").encode("utf-8")
        if len(u) > 255 or len(pw) > 255:
            raise ValueError("SOCKS5 credentials exceed 255 bytes")
        sock.sendall(bytes([0x01, len(u)]) + u + bytes([len(pw)]) + pw)
        aresp = _recv_exact(sock, 2)
        if aresp[1] != 0x00:
            raise ConnectionError("SOCKS5 authentication failed")
    elif chosen != 0x00:
        raise ConnectionError(f"unsupported SOCKS5 auth method: 0x{chosen:02x}")

    req = bytearray([0x05, 0x01, 0x00])
    try:
        addr = ipaddress.ip_address(dest_host)
        if isinstance(addr, ipaddress.IPv4Address):
            req.append(0x01)
            req.extend(addr.packed)
        else:
            req.append(0x04)
            req.extend(addr.packed)
    except ValueError:
        hb = dest_host.encode("utf-8")
        if len(hb) > 255:
            raise ValueError("SOCKS5 hostname exceeds 255 bytes")
        req.append(0x03)
        req.append(len(hb))
        req.extend(hb)
    req.extend(struct.pack("!H", dest_port))
    sock.sendall(req)

    head = _recv_exact(sock, 4)
    if head[0] != 0x05:
        raise ConnectionError(f"invalid SOCKS5 reply version: {head[0]}")
    if head[1] != 0x00:
        raise ConnectionError(f"SOCKS5 CONNECT failed (reply code 0x{head[1]:02x})")
    atyp = head[3]
    if atyp == 0x01:
        _recv_exact(sock, 4 + 2)
    elif atyp == 0x04:
        _recv_exact(sock, 16 + 2)
    elif atyp == 0x03:
        ln = _recv_exact(sock, 1)[0]
        _recv_exact(sock, ln + 2)
    else:
        raise ConnectionError(f"unsupported SOCKS5 reply ATYP: 0x{atyp:02x}")


def _handshake_http_connect(sock: socket.socket, p: ProxyConfig, dest_host: str, dest_port: int) -> None:
    authority = f"[{dest_host}]:{dest_port}" if ":" in dest_host else f"{dest_host}:{dest_port}"
    lines = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        "Proxy-Connection: Keep-Alive",
    ]
    auth = _proxy_auth_header(p)
    if auth:
        lines.append(f"Proxy-Authorization: {auth}")
    lines.extend(["", ""])
    sock.sendall("\r\n".join(lines).encode("latin-1"))

    head = _recv_http_head(sock).decode("latin-1", errors="replace")
    status_line = head.split("\r\n", 1)[0]
    parts = status_line.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    if not (200 <= code < 300):
        raise ConnectionError(f"HTTP CONNECT proxy rejected tunnel ({status_line.strip()})")


def connect_via_proxy(p: ProxyConfig, dest_host: str, dest_port: int, timeout: float = 15.0) -> socket.socket:
    """Establish a tunneled socket to dest_host:dest_port via any supported proxy scheme."""
    sock = _dial_proxy_transport(p, timeout)
    try:
        if p.scheme in ("socks4", "socks4a"):
            _handshake_socks4(sock, p, dest_host, dest_port)
        elif p.scheme in ("socks5", "socks5h"):
            _handshake_socks5(sock, p, dest_host, dest_port)
        else:
            _handshake_http_connect(sock, p, dest_host, dest_port)
        return sock
    except Exception:
        sock.close()
        raise


def proxied_http_get(
    target_url: str,
    p: ProxyConfig,
    timeout: float = 15.0,
    max_redirects: int = 5,
) -> tuple[int, str, str | None]:
    """Perform an HTTP/HTTPS GET routed through `p`, following up to max_redirects 3xx hops."""
    current = target_url
    for _ in range(max_redirects + 1):
        u = urllib.parse.urlsplit(current)
        is_https = u.scheme.lower() == "https"
        dest_host = u.hostname or ""
        dest_port = u.port or (443 if is_https else 80)

        headers = {
            "Accept": "application/rdap+json",
            "User-Agent": "whois2json/3",
            "Connection": "close",
        }

        if not is_https and p.scheme in ("http", "https"):
            # Plain HTTP target over HTTP/HTTPS proxy: send absolute-URI directly to proxy.
            sock = _dial_proxy_transport(p, timeout)
            auth = _proxy_auth_header(p)
            if auth:
                headers["Proxy-Authorization"] = auth
            headers["Host"] = u.netloc
            conn = http.client.HTTPConnection(p.host, p.port, timeout=timeout)
            conn.sock = sock
            req_target = current
        else:
            sock = connect_via_proxy(p, dest_host, dest_port, timeout)
            if is_https:
                ctx = ssl.create_default_context()
                try:
                    sock = ctx.wrap_socket(sock, server_hostname=dest_host)
                except Exception:
                    sock.close()
                    raise
            conn = http.client.HTTPConnection(dest_host, dest_port, timeout=timeout)
            conn.sock = sock
            req_target = (u.path or "/") + (f"?{u.query}" if u.query else "")

        try:
            conn.request("GET", req_target, headers=headers)
            resp = conn.getresponse()
            code = resp.status
            loc = resp.getheader("Location")
            retry_after = resp.getheader("Retry-After")
            body = resp.read().decode("utf-8", errors="replace")
        finally:
            conn.close()

        if 300 <= code < 400 and loc:
            current = urllib.parse.urljoin(current, loc)
            continue
        return code, body, retry_after

    raise RuntimeError(f"too many redirects fetching {target_url}")
