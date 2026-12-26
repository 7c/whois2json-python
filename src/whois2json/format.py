"""Output formatters for the whois2json Python CLI — byte-identical to TS, Go, and Rust."""

from __future__ import annotations

import json
import re
from typing import Any

FORMATS = ["json", "yaml", "xml", "md", "text", "ndjson", "compact", "csv"]

KEY_ORDER = [
    "time", "query", "tld", "whoisServer", "rdapServer", "outcome", "domain",
    "objectType", "handle", "name", "url", "id", "email", "phone", "status",
    "nameservers", "created", "updated", "expiration", "transferred",
    "ageDays", "expiresInDays", "expiringSoon",
    "registrar", "registrant", "org", "state", "dnssec", "redacted",
    "contacts", "events", "cidr", "startAddress", "endAddress", "ipVersion",
    "type", "country", "startAutnum", "endAutnum", "source", "verify", "error", "errorKind", "retryAfter",
]
_KEY_RANK = {k: i for i, k in enumerate(KEY_ORDER)}

_RE_YAML_NUM = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")
_RE_YAML_SPEC = re.compile(r'[:#\[\]{}",&*!|>%@`?]')
_RE_XML_TAG = re.compile(r"^[A-Za-z_][\w.-]*$")


def ordered_keys(d: dict[str, Any]) -> list[str]:
    return sorted(d.keys(), key=lambda k: (0, _KEY_RANK[k]) if k in _KEY_RANK else (1, k))


def _canonicalize(v: Any) -> Any:
    if isinstance(v, list):
        return [_canonicalize(x) for x in v]
    if isinstance(v, dict):
        return {k: _canonicalize(v[k]) for k in ordered_keys(v)}
    return v


def _is_container(v: Any) -> bool:
    return isinstance(v, (list, dict))


def _is_empty_container(v: Any) -> bool:
    return len(v) == 0 if isinstance(v, (list, dict)) else True


def _collapse(rows: list[Any]) -> Any:
    return rows[0] if len(rows) == 1 else rows


def pick_format(flags: dict[str, bool]) -> str:
    for f in ("ndjson", "compact", "csv", "yaml", "xml", "md", "text"):
        if flags.get(f):
            return f
    return "json"


def format_output(rows: list[Any], fmt: str = "json", color: bool = False) -> str:
    canon = [_canonicalize(r) for r in rows]
    if (fmt == "json" or not fmt) and color:
        return _colorize_json(_collapse(canon))
    if fmt == "ndjson":
        return "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in canon)
    if fmt == "compact":
        return json.dumps(_collapse(canon), ensure_ascii=False, separators=(",", ":"))
    if fmt == "csv":
        return _to_csv(canon)
    if fmt == "yaml":
        return _to_yaml(_collapse(canon), 0).rstrip("\n")
    if fmt == "xml":
        return _to_xml(_collapse(canon))
    if fmt == "md":
        return _to_markdown(_collapse(canon)).rstrip("\n")
    if fmt == "text":
        return _to_text(_collapse(canon), 0).rstrip("\n")
    return json.dumps(_collapse(canon), ensure_ascii=False, indent=2)


def _scalar_str(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _ansi(code: str, s: str) -> str:
    return f"\x1b[{code}m{s}\x1b[0m"


_OUTCOME_COLOR = {
    "registered": "1;32",
    "free": "1;94",
    "reserved": "1;33",
    "premium": "1;95",
    "invalid": "31",
    "error": "1;31",
}


def _colorize_json(v: Any, indent: int = 0, key: str = "") -> str:
    pad = "  " * indent
    pad1 = "  " * (indent + 1)
    comma = _ansi("2", ",") + "\n"
    if isinstance(v, list):
        if not v:
            return _ansi("2", "[]")
        items = comma.join(pad1 + _colorize_json(x, indent + 1, key) for x in v)
        return _ansi("2", "[") + "\n" + items + "\n" + pad + _ansi("2", "]")
    if isinstance(v, dict):
        if not v:
            return _ansi("2", "{}")
        items = comma.join(
            pad1 + _ansi("36", json.dumps(k, ensure_ascii=False)) + _ansi("2", ": ") + _colorize_json(v[k], indent + 1, k)
            for k in ordered_keys(v)
        )
        return _ansi("2", "{") + "\n" + items + "\n" + pad + _ansi("2", "}")
    if v is None:
        return _ansi("90", "null")
    if isinstance(v, bool):
        return _ansi("35", "true" if v else "false")
    if isinstance(v, (int, float)):
        return _ansi("33", str(v))
    s = json.dumps(str(v), ensure_ascii=False)
    if key == "outcome" and str(v) in _OUTCOME_COLOR:
        return _ansi(_OUTCOME_COLOR[str(v)], s)
    if key == "source":
        return _ansi("36" if v == "rdap" else "33", s)
    if key == "error":
        return _ansi("31", s)
    return _ansi("32", s)


def _yaml_needs_quote(s: str) -> bool:
    if not s or s.strip() != s or _RE_YAML_SPEC.search(s) or s.startswith("-") or "\n" in s or "\t" in s:
        return True
    if s.lower() in ("true", "false", "null", "~", "yes", "no", "on", "off"):
        return True
    return bool(_RE_YAML_NUM.match(s))


def _yaml_scalar(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    return json.dumps(s, ensure_ascii=False) if _yaml_needs_quote(s) else s


def _to_yaml(v: Any, indent: int = 0) -> str:
    pad = "  " * indent
    if isinstance(v, list):
        if not v:
            return f"{pad}[]\n"
        out = ""
        for item in v:
            if _is_container(item) and not _is_empty_container(item):
                child = _to_yaml(item, indent + 1).rstrip("\n")
                lines = child.split("\n")
                out += f"{pad}- {lines[0][(indent + 1) * 2:]}\n"
                for l in lines[1:]:
                    out += f"{l}\n"
            else:
                out += f"{pad}- {_yaml_scalar(item)}\n"
        return out
    if isinstance(v, dict):
        ks = ordered_keys(v)
        if not ks:
            return f"{pad}{{}}\n"
        out = ""
        for k in ks:
            val = v[k]
            if _is_container(val) and not _is_empty_container(val):
                out += f"{pad}{k}:\n{_to_yaml(val, indent + 1)}"
            else:
                out += f"{pad}{k}: {_yaml_scalar(val)}\n"
        return out
    return f"{pad}{_yaml_scalar(v)}\n"


def _xml_esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _xml_tag(name: str) -> str:
    return name if _RE_XML_TAG.match(name) else "item"


def _xml_node(tag: str, v: Any, indent: int) -> str:
    pad = "  " * indent
    t = _xml_tag(tag)
    if v is None:
        return f"{pad}<{t}/>"
    if isinstance(v, list):
        if not v:
            return f"{pad}<{t}/>"
        return "\n".join(_xml_node(t, x, indent) for x in v)
    if isinstance(v, dict):
        inner = "\n".join(_xml_node(k, v[k], indent + 1) for k in ordered_keys(v))
        return f"{pad}<{t}>\n{inner}\n{pad}</{t}>"
    return f"{pad}<{t}>{_xml_esc(_scalar_str(v))}</{t}>"


def _to_xml(v: Any) -> str:
    head = '<?xml version="1.0" encoding="UTF-8"?>'
    if isinstance(v, list):
        items = "\n".join(_xml_node("result", x, 1) for x in v)
        return f"{head}\n<results>\n{items}\n</results>"
    return f"{head}\n{_xml_node('result', v, 0)}"


def _md_inline(v: Any) -> str:
    if v is None:
        return "`null`"
    return _scalar_str(v).replace("|", "\\|")


def _md_title(d: dict[str, Any]) -> str:
    for k in ("domain", "query", "handle", "objectType"):
        if d.get(k) is not None:
            return _scalar_str(d[k])
    return "result"


def _md_object(d: dict[str, Any], level: int) -> str:
    scalars: list[str] = []
    sections: list[str] = []
    for k in ordered_keys(d):
        v = d[k]
        if isinstance(v, list) and all(not _is_container(x) for x in v):
            scalars.append(f"| {k} | {', '.join(_md_inline(x) for x in v)} |")
        elif isinstance(v, list):
            parts = [_md_object(x, level + 1) if isinstance(x, dict) else _md_inline(x) for x in v]
            sections.append(f"{'#' * (level + 1)} {k}\n\n" + "\n\n".join(parts))
        elif isinstance(v, dict):
            sections.append(f"{'#' * (level + 1)} {k}\n\n{_md_object(v, level + 1)}")
        else:
            scalars.append(f"| {k} | {_md_inline(v)} |")
    blocks: list[str] = []
    if scalars:
        blocks.append("| field | value |\n| --- | --- |\n" + "\n".join(scalars))
    blocks.extend(sections)
    return "\n\n".join(blocks)


def _to_markdown(v: Any) -> str:
    if isinstance(v, list):
        return "\n\n---\n\n".join(
            f"## {_md_title(x)}\n\n{_md_object(x, 2)}" if isinstance(x, dict) else _md_inline(x) for x in v
        )
    if isinstance(v, dict):
        return f"# {_md_title(v)}\n\n{_md_object(v, 1)}"
    return _md_inline(v)


def _to_text(v: Any, indent: int = 0) -> str:
    pad = "  " * indent
    if isinstance(v, list):
        if not v:
            return f"{pad}(none)\n"
        out = ""
        for item in v:
            if _is_container(item):
                out += f"{pad}-\n{_to_text(item, indent + 1)}"
            else:
                out += f"{pad}- {_scalar_str(item)}\n"
        return out
    if isinstance(v, dict):
        out = ""
        for k in ordered_keys(v):
            val = v[k]
            if _is_container(val) and not _is_empty_container(val):
                out += f"{pad}{k}:\n{_to_text(val, indent + 1)}"
            else:
                out += f"{pad}{k}: {_scalar_str(val)}\n"
        return out
    return f"{pad}{_scalar_str(v)}\n"


def _flatten(d: dict[str, Any], prefix: str, out: dict[str, str], order: list[str]) -> None:
    for k in ordered_keys(d):
        v = d[k]
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, list):
            val = (
                "; ".join(_scalar_str(x) for x in v)
                if all(not _is_container(x) for x in v)
                else json.dumps(v, ensure_ascii=False, separators=(",", ":"))
            )
            if key not in out:
                order.append(key)
            out[key] = val
        elif isinstance(v, dict):
            _flatten(v, key, out, order)
        else:
            if key not in out:
                order.append(key)
            out[key] = _scalar_str(v)


def _csv_cell(s: str) -> str:
    if any(c in s for c in ('"', ",", "\n")):
        return '"' + s.replace('"', '""') + '"'
    return s


def _to_csv(rows: list[Any]) -> str:
    flats: list[dict[str, str]] = []
    cols: list[str] = []
    seen: set[str] = set()
    for r in rows:
        f: dict[str, str] = {}
        order: list[str] = []
        if isinstance(r, dict):
            _flatten(r, "", f, order)
        else:
            f["value"] = _scalar_str(r)
            order.append("value")
        flats.append(f)
        for c in order:
            if c not in seen:
                seen.add(c)
                cols.append(c)
    header = ",".join(_csv_cell(c) for c in cols)
    lines = [header] + [",".join(_csv_cell(f.get(c, "")) for c in cols) for f in flats]
    return "\n".join(lines)
