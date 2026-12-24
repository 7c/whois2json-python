"""Batch JSONL stdin→stdout parity harness for Python."""

from __future__ import annotations

import json
import sys

from .dataset import load_rules_data
from .engine import RuleEngine, WhoisError
from .rdap import map_domain


def main() -> None:
    eng = RuleEngine(load_rules_data())
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            it = json.loads(line)
        except ValueError:
            out.write('{"threw":true}\n')
            continue
        if it.get("transport") == "rdap":
            try:
                obj = json.loads(it["raw"])
                if not isinstance(obj, dict):
                    res: dict = {"threw": True}
                elif obj.get("notFound") is True:
                    res = {"outcome": "free"}
                else:
                    res = map_domain(it["domain"], it["tld"], it["server"], obj, eng.status_codes)
            except Exception:
                res = {"threw": True}
        else:
            try:
                res = eng.run(it["domain"], it["tld"], it["server"], it["raw"])
            except WhoisError:
                res = {"threw": True}
        out.write(json.dumps(res, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n")
    out.flush()


if __name__ == "__main__":
    main()
