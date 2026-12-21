#!/usr/bin/env python3
"""Print a catalog of query counts by file, tier, classification, and table."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_kql import discover_files, load_schema, parse_file  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--md", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    schema = load_schema(root / "schema" / "xdr_tables.json")
    rows = []
    totals = Counter()
    table_counter = Counter()
    for path in discover_files(root / "kql"):
        qs, _ = parse_file(path, schema)
        cd = sum(1 for q in qs if q.classification == "CustomDetection-Ready")
        ho = sum(1 for q in qs if q.classification == "Hunting-Only")
        tiers = Counter(q.tier for q in qs)
        tables = sorted({t for q in qs for t in schema if t in q.text})
        for t in tables:
            table_counter[t] += 1
        rows.append({
            "file": path.name,
            "queries": len(qs),
            "custom_detection_ready": cd,
            "hunting_only": ho,
            "tiers": dict(sorted(tiers.items())),
            "tables": tables,
        })
        totals["queries"] += len(qs)
        totals["custom_detection_ready"] += cd
        totals["hunting_only"] += ho
    if args.json:
        print(json.dumps({"totals": dict(totals), "files": rows, "tables": dict(table_counter.most_common())}, indent=2))
    elif args.md:
        print("| File | Queries | CustomDetection-Ready | Hunting-Only | Tier Mix |")
        print("|---|---:|---:|---:|---|")
        for r in rows:
            tm = ", ".join(f"T{k}:{v}" for k, v in r["tiers"].items())
            print(f"| `{r['file']}` | {r['queries']} | {r['custom_detection_ready']} | {r['hunting_only']} | {tm} |")
        print(f"| **Total** | **{totals['queries']}** | **{totals['custom_detection_ready']}** | **{totals['hunting_only']}** | |")
    else:
        for r in rows:
            print(f"{r['file']}: {r['queries']} queries, {r['custom_detection_ready']} CD, {r['hunting_only']} hunting")
        print(f"TOTAL: {totals['queries']} queries, {totals['custom_detection_ready']} CD, {totals['hunting_only']} hunting")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
