#!/usr/bin/env python3
"""Convert official EMBER raw feature JSONL into Sentinel feature CSVs.
No binary files, network requests, archive extraction, or executable samples.
"""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

MAX_FILE = 8 * 1024 * 1024
MAX_LINE = 2 * 1024 * 1024

def row(obj):
    label = obj.get("label")
    h = obj.get("sha256")
    size = obj.get("general", {}).get("size")
    counts = obj.get("histogram")
    if type(label) is not int or label not in (0, 1):
        return None
    if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdefABCDEF" for c in h):
        return None
    if type(size) is not int or not 0 < size <= MAX_FILE:
        return None
    if not isinstance(counts, list) or len(counts) != 256 or any(type(c) is not int or c < 0 for c in counts) or sum(counts) != size:
        return None
    entropy = -sum((c / size) * math.log2(c / size) for c in counts if c)
    return h.lower(), label, entropy / 8, counts[0] / size, sum(counts[32:127]) / size, math.log2(size + 1) / 24

def convert(paths, destination, limit, excluded):
    # Deterministic first eligible records, not a representative random sample.
    seen = set()
    skipped = 0
    with destination.open("x", encoding="utf-8", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(("group", "label", "entropy", "zero", "printable", "size"))
        for path in paths:
            with path.open("rb") as f:
                while len(seen) < limit:
                    line = f.readline(MAX_LINE + 1)
                    if not line:
                        break
                    if len(line) > MAX_LINE:
                        raise ValueError("oversized JSONL record; stop, inspect output")
                    try:
                        record = row(json.loads(line))
                    except (ValueError, TypeError, AttributeError):
                        record = None
                    if record is None or record[0] in excluded or record[0] in seen:
                        skipped += 1
                        continue
                    seen.add(record[0])
                    writer.writerow(record)
            if len(seen) >= limit:
                break
    return seen, skipped

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--train", nargs="+", type=Path, required=True)
    p.add_argument("--test", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--limit", type=int, default=2000, choices=range(40,4097), metavar="40..4096")
    a = p.parse_args()
    if a.test.resolve() in {x.resolve() for x in a.train}:
        p.error("test input must differ from training input")
    a.output.mkdir(parents=True, exist_ok=True)
    train, s1 = convert(a.train, a.output / "train.csv", a.limit, set())
    test, s2 = convert([a.test], a.output / "test.csv", a.limit, train)
    print(json.dumps({"train_rows":len(train),"test_rows":len(test),"train_skipped":s1,"test_skipped":s2,
                      "selection":"first eligible unique SHA-256 records; not representative; no malware executed"}))
if __name__ == "__main__":
    main()
