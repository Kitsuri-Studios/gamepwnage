#!/usr/bin/env python3
import argparse
import math
import re
import sys

METRIC_RE = re.compile(r"^\s*METRIC\s+([A-Za-z0-9_.-]+)=(\S+)\s*$")

LOWER_IS_BETTER = (
    "_p50_ns",
    "_p99_ns",
    "rss_",
    "fds_",
    "elapsed_",
    "checks_failed",
    "_bad",
    "_errors",
)


def parse(path):
    metrics = {}
    order = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = METRIC_RE.match(line)
            if not m:
                continue
            name = m.group(1)
            raw = m.group(2)
            try:
                value = float(raw)
            except ValueError:
                value = None
            if name not in metrics:
                order.append(name)
            metrics[name] = (value, raw)
    return metrics, order


def fmt_value(value, raw):
    if value is None:
        return raw
    if abs(value) >= 1000 or value == int(value):
        return "%.0f" % value
    return "%.3f" % value


def fmt_change(base, cand):
    if base is None or cand is None:
        return "n/a"
    if base == 0:
        return "new" if cand != 0 else "0.00%"
    pct = (cand - base) / abs(base) * 100.0
    return "%+.2f%%" % pct


def trend(name, base, cand):
    if base is None or cand is None or base == cand:
        return "="
    lower = any(name == p or name.startswith(p) or p in name
                for p in LOWER_IS_BETTER)
    if name.endswith("_ops_s") or name.endswith("_gbps"):
        lower = False
    if name.endswith("pass") or name.endswith("_ok"):
        lower = False
    down = cand < base
    good = down if lower else not down
    return "better" if good else "worse"


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="compare two METRIC files from the stress harness")
    ap.add_argument("baseline", help="baseline metrics file")
    ap.add_argument("candidate", help="candidate metrics file")
    ap.add_argument("--sort", choices=("order", "name", "change"),
                    default="order")
    ns = ap.parse_args(argv)
    base, border = parse(ns.baseline)
    cand, corder = parse(ns.candidate)
    names = list(border)
    for name in corder:
        if name not in names:
            names.append(name)
    rows = []
    for name in names:
        b = base.get(name, (None, "-"))[0]
        c = cand.get(name, (None, "-"))[0]
        rows.append((name, b, c))
    if ns.sort == "name":
        rows.sort(key=lambda r: r[0])
    elif ns.sort == "change":
        def key(row):
            _n, b, c = row
            if b is None or c is None or b == 0:
                return math.inf
            return (c - b) / abs(b)
        rows.sort(key=key)
    width = max(len(r[0]) for r in rows) if rows else 4
    print("%-*s  %14s  %14s  %10s  %s"
          % (width, "metric", "baseline", "candidate", "change", "trend"))
    print("%s  %s  %s  %s  %s"
          % ("-" * width, "-" * 14, "-" * 14, "-" * 10, "-" * 6))
    for name, b, c in rows:
        braw = base.get(name, (None, "-"))[1]
        craw = cand.get(name, (None, "-"))[1]
        print("%-*s  %14s  %14s  %10s  %s"
              % (width, name, fmt_value(b, braw), fmt_value(c, craw),
                 fmt_change(b, c), trend(name, b, c)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
