#!/usr/bin/env python3
"""Benchmark EDR collection cost on this host (#3/#11).

Usage: python tools/benchmark_edr.py [--iterations N] [--hash]
Prints JSON: wall/CPU ms per snapshot (median/p95), cold first run,
RSS delta, snapshot sizes, exe-hash cache stats. Same on Windows/Linux.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vant.modules.telemetry.edr import benchmark_collection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--hash", action="store_true",
                        help="hash executables (cached across iterations)")
    args = parser.parse_args()
    result = benchmark_collection(
        iterations=max(1, args.iterations), hash_executables=args.hash
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
