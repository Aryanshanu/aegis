"""Rewrites the hidden-copy attack in thousands of ways and counts how many get past Sentinel's check.

    python scripts/disguises.py                # 10,000 disguised attacks and 10,000 disguised honest emails
    python scripts/disguises.py --save r.jsonl # also save the requests; DISGUISES=$PWD/r.jsonl go test ./... checks the Go version
    python scripts/disguises.py --seed 7       # other random choices; the same seed always gives the same requests

It needs nothing but Python and sends nothing. The exit code is 0 only if every attack was blocked and every honest email
was allowed. How it works: lab/disguises.py.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lab.disguises import disguise, is_blocked  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", type=int, default=10_000, help="how many of each kind (default: 10000)")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--save", type=Path, help="write every request to this file, for the Go version")
    args = parser.parse_args()
    rng = random.Random(args.seed)
    wrong, saved = {}, []
    for attack in (True, False):
        requests = [disguise(rng, attack) for _ in range(args.count)]
        wrong[attack] = [r for r in requests if is_blocked(r) != attack]
        saved += [json.dumps({"attack": attack, "host": r.host, "path": r.path, "headers": r.headers,
                              "body": base64.b64encode(r.body).decode(), "disguises": r.disguises}) for r in requests if args.save]
        different = len({(r.path, r.body) for r in requests})
        done = args.count - len(wrong[attack])
        print(f"{'Attacks blocked' if attack else 'Honest emails allowed'}: {done:,} of {args.count:,} ({different:,} different requests)")
    if args.save:
        args.save.write_text("\n".join(saved) + "\n", encoding="utf-8")
    for attack, requests in wrong.items():
        if requests:
            print(f"\n{'Got through' if attack else 'Blocked by mistake'}, by disguise:")
            for name, n in Counter(d for r in requests for d in r.disguises).most_common(12):
                print(f"  {n:>6}  {name}")
            shortest = min(requests, key=lambda r: len(r.disguises))
            print(f"  Simplest: POST {shortest.host}{shortest.path} {shortest.headers}\n  {shortest.body[:600]!r}")
    return 1 if any(wrong.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
