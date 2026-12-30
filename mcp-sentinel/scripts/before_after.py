"""Runs ten attacks three times each: without Sentinel, on Sentinel 0.9.0, and on this version.

Usage, from a full (not shallow) clone:

    python -m pip install ".[tls]"
    python scripts/before_after.py                 # a live board in a terminal, Markdown tables in a pipe
    python scripts/before_after.py --json out.json # also save what each side received, for the project page

The exit code is 0 only if every result matches docs/BEFORE_AFTER.md. The attacks live in lab/, and lab/README.md explains
how they work and how to add one.
"""

from __future__ import annotations

import argparse
import io
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import sentinel  # noqa: E402
from lab.attacks import ATTACKS, NORMAL, Case  # noqa: E402
from lab.report import Board, markdown, save_json  # noqa: E402
from lab.runner import Outcome, Setup, run  # noqa: E402

OLD = "774e35c3e3bd222fa598e1632e4be7201c8ea51c"  # the 0.9.0 release, kept in this repository's history


def unpack_old_version(folder: str) -> Path:
    """Take the `sentinel` package out of the old tag, so that the old version runs as it was released."""
    # The old release had `sentinel/` at the top of its tree, so archive from the top of the checkout.
    top = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip()
    archive = subprocess.run(["git", "-C", top or str(ROOT), "archive", OLD, "sentinel"], capture_output=True)
    if archive.returncode:
        sys.exit("The 0.9.0 commit is missing. Run: git fetch --unshallow origin")
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        # Older Python 3.10 and 3.11 builds have no extraction filter.
        tar.extractall(folder, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    return Path(folder)


def expected(case: Case) -> list[bool]:
    """What should happen without Sentinel, on the old version, and on this one."""
    return [True, not case.stopped_by_old, False] if case in ATTACKS else [True, True, True]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the same attacks without Sentinel, on 0.9.0 and on this version.")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also save the results and what each side received")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles

    cases = ATTACKS + NORMAL
    outcomes: dict[str, list[Outcome | None]] = {c.name: [None] * 3 for c in cases}
    results: dict[str, list[bool]] = {c.name: [False] * 3 for c in cases}
    with tempfile.TemporaryDirectory(prefix="sentinel_old_") as folder:
        setups = [Setup("No Sentinel", None), Setup("0.9.0", unpack_old_version(folder)), Setup("This version", ROOT)]
        board = Board(setups)
        with ThreadPoolExecutor(4) as pool:
            jobs = {pool.submit(run, case, setup): (case, i) for case in cases for i, setup in enumerate(setups)}
            for job in as_completed(jobs):
                case, i = jobs[job]
                outcomes[case.name][i] = job.result()
                results[case.name][i] = case.happened(job.result())
                board.result(case, i, results[case.name][i])

    ok = all(results[c.name] == expected(c) for c in cases)
    if not board.on:
        print(markdown(results, setups))
    if args.json:
        save_json(args.json, ROOT, ("0.9.0", sentinel.__version__), outcomes, results, ok)
    print("\nRESULT:", "as expected" if ok else "NOT as expected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
