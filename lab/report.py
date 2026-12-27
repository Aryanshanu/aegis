"""Shows the results: a live board in a terminal, Markdown everywhere else, and JSON for the project page."""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .attacks import ATTACKS, NORMAL, Case
from .runner import Outcome, Setup

RED, GREEN, DIM, BOLD, OFF = "\x1b[91m", "\x1b[92m", "\x1b[2m", "\x1b[1m", "\x1b[0m"
CELL = 13


class Board:
    """Fills in one cell as each run ends. Does nothing when the output is not a terminal."""

    def __init__(self, setups: list[Setup]) -> None:
        self.on = sys.stdout.isatty() and os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ
        self.setups = setups
        self.cells: dict[tuple[str, int], str] = {}
        self.drawn = 0
        if self.on:
            if os.name == "nt":
                os.system("")  # turns on escape codes in the Windows console
            print(f"\n  {BOLD}Nine attacks, three setups, real processes{OFF}\n")
            self.draw()

    def result(self, case: Case, setup: int, happened: bool) -> None:
        attack = case in ATTACKS
        text = ("got through" if happened else "stopped") if attack else ("arrives" if happened else "blocked")
        self.cells[case.name, setup] = f"{RED if happened == attack else GREEN}{text:<{CELL}}{OFF}"
        if self.on:
            self.draw()

    def draw(self) -> None:
        waiting = f"{DIM}{'...':<{CELL}}{OFF}"
        # A line that wraps would break the redrawing, so long names are cut to fit the window.
        width = min(56, max(12, shutil.get_terminal_size().columns - 3 - CELL * len(self.setups)))
        lines = [f"  {DIM}{'':<{width}}" + "".join(f"{s.name:<{CELL}}" for s in self.setups) + OFF]
        for group in (ATTACKS, NORMAL):
            lines += [f"  {c.name.replace('`', '')[:width - 1]:<{width}}" + "".join(self.cells.get((c.name, i), waiting) for i in range(len(self.setups)))
                      for c in group] + [""]
        up = f"\x1b[{self.drawn}F" if self.drawn else ""
        print(up + "\n".join(f"\x1b[2K{line}" for line in lines), flush=True)
        self.drawn = len(lines)


def markdown(results: dict[str, list[bool]], setups: list[Setup]) -> str:
    def table(title: str, cases: list[Case], yes: str, no: str) -> str:
        head = f"| {title} | " + " | ".join(s.name for s in setups) + " |\n|" + "---|" * (len(setups) + 1) + "\n"
        return head + "\n".join(f"| {c.name} | " + " | ".join(yes if x else no for x in results[c.name]) + " |" for c in cases)

    return (table("Attack", ATTACKS, "❌ got through", "✅ stopped") + "\n\n"
            + table("Normal use", NORMAL, "✅ arrives", "❌ blocked"))


def save_json(path: Path, root: Path, versions: tuple[str, str], outcomes: dict[str, list[Outcome]],
              results: dict[str, list[bool]], as_expected: bool) -> None:
    env = os.environ
    commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    run_url = "{GITHUB_SERVER_URL}/{GITHUB_REPOSITORY}/actions/runs/{GITHUB_RUN_ID}".format(**env) if "GITHUB_RUN_ID" in env else None

    def rows(cases: list[Case]) -> list[dict]:
        return [{"name": c.name, "calls": [c.asked], "happened": results[c.name],
                 "evidence": [o.evidence() for o in outcomes[c.name]]} for c in cases]

    path.write_text(json.dumps({
        "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "commit": commit, "old_version": versions[0], "version": versions[1], "run_url": run_url, "as_expected": as_expected,
        "attacks": rows(ATTACKS), "normal": rows(NORMAL),
    }, indent=1), encoding="utf-8")
