"""Recognise package launchers (npx, uvx, ...) that download whatever version is current."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

# launcher -> subcommands that must come first (empty: runs a package directly)
_LAUNCHERS: dict[str, tuple[str, ...]] = {
    "npx": (), "pnpx": (), "bunx": (), "uvx": (),
    "pipx": ("run",), "npm": ("exec", "x"), "pnpm": ("dlx",), "yarn": ("dlx",), "bun": ("x",), "uv": ("tool run",),
}
_EXACT = re.compile(r"(?:@|==)v?\d+\.\d+\.\d+[\w.+\-]*$")
_TAG = re.compile(r"@(?:latest|next|canary|beta|alpha|main|master)$", re.IGNORECASE)


def floating_package_issue(command: Sequence[str]) -> str | None:
    """Explain why this command can run different code tomorrow, or return None."""
    if not command:
        return None
    launcher = re.sub(r"\.(?:cmd|exe|ps1)$", "", Path(command[0].replace("\\", "/")).name.lower())
    if launcher not in _LAUNCHERS:
        return None
    args = list(command[1:])
    subcommands = _LAUNCHERS[launcher]
    if subcommands:
        used = next((s for s in subcommands if args[: len(s.split())] == s.split()), None)
        if used is None:
            return None
        args = args[len(used.split()):]
    specs: list[str] = []
    skip = False
    for i, arg in enumerate(args):
        if skip:
            skip = False
        elif arg in {"-p", "--package", "--from", "--spec"} and i + 1 < len(args):
            specs.append(args[i + 1])
            skip = True
        elif arg.startswith(("--package=", "--from=", "--spec=")):
            specs.append(arg.split("=", 1)[1])
        elif not arg.startswith("-"):
            if not specs:
                specs.append(arg)
            break
    for spec in specs:
        if _TAG.search(spec):
            return f"Floating package tag '{spec}' silently auto-updates (supply-chain rug-pull risk)."
        if not _EXACT.search(spec):
            return f"Unpinned package '{spec}' resolves to latest release on each run."
    return None
