"""Layer 1: Startup integrity pinning and tool-schema drift verification."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from .recorder import slugify_server_name, utc_now_iso
from .redact import sensitive_env_names, sha256_file, sha256_json, sha256_text

PIN_SCHEMA_VERSION = 1

LOCKFILE_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "requirements.txt",
        "go.mod",
        "go.sum",
        "Cargo.toml",
        "Cargo.lock",
    }
)

SKIP_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "node_modules",
    }
)

# Never hashed, even under an explicit --watch: they change on every run.
VOLATILE_DIRS = frozenset({".git", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"})

# Files a server can load as code. Data files are left out because servers write to them at run time.
CODE_SUFFIXES = frozenset(
    {
        ".py", ".pyw", ".pyd", ".pth", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".node", ".wasm",
        ".so", ".dll", ".dylib", ".exe", ".jar", ".class", ".rb", ".php", ".pl", ".lua", ".sh", ".ps1", ".bat", ".cmd",
    }
)

MAX_WATCHED_FILES = 20000

INTERPRETERS = re.compile(r"^(?:python|node|deno|bun|ruby|php|perl|java|npx|npm|pnpm|yarn|uvx?|pipx|bunx|pnpx|docker|podman)[\d.]*$")


def _discover_nearby_manifests(start_dir: Path, max_levels: int = 3) -> list[Path]:
    """Walk upward from start_dir collecting manifests/lockfiles if present."""
    found: list[Path] = []
    cur = start_dir.resolve()
    for _ in range(max_levels):
        for name in sorted(LOCKFILE_NAMES):
            candidate = cur / name
            if candidate.is_file():
                found.append(candidate)
        # Stop climbing once we hit a directory that actually has a manifest/lockfile.
        if found:
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    return found


def _package_code_files(script: Path) -> tuple[list[Path], bool]:
    """Code files of the package `script` belongs to: everything under the nearest manifest's directory, or under the
    script's own directory. Returns (files, capped). Installed dependencies are not included (use --watch)."""
    shared = {Path(script.anchor), Path(tempfile.gettempdir()).resolve()}
    try:
        shared.add(Path.home().resolve())
    except RuntimeError:
        pass
    manifests = _discover_nearby_manifests(script.parent)
    root = manifests[0].parent if manifests and manifests[0].parent not in shared else script.parent
    files: list[Path] = []
    for cur, dirnames, filenames in os.walk(root):
        # A script lying directly in the home or temp directory: only its siblings belong to it.
        dirnames[:] = [] if root in shared else sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if Path(fname).suffix.lower() in CODE_SUFFIXES:
                if len(files) >= MAX_WATCHED_FILES:
                    return files, True
                files.append(Path(cur) / fname)
    return files, False


def _collect_watched_files(
    command: Sequence[str],
    cwd: Path,
    watch_paths: Sequence[str | Path] = (),
) -> tuple[dict[str, str], list[str]]:
    """Hash local script arguments, nearby lockfiles, and explicit --watch paths."""
    candidates: set[Path] = set()
    warnings: list[str] = []

    # 1. Local file arguments passed on the command line (e.g. server.py, ./dist/index.js).
    for arg in command[1:]:
        if not arg or arg.startswith("-"):
            continue
        raw_path = Path(arg)
        resolved = raw_path.resolve() if raw_path.is_absolute() else (cwd / raw_path).resolve()
        try:
            if resolved.is_file():
                candidates.add(resolved)
                for manifest in _discover_nearby_manifests(resolved.parent):
                    candidates.add(manifest)
                if resolved.suffix.lower() in CODE_SUFFIXES:
                    code, capped = _package_code_files(resolved)
                    candidates.update(code)
                    if capped:
                        warnings.append(f"more than {MAX_WATCHED_FILES} code files next to {resolved}; the rest are NOT pinned")
        except OSError:
            continue

    if not candidates and not watch_paths and INTERPRETERS.match(Path(command[0]).stem.lower()):
        warnings.append("this pin covers no server code, only the command line and the launcher. "
                        "Install the server to a folder and run its entry file, or add --watch <folder>.")

    # 2. Explicit --watch files/directories.
    for wp in watch_paths:
        raw_path = Path(wp)
        resolved = raw_path.resolve() if raw_path.is_absolute() else (cwd / raw_path).resolve()
        if resolved.is_file():
            candidates.add(resolved)
        elif resolved.is_dir():
            walked = 0
            for root, dirnames, filenames in os.walk(resolved):
                dirnames[:] = sorted(d for d in dirnames if d not in VOLATILE_DIRS)
                for fname in sorted(filenames):
                    candidates.add(Path(root) / fname)
                    walked += 1
                    if walked >= MAX_WATCHED_FILES:
                        warnings.append(f"watch cap ({MAX_WATCHED_FILES} files) reached under {resolved}; the rest are NOT pinned")
                        break
                if walked >= MAX_WATCHED_FILES:
                    break
        else:
            warnings.append(f"watch path not found: {resolved}")

    hashes: dict[str, str] = {}
    for path in sorted(candidates, key=lambda p: str(p)):
        try:
            hashes[str(path)] = sha256_file(path)
        except OSError as exc:
            warnings.append(f"could not hash {path}: {exc}")

    return hashes, warnings


def _resolve_executable_pin(executable: str, cwd: Path) -> dict[str, Any]:
    found = shutil.which(executable)
    if not found:
        candidate = Path(executable)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        if candidate.is_file():
            found = str(candidate.resolve())

    if not found:
        return {"requested": executable, "path": None, "sha256": None}

    resolved_path = Path(found).resolve()
    exe_hash: str | None = None
    try:
        if resolved_path.is_file():
            exe_hash = sha256_file(resolved_path)
    except OSError:
        exe_hash = None

    return {
        "requested": executable,
        "path": str(resolved_path),
        "sha256": exe_hash,
    }


def build_startup_snapshot(
    server_name: str,
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    watch_paths: Sequence[str | Path] = (),
    extra_env_names: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Compute a complete startup pin snapshot (never stores secret env values)."""
    if not command:
        raise ValueError("command must not be empty")
    work_dir = (cwd or Path.cwd()).resolve()
    tracked_files, warnings = _collect_watched_files(command, work_dir, watch_paths=watch_paths)
    snapshot: dict[str, Any] = {
        "schema_version": PIN_SCHEMA_VERSION,
        "server_name": server_name,
        "approved_at": utc_now_iso(),
        "command": list(command),
        "working_dir": str(work_dir),
        "watch_paths": [str((Path(p) if Path(p).is_absolute() else (work_dir / p)).resolve()) for p in watch_paths],
        "pinned_env_extra": sorted(set(extra_env_names)),
        "resolved_executable": _resolve_executable_pin(command[0], work_dir),
        "tracked_files": tracked_files,
        "env_var_names": sensitive_env_names(env=env, extra_names=extra_env_names),
        "tools": None,  # Populated on first tools/list response.
    }
    return snapshot, warnings


def fingerprint_tools_list(tools: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Hash each tool's description, inputSchema, and full definition."""
    result: dict[str, dict[str, Any]] = {}
    for idx, tool in enumerate(tools):
        # Keep every entry: a client may use the first of two tools with the same name, or show one without a name.
        name = str(tool.get("name") or f"<unnamed #{idx}>")
        if name in result:
            name = f"{name} (duplicate #{idx})"
        description = tool.get("description", "")
        input_schema = tool.get("inputSchema", {})
        result[name] = {
            "description_hash": sha256_text(str(description))[:16],
            "input_schema_hash": sha256_json(input_schema)[:16],
            "full_schema_hash": sha256_json(tool)[:16],
        }
    return dict(sorted(result.items()))


def diff_startup_pins(expected: Mapping[str, Any], actual: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return structured list of mismatches between approved and live startup snapshots."""
    diffs: list[dict[str, Any]] = []

    if list(expected.get("command", [])) != list(actual.get("command", [])):
        diffs.append(
            {
                "category": "command",
                "target": "argv",
                "change": "modified",
                "old": expected.get("command"),
                "new": actual.get("command"),
            }
        )

    exp_exe = expected.get("resolved_executable") or {}
    act_exe = actual.get("resolved_executable") or {}
    if exp_exe.get("path") != act_exe.get("path"):
        diffs.append(
            {
                "category": "executable",
                "target": "path",
                "change": "modified",
                "old": exp_exe.get("path"),
                "new": act_exe.get("path"),
            }
        )
    elif exp_exe.get("sha256") != act_exe.get("sha256"):
        diffs.append(
            {
                "category": "executable",
                "target": str(exp_exe.get("path")),
                "change": "hash_changed",
                "old": _short(exp_exe.get("sha256")),
                "new": _short(act_exe.get("sha256")),
            }
        )

    exp_files: Mapping[str, str] = expected.get("tracked_files") or {}
    act_files: Mapping[str, str] = actual.get("tracked_files") or {}
    for fpath in sorted(set(exp_files) | set(act_files)):
        if fpath not in act_files:
            diffs.append(
                {
                    "category": "file",
                    "target": fpath,
                    "change": "removed",
                    "old": _short(exp_files[fpath]),
                    "new": None,
                }
            )
        elif fpath not in exp_files:
            diffs.append(
                {
                    "category": "file",
                    "target": fpath,
                    "change": "added",
                    "old": None,
                    "new": _short(act_files[fpath]),
                }
            )
        elif exp_files[fpath] != act_files[fpath]:
            diffs.append(
                {
                    "category": "file",
                    "target": fpath,
                    "change": "hash_changed",
                    "old": _short(exp_files[fpath]),
                    "new": _short(act_files[fpath]),
                }
            )

    exp_env = set(expected.get("env_var_names") or [])
    act_env = set(actual.get("env_var_names") or [])
    for name in sorted(act_env - exp_env):
        diffs.append(
            {
                "category": "env_var",
                "target": name,
                "change": "added",
                "old": None,
                "new": name,
            }
        )
    for name in sorted(exp_env - act_env):
        diffs.append(
            {
                "category": "env_var",
                "target": name,
                "change": "removed",
                "old": name,
                "new": None,
            }
        )

    return diffs


def diff_tools(
    expected: Mapping[str, Mapping[str, Any]],
    actual: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Compare pinned tool fingerprints against a live tools/list response."""
    diffs: list[dict[str, Any]] = []
    for name in sorted(set(expected) | set(actual)):
        if name not in actual:
            diffs.append(
                {
                    "category": "tool",
                    "target": name,
                    "change": "removed",
                    "old": expected[name].get("full_schema_hash"),
                    "new": None,
                }
            )
        elif name not in expected:
            diffs.append(
                {
                    "category": "tool",
                    "target": name,
                    "change": "added",
                    "old": None,
                    "new": actual[name].get("full_schema_hash"),
                }
            )
        else:
            exp_t = expected[name]
            act_t = actual[name]
            for field in ("description_hash", "input_schema_hash", "full_schema_hash"):
                if exp_t.get(field) != act_t.get(field):
                    # Avoid redundant full_schema_hash line if a more specific field already differed.
                    if field == "full_schema_hash" and (
                        exp_t.get("description_hash") != act_t.get("description_hash")
                        or exp_t.get("input_schema_hash") != act_t.get("input_schema_hash")
                    ):
                        continue
                    diffs.append(
                        {
                            "category": "tool",
                            "target": f"{name}.{field}",
                            "change": "modified",
                            "old": exp_t.get(field),
                            "new": act_t.get(field),
                        }
                    )
    return diffs


class ToolListVerifier:
    """Collects the pages of a paginated tools/list so that the pin covers the whole list, not one page."""

    MAX_OPEN_LISTS = 64

    def __init__(self) -> None:
        self._partial: dict[str, dict[str, dict[str, Any]]] = {}  # next cursor -> tools seen before it

    def add_page(self, page: dict[str, dict[str, Any]], cursor: Any, next_cursor: Any) -> dict[str, dict[str, Any]] | None:
        """Return the complete list once its last page has arrived, otherwise None."""
        merged = dict(self._partial.get(str(cursor), {})) if cursor is not None else {}
        for name, fp in page.items():
            merged[name if name not in merged else f"{name} (duplicate)"] = fp
        if next_cursor is None:
            return merged
        while len(self._partial) >= self.MAX_OPEN_LISTS:
            self._partial.pop(next(iter(self._partial)))
        self._partial[str(next_cursor)] = merged
        return None


def diff_tool_page(
    pinned: Mapping[str, Mapping[str, Any]], page: Mapping[str, Mapping[str, Any]], full: Mapping[str, Mapping[str, Any]] | None
) -> list[dict[str, Any]]:
    """Diff one page against the pin. Missing tools are reported only once the list is complete."""
    diffs = diff_tools(pinned, page if full is None else {**full, **page})
    return [d for d in diffs if full is not None or d["change"] != "removed"]


def format_diffs(diffs: Sequence[Mapping[str, Any]]) -> str:
    lines: list[str] = []
    for d in diffs:
        cat = d.get("category", "?")
        target = d.get("target", "?")
        change = d.get("change", "changed")
        old = d.get("old")
        new = d.get("new")
        if change == "added":
            lines.append(f"  + [{cat}] {target} (added: {new})")
        elif change == "removed":
            lines.append(f"  - [{cat}] {target} (removed: {old})")
        else:
            lines.append(f"  ~ [{cat}] {target}: {old} -> {new}")
    return "\n".join(lines)


def _short(val: str | None) -> str | None:
    if val is None:
        return None
    return val[:12]


class PinStore:
    """Stores approved server pins as JSON under <state_dir>/pins/."""

    def __init__(self, state_dir: Path) -> None:
        self.pins_dir = state_dir / "pins"
        self.pins_dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, server_name: str) -> Path:
        return self.pins_dir / f"{slugify_server_name(server_name)}.json"

    def load(self, server_name: str) -> dict[str, Any] | None:
        path = self.path_for(server_name)
        if not path.exists():
            return None
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def save(self, server_name: str, snapshot: Mapping[str, Any]) -> Path:
        path = self.path_for(server_name)
        tmp = path.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, indent=2, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        tmp.replace(path)
        return path

    def list_all(self) -> list[dict[str, Any]]:
        pins: list[dict[str, Any]] = []
        for path in sorted(self.pins_dir.glob("*.json")):
            try:
                with path.open("r", encoding="utf-8") as fh:
                    pins.append(json.load(fh))
            except (OSError, json.JSONDecodeError):
                continue
        return pins
