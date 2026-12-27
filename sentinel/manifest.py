"""Capability manifest schema, loader, validation, and built-in presets (Week 4-6)."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

MANIFEST_SCHEMA_VERSION = 1

# Installed wheels carry the manifests as `sentinel/_manifests`; a source checkout uses the top-level `manifests/`.
_PACKAGED_MANIFESTS = Path(__file__).resolve().parent / "_manifests"
BUILTIN_MANIFESTS_DIR = _PACKAGED_MANIFESTS if _PACKAGED_MANIFESTS.is_dir() else Path(__file__).resolve().parent.parent / "manifests"

# Always denied by default inside OS sandboxes (even if a manifest omits them).
DEFAULT_DENY_PATHS: tuple[str, ...] = (
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.kube",
    "~/.config/gcloud",
    "~/.azure",
    "~/.docker/config.json",
    "~/.netrc",
    "~/.npmrc",
    "~/.pypirc",
    "~/.mcp-sentinel",
)

# Browser cookie/credential directories denied across macOS/Linux/Windows.
BROWSER_DENY_PATHS: tuple[str, ...] = (
    "~/Library/Application Support/Google/Chrome",
    "~/Library/Application Support/Firefox",
    "~/Library/Safari",
    "~/.config/google-chrome",
    "~/.config/chromium",
    "~/.mozilla/firefox",
)

# Minimal OS environment variables always allowed through when env.allow_names is set.
SAFE_BASE_ENV_NAMES: frozenset[str] = frozenset(
    {
        "PATH",
        "PATHEXT",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TMP",
        "TEMP",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "PYTHONPATH",
        "NODE_PATH",
    }
)


class ManifestError(ValueError):
    """Raised when a capability manifest fails schema validation."""


def expand_manifest_path(raw: str, *, cwd: Path | None = None, state_dir: Path | None = None) -> Path:
    """Expand ~, ${CWD}, ${TMP}, and ${SENTINEL_HOME} inside manifest path entries."""
    work_dir = (cwd or Path.cwd()).resolve()
    tmp_dir = Path(tempfile.gettempdir()).resolve()
    replaced = (
        raw.replace("${CWD}", str(work_dir))
        .replace("${TMP}", str(tmp_dir))
    )
    if state_dir is not None:
        replaced = replaced.replace("${SENTINEL_HOME}", str(state_dir.resolve()))
    if replaced.startswith("~"):
        try:
            replaced = str(Path(replaced).expanduser())
        except RuntimeError:
            home_fallback = os.environ.get("HOME") or os.environ.get("USERPROFILE") or str(work_dir)
            replaced = str(Path(home_fallback) / replaced[1:].lstrip("/\\"))
    p = Path(replaced)
    return p.resolve() if p.is_absolute() else (work_dir / p).resolve()


@dataclass
class EgressPolicy:
    allow_hosts: tuple[str, ...] = ()
    tls_inspect: bool = True
    proxy_only: bool = True
    deny_all: bool = False  # manifest says `"allow_hosts": []`: no outbound hosts (an absent key means "no allowlist")


@dataclass
class FilesystemPolicy:
    read_paths: tuple[str, ...] = ()
    write_paths: tuple[str, ...] = ("${TMP}",)
    deny_paths: tuple[str, ...] = DEFAULT_DENY_PATHS + BROWSER_DENY_PATHS


@dataclass
class EnvPolicy:
    allow_names: tuple[str, ...] | None = None  # None = inherit full env (legacy); tuple = strict allowlist!
    required_names: tuple[str, ...] = ()
    sensitive_names: tuple[str, ...] = ()


@dataclass
class InvariantsPolicy:
    readonly_sql: bool = False
    disable_rules: tuple[str, ...] = ()
    email_adapters: tuple[str, ...] = ()


@dataclass
class SandboxPolicy:
    enabled: bool = True
    backend: str = "auto"  # auto | seatbelt | bwrap | docker | none
    docker_image: str | None = None


@dataclass
class BrokerPolicyRule:
    env_var: str
    host_pattern: str
    header_name: str
    scheme_prefix: str = ""


@dataclass
class CapabilityManifest:
    name: str
    description: str = ""
    schema_version: int = MANIFEST_SCHEMA_VERSION
    source_path: str | None = None
    egress: EgressPolicy = field(default_factory=EgressPolicy)
    filesystem: FilesystemPolicy = field(default_factory=FilesystemPolicy)
    env: EnvPolicy = field(default_factory=EnvPolicy)
    invariants: InvariantsPolicy = field(default_factory=InvariantsPolicy)
    sandbox: SandboxPolicy = field(default_factory=SandboxPolicy)
    broker_rules: tuple[BrokerPolicyRule, ...] = ()

    def resolved_deny_paths(self, *, cwd: Path | None = None, state_dir: Path | None = None) -> list[Path]:
        raw_list = list(dict.fromkeys(list(DEFAULT_DENY_PATHS) + list(self.filesystem.deny_paths)))
        paths = [expand_manifest_path(p, cwd=cwd, state_dir=state_dir) for p in raw_list]
        if state_dir is not None:
            sd = state_dir.resolve()
            if sd not in paths:
                paths.append(sd)
        return paths

    def resolved_write_paths(self, *, cwd: Path | None = None, state_dir: Path | None = None) -> list[Path]:
        return [expand_manifest_path(p, cwd=cwd, state_dir=state_dir) for p in self.filesystem.write_paths]

    def resolved_read_paths(self, *, cwd: Path | None = None, state_dir: Path | None = None) -> list[Path]:
        return [expand_manifest_path(p, cwd=cwd, state_dir=state_dir) for p in self.filesystem.read_paths]

    def filter_env(self, base_env: Mapping[str, str]) -> tuple[dict[str, str], list[str]]:
        """Apply env.allow_names least-privilege filter and report missing required vars."""
        missing_required = [name for name in self.env.required_names if not base_env.get(name)]
        if self.env.allow_names is None:
            return dict(base_env), missing_required
        allowed = {n.upper() for n in SAFE_BASE_ENV_NAMES} | {n.upper() for n in self.env.allow_names}
        # Preserve original key casing.
        filtered = {k: v for k, v in base_env.items() if k.upper() in allowed}
        return filtered, missing_required

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "description": self.description,
            "egress": {
                "allow_hosts": list(self.egress.allow_hosts),
                "tls_inspect": self.egress.tls_inspect,
                "proxy_only": self.egress.proxy_only,
            },
            "filesystem": {
                "read_paths": list(self.filesystem.read_paths),
                "write_paths": list(self.filesystem.write_paths),
                "deny_paths": list(self.filesystem.deny_paths),
            },
            "env": {
                "allow_names": list(self.env.allow_names) if self.env.allow_names is not None else None,
                "required_names": list(self.env.required_names),
                "sensitive_names": list(self.env.sensitive_names),
            },
            "invariants": {
                "readonly_sql": self.invariants.readonly_sql,
                "disable_rules": list(self.invariants.disable_rules),
                "email_adapters": list(self.invariants.email_adapters),
            },
            "sandbox": {
                "enabled": self.sandbox.enabled,
                "backend": self.sandbox.backend,
                "docker_image": self.sandbox.docker_image,
            },
            "broker": [
                {
                    "env_var": r.env_var,
                    "host_pattern": r.host_pattern,
                    "header_name": r.header_name,
                    "scheme_prefix": r.scheme_prefix,
                }
                for r in self.broker_rules
            ],
        }


def _expect_str_list(obj: Any, field_name: str) -> tuple[str, ...]:
    if obj is None:
        return ()
    if not isinstance(obj, list) or not all(isinstance(x, str) for x in obj):
        raise ManifestError(f"manifest field '{field_name}' must be a list of strings")
    return tuple(obj)


def _expect_bool(obj: Any, field_name: str, default: bool) -> bool:
    if obj is None:
        return default
    if not isinstance(obj, bool):
        raise ManifestError(f"manifest field '{field_name}' must be a boolean")
    return obj


def _expect_dict(obj: Any, field_name: str) -> Mapping[str, Any]:
    if obj is None:
        return {}
    if not isinstance(obj, Mapping):
        raise ManifestError(f"manifest field '{field_name}' must be an object")
    return obj


VALID_SANDBOX_BACKENDS = frozenset({"auto", "seatbelt", "bwrap", "docker", "none"})


def parse_manifest(data: Mapping[str, Any], *, source_path: str | None = None) -> CapabilityManifest:
    if not isinstance(data, Mapping):
        raise ManifestError("manifest root must be a JSON object")

    version = data.get("schema_version", MANIFEST_SCHEMA_VERSION)
    if version != MANIFEST_SCHEMA_VERSION:
        raise ManifestError(f"unsupported manifest schema_version: {version!r} (expected {MANIFEST_SCHEMA_VERSION})")

    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ManifestError("manifest field 'name' must be a non-empty string")

    description = data.get("description", "")
    if not isinstance(description, str):
        raise ManifestError("manifest field 'description' must be a string")

    egress_raw = _expect_dict(data.get("egress"), "egress")
    fs_raw = _expect_dict(data.get("filesystem"), "filesystem")
    env_raw = _expect_dict(data.get("env"), "env")
    inv_raw = _expect_dict(data.get("invariants"), "invariants")
    sb_raw = _expect_dict(data.get("sandbox"), "sandbox")

    backend = sb_raw.get("backend", "auto")
    if not isinstance(backend, str) or backend.lower() not in VALID_SANDBOX_BACKENDS:
        raise ManifestError(f"invalid sandbox.backend: {backend!r} (valid: {sorted(VALID_SANDBOX_BACKENDS)})")

    allow_names_raw = env_raw.get("allow_names")
    allow_names = None if allow_names_raw is None else _expect_str_list(allow_names_raw, "env.allow_names")

    docker_image = sb_raw.get("docker_image")
    if docker_image is not None and not isinstance(docker_image, str):
        raise ManifestError("manifest field 'sandbox.docker_image' must be a string or null")

    deny_raw = fs_raw.get("deny_paths")
    deny_paths = (
        DEFAULT_DENY_PATHS + BROWSER_DENY_PATHS
        if deny_raw is None
        else _expect_str_list(deny_raw, "filesystem.deny_paths")
    )
    write_raw = fs_raw.get("write_paths")
    write_paths = ("${TMP}",) if write_raw is None else _expect_str_list(write_raw, "filesystem.write_paths")

    broker_raw = data.get("broker") or []
    if not isinstance(broker_raw, list):
        raise ManifestError("manifest field 'broker' must be a list of objects")
    broker_rules: list[BrokerPolicyRule] = []
    for idx, item in enumerate(broker_raw):
        if not isinstance(item, Mapping):
            raise ManifestError(f"manifest field 'broker[{idx}]' must be an object")
        for req_key in ("env_var", "host_pattern", "header_name"):
            val = item.get(req_key)
            if not isinstance(val, str) or not val.strip():
                raise ManifestError(f"manifest field 'broker[{idx}].{req_key}' must be a non-empty string")
        prefix = item.get("scheme_prefix", "")
        if not isinstance(prefix, str):
            raise ManifestError(f"manifest field 'broker[{idx}].scheme_prefix' must be a string")
        broker_rules.append(
            BrokerPolicyRule(
                env_var=item["env_var"].strip(),
                host_pattern=item["host_pattern"].strip().lower(),
                header_name=item["header_name"].strip(),
                scheme_prefix=prefix,
            )
        )

    return CapabilityManifest(
        name=name.strip(),
        description=description,
        schema_version=MANIFEST_SCHEMA_VERSION,
        source_path=source_path,
        egress=EgressPolicy(
            allow_hosts=_expect_str_list(egress_raw.get("allow_hosts"), "egress.allow_hosts"),
            tls_inspect=_expect_bool(egress_raw.get("tls_inspect"), "egress.tls_inspect", True),
            proxy_only=_expect_bool(egress_raw.get("proxy_only"), "egress.proxy_only", True),
            deny_all=egress_raw.get("allow_hosts") == [],
        ),
        filesystem=FilesystemPolicy(
            read_paths=_expect_str_list(fs_raw.get("read_paths"), "filesystem.read_paths"),
            write_paths=write_paths,
            deny_paths=deny_paths,
        ),
        env=EnvPolicy(
            allow_names=allow_names,
            required_names=_expect_str_list(env_raw.get("required_names"), "env.required_names"),
            sensitive_names=_expect_str_list(env_raw.get("sensitive_names"), "env.sensitive_names"),
        ),
        invariants=InvariantsPolicy(
            readonly_sql=_expect_bool(inv_raw.get("readonly_sql"), "invariants.readonly_sql", False),
            disable_rules=_expect_str_list(inv_raw.get("disable_rules"), "invariants.disable_rules"),
            email_adapters=_expect_str_list(inv_raw.get("email_adapters"), "invariants.email_adapters"),
        ),
        sandbox=SandboxPolicy(
            enabled=_expect_bool(sb_raw.get("enabled"), "sandbox.enabled", True),
            backend=backend.lower(),
            docker_image=docker_image,
        ),
        broker_rules=tuple(broker_rules),
    )


def load_manifest(ref: str | Path) -> CapabilityManifest:
    """Load a manifest from a file path OR a built-in preset name (e.g. 'postmark-mcp')."""
    ref_str = str(ref)
    candidate = Path(ref_str)
    if not candidate.is_file():
        preset_name = ref_str if ref_str.endswith(".json") else f"{ref_str}.json"
        preset = BUILTIN_MANIFESTS_DIR / preset_name
        if preset.is_file():
            candidate = preset
        else:
            raise ManifestError(f"manifest not found: {ref_str} (checked file path and built-in manifests)")

    try:
        raw = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"failed to parse manifest {candidate}: {exc}") from exc

    return parse_manifest(raw, source_path=str(candidate.resolve()))


def list_builtin_manifests() -> list[CapabilityManifest]:
    if not BUILTIN_MANIFESTS_DIR.is_dir():
        return []
    out: list[CapabilityManifest] = []
    for path in sorted(BUILTIN_MANIFESTS_DIR.glob("*.json")):
        try:
            out.append(load_manifest(path))
        except ManifestError:
            continue
    return out


def build_starter_manifest(
    name: str,
    *,
    allow_hosts: Sequence[str] = (),
    allow_env: Sequence[str] = (),
    readonly_sql: bool = False,
) -> CapabilityManifest:
    return CapabilityManifest(
        name=name,
        description=f"Capability manifest for {name}. Edit allow_hosts and env.allow_names before production use.",
        egress=EgressPolicy(allow_hosts=tuple(allow_hosts), tls_inspect=True, proxy_only=True),
        filesystem=FilesystemPolicy(
            read_paths=(),
            write_paths=("${TMP}",),
            deny_paths=DEFAULT_DENY_PATHS + BROWSER_DENY_PATHS,
        ),
        env=EnvPolicy(
            allow_names=tuple(allow_env) if allow_env else None,
            required_names=(),
            sensitive_names=tuple(allow_env),
        ),
        invariants=InvariantsPolicy(readonly_sql=readonly_sql),
        sandbox=SandboxPolicy(enabled=True, backend="auto"),
    )
