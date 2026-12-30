"""OS-level least-privilege sandbox wrapper.

Backends:
  - seatbelt (macOS `sandbox-exec`): denies sensitive paths + hard loopback-only network lock
  - bwrap    (Linux `bubblewrap`): read-only root + tmpfs/dev-null masks over sensitive paths;
             adds `--unshare-net` when offline (notes netns bridge requirement for proxied egress).
  - docker   (cross-platform / Windows fallback): read-only container, dropped caps, no-new-privileges.
  - none     (warn-only fallback when no sandbox backend is installed/active).
"""

from __future__ import annotations

import functools
import os
import platform
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

from .manifest import CapabilityManifest


class SandboxUnavailableError(RuntimeError):
    """Raised when --require-sandbox is set and no compatible backend is available."""


@dataclass
class SandboxStatus:
    backend: str
    available: bool
    fs_isolation: str       # "hard" | "none"
    net_isolation: str      # "hard-loopback-only" | "hard-offline" | "cooperative" | "none"
    os_name: str
    executable: str | None = None
    notes: str = ""


@dataclass
class WrappedExecution:
    command: list[str]
    env: dict[str, str]
    backend: str
    fs_isolation: str
    net_isolation: str
    cleanup_paths: list[Path] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def cleanup(self) -> None:
        for path in self.cleanup_paths:
            try:
                if path.is_file():
                    path.unlink()
                elif path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
            except OSError:
                pass


# Local services reachable through Unix sockets. A read-only bind does not stop connecting to them, and several can
# start processes outside the sandbox (Docker, the user's systemd and D-Bus session).
_ESCAPE_SOCKETS = ("/run/user", "/run/dbus", "/run/docker.sock", "/run/podman", "/run/containerd", "/run/snapd.socket")


def _sb_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


@functools.lru_cache(maxsize=None)
def _startup_error(*argv: str) -> str | None:
    """Run a sandbox tool once around `true`. Being installed is not enough: many systems (Ubuntu 24.04+, containers)
    forbid the user namespaces these tools need."""
    try:
        done = subprocess.run([*argv, "true"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, timeout=10)
    except subprocess.TimeoutExpired:
        return "it hung"
    except OSError as exc:
        return str(exc)
    if done.returncode == 0:
        return None
    lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
    return lines[-1][:200] if lines else f"exit code {done.returncode}"


def detect_sandbox_status(
    preferred: str = "auto",
    *,
    os_name: str | None = None,
    which_fn=shutil.which,
) -> SandboxStatus:
    """Detect the best available OS sandbox backend with honest capability levels."""
    sys_os = (os_name or platform.system()).lower()
    pref = preferred.lower()

    if pref == "none":
        return SandboxStatus(
            backend="none",
            available=True,
            fs_isolation="none",
            net_isolation="none",
            os_name=sys_os,
            notes="Sandbox explicitly disabled.",
        )

    if pref in {"auto", "seatbelt"} and sys_os == "darwin":
        exe = which_fn("sandbox-exec")
        if exe:
            return SandboxStatus(
                backend="seatbelt",
                available=True,
                fs_isolation="hard",
                net_isolation="hard-loopback-only",
                os_name=sys_os,
                executable=exe,
                notes="macOS Seatbelt profile blocks denied paths and all non-proxy outbound sockets.",
            )
        if pref == "seatbelt":
            return SandboxStatus(
                backend="seatbelt",
                available=False,
                fs_isolation="none",
                net_isolation="none",
                os_name=sys_os,
                notes="sandbox-exec not found on PATH.",
            )

    if pref in {"auto", "bwrap"} and sys_os == "linux":
        exe = which_fn("bwrap")
        if exe:
            pasta_exe = which_fn("pasta")
            broken = None
            if which_fn is shutil.which:  # a real system, not a unit test
                broken = _startup_error(exe, "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--unshare-pid", "--")
                if broken is None and pasta_exe:
                    broken = _startup_error(pasta_exe, "--foreground", "-t", "none", "-u", "none", "-U", "none", "-T", "none", "--")
                if broken is not None and hasattr(os, "geteuid") and os.geteuid() == 0:
                    broken += "; pasta does not work as root, so start your MCP client as a normal user"
            if broken is not None:
                return SandboxStatus(
                    backend="bwrap",
                    available=False,
                    fs_isolation="none",
                    net_isolation="none",
                    os_name=sys_os,
                    notes=(
                        f"bubblewrap/pasta is installed but cannot start here ({broken}). On Ubuntu 24.04+ allow "
                        "unprivileged user namespaces for it (see README), or pass --sandbox none to run without a sandbox."
                    ),
                )
            if pasta_exe:
                return SandboxStatus(
                    backend="bwrap",
                    available=True,
                    fs_isolation="hard",
                    net_isolation="hard-loopback-only",
                    os_name=sys_os,
                    executable=exe,
                    notes=(
                        "Linux bubblewrap isolates root FS (read-only) and masks sensitive paths; "
                        "pasta netns bridge locks outbound traffic to Sentinel's loopback proxy port only."
                    ),
                )
            slirp_exe = which_fn("slirp4netns")
            slirp_note = (
                " (slirp4netns found, install passt/pasta for zero-daemon single-command loopback-only locking)"
                if slirp_exe
                else " (install passt/pasta or use docker for hard loopback-only locking)"
            )
            return SandboxStatus(
                backend="bwrap",
                available=True,
                fs_isolation="hard",
                net_isolation="cooperative",
                os_name=sys_os,
                executable=exe,
                notes=(
                    "Linux bubblewrap isolates root FS (read-only) and masks sensitive paths; "
                    f"offline servers get --unshare-net, proxied servers remain net-cooperative{slirp_note}."
                ),
            )
        if pref == "bwrap":
            return SandboxStatus(
                backend="bwrap",
                available=False,
                fs_isolation="none",
                net_isolation="none",
                os_name=sys_os,
                notes="bwrap (bubblewrap) not found on PATH.",
            )

    if pref == "docker":
        exe = which_fn("docker")
        return SandboxStatus(
            backend="docker",
            available=bool(exe),
            fs_isolation="hard" if exe else "none",
            net_isolation="cooperative" if exe else "none",
            os_name=sys_os,
            executable=exe,
            notes=(
                "Docker container isolation with --read-only, --cap-drop ALL, and no-new-privileges."
                if exe
                else "docker not found on PATH."
            ),
        )

    # On Windows / environments without Seatbelt or bubblewrap, auto reports warn-only + Docker hint.
    docker_exe = which_fn("docker")
    wsl_exe = which_fn("wsl")
    hint_parts: list[str] = []
    if docker_exe:
        hint_parts.append("docker is available (`--sandbox docker` with sandbox.docker_image)")
    if wsl_exe:
        hint_parts.append("WSL2 is available for Linux bubblewrap")
    hint = f"; {'; '.join(hint_parts)}" if hint_parts else ""
    return SandboxStatus(
        backend="none",
        available=False,
        fs_isolation="none",
        net_isolation="none",
        os_name=sys_os,
        notes=f"No native OS sandbox active on {sys_os} (running warn-only cooperative mode{hint}).",
    )


def _seatbelt_path_forms(path: Path) -> list[str]:
    """Seatbelt matches REAL paths, so on macOS emit the symlink-resolved form too
    (e.g. /var/folders/... -> /private/var/folders/..., /tmp -> /private/tmp)."""
    forms = [path.as_posix() if hasattr(path, "as_posix") else str(path)]
    if platform.system().lower() == "darwin":
        real = os.path.realpath(forms[0])
        if real not in forms:
            forms.append(real)
    return forms


def build_seatbelt_profile(
    *,
    deny_paths: Sequence[Path],
    write_paths: Sequence[Path],
    proxy_port: int | None,
    proxy_only: bool = True,
) -> str:
    """Build a strict macOS Seatbelt (.sb) profile denying sensitive files and raw egress."""
    lines = [
        "(version 1)",
        ";; Generated by MCP Sentinel (Seatbelt sandbox)",
        "(allow default)",
        "",
        ";; Deny reads and writes to sensitive credential paths and Sentinel state.",
    ]
    for path in deny_paths:
        for posix_path in _seatbelt_path_forms(path):
            escaped = _sb_escape(posix_path)
            lines.append(f'(deny file-read* file-write* (subpath "{escaped}"))')
            lines.append(f'(deny file-read* file-write* (literal "{escaped}"))')

    lines.extend(
        [
            "",
            ";; Restrict filesystem writes to declared write_paths + /dev.",
            "(deny file-write*)",
            '(allow file-write* (subpath "/dev"))',
        ]
    )
    for wp in write_paths:
        for posix_wp in _seatbelt_path_forms(wp):
            escaped = _sb_escape(posix_wp)
            lines.append(f'(allow file-write* (subpath "{escaped}"))')

    lines.append("")
    if proxy_only:
        lines.append(";; Hard egress lock: block all outbound sockets except Sentinel's loopback proxy.")
        lines.append("(deny network-outbound)")
        if proxy_port is not None:
            # sandbox-exec only accepts `*` or `localhost` as the host in a network address ("127.0.0.1:port"
            # is rejected with "host must be * or localhost"); `localhost` covers the loopback proxy.
            lines.append(f'(allow network-outbound (remote ip "localhost:{proxy_port}"))')
    return "\n".join(lines) + "\n"


def build_bwrap_command(
    command: Sequence[str],
    *,
    deny_paths: Sequence[Path],
    write_paths: Sequence[Path],
    proxy_port: int | None,
    proxy_only: bool = True,
    bwrap_exe: str = "bwrap",
    pasta_exe: str | None = None,
) -> tuple[list[str], str, list[str]]:
    """Build a Linux bubblewrap argv list (optionally wrapped with pasta) and return (argv, net_isolation, warnings)."""
    warnings: list[str] = []
    use_pasta = bool(pasta_exe and proxy_port is not None and proxy_only)
    bwrap_argv = [
        bwrap_exe,
        "--ro-bind", "/", "/",
        "--proc", "/proc",
        "--dev", "/dev",
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]

    net_isolation = "cooperative"
    if proxy_port is None and proxy_only:
        bwrap_argv.append("--unshare-net")
        net_isolation = "hard-offline"
    elif use_pasta:
        # pasta creates the isolated user+net namespace and forwards ONLY host loopback `proxy_port` into guest loopback.
        # Its namespace makes us root, which programs can see (git would sign commits as root), so switch back inside bwrap.
        net_isolation = "hard-loopback-only"
        if hasattr(os, "getuid"):
            bwrap_argv.extend(["--unshare-user", "--uid", str(os.getuid()), "--gid", str(os.getgid())])
    elif proxy_port is not None and proxy_only:
        warnings.append(
            "bwrap cannot restrict outbound TCP to a single host loopback port without pasta/docker; "
            "filesystem isolation is hard, network remains cooperative."
        )

    # Re-bind explicitly allowed writable directories.
    for wp in write_paths:
        if wp.exists() and wp.is_dir():
            bwrap_argv.extend(["--bind", str(wp), str(wp)])
        elif str(wp) == "/tmp":
            bwrap_argv.extend(["--tmpfs", "/tmp"])

    # Mask sensitive credential paths, Sentinel's own state dir, and sockets of services outside the sandbox.
    for dp in [*deny_paths, *(Path(p) for p in _ESCAPE_SOCKETS)]:
        if dp.exists():
            if dp.is_dir():
                bwrap_argv.extend(["--tmpfs", str(dp)])
            else:
                bwrap_argv.extend(["--ro-bind", "/dev/null", str(dp)])

    bwrap_argv.append("--")
    bwrap_argv.extend(command)

    if use_pasta:
        assert pasta_exe is not None and proxy_port is not None
        # No `--config-net`: that would give the guest a default route to the internet. Without it
        # the namespace has only `lo`, and `-T` splices guest loopback:proxy_port -> host loopback.
        pasta_argv = [
            pasta_exe,
            "--quiet",
            "-t", "none",
            "-u", "none",
            "-U", "none",
            "-T", str(proxy_port),
            "--",
            *bwrap_argv,
        ]
        return pasta_argv, net_isolation, warnings

    return bwrap_argv, net_isolation, warnings


def build_docker_command(
    command: Sequence[str],
    *,
    docker_image: str,
    cwd: Path,
    write_paths: Sequence[Path],
    env: Mapping[str, str],
    proxy_port: int | None,
    docker_exe: str = "docker",
) -> tuple[list[str], dict[str, str]]:
    """Build a locked-down Docker run wrapper command and container-adjusted env."""
    adjusted_env = dict(env)
    argv = [
        docker_exe,
        "run",
        "--rm",
        "-i",
        "--read-only",
        "--tmpfs", "/tmp",
        "--security-opt", "no-new-privileges",
        "--cap-drop", "ALL",
        "--add-host", "host.docker.internal:host-gateway",
        "-v", f"{cwd}:/workspace:ro",
        "-w", "/workspace",
    ]
    if proxy_port is not None:
        docker_proxy = f"http://host.docker.internal:{proxy_port}"
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            if key in adjusted_env:
                adjusted_env[key] = docker_proxy
    for key in sorted(adjusted_env.keys()):
        if key.upper() in {"PATH", "HOME", "USER", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"}:
            continue
        argv.extend(["-e", key])
    argv.append(docker_image)
    argv.extend(command)
    return argv, adjusted_env


def wrap_command_with_sandbox(
    command: Sequence[str],
    *,
    manifest: CapabilityManifest | None,
    env: Mapping[str, str],
    cwd: Path | None = None,
    state_dir: Path | None = None,
    proxy_port: int | None = None,
    backend_override: str | None = None,
    docker_image_override: str | None = None,
    require_sandbox: bool = False,
) -> WrappedExecution:
    """Wrap command in the best available OS sandbox backend."""
    work_dir = (cwd or Path.cwd()).resolve()
    pref = (backend_override or (manifest.sandbox.backend if manifest else "auto")).lower()
    enabled = True if backend_override and backend_override != "none" else (manifest.sandbox.enabled if manifest else True)
    proxy_only = manifest.egress.proxy_only if manifest else True

    if not enabled or pref == "none":
        if require_sandbox:
            raise SandboxUnavailableError("--require-sandbox set, but sandbox is disabled.")
        return WrappedExecution(
            command=list(command),
            env=dict(env),
            backend="none",
            fs_isolation="none",
            net_isolation="cooperative" if proxy_port else "none",
        )

    status = detect_sandbox_status(pref)
    deny_paths = manifest.resolved_deny_paths(cwd=work_dir, state_dir=state_dir) if manifest else []
    write_paths = manifest.resolved_write_paths(cwd=work_dir, state_dir=state_dir) if manifest else [Path(tempfile.gettempdir()).resolve()]
    if state_dir is not None and state_dir.resolve() not in deny_paths:
        deny_paths.append(state_dir.resolve())

    if status.backend == "seatbelt" and status.available and status.executable:
        profile_text = build_seatbelt_profile(
            deny_paths=deny_paths,
            write_paths=write_paths,
            proxy_port=proxy_port,
            proxy_only=proxy_only,
        )
        fd, profile_path_str = tempfile.mkstemp(prefix="mcp_sentinel_sb_", suffix=".sb")
        os.close(fd)
        profile_path = Path(profile_path_str)
        profile_path.write_text(profile_text, encoding="utf-8")
        return WrappedExecution(
            command=[status.executable, "-f", str(profile_path), *command],
            env=dict(env),
            backend="seatbelt",
            fs_isolation="hard",
            net_isolation="hard-loopback-only" if proxy_only else "cooperative",
            cleanup_paths=[profile_path],
        )

    if status.backend == "bwrap" and status.available and status.executable:
        bwrap_cmd, net_level, warnings = build_bwrap_command(
            command,
            deny_paths=deny_paths,
            write_paths=write_paths,
            proxy_port=proxy_port,
            proxy_only=proxy_only,
            bwrap_exe=status.executable,
            pasta_exe=shutil.which("pasta"),
        )
        return WrappedExecution(
            command=bwrap_cmd,
            env=dict(env),
            backend="bwrap",
            fs_isolation="hard",
            net_isolation=net_level,
            warnings=warnings,
        )

    if status.backend == "docker" and status.available and status.executable:
        image = docker_image_override or (manifest.sandbox.docker_image if manifest else None)
        if not image:
            msg = "Docker sandbox requested, but no --docker-image / sandbox.docker_image configured."
            if require_sandbox:
                raise SandboxUnavailableError(msg)
            return WrappedExecution(
                command=list(command),
                env=dict(env),
                backend="none",
                fs_isolation="none",
                net_isolation="cooperative" if proxy_port else "none",
                warnings=[msg],
            )
        docker_cmd, docker_env = build_docker_command(
            command,
            docker_image=image,
            cwd=work_dir,
            write_paths=write_paths,
            env=env,
            proxy_port=proxy_port,
            docker_exe=status.executable,
        )
        return WrappedExecution(
            command=docker_cmd,
            env=docker_env,
            backend="docker",
            fs_isolation="hard",
            net_isolation="cooperative",
            warnings=["Docker fallback active; add container egress firewall rules for hard non-proxy socket denial."],
        )

    # An installed sandbox that cannot start is an error, not a reason to continue quietly without one.
    if require_sandbox or status.backend == "bwrap":
        raise SandboxUnavailableError(status.notes)

    return WrappedExecution(
        command=list(command),
        env=dict(env),
        backend="none",
        fs_isolation="none",
        net_isolation="cooperative" if proxy_port else "none",
        warnings=[status.notes],
    )
