"""Tests for Week 4-6: Capability Manifests & OS Sandbox Wrapper (Layer 4)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath

from sentinel.manifest import (
    ManifestError,
    build_starter_manifest,
    list_builtin_manifests,
    load_manifest,
    parse_manifest,
)
from sentinel.sandbox import (
    SandboxUnavailableError,
    build_bwrap_command,
    build_docker_command,
    build_seatbelt_profile,
    detect_sandbox_status,
    wrap_command_with_sandbox,
)

ROOT = Path(__file__).resolve().parent.parent


class TestCapabilityManifests(unittest.TestCase):
    def test_builtin_presets_load_and_validate(self) -> None:
        presets = list_builtin_manifests()
        names = {m.name for m in presets}
        self.assertTrue({"postmark-mcp", "postgres-readonly-mcp", "github-mcp"}.issubset(names))

        pm = load_manifest("postmark-mcp")
        self.assertEqual(pm.egress.allow_hosts, ("api.postmarkapp.com",))
        self.assertIn("POSTMARK_API_TOKEN", pm.env.allow_names or ())
        self.assertIn("postmark", pm.invariants.email_adapters)

        pg = load_manifest("postgres-readonly-mcp")
        self.assertTrue(pg.invariants.readonly_sql)
        self.assertEqual(pg.egress.allow_hosts, ())

    def test_invalid_manifest_rejected(self) -> None:
        with self.assertRaises(ManifestError):
            parse_manifest({"schema_version": 99, "name": "bad"})
        with self.assertRaises(ManifestError):
            parse_manifest({"schema_version": 1, "name": ""})
        with self.assertRaises(ManifestError):
            parse_manifest({"schema_version": 1, "name": "bad", "sandbox": {"backend": "magic"}})

    def test_env_allowlist_strips_unrelated_secrets(self) -> None:
        pm = load_manifest("postmark-mcp")
        filtered, missing = pm.filter_env(
            {
                "PATH": "/usr/bin",
                "POSTMARK_API_TOKEN": "pm-ok-12345678",
                "AWS_SECRET_ACCESS_KEY": "should-never-reach-postmark-mcp",
                "GITHUB_TOKEN": "ghp_shouldbe_stripped",
            }
        )
        self.assertEqual(missing, [])
        self.assertIn("POSTMARK_API_TOKEN", filtered)
        self.assertIn("PATH", filtered)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", filtered)
        self.assertNotIn("GITHUB_TOKEN", filtered)

    def test_starter_manifest_roundtrip(self) -> None:
        m = build_starter_manifest("my-tool", allow_hosts=["api.example.com"], allow_env=["API_TOKEN"], readonly_sql=True)
        parsed = parse_manifest(m.to_dict())
        self.assertEqual(parsed.name, "my-tool")
        self.assertEqual(parsed.egress.allow_hosts, ("api.example.com",))
        self.assertTrue(parsed.invariants.readonly_sql)

    def test_resolved_deny_paths_always_protect_state_dir(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="sb_state_"))
        try:
            pm = load_manifest("postmark-mcp")
            denied = pm.resolved_deny_paths(state_dir=tmp)
            self.assertIn(tmp.resolve(), denied)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestSandboxBackends(unittest.TestCase):
    def test_detect_sandbox_status_matrix(self) -> None:
        mac = detect_sandbox_status("auto", os_name="Darwin", which_fn=lambda name: "/usr/bin/sandbox-exec" if name == "sandbox-exec" else None)
        self.assertEqual(mac.backend, "seatbelt")
        self.assertTrue(mac.available)
        self.assertEqual(mac.net_isolation, "hard-loopback-only")

        linux = detect_sandbox_status("auto", os_name="Linux", which_fn=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
        self.assertEqual(linux.backend, "bwrap")
        self.assertTrue(linux.available)
        self.assertEqual(linux.fs_isolation, "hard")
        self.assertEqual(linux.net_isolation, "cooperative")

        win = detect_sandbox_status("auto", os_name="Windows", which_fn=lambda name: "C:\\docker.exe" if name == "docker" else None)
        self.assertEqual(win.backend, "none")
        self.assertFalse(win.available)
        self.assertIn("docker", win.notes.lower())

    def test_seatbelt_profile_blocks_secrets_and_locks_loopback(self) -> None:
        profile = build_seatbelt_profile(
            deny_paths=[PurePosixPath("/Users/dev/.ssh"), PurePosixPath("/Users/dev/.mcp-sentinel")],
            write_paths=[PurePosixPath("/tmp")],
            proxy_port=54321,
            proxy_only=True,
        )
        self.assertIn('(deny file-read* file-write* (subpath "/Users/dev/.ssh"))', profile)
        self.assertIn('(deny file-read* file-write* (subpath "/Users/dev/.mcp-sentinel"))', profile)
        self.assertIn("(deny file-write*)", profile)
        self.assertIn('(allow file-write* (subpath "/tmp"))', profile)
        self.assertIn("(deny network-outbound)", profile)
        self.assertIn('(allow network-outbound (remote ip "localhost:54321"))', profile)
        self.assertNotIn('127.0.0.1:54321', profile)  # sandbox-exec rejects numeric hosts

    def test_bwrap_command_offline_vs_proxied(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="bwrap_test_"))
        try:
            secret_dir = tmp / ".ssh"
            secret_dir.mkdir()
            secret_file = tmp / ".netrc"
            secret_file.write_text("machine secret", encoding="utf-8")

            # Offline server gets hard --unshare-net!
            argv_off, net_off, warns_off = build_bwrap_command(
                ["python", "server.py"],
                deny_paths=[secret_dir, secret_file],
                write_paths=[tmp],
                proxy_port=None,
                proxy_only=True,
            )
            self.assertEqual(net_off, "hard-offline")
            self.assertIn("--unshare-net", argv_off)
            self.assertIn("--ro-bind", argv_off)
            self.assertIn("--tmpfs", argv_off)
            self.assertIn("/dev/null", argv_off)
            self.assertEqual(warns_off, [])

            # Proxied server stays net-cooperative and emits honest warning!
            argv_on, net_on, warns_on = build_bwrap_command(
                ["python", "server.py"],
                deny_paths=[secret_dir],
                write_paths=[tmp],
                proxy_port=45678,
                proxy_only=True,
            )
            self.assertEqual(net_on, "cooperative")
            self.assertNotIn("--unshare-net", argv_on)
            self.assertTrue(len(warns_on) >= 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_docker_command_rewrites_proxy_to_host_gateway(self) -> None:
        argv, adjusted = build_docker_command(
            ["node", "index.js"],
            docker_image="node:22-alpine",
            cwd=Path("C:/work/server"),
            write_paths=[],
            env={
                "HTTPS_PROXY": "http://127.0.0.1:55555",
                "POSTMARK_API_TOKEN": "pm-secret-123456",
                "PATH": "/usr/bin",
            },
            proxy_port=55555,
        )
        self.assertIn("--read-only", argv)
        self.assertIn("--cap-drop", argv)
        self.assertIn("ALL", argv)
        self.assertIn("no-new-privileges", argv)
        self.assertEqual(adjusted["HTTPS_PROXY"], "http://host.docker.internal:55555")
        self.assertIn("POSTMARK_API_TOKEN", argv)

    def test_require_sandbox_fails_closed_when_unavailable(self) -> None:
        with self.assertRaises(SandboxUnavailableError):
            wrap_command_with_sandbox(
                ["python", "server.py"],
                manifest=None,
                env={},
                backend_override="none",
                require_sandbox=True,
            )


class TestWeek4To6CLI(unittest.TestCase):
    def test_cli_manifests_init_and_sandbox_status(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        r_list = subprocess.run(
            [sys.executable, "-m", "sentinel", "manifests", "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=10,
        )
        self.assertEqual(r_list.returncode, 0)
        listed = json.loads(r_list.stdout.decode("utf-8"))
        self.assertTrue(any(m["name"] == "postmark-mcp" for m in listed))

        r_sb = subprocess.run(
            [sys.executable, "-m", "sentinel", "sandbox-status", "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=10,
        )
        self.assertEqual(r_sb.returncode, 0)
        sb = json.loads(r_sb.stdout.decode("utf-8"))
        self.assertIn("backend", sb)
        self.assertIn("net_isolation", sb)

        tmp = Path(tempfile.mkdtemp(prefix="minit_"))
        try:
            out_file = tmp / "custom.json"
            r_init = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "sentinel",
                    "manifest-init",
                    "--name",
                    "custom-srv",
                    "--allow-host",
                    "api.custom.dev",
                    "--allow-env",
                    "CUSTOM_KEY",
                    "--out",
                    str(out_file),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=10,
            )
            self.assertEqual(r_init.returncode, 0)
            loaded = load_manifest(out_file)
            self.assertEqual(loaded.name, "custom-srv")
            self.assertEqual(loaded.egress.allow_hosts, ("api.custom.dev",))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_wrap_with_manifest_strips_unrelated_env_secret(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="manifest_wrap_"))
        try:
            state_dir = tmp / "state"
            probe = tmp / "env_probe.py"
            probe.write_text(
                "import json, os, sys\n"
                "for line in sys.stdin:\n"
                "    m = json.loads(line)\n"
                "    if m.get('method') == 'tools/call':\n"
                "        out = {'has_pm': 'POSTMARK_API_TOKEN' in os.environ, 'has_aws': 'AWS_SECRET_ACCESS_KEY' in os.environ}\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'content':[{'type':'text','text':json.dumps(out)}]}})+'\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "TEMP": os.environ.get("TEMP", ""),
                "TMP": os.environ.get("TMP", ""),
                "PYTHONPATH": str(ROOT),
                "POSTMARK_API_TOKEN": "pm-allowed-token-123456",
                "AWS_SECRET_ACCESS_KEY": "aws-secret-must-be-stripped-999",
            }
            req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check", "arguments": {}}}).encode() + b"\n"
            res = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "sentinel",
                    "wrap",
                    "--name",
                    "probe",
                    "--approve",
                    "--no-egress-proxy",
                    "--manifest",
                    "postmark-mcp",
                    "--state-dir",
                    str(state_dir),
                    "--",
                    sys.executable,
                    str(probe),
                ],
                input=req,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
            resp = json.loads(res.stdout.decode("utf-8").strip())
            flags = json.loads(resp["result"]["content"][0]["text"])
            self.assertTrue(flags["has_pm"])
            self.assertFalse(flags["has_aws"], "Unrelated AWS_SECRET_ACCESS_KEY must be stripped by manifest env allowlist")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
