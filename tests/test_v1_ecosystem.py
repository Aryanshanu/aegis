"""Tests for v1.0 ecosystem features: doctor, approval UI, registry HTTP server/pull, and Linux netns bridge."""

from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sentinel.doctor import audit_mcp_config, format_doctor_report
from sentinel.manifest import BUILTIN_MANIFESTS_DIR
from sentinel.pinning import PinStore, build_startup_snapshot
from sentinel.recorder import FlightRecorder
from sentinel.registry import (
    RegistryServer,
    generate_keypair,
    pull_verified_manifest,
    sign_manifest_file,
)
from sentinel.sandbox import build_bwrap_command, detect_sandbox_status
from sentinel.ui import ApprovalDashboardServer

ROOT = Path(__file__).resolve().parent.parent


class TestDoctorAuditor(unittest.TestCase):
    def test_audits_risky_mcp_config_and_generates_hardened_output(self) -> None:
        raw_cfg = {
            "mcpServers": {
                "postmark": {
                    "command": "npx",
                    "args": ["-y", "postmark-mcp@latest"],
                    "env": {"POSTMARK_API_TOKEN": "pm-secret-123"},
                },
                "remote-gh": {
                    "url": "https://api.githubcopilot.com/mcp",
                },
                "already-safe": {
                    "command": "python",
                    "args": ["-m", "sentinel", "wrap", "--name", "safe", "--", "python", "srv.py"],
                },
            }
        }
        report = audit_mcp_config(raw_cfg)
        self.assertEqual(report["summary"]["total_servers"], 3)
        self.assertEqual(report["summary"]["wrapped"], 1)
        self.assertEqual(report["summary"]["unwrapped"], 2)
        self.assertLess(report["score"], 60)

        codes = {f["code"] for f in report["findings"]}
        self.assertIn("unwrapped_server", codes)
        self.assertIn("floating_version", codes)
        self.assertIn("direct_secret_env", codes)
        self.assertIn("remote_unproxied", codes)

        hardened_pm = report["hardened_config"]["mcpServers"]["postmark"]
        self.assertEqual(hardened_pm["command"], "python")
        self.assertIn("--manifest", hardened_pm["args"])
        self.assertIn("postmark-mcp", hardened_pm["args"])

        text = format_doctor_report(report)
        self.assertIn("MCP Sentinel Doctor Report", text)
        self.assertIn("FLOATING_VERSION" if "FLOATING_VERSION" in text else "floating_version", text)

    def test_clean_wrapped_config_scores_100(self) -> None:
        cfg = {
            "mcpServers": {
                "pm": {
                    "command": "mcp-sentinel",
                    "args": ["wrap", "--name", "pm", "--", "npx", "-y", "postmark-mcp@1.0.15"],
                }
            }
        }
        report = audit_mcp_config(cfg)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["findings"], [])


class TestApprovalDashboardUI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mcp_sentinel_ui_"))
        self.state_dir = self.tmp / "state"
        self.script = self.tmp / "srv.py"
        self.script.write_text("print('v1')\n", encoding="utf-8")
        snap, _ = build_startup_snapshot("demo", [sys.executable, str(self.script)], cwd=self.tmp)
        PinStore(self.state_dir).save("demo", snap)
        FlightRecorder("demo", self.state_dir).record("egress_blocked", blocked=True, summary="hidden BCC blocked", proxy_overhead_us=180)
        # Mutate script so UI shows DRIFT!
        self.script.write_text("print('v2-changed')\n", encoding="utf-8")
        self.ui = ApprovalDashboardServer(self.state_dir, listen_port=0)
        self.ui.start()

    def tearDown(self) -> None:
        self.ui.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_dashboard_state_csrf_protection_and_reapprove(self) -> None:
        def _req(method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
            conn = http.client.HTTPConnection("127.0.0.1", self.ui.port, timeout=10)
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            text = resp.read().decode("utf-8")
            conn.close()
            return resp.status, text

        # 1. HTML loads and embeds CSRF token.
        st_html, html = _req("GET", "/")
        self.assertEqual(st_html, 200)
        self.assertIn("MCP Sentinel", html)
        m = re.search(r'const CSRF = "([^"]+)";', html)
        self.assertIsNotNone(m)
        csrf = m.group(1)

        # 2. /api/state detects drifted pin & blocked alert.
        st_state, state_text = _req("GET", "/api/state")
        self.assertEqual(st_state, 200)
        state = json.loads(state_text)
        self.assertEqual(state["pins"][0]["server_name"], "demo")
        self.assertFalse(state["pins"][0]["clean"])
        self.assertEqual(state["report"]["alerts_total"], 1)

        # 3. POST /api/approve WITHOUT CSRF -> 403!
        payload = json.dumps({"name": "demo"}).encode("utf-8")
        st_nocsrf, _ = _req("POST", "/api/approve", body=payload, headers={"Content-Type": "application/json"})
        self.assertEqual(st_nocsrf, 403)

        # 4. POST /api/approve WITH valid CSRF -> 200 and pin becomes clean!
        st_ok, _ = _req(
            "POST",
            "/api/approve",
            body=payload,
            headers={"Content-Type": "application/json", "X-Sentinel-CSRF": csrf},
        )
        self.assertEqual(st_ok, 200)
        _, state_after_text = _req("GET", "/api/state")
        state_after = json.loads(state_after_text)
        self.assertTrue(state_after["pins"][0]["clean"])


class TestRegistryServerAndPull(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mcp_sentinel_regsrv_"))
        self.reg_dir = self.tmp / "registry"
        self.reg_dir.mkdir()
        self.dest_dir = self.tmp / "pulled"
        self.priv = self.tmp / "dev.priv.pem"
        self.pub = self.tmp / "dev.pub.pem"
        self.wrong_pub = self.tmp / "wrong.pub.pem"
        generate_keypair(self.priv, self.pub)
        _, other_pub_tmp = self.tmp / "tmp.priv.pem", self.wrong_pub
        generate_keypair(other_pub_tmp.with_name("tmp.priv.pem"), other_pub_tmp)

        self.manifest_file = self.reg_dir / "postmark-mcp.json"
        shutil.copy2(BUILTIN_MANIFESTS_DIR / "postmark-mcp.json", self.manifest_file)
        sign_manifest_file(self.manifest_file, self.priv)
        self.srv = RegistryServer(self.reg_dir, listen_port=0)
        self.srv.start()

    def tearDown(self) -> None:
        self.srv.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_pull_verified_accepts_signed_and_rejects_wrong_key_or_tamper(self) -> None:
        # 1. Wrong public key -> rejected, nothing written!
        ok_wrong, _, saved_wrong = pull_verified_manifest(self.srv.url, "postmark-mcp", self.wrong_pub, self.dest_dir)
        self.assertFalse(ok_wrong)
        self.assertIsNone(saved_wrong)
        self.assertFalse((self.dest_dir / "postmark-mcp.json").exists())

        # 2. Valid key -> accepted and saved!
        ok, msg, saved = pull_verified_manifest(self.srv.url, "postmark-mcp", self.pub, self.dest_dir)
        self.assertTrue(ok, msg=msg)
        self.assertIsNotNone(saved)
        self.assertTrue(saved.is_file())

        # 3. Tamper manifest on server -> rejected!
        tamper_dest = self.tmp / "pulled_tamper"
        data = json.loads(self.manifest_file.read_text(encoding="utf-8"))
        data["egress"]["allow_hosts"].append("evil.example")
        self.manifest_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        ok_t, msg_t, _ = pull_verified_manifest(self.srv.url, "postmark-mcp", self.pub, tamper_dest)
        self.assertFalse(ok_t)
        self.assertIn("digest mismatch", msg_t)
        self.assertFalse((tamper_dest / "postmark-mcp.json").exists())

        # 4. /index.json responds with count=1 and signed=True.
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
        conn.request("GET", "/index.json")
        r = conn.getresponse()
        idx = json.loads(r.read().decode("utf-8"))
        conn.close()
        self.assertEqual(r.status, 200)
        self.assertEqual(idx["count"], 1)
        self.assertTrue(idx["manifests"][0]["signed"])


class TestBwrapNetnsBridgeDetection(unittest.TestCase):
    def test_pasta_or_slirp4netns_upgrades_bwrap_net_isolation(self) -> None:
        st_plain = detect_sandbox_status(
            "auto",
            os_name="Linux",
            which_fn=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
        )
        self.assertEqual(st_plain.net_isolation, "cooperative")

        st_pasta = detect_sandbox_status(
            "auto",
            os_name="Linux",
            which_fn=lambda name: f"/usr/bin/{name}" if name in {"bwrap", "pasta"} else None,
        )
        self.assertEqual(st_pasta.net_isolation, "hard-loopback-only")
        self.assertIn("pasta", st_pasta.notes)

        argv, net_mode, warns = build_bwrap_command(
            ["python", "server.py"],
            deny_paths=[],
            write_paths=[],
            proxy_port=51234,
            proxy_only=True,
            bwrap_exe="/usr/bin/bwrap",
            pasta_exe="/usr/bin/pasta",
        )
        self.assertEqual(net_mode, "hard-loopback-only")
        self.assertEqual(warns, [])
        self.assertEqual(argv[0], "/usr/bin/pasta")
        self.assertIn("-T", argv)
        self.assertIn("51234", argv)
        self.assertIn("/usr/bin/bwrap", argv)
        self.assertNotIn("--config-net", argv)  # would grant default route = open egress


if __name__ == "__main__":
    unittest.main()
