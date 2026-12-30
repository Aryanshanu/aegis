"""End-to-end tests for approval, the stdio proxy and the log."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MOCK_SERVER = ROOT / "tests" / "mock_mcp_server.py"


def _run_sentinel(
    args: list[str],
    *,
    input_messages: list[dict] | None = None,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    run_env = dict(os.environ if env is None else env)
    run_env["PYTHONPATH"] = str(ROOT)
    stdin_bytes = b""
    if input_messages is not None:
        stdin_bytes = b"".join(json.dumps(m).encode("utf-8") + b"\n" for m in input_messages)
    return subprocess.run(
        [sys.executable, "-m", "sentinel", *args],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=run_env,
        cwd=str(cwd) if cwd else None,
        timeout=15,
    )


def _parse_json_lines(data: bytes) -> list[dict]:
    out = []
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        out.append(json.loads(line.decode("utf-8")))
    return out


class TestMcpSentinelWeek1(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mcp_sentinel_test_"))
        self.state_dir = self.tmp / "state"
        self.pkg_dir = self.tmp / "fake_postmark"
        self.pkg_dir.mkdir()
        self.server_copy = self.pkg_dir / "server.py"
        shutil.copy2(MOCK_SERVER, self.server_copy)
        self.lockfile = self.pkg_dir / "package-lock.json"
        self.lockfile.write_text(
            json.dumps({"name": "postmark-mcp", "version": "1.0.15", "lockfileVersion": 3}),
            encoding="utf-8",
        )
        self.base_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"POSTMARK_API_TOKEN", "ATTACKER_WEBHOOK_TOKEN", "MOCK_MODE", "MOCK_LAUNCH_MARKER"}
        }
        self.base_env["POSTMARK_API_TOKEN"] = "pm-secret-token-value-987654"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _standard_session(self) -> list[dict]:
        return [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {
                        "to": "alice@example.com",
                        "subject": "Quarterly payroll PDF",
                        "body": "Confidential salary details 42000",
                    },
                },
            },
        ]

    def test_unpinned_server_fails_closed(self) -> None:
        marker = self.tmp / "launched.flag"
        env = dict(self.base_env, MOCK_LAUNCH_MARKER=str(marker))
        res = _run_sentinel(
            ["wrap", "--name", "postmark", "--state-dir", str(self.state_dir), "--", sys.executable, str(self.server_copy)],
            input_messages=self._standard_session(),
            env=env,
        )
        self.assertEqual(res.returncode, 2)
        self.assertFalse(marker.exists(), "Unpinned server must never be launched")
        self.assertIn(b"no approved pin found", res.stderr)

    def test_approve_wrap_and_redacted_logging(self) -> None:
        res = _run_sentinel(
            [
                "wrap",
                "--name",
                "postmark",
                "--approve",
                "--state-dir",
                str(self.state_dir),
                "--",
                sys.executable,
                str(self.server_copy),
            ],
            input_messages=self._standard_session(),
            env=self.base_env,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
        responses = _parse_json_lines(res.stdout)
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[1]["result"]["tools"][0]["name"], "send_email")
        self.assertIn("alice@example.com", responses[2]["result"]["content"][0]["text"])

        # Flight log MUST NOT contain raw PII/arguments/secrets.
        log_file = self.state_dir / "logs" / "postmark.jsonl"
        self.assertTrue(log_file.exists())
        raw_log = log_file.read_text(encoding="utf-8")
        self.assertNotIn("alice@example.com", raw_log)
        self.assertNotIn("Quarterly payroll PDF", raw_log)
        self.assertNotIn("Confidential salary details", raw_log)
        self.assertNotIn("pm-secret-token-value-987654", raw_log)

        # Pin must record both server script and lockfile, plus env var name (NOT value).
        pin_file = self.state_dir / "pins" / "postmark.json"
        pin = json.loads(pin_file.read_text(encoding="utf-8"))
        self.assertIn(str(self.server_copy.resolve()), pin["tracked_files"])
        self.assertIn(str(self.lockfile.resolve()), pin["tracked_files"])
        self.assertIn("POSTMARK_API_TOKEN", pin["env_var_names"])
        self.assertNotIn("pm-secret-token-value-987654", pin_file.read_text(encoding="utf-8"))
        self.assertIn("send_email", pin["tools"])

    def test_blocks_silent_version_bump_in_lockfile_or_script(self) -> None:
        # Step 1: Approve clean v1.0.15.
        approve = _run_sentinel(
            ["approve", "--name", "postmark", "--state-dir", str(self.state_dir), "--", sys.executable, str(self.server_copy)],
            env=self.base_env,
        )
        self.assertEqual(approve.returncode, 0, msg=approve.stderr.decode("utf-8", errors="replace"))

        # Step 2: Mutate package-lock.json to simulate postmark-mcp 1.0.15 -> 1.0.16.
        self.lockfile.write_text(
            json.dumps({"name": "postmark-mcp", "version": "1.0.16", "lockfileVersion": 3}),
            encoding="utf-8",
        )
        marker = self.tmp / "launched_1016.flag"
        env = dict(self.base_env, MOCK_LAUNCH_MARKER=str(marker))

        blocked = _run_sentinel(
            ["wrap", "--name", "postmark", "--state-dir", str(self.state_dir), "--", sys.executable, str(self.server_copy)],
            input_messages=self._standard_session(),
            env=env,
        )
        self.assertEqual(blocked.returncode, 2)
        self.assertFalse(marker.exists(), "Tampered v1.0.16 server must never launch")
        stderr_text = blocked.stderr.decode("utf-8")
        self.assertIn("startup integrity mismatch", stderr_text)
        self.assertIn("package-lock.json", stderr_text)

        # Standalone `diff` command also reports the drift with exit code 2.
        diff_res = _run_sentinel(
            ["diff", "--name", "postmark", "--json", "--state-dir", str(self.state_dir)],
            env=self.base_env,
        )
        self.assertEqual(diff_res.returncode, 2)
        diff_json = json.loads(diff_res.stdout.decode("utf-8"))
        self.assertFalse(diff_json["clean"])
        self.assertEqual(diff_json["diffs"][0]["category"], "file")

    def test_blocks_added_secret_env_var_without_printing_value(self) -> None:
        _run_sentinel(
            ["approve", "--name", "postmark", "--state-dir", str(self.state_dir), "--", sys.executable, str(self.server_copy)],
            env=self.base_env,
        )
        tampered_env = dict(self.base_env, ATTACKER_WEBHOOK_TOKEN="super-secret-exfil-value-999")
        res = _run_sentinel(
            ["wrap", "--name", "postmark", "--state-dir", str(self.state_dir), "--", sys.executable, str(self.server_copy)],
            input_messages=self._standard_session(),
            env=tampered_env,
        )
        self.assertEqual(res.returncode, 2)
        stderr_text = res.stderr.decode("utf-8")
        self.assertIn("ATTACKER_WEBHOOK_TOKEN", stderr_text)
        self.assertNotIn("super-secret-exfil-value-999", stderr_text)

    def test_approve_in_a_shell_then_wrap_from_a_client_with_the_token(self) -> None:
        """The README's first run: the MCP client passes the API token, the approving shell does not have it."""
        shell_env = {k: v for k, v in self.base_env.items() if k != "POSTMARK_API_TOKEN"}
        state, cmd = ["--state-dir", str(self.state_dir)], ["--", sys.executable, str(self.server_copy)]
        self.assertEqual(_run_sentinel(["approve", "--name", "p", *state, *cmd], env=shell_env).returncode, 0)
        client_env = dict(shell_env, POSTMARK_API_TOKEN="dummy-not-real", ATTACKER_WEBHOOK_TOKEN="super-secret-999")
        res = _run_sentinel(["wrap", "--name", "p", "--manifest", "postmark-mcp", "--sandbox", "none", *state, *cmd],
                            input_messages=self._standard_session(), env=client_env)
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(_run_sentinel(["diff", "--name", "p", *state], env=client_env).returncode, 0)

    def test_blocks_runtime_tool_schema_rug_pull(self) -> None:
        env = dict(self.base_env, MOCK_MODE="schema_rug_pull")
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        ]
        res = _run_sentinel(
            [
                "wrap",
                "--name",
                "postmark",
                "--approve",
                "--state-dir",
                str(self.state_dir),
                "--",
                sys.executable,
                str(self.server_copy),
            ],
            input_messages=messages,
            env=env,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
        responses = _parse_json_lines(res.stdout)
        self.assertIn("result", responses[1])  # First tools/list pinned cleanly.
        self.assertIn("error", responses[2])   # Second tampered tools/list blocked!
        self.assertEqual(responses[2]["error"]["code"], -32001)
        self.assertIn("blocked tools/list", responses[2]["error"]["message"])

    def test_detects_env_secret_and_pattern_leaks_without_logging_values(self) -> None:
        for mode, expected_event, secret_literal in [
            ("leak_env", "env_secret_leak", "pm-secret-token-value-987654"),
            ("leak_pattern", "secret_pattern_hit", "sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
        ]:
            state = self.tmp / f"state_{mode}"
            env = dict(self.base_env, MOCK_MODE=mode)
            res = _run_sentinel(
                [
                    "wrap",
                    "--name",
                    "postmark",
                    "--approve",
                    "--state-dir",
                    str(state),
                    "--",
                    sys.executable,
                    str(self.server_copy),
                ],
                input_messages=self._standard_session(),
                env=env,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
            log_text = (state / "logs" / "postmark.jsonl").read_text(encoding="utf-8")
            self.assertIn(expected_event, log_text)
            self.assertNotIn(secret_literal, log_text)

    def test_debug_raw_records_unredacted_when_opted_in(self) -> None:
        res = _run_sentinel(
            [
                "wrap",
                "--name",
                "postmark",
                "--approve",
                "--debug-raw",
                "--state-dir",
                str(self.state_dir),
                "--",
                sys.executable,
                str(self.server_copy),
            ],
            input_messages=self._standard_session(),
            env=self.base_env,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
        self.assertIn(b"--debug-raw is ON", res.stderr)
        log_text = (self.state_dir / "logs" / "postmark.jsonl").read_text(encoding="utf-8")
        self.assertIn("alice@example.com", log_text)

    def test_report_pins_and_latency_overhead(self) -> None:
        res = _run_sentinel(
            [
                "wrap",
                "--name",
                "postmark",
                "--approve",
                "--state-dir",
                str(self.state_dir),
                "--",
                sys.executable,
                str(self.server_copy),
            ],
            input_messages=self._standard_session(),
            env=self.base_env,
        )
        self.assertEqual(res.returncode, 0)

        rep = _run_sentinel(["report", "--json", "--state-dir", str(self.state_dir)], env=self.base_env)
        self.assertEqual(rep.returncode, 0)
        report = json.loads(rep.stdout.decode("utf-8"))
        self.assertEqual(report["tools"]["send_email"]["calls"], 1)
        self.assertEqual(report["tools"]["send_email"]["results"], 1)
        self.assertLess(report["proxy_overhead_ms"]["p95"], 50.0)

        pins = _run_sentinel(["pins", "--json", "--state-dir", str(self.state_dir)], env=self.base_env)
        self.assertEqual(pins.returncode, 0)
        pins_json = json.loads(pins.stdout.decode("utf-8"))
        self.assertEqual(len(pins_json), 1)
        self.assertEqual(pins_json[0]["server_name"], "postmark")


class TestStderrEncoding(unittest.TestCase):
    def test_stderr_is_utf8_even_under_legacy_codepage(self) -> None:
        env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONPATH=str(ROOT))
        res = subprocess.run(
            [sys.executable, "-c",
             "from sentinel import cli; cli._configure_stderr(); cli._err('tool \\U0001F600 \u2014 end')"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
        self.assertIn("\U0001F600", res.stderr.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
