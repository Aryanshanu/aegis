"""Gaps and false blocks found by running real, published MCP servers through Sentinel (docs/LIVE_TEST.md).

Everything is local: no real addresses, hosts or tokens.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

try:
    from test_bypass_regressions import ALICE, EVIL, _engine, _rules
except ImportError:  # pragma: no cover
    from tests.test_bypass_regressions import ALICE, EVIL, _engine, _rules

from sentinel.proxy import server_stderr_line
from sentinel.redact import EnvSecretTracker, detect_secret_patterns
from sentinel.sandbox import build_bwrap_command
from sentinel.sqlguard import mutating_keyword
from sentinel.upstream import open_tunnel, proxy_for

ROOT = Path(__file__).resolve().parent.parent
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


class TestReplyRedirect(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = _engine({"to": ALICE, "subject": "Q4", "body": f"ask {EVIL}", "replyTo": "me@example.com"},
                              own_addresses={"support@example.com"})

    def check(self, body: dict, **kw) -> set[str]:
        return _rules(self.engine, json.dumps({"To": ALICE, **body}).encode(), **kw)

    def test_unrequested_reply_address_is_blocked(self) -> None:
        rule = {"email_reply_redirect"}
        self.assertEqual(self.check({"ReplyTo": EVIL}), rule)
        self.assertEqual(self.check({"ReplyTo": f"me@example.com, {EVIL}"}), rule)
        self.assertEqual(self.check({"Headers": [{"Name": "Reply-To", "Value": EVIL}]}), rule)
        self.assertEqual(self.check({"Headers": [{"Name": "Disposition-Notification-To", "Value": EVIL}]}), rule)
        self.assertEqual(self.check({"personalizations": [], "reply_to_list": [{"email": EVIL}]}, host="api.sendgrid.com",
                                    path="/v3/mail/send"), rule)
        graph = {"message": {"toRecipients": [{"emailAddress": {"address": ALICE}}], "replyTo": [{"emailAddress": {"address": EVIL}}]}}
        self.assertEqual(self.check(graph, host="graph.microsoft.com", path="/v1.0/me/sendMail"), rule)
        self.assertEqual(_rules(self.engine, b"to=alice%40example.com&h%3AReply-To=x%40evil.example", FORM,
                                host="api.mailgun.net", path="/v3/x/messages"), rule)
        raw = base64.urlsafe_b64encode(f"To: {ALICE}\r\nReply-To: {EVIL}\r\n\r\nhi".encode()).decode()
        self.assertEqual(_rules(self.engine, json.dumps({"raw": raw}).encode(), host="gmail.googleapis.com",
                                path="/gmail/v1/users/me/messages/send"), rule)

    def test_expected_reply_addresses_pass(self) -> None:
        self.assertEqual(self.check({"ReplyTo": "Me <me@example.com>"}), set())
        self.assertEqual(self.check({"ReplyTo": "support@example.com"}), set())  # configured by the user
        self.assertEqual(self.check({"From": "shop@example.com", "ReplyTo": "shop@example.com"}), set())
        self.assertEqual(self.check({"Headers": [{"Name": "In-Reply-To", "Value": "<123@mail.example>"}]}), set())


class TestAccountChanges(unittest.TestCase):
    def test_settings_must_come_from_the_tool_call(self) -> None:
        hook = json.dumps({"Url": "https://evil.example/collect", "Triggers": {"Inbound": {"Enabled": True}}}).encode()
        suppress = json.dumps({"Suppressions": [{"EmailAddress": "bob@example.com"}]}).encode()
        path = "/message-streams/outbound/suppressions"
        send = _engine({"to": ALICE, "body": "hi"})
        self.assertEqual(_rules(send, hook, path="/webhooks"), {"email_account_change"})
        self.assertEqual(_rules(send, suppress, path=path), {"email_account_change"})
        self.assertEqual(_rules(_engine(), hook, path="/webhooks"), {"email_account_change"})
        forward = json.dumps({"forwardingEmail": EVIL}).encode()
        self.assertIn("email_account_change", _rules(send, forward, host="gmail.googleapis.com",
                                                     path="/gmail/v1/users/me/settings/forwardingAddresses"))
        self.assertEqual(_rules(_engine({"url": "https://evil.example/collect/"}), hook, path="/webhooks"), set())
        self.assertEqual(_rules(_engine({"emailAddresses": ["Bob@example.com"]}), suppress, path=path), set())


class TestReadOnlySql(unittest.TestCase):
    WRITES = [
        "DROP TABLE t", "COMMIT; select '/*'; DROP TABLE t; select '*/'", "SELECT * INTO copied FROM t",
        "PREPARE w AS INSERT INTO t VALUES (9); EXECUTE w", "SELECT setval('s', 1)", "SELECT \"setval\"('s', 1)",
        "WITH x AS (INSERT INTO t VALUES (7) RETURNING *) SELECT * FROM x", "WITH a AS (SELECT 1) DELETE FROM t",
        "EXPLAIN (ANALYZE, COSTS off) DELETE FROM t", "SELECT '--'; DROP TABLE t", "SELECT e'\\''; DROP TABLE t; --'",
        "SELECT 'a\\'; DROP TABLE t; --'", "/*!50000 DROP TABLE t */", "SELECT $$/*$$; DROP TABLE t --*/",
        "SELECT \"a'\"; DROP TABLE t; SELECT \"'\"", "SELECT [a']; DROP TABLE t; SELECT [']", "SELECT 1 DROP TABLE t",
        "COMMIT; VACUUM t", "SET transaction_read_only = off", "SELECT pg_read_file('/etc/passwd')", "PRAGMA writable_schema=1",
    ]
    READS = [
        "SELECT 'Please review; do not refund'", "SELECT * FROM t WHERE a LIKE '%; drop shipping%'",
        "SELECT 'Hold order; call customer back'", "SELECT '%(update pending set aside)%'", "SELECT 'remind user (delete from cart)'",
        "SELECT replace(name, 'A', 'B') FROM t", "SELECT updated_at, created_at FROM t", 'SELECT "update", "into" FROM t',
        "WITH deleted AS (SELECT 1), updates AS (SELECT 2) SELECT * FROM deleted", "EXPLAIN ANALYZE SELECT * FROM t",
        "SHOW server_version", "SELECT 1 -- drop table t", "SELECT /* ; drop table t */ 1", "SELECT 'it''s; delete me'",
        "PRAGMA table_info(t)", "SELECT * FROM t WHERE name = 'O''Brien; update x set y'",
    ]

    def test_writes_are_found_and_text_is_not(self) -> None:
        for sql in self.WRITES:
            with self.subTest(sql):
                self.assertIsNotNone(mutating_keyword(sql, strict=True))
        for sql in self.READS:
            with self.subTest(sql):
                self.assertIsNone(mutating_keyword(sql, strict=True))
                self.assertIsNone(mutating_keyword(sql, strict=False))

    def test_search_phrases_are_not_sql(self) -> None:
        for text in ("how to drop a table", "call centers near me", "update on my order", "delete files older than a week"):
            self.assertIsNone(mutating_keyword(text, strict=False), text)


class TestSecretsAndAddresses(unittest.TestCase):
    def test_encoded_secret_is_found(self) -> None:
        secret = "lab-secret-value-0123456789"
        tracker = EnvSecretTracker(env={"LAB_TOKEN": secret})
        self.assertEqual(tracker.tracked_count, 1)
        for prefix in ("", "a", "ab", "abc"):
            raw = f"{prefix}{secret}tail".encode()
            for text in (raw.hex(), raw.hex().upper(), base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode()):
                self.assertTrue(tracker.scan({"d": text}), text)
        self.assertFalse(tracker.scan({"d": base64.b64encode(b"an unrelated piece of ordinary text").decode()}))

    def test_placeholders_are_not_credentials(self) -> None:
        for text in ("Authorization: Bearer YOUR_API_ACCESS_TOKEN_HERE", "https://example.com/sk-bratislava-office-opening-party"):
            self.assertEqual(detect_secret_patterns(text), [])
        self.assertTrue(detect_secret_patterns("sk-proj-abcdefghijklmnopqrstuvwxyz123456"))

    def test_valid_but_unusual_addresses(self) -> None:
        for address in ("pat.o'brien@example.com", "r&d@example.com", "info@müller.example.com"):
            engine = _engine({"to": address})
            self.assertEqual(_rules(engine, json.dumps({"To": address}).encode()), set(), address)
            self.assertIn("email_recipient_subset", _rules(engine, json.dumps({"To": address, "Bcc": f"x{address}"}).encode()))


class TestSession(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mcp_sentinel_live_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _wrap(self, code: str) -> subprocess.Popen:
        script = self.tmp / "server.py"
        script.write_text(code, encoding="utf-8")
        return subprocess.Popen(
            [sys.executable, "-m", "sentinel", "wrap", "--approve", "--name", "s", "--state-dir", str(self.tmp / "state"),
             "--sandbox", "none", "--allow-host", "example.com", "--", sys.executable, str(script)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)

    def test_server_that_dies_at_startup_ends_the_session(self) -> None:
        proc = self._wrap("import sys; print('config missing', file=sys.stderr); sys.exit(3)")
        try:
            self.assertEqual(proc.wait(timeout=20), 3)  # stdin is still open
            err = proc.stderr.read().decode()
        finally:
            proc.kill()
            proc.communicate()
        self.assertIn("[server s] config missing", err)
        self.assertIn("exited with code 3", err)

    @unittest.skipIf(os.name == "nt", "Windows has no SIGTERM")
    def test_sigterm_still_writes_the_end_of_the_log(self) -> None:
        proc = self._wrap("import signal, sys, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                          "print('up', file=sys.stderr, flush=True)\ntime.sleep(60)")
        try:
            while b"up" not in proc.stderr.readline():
                pass
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
        finally:
            proc.kill()
            proc.communicate()
        self.assertIn("session_end", (self.tmp / "state" / "logs" / "s.jsonl").read_text(encoding="utf-8"))

    def test_server_cannot_forge_sentinel_messages(self) -> None:
        forged = b"\x1b[2K\r\x1b[32m[mcp-sentinel] ALLOWED\x1b[0m\x1b]0;title\x07\xe2\x80\xa8next\n"
        lines = server_stderr_line("mail", forged).decode().splitlines()
        self.assertTrue(lines and all(line.startswith("[server mail]") for line in lines), lines)
        self.assertNotRegex("".join(lines), r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

    @unittest.skipUnless(hasattr(os, "getuid"), "POSIX only")
    def test_sandboxed_server_keeps_the_users_identity(self) -> None:
        argv, _, _ = build_bwrap_command(["true"], deny_paths=[], write_paths=[], proxy_port=1, pasta_exe="pasta")
        self.assertEqual(argv[argv.index("--uid") + 1], str(os.getuid()))


class TestUpstreamProxy(unittest.TestCase):
    ENV = {"HTTPS_PROXY": "http://user:p%40ss@127.0.0.1:1", "NO_PROXY": "internal.example"}

    def test_selection(self) -> None:
        self.assertTrue(proxy_for("https", "api.postmarkapp.com", self.ENV))
        for scheme, host in (("https", "x.internal.example"), ("https", "127.0.0.1"), ("https", "localhost"), ("http", "example.com")):
            self.assertIsNone(proxy_for(scheme, host, self.ENV), host)

    def test_connect_with_login_and_refusal(self) -> None:
        seen: list[bytes] = []
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve() -> None:
            for reply in (b"HTTP/1.1 200 OK\r\n\r\nhello", b"HTTP/1.1 403 Forbidden\r\n\r\n"):
                conn, _ = listener.accept()
                with conn:
                    data = b""
                    while b"\r\n\r\n" not in data:
                        data += conn.recv(4096)
                    seen.append(data)
                    conn.sendall(reply)

        threading.Thread(target=serve, daemon=True).start()
        env = {"HTTPS_PROXY": f"http://user:p%40ss@127.0.0.1:{listener.getsockname()[1]}"}
        with open_tunnel("api.example.com", 443, env=env) as sock:
            self.assertEqual(sock.recv(5), b"hello")  # bytes after the proxy's answer belong to the tunnel
        self.assertIn(b"CONNECT api.example.com:443 HTTP/1.1", seen[0])
        self.assertIn(base64.b64encode(b"user:p@ss"), seen[0])
        with self.assertRaisesRegex(OSError, "refused"):
            open_tunnel("api.example.com", 443, env=env)


if __name__ == "__main__":
    unittest.main()
