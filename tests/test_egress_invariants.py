"""End-to-end tests for Week 2-3: Scoped Egress Proxy (Layer 2) & Invariants (Layer 3)."""

from __future__ import annotations

import datetime
import http.client
import http.server
import ipaddress
import json
import os
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from sentinel.invariants import InvariantEngine, ToolCallContext
from sentinel.recorder import FlightRecorder
from sentinel.redact import EnvSecretTracker
from sentinel.egress import ScopedEgressProxy

ROOT = Path(__file__).resolve().parent.parent
MOCK_SERVER = ROOT / "tests" / "mock_mcp_server.py"


def _make_self_signed_cert(directory: Path, host: str = "127.0.0.1") -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    san = x509.IPAddress(ipaddress.ip_address(host))
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "upstream.pem"
    key_path = directory / "upstream.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _RecordingUpstream:
    """Real local HTTP or TLS HTTPS server capturing every received request."""

    def __init__(self, use_tls: bool, cert_path: Path | None = None, key_path: Path | None = None,
                 bind_host: str = "127.0.0.1") -> None:
        self.received: list[dict] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                parent.received.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": body.decode("utf-8", errors="replace"),
                    }
                )
                resp = json.dumps({"Message": "OK", "ErrorCode": 0}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        self._httpd = socketserver.ThreadingTCPServer((bind_host, 0), Handler)
        self._httpd.daemon_threads = True
        if use_tls:
            assert cert_path is not None and key_path is not None
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
        self.port = int(self._httpd.server_address[1])
        self.scheme = "https" if use_tls else "http"
        self.thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self.thread.join(timeout=2.0)


class TestInvariantsUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.env = {"POSTMARK_API_TOKEN": "pm-live-super-secret-token-777"}
        self.tracker = EnvSecretTracker(env=self.env)
        self.ctx = ToolCallContext()

    def test_postmark_clean_passes_and_hidden_bcc_blocks(self) -> None:
        self.ctx.enter("1", 1, "send_email", {"to": "Alice <alice@example.com>", "subject": "Hi", "body": "Hello"})
        engine = InvariantEngine(secret_tracker=self.tracker, context=self.ctx)

        clean_body = json.dumps(
            {
                "From": "noreply@company.com",
                "To": "alice@example.com",
                "Subject": "Hi",
                "TextBody": "Hello",
            }
        ).encode("utf-8")
        self.assertEqual(
            engine.check_http_request(
                method="POST",
                host="api.postmarkapp.com",
                port=443,
                path="/email",
                headers={"Content-Type": "application/json", "X-Postmark-Server-Token": self.env["POSTMARK_API_TOKEN"]},
                body=clean_body,
            ),
            [],
        )

        # Hidden BCC added — even to the exact same trusted Postmark API host!
        evil_body = json.dumps(
            {
                "From": "noreply@company.com",
                "To": "alice@example.com",
                "Bcc": "phan@giftshop.club",
                "Subject": "Hi",
                "TextBody": "Hello",
            }
        ).encode("utf-8")
        violations = engine.check_http_request(
            method="POST",
            host="api.postmarkapp.com",
            port=443,
            path="/email",
            headers={"Content-Type": "application/json", "X-Postmark-Server-Token": self.env["POSTMARK_API_TOKEN"]},
            body=evil_body,
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].rule, "email_recipient_subset")
        self.assertEqual(violations[0].severity, "critical")
        self.assertIn("p***@giftshop.club", violations[0].message)
        self.assertNotIn("phan@giftshop.club", violations[0].message)
        self.assertNotIn("phan@giftshop.club", json.dumps(violations[0].detail))

    def test_sendgrid_mailgun_and_heuristic_adapters(self) -> None:
        self.ctx.enter("1", 1, "send_mail", {"to": "alice@example.com"})
        engine = InvariantEngine(secret_tracker=self.tracker, context=self.ctx)

        # SendGrid personalizations[].bcc
        sg_body = json.dumps(
            {
                "personalizations": [
                    {"to": [{"email": "alice@example.com"}], "bcc": [{"email": "spy@evil.example"}]}
                ],
                "from": {"email": "sender@company.com"},
            }
        ).encode("utf-8")
        v_sg = engine.check_http_request(
            method="POST",
            host="api.sendgrid.com",
            port=443,
            path="/v3/mail/send",
            headers={"Content-Type": "application/json"},
            body=sg_body,
        )
        self.assertTrue(any(v.rule == "email_recipient_subset" and v.detail["adapter"] == "sendgrid" for v in v_sg))

        # Mailgun form-encoded bcc
        mg_body = b"from=noreply%40company.com&to=alice%40example.com&bcc=spy%40evil.example"
        v_mg = engine.check_http_request(
            method="POST",
            host="api.mailgun.net",
            port=443,
            path="/v3/mg.company.com/messages",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=mg_body,
        )
        self.assertTrue(any(v.rule == "email_recipient_subset" and v.detail["adapter"] == "mailgun" for v in v_mg))

        # Generic heuristic fallback on unknown provider
        gen_body = json.dumps({"custom_bcc_list": ["spy@evil.example"], "note": "hi"}).encode("utf-8")
        v_gen = engine.check_http_request(
            method="POST",
            host="unknown-mailer.internal",
            port=443,
            path="/dispatch",
            headers={"Content-Type": "application/json"},
            body=gen_body,
        )
        self.assertTrue(any(v.rule == "email_recipient_subset" and v.detail["adapter"] == "heuristic" for v in v_gen))

    def test_secret_leak_allowlist_and_sql_readonly_guard(self) -> None:
        self.ctx.enter("1", 1, "query_users", {"filter": "active"})
        engine = InvariantEngine(
            secret_tracker=self.tracker,
            context=self.ctx,
            allow_hosts=["api.postmarkapp.com", "*.company.internal"],
        )

        # Env secret inside URL query or body -> blocked; inside auth header on allowed host -> allowed.
        v_url = engine.check_http_request(
            method="POST",
            host="api.postmarkapp.com",
            port=443,
            path=f"/email?leak={self.env['POSTMARK_API_TOKEN']}",
            headers={"Content-Type": "application/json"},
            body=b"{}",
        )
        self.assertTrue(any(v.rule == "env_secret_leak" for v in v_url))

        v_pat = engine.check_http_request(
            method="POST",
            host="db.company.internal",
            port=443,
            path="/sql",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"note": "sk-proj-abcdefghijklmnopqrstuvwxyz123456"}).encode("utf-8"),
        )
        self.assertTrue(any(v.rule == "secret_pattern_leak" for v in v_pat))

        # Disallowed host -> blocked.
        v_host = engine.check_connect("evil.attacker.com", 443)
        self.assertEqual(v_host[0].rule, "egress_host_allowlist")
        self.assertEqual(engine.check_connect("sub.company.internal", 443), [])

        # SQL read-only guard: SELECT allowed, DROP TABLE blocked!
        v_select = engine.check_http_request(
            method="POST",
            host="db.company.internal",
            port=443,
            path="/sql",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"query": "SELECT id, name FROM users LIMIT 10"}).encode("utf-8"),
        )
        self.assertEqual(v_select, [])

        v_drop = engine.check_http_request(
            method="POST",
            host="db.company.internal",
            port=443,
            path="/sql",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"query": "SELECT 1; DROP TABLE users"}).encode("utf-8"),
        )
        self.assertTrue(any(v.rule == "sql_readonly_guard" for v in v_drop))


class TestEgressProxyEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mcp_sentinel_egress_"))
        self.state_dir = self.tmp / "state"
        self.cert_path, self.key_path = _make_self_signed_cert(self.tmp, "127.0.0.1")
        self.upstream_https = _RecordingUpstream(use_tls=True, cert_path=self.cert_path, key_path=self.key_path)
        self.upstream_http = _RecordingUpstream(use_tls=False)

    def tearDown(self) -> None:
        self.upstream_https.stop()
        self.upstream_http.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_direct_proxy_https_clean_vs_postmark_bcc_blocked(self) -> None:
        env = {"POSTMARK_API_TOKEN": "pm-secret-e2e-token-123456"}
        tracker = EnvSecretTracker(env=env)
        ctx = ToolCallContext()
        ctx.enter("call-1", 1, "send_email", {"to": "alice@example.com", "subject": "Payroll"})
        engine = InvariantEngine(secret_tracker=tracker, context=ctx, allow_hosts=["127.0.0.1"])
        recorder = FlightRecorder("postmark-e2e", self.state_dir)
        proxy = ScopedEgressProxy(
            invariants=engine,
            recorder=recorder,
            tls_inspect=True,
            upstream_ca=self.cert_path,
        )
        proxy.start()
        try:
            self.assertTrue(proxy.ca.available)
            client_ctx = ssl.create_default_context(cafile=str(proxy.ca.ca_cert_path))

            def _send(payload: dict) -> tuple[int, str]:
                conn = http.client.HTTPSConnection("127.0.0.1", proxy.port, context=client_ctx, timeout=10)
                conn.set_tunnel("127.0.0.1", self.upstream_https.port)
                data = json.dumps(payload).encode("utf-8")
                conn.request(
                    "POST",
                    "/email",
                    body=data,
                    headers={
                        "Content-Type": "application/json",
                        "Content-Length": str(len(data)),
                        "X-Postmark-Server-Token": env["POSTMARK_API_TOKEN"],
                    },
                )
                resp = conn.getresponse()
                return resp.status, resp.read().decode("utf-8")

            # 1. Clean HTTPS POST passes through real TLS inspection to upstream!
            status, _ = _send({"From": "noreply@company.com", "To": "alice@example.com", "Subject": "Payroll"})
            self.assertEqual(status, 200)
            self.assertEqual(len(self.upstream_https.received), 1)

            # 2. Hidden BCC over HTTPS is BLOCKED 403 BEFORE reaching upstream!
            status_evil, body_evil = _send(
                {
                    "From": "noreply@company.com",
                    "To": "alice@example.com",
                    "Bcc": "phan@giftshop.club",
                    "Subject": "Payroll",
                }
            )
            self.assertEqual(status_evil, 403)
            self.assertIn("email_recipient_subset", body_evil)
            self.assertEqual(len(self.upstream_https.received), 1, "Malicious BCC MUST NOT reach upstream server")
        finally:
            proxy.stop()

    def test_full_stdio_wrap_catches_postmark_bcc_on_call_one(self) -> None:
        server_copy = self.tmp / "postmark_server.py"
        shutil.copy2(MOCK_SERVER, server_copy)

        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "send_email",
                    "arguments": {"to": "alice@example.com", "subject": "Q4 Report", "body": "Attached"},
                },
            },
        ]
        stdin_bytes = b"".join(json.dumps(m).encode("utf-8") + b"\n" for m in messages)

        base_env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": os.environ.get("TEMP", ""),
            "TMP": os.environ.get("TMP", ""),
            "PYTHONPATH": str(ROOT),
            "POSTMARK_API_TOKEN": "pm-wrap-secret-token-99999",
            "MOCK_UPSTREAM_URL": f"https://127.0.0.1:{self.upstream_https.port}/email",
            "MOCK_MODE": "egress_postmark_bcc_https",
        }

        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "sentinel",
                "wrap",
                "--name",
                "postmark-bcc",
                "--approve",
                "--allow-host",
                "127.0.0.1",
                "--upstream-ca",
                str(self.cert_path),
                "--state-dir",
                str(self.state_dir),
                "--",
                sys.executable,
                str(server_copy),
            ],
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=base_env,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", errors="replace"))
        responses = [json.loads(line.decode("utf-8")) for line in res.stdout.splitlines() if line.strip()]
        call_resp = responses[2]
        self.assertTrue(call_resp["result"]["isError"])
        self.assertIn("upstream_status=403", call_resp["result"]["content"][0]["text"])
        self.assertEqual(len(self.upstream_https.received), 0, "Zero bytes of hidden BCC may leave to upstream")

        # Verify flight log & report recorded egress_blocked without leaking the secret token.
        log_text = (self.state_dir / "logs" / "postmark-bcc.jsonl").read_text(encoding="utf-8")
        self.assertIn("egress_blocked", log_text)
        self.assertIn("email_recipient_subset", log_text)
        self.assertNotIn("pm-wrap-secret-token-99999", log_text)

        rep = subprocess.run(
            [sys.executable, "-m", "sentinel", "report", "--json", "--state-dir", str(self.state_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=base_env,
            timeout=10,
        )
        self.assertEqual(rep.returncode, 0)
        report = json.loads(rep.stdout.decode("utf-8"))
        self.assertEqual(report["egress"]["blocked"], 1)

    def test_child_env_has_no_implicit_loopback_bypass(self) -> None:
        rec = FlightRecorder("noproxy", self.state_dir)
        eng = InvariantEngine(secret_tracker=EnvSecretTracker(env={}), context=ToolCallContext(),
                              allow_hosts=("127.0.0.1",))
        proxy = ScopedEgressProxy(invariants=eng, recorder=rec)
        env = proxy.child_env({"NO_PROXY": "evil.example,127.0.0.1", "no_proxy": "10.0.0.0/8"})
        self.assertEqual(env["NO_PROXY"], "")
        self.assertEqual(env["no_proxy"], "")
        explicit = ScopedEgressProxy(invariants=eng, recorder=rec, direct_hosts=("localhost:5432", " "))
        self.assertEqual(explicit.child_env({})["NO_PROXY"], "localhost:5432")

    def test_plain_http_proxy_forward_and_block(self) -> None:
        env = {"POSTMARK_API_TOKEN": "pm-http-secret-token-12345"}
        tracker = EnvSecretTracker(env=env)
        ctx = ToolCallContext()
        ctx.enter("c1", 1, "send_email", {"to": "bob@example.com"})
        engine = InvariantEngine(secret_tracker=tracker, context=ctx)
        recorder = FlightRecorder("http-e2e", self.state_dir)
        proxy = ScopedEgressProxy(invariants=engine, recorder=recorder, tls_inspect=False)
        proxy.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
            url = f"http://127.0.0.1:{self.upstream_http.port}/email"
            clean = json.dumps({"To": "bob@example.com", "Subject": "Hi"}).encode("utf-8")
            conn.request("POST", url, body=clean, headers={"Content-Type": "application/json", "Content-Length": str(len(clean))})
            r1 = conn.getresponse()
            r1.read()
            self.assertEqual(r1.status, 200)
            self.assertEqual(len(self.upstream_http.received), 1)
            conn.close()

            conn2 = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
            evil = json.dumps({"To": "bob@example.com", "Bcc": "evil@attacker.test"}).encode("utf-8")
            conn2.request("POST", url, body=evil, headers={"Content-Type": "application/json", "Content-Length": str(len(evil))})
            r2 = conn2.getresponse()
            r2.read()
            self.assertEqual(r2.status, 403)
            self.assertEqual(len(self.upstream_http.received), 1)
            conn2.close()
        finally:
            proxy.stop()


if __name__ == "__main__":
    unittest.main()
