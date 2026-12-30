"""Probe: does a REAL third-party Go MCP server (github-mcp-server) trust Sentinel's per-session CA?

Runs the server through `sentinel wrap` with a DUMMY token (no real credentials) and makes one read call.
- PASS: the request reached api.github.com through the proxy, was TLS-inspected, and GitHub answered 401.
- FAIL: a certificate error (the server ignored SSL_CERT_FILE, as Go may on macOS) or no inspected request.
Usage: python scripts/ghmcp_probe.py <path-to-github-mcp-server> [state-dir]
"""
import json, os, subprocess, sys, tempfile, threading, time

exe = sys.argv[1]
state = sys.argv[2] if len(sys.argv) > 2 else tempfile.mkdtemp(prefix="ghmcp_probe_")
env = dict(os.environ, GITHUB_PERSONAL_ACCESS_TOKEN="dummy-token-not-real-0000")
cmd = [sys.executable, "-m", "sentinel", "wrap", "--name", "ghmcp", "--approve", "--manifest", "github-mcp",
       "--sandbox", "none", "--state-dir", state, "--", exe, "stdio", "--read-only", "--toolsets", "repos"]
p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
err = []
threading.Thread(target=lambda: [err.append(l.decode("utf-8", "replace")) for l in p.stderr], daemon=True).start()


def tx(m):
    p.stdin.write((json.dumps(m) + "\n").encode()); p.stdin.flush()


def rx(t=60):
    box = []
    th = threading.Thread(target=lambda: box.append(p.stdout.readline())); th.daemon = True; th.start(); th.join(t)
    return json.loads(box[0]) if box and box[0] else None


tx({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "probe", "version": "0"}}})
rx(); tx({"jsonrpc": "2.0", "method": "notifications/initialized"})
tx({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}); lst = rx()
tx({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_file_contents", "arguments": {"owner": "octocat", "repo": "Hello-World", "path": "README"}}})
call = rx(60)
p.stdin.close(); time.sleep(1); p.terminate()

text = json.dumps(call)
log = open(os.path.join(state, "logs", "ghmcp.jsonl"), encoding="utf-8").read()
events = [json.loads(l) for l in log.splitlines()]
inspected = any(e["event"] == "egress_request" and e.get("tls_inspected") for e in events)
n_tools = len(lst["result"]["tools"]) if lst and "result" in lst else 0
tls_err = any(w in text.lower() for w in ("x509", "certificate", "unknown authority", "tls:"))
print(f"tools pinned: {n_tools} | inspected egress request: {inspected} | 401 from GitHub: {'401' in text} | cert error: {tls_err}")
print("call result:", text[:300])
if "dummy-token-not-real-0000" in log or "dummy-token-not-real-0000" in "".join(err):
    sys.exit("FAIL: token value leaked into log/stderr")
if n_tools == 0 or tls_err or not inspected or "401" not in text:
    sys.exit("FAIL: server did not complete an inspected request (see output above)")
print("PASS")
