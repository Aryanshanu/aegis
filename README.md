# MCP Sentinel (v0.9.0 (pre-release))

Local zero-trust enforcement layer for stdio MCP servers — **zero required external dependencies** (Python 3.10+ stdlib; optional `cryptography>=42` or `openssl` CLI enables in-process TLS request-body inspection).

## What Ships Today

- **Layer 1 — Startup Integrity Pinning (`sentinel/pinning.py`)**
  - Pins exact command argv, resolved executable SHA-256, local script files, nearby manifests/lockfiles (`package-lock.json`, `package.json`, `uv.lock`, `pyproject.toml`, `go.sum`, etc.), sensitive/declared env var **names** (never values), and per-tool schema hashes from `tools/list`.
  - Refuses to launch on unapproved or changed state (`exit 2`) with a clean diff.
  - Blocks tampered `tools/list` responses mid-session before the client sees them (`JSON-RPC error -32001`).
- **Tool-poisoning scan (`sentinel/toolscan.py`)**
  - On the first `tools/list` (before the schema pin exists) scans each tool's `description`, `title` and every string in `inputSchema`/`outputSchema`/`annotations`. **High** findings block the pin (`JSON-RPC -32002`): pseudo-system tags (`<IMPORTANT>`), "ignore previous instructions", concealment ("don't mention…"), references to credential/config files, invisible/bidi/Unicode-tag characters. **Medium**: URLs, base64 blobs, directives tied to tool use, text that changes how another tool is used, references to other servers' tools. **Info**: plain sibling-tool references and deprecation notices. `--warn-only` logs instead of blocking.
  - `$schema`/`$ref` are skipped only for well-known JSON Schema URLs and local `#/...` pointers; everything else (including `$id`) is scanned.
  - **Heuristic tripwire, not a guarantee.** A paraphrased attack evades it. It cannot see malicious behavior in server *code* (e.g. the postmark-mcp BCC lived in code, not in the tool description) — that is what Layers 1–3 are for.
- **Layer 2 — Scoped Local Egress Proxy (`sentinel/egress.py`)**
  - Loopback-only (`127.0.0.1:<ephemeral>`) HTTP/HTTPS proxy with a per-session ephemeral CA scoped **only** to the wrapped child process (`HTTP_PROXY`, `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`).
  - Uses `cryptography` (in-memory CA key, never written to disk) with `openssl` CLI fallback (both emit RFC 5280 `KeyUsage` / `SKI` / `AKI` extensions required by Python 3.13 / OpenSSL 3.x), or host-only `CONNECT` mode if neither is installed (`--no-tls-inspect` / `--no-egress-proxy` supported).
  - Blocks violating requests with **`403 Forbidden`** before a single byte reaches upstream. Offending email addresses are masked (`c***@example.com`) in the 403 body, stderr and the flight log.
  - **No implicit `NO_PROXY`:** loopback is proxied like any other host. Services the child may reach directly must be listed with `--direct-host`.
  - **Scope of this layer — read carefully:** proxy settings are a *request* the child can ignore. **Egress blocking covers only servers that use the proxy**, unless a hard-network OS sandbox is active (macOS Seatbelt; Linux bwrap + pasta). On Windows (no native backend) and on Linux without `pasta`, a malicious server that connects directly is *not* stopped (demonstrated by test case 6a). Startup pinning still protects against changed files on every OS.
- **Layer 3 — Deterministic Argument-to-Egress Invariants (`sentinel/invariants.py`)**
  1. `email_recipient_subset` — explicit adapters for **Postmark** (`To`/`Cc`/`Bcc`), **SendGrid** (`personalizations[].to/cc/bcc`), **Mailgun** (form-encoded), **Resend**, plus key-name heuristic fallback (`*bcc*`, `*cc*`, `*recipient*`). Catches the exact `postmark-mcp` v1.0.16 hidden-BCC attack **on call #1** with no baseline needed.
  2. `env_secret_leak` — blocks verbatim values of sensitive/canary env vars in outbound URLs, non-auth headers, or bodies (allowed inside standard auth headers when host is permitted).
  3. `secret_pattern_leak` — blocks high-confidence credential patterns (`sk-…`, `ghp_…`, `AKIA…`, Slack tokens, private keys, Bearer tokens outside auth headers).
  4. `egress_host_allowlist` — exact and `*.wildcard` outbound host allowlisting (`--allow-host`).
  5. `sql_readonly_guard` — blocks mutating SQL DDL/DML (`DROP`, `DELETE`, `UPDATE`, `INSERT`, etc.) during read-only tool calls (or globally with `--readonly-sql`).
- **Layer 4 — OS Sandbox & Capability Manifests (`sentinel/sandbox.py`, `sentinel/manifest.py`, `manifests/`)**
  - Curated JSON capability manifests (`postmark-mcp`, `postgres-readonly-mcp`, `github-mcp`) defining allowed hosts, read/write/deny paths, least-privilege **env allowlists** (strips unrelated secrets like `AWS_SECRET_ACCESS_KEY` before spawning), invariant flags, and sandbox backend.
  - Backends with honest capability reporting (`python -m sentinel sandbox-status`):
    - **macOS (`seatbelt`):** `sandbox-exec` profile denying `~/.ssh`, `~/.aws`, `~/.gnupg`, browser cookies, `~/.mcp-sentinel`, arbitrary writes, **and all outbound sockets except Sentinel's loopback proxy port**.
    - **Linux (`bwrap`):** read-only root FS + `--tmpfs`/`/dev/null` masks over sensitive paths + `--unshare-net` for offline servers. With `pasta` installed, proxied servers are wrapped so the namespace has only loopback plus a forward to Sentinel's proxy port (reported as `hard-loopback-only`); without it they are reported net-cooperative. **The pasta path is exercised in CI on `ubuntu-latest` only.** **Ubuntu 24.04+ note:** it restricts unprivileged user namespaces via AppArmor, which makes `bwrap` fail with a uid-map/permission error. CI lifts the restriction with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (system-wide and weakens that hardening; prefer an AppArmor profile for `bwrap` if you can), and your machine may need the same. `sentinel sandbox-status` reports whether the backend is usable.
    - **Windows / cross-platform (`docker` fallback or `warn-only`):** supports `--sandbox docker --docker-image <img/>` (`--read-only`, `--cap-drop ALL`, `no-new-privileges`, `host.docker.internal` proxy rewrite); `--require-sandbox` fails closed (`exit 2`).
- **Layer 5 — Redacted-by-Default Flight Recorder (`sentinel/recorder.py`, `sentinel/redact.py`)**
  - Records structural fingerprints (keys, types, lengths, keyed HMAC-SHA256 fingerprints (per-install key in `<state-dir>/redaction.key`, so logged hashes of guessable values like emails cannot be confirmed by dictionary attack), latency, proxy overhead in microseconds, egress stats, sandbox isolation level, and blocked violations) to `~/.mcp-sentinel/logs/<server>.jsonl`.
  - Never writes raw argument/response values or raw query strings unless `--debug-raw` is explicitly passed.

## Quickstart

Run from this directory (or install editable with `pip install -e ".[tls]"`):

```powershell
# Inspect built-in manifests & local OS sandbox capability
python -m sentinel manifests
python -m sentinel sandbox-status

# Generate a custom starter manifest
python -m sentinel manifest-init --name my-mcp --allow-host api.example.com --allow-env API_KEY --out my-mcp.json

# Approve & wrap a server with pinning + manifest + egress proxy + sandbox
python -m sentinel approve --name postmark -- python tests/mock_mcp_server.py
python -m sentinel wrap --name postmark --manifest postmark-mcp -- python tests/mock_mcp_server.py

# Check drift, list pins, summarize flight logs
python -m sentinel diff --name postmark
python -m sentinel pins
python -m sentinel report
```

Example MCP client config (`mcp.json`):

```json
{
  "mcpServers": {
    "postmark": {
      "command": "python",
      "args": [
        "-m", "sentinel", "wrap",
        "--name", "postmark",
        "--manifest", "postmark-mcp",
        "--", "npx", "-y", "postmark-mcp@1.0.15"
      ]
    }
  }
}
```

## Phase 2+ (Implemented!)

- **Credential Brokering (`sentinel/broker.py`, `--broker HOST:HEADER=[Bearer:]ENV_VAR`)**
  - Replaces real API keys/OAuth tokens inside the child process's `os.environ` with opaque per-session placeholders (`__SENTINEL_BROKER_<hex>__`).
  - Swaps the placeholder for the real secret **only** inside the egress proxy after all invariants pass and the host + auth header match the rule. Any attempt to exfiltrate the placeholder via URL, body, non-auth header, or wrong host is blocked (`403 Forbidden`).
  - Built directly into `manifests/postmark-mcp.json` and `manifests/github-mcp.json`.
- **Remote / Hosted MCP HTTP Gateway (`sentinel/remote.py`, `sentinel remote`)**
  - Runs a loopback HTTP reverse proxy in front of remote Streamable HTTP / **SSE (`text/event-stream`)** / JSON-RPC MCP servers (`--upstream https://...`).
  - Streams both `GET` and `POST` SSE responses frame-by-frame while enforcing remote `tools/list` schema pinning (`-32001`), credential brokering (client never touches the real key), secret pattern scanning, and redacted flight logging.
- **Ed25519 Signed Manifests & Registry Index (`sentinel/registry.py`)**
  - Subcommands: `manifest-keygen`, `manifest-sign`, `manifest-verify`, `registry-index` — deterministic SHA-256 registry indexing and tamper-evident Ed25519 signatures over capability manifests.
  - Enforced at launch via `--manifest-pub <pub.pem> --require-signed-manifest` (fails closed with `exit 2` before spawning or pinning).
- **Single Static Go Binary (`go/mcp-sentinel.exe`)**
  - Zero-dependency Go 1.22+ stdlib port (`mcp-sentinel 0.9.0-go`, ~7.4 MiB static `.exe`) shipping startup pinning, redacted JSONL recorder, `report` (`--json`), **ECDSA P-256 ephemeral CA** (`0.11s` full TLS + BCC + broker test), Postmark/SendGrid recipient-subset invariant, host allowlist, env secret guard, credential-pattern leak guard, SQL read-only guard (`--readonly-sql`), and credential brokering.

```powershell
# Phase 2+ examples (Python)
python -m sentinel remote --name gh-remote --upstream https://api.githubcopilot.com/mcp --broker api.githubcopilot.com:Authorization=Bearer:GITHUB_TOKEN
python -m sentinel manifest-keygen --priv dev.priv.pem --pub dev.pub.pem
python -m sentinel manifest-sign --manifest manifests/postmark-mcp.json --key dev.priv.pem
python -m sentinel wrap --name postmark --manifest manifests/postmark-mcp.json --manifest-pub dev.pub.pem --require-signed-manifest -- npx -y postmark-mcp@1.0.15
python -m sentinel registry-index --dir manifests

# Single static Go binary
cd go
.\mcp-sentinel.exe version
.\mcp-sentinel.exe report
go test -v ./...
```

## v1.0 Ecosystem & UX Commands

- **`doctor`** — audits `mcp.json` / Claude Desktop configs for unwrapped servers, floating package tags (`@latest` / unpinned `npx`), exposed secret env vars, and unproxied remote URLs. Emits a hardened drop-in config with `--write-fixed`.
- **`ui`** — launches a zero-dependency, offline loopback dashboard (`127.0.0.1:8787`) displaying pinned servers, live drift diffs, redacted alerts, p95 proxy overhead, and CSRF-protected one-click pin re-approval.
- **`registry-serve` & `manifest-pull`** — serves signed capability manifests (`GET /index.json`, `GET /manifests/<name>.json`, `.sig.json`) and downloads them **only** after verifying the detached Ed25519 signature against your trusted `--pub` key.
- **Go static binary manifest parity** — `go/mcp-sentinel.exe wrap --manifest manifests/postmark-mcp.json` loads `allow_hosts`, `readonly_sql`, `env.allow_names` filtering, and `broker` rules directly from the shared manifest schema.

```powershell
# Audit an existing mcp.json and write a hardened replacement
python -m sentinel doctor --config mcp.json --write-fixed mcp.hardened.json

# Launch local approval & flight-recorder dashboard
python -m sentinel ui --open

# Serve & pull Ed25519-verified manifests
python -m sentinel registry-serve --dir manifests --port 8790
python -m sentinel manifest-pull --registry http://127.0.0.1:8790 --name postmark-mcp --pub dev.pub.pem --dest ./trusted-manifests
```

## CI & License

- Cross-OS GitHub Actions workflow in [.github/workflows/ci.yml](.github/workflows/ci.yml) runs the full Python suite (`3.11` & `3.13`), Go tests + static `CGO_ENABLED=0` binary build, real macOS Seatbelt smoke test, and real Linux `bubblewrap` smoke test.
- All macOS checks share one job, because GitHub is short of macOS runners and cancels jobs that wait about 15 minutes for one. If that job still gets no runner, [retry-unacquired.yml](.github/workflows/retry-unacquired.yml) re-queues it, up to 5 attempts in total. A job that ran and failed is never retried.
- Licensed under the [MIT License](LICENSE).

## Validation Status (read this before trusting it)

- **Tool-poisoning detection is proven only on a synthetic case** (a reproduction of the public Invariant Labs "add" demo) plus a false-positive check against one real server (`@modelcontextprotocol/server-filesystem` 2.6.0: 18 tools, no medium/high findings). It has not caught a real malicious server.
- **Case 6 (server that ignores the proxy):** 6a (no sandbox: the BCC *does* arrive, on loopback and on the LAN address) passes on all three OSes, confirming the gap is real. 6b (hard-network sandbox: the clean proxied email arrives, direct attempts to loopback and the LAN address fail at the network layer, the endpoint receives nothing else) **passed in GitHub Actions on `ubuntu-latest` (bwrap + pasta) and `macos-latest` (Seatbelt)** with the sandbox required (a missing sandbox fails the job). It is **not covered on Windows**: there, egress blocking covers only servers that use the proxy; pinning still protects against changed files. Caveats: one CI configuration per OS (Ubuntu needed the user-namespace sysctl), runner images only, no other Linux distributions or macOS versions tested.
- **postmark-mcp attack reproduction (local, harmless):** [tests/test_postmark_attack.py](tests/test_postmark_attack.py) uses a fake HTTPS Postmark endpoint and two servers with byte-identical tool definitions where only v2's code adds a hidden BCC. Verified: unprotected v2 leaks the BCC; pinned v1 sends normally (including a user-requested BCC); pinned v1 refuses v2 code even when v2 keeps v1's version label; an *approved* v2 is stopped by `email_recipient_subset` on the first call with zero bytes reaching the endpoint. Caveats: Windows only so far; the Postmark adapter was triggered by payload shape (`To`/`Bcc` keys), not the real `api.postmarkapp.com` hostname.
- **Real third-party servers:** (1) the official filesystem server (wrapped end to end, tools pinned); (2) `github/github-mcp-server` v2.4.2 (Windows build, binary verified with `gh attestation verify`; started `--read-only --toolsets repos`; run **with a dummy token, no real credentials**): 14 tools pinned, the tool call went through the egress proxy and **was TLS-inspected** (the Go server accepted Sentinel's per-session CA on Windows), the token value never appeared in the flight log or stderr, and GitHub answered `401 Bad credentials` as expected. The same dummy-token probe passes in CI with the Linux and macOS (arm64) builds: the Go server accepted Sentinel's CA and the call was TLS-inspected. **Not yet verified:** authenticated reads with a real read-only token, `postgres-mcp`, and the real `postmark-mcp`.
- **Cross-OS CI** now runs on GitHub Actions. Its first run found real macOS bugs (Seatbelt rejected `127.0.0.1:port` in the profile; symlinked temp paths were not matched), fixed in the repo. Development is still mostly on Windows; only GitHub-hosted runners have exercised Linux and macOS.
- **Windows:** no native sandbox (Docker fallback or `warn-only`). `npx` shims are resolved via `PATHEXT` before launch.

## Honest Scope (What's Left for Full Ecosystem Adoption)

- Verify the `pasta` loopback-only lock on a real Linux host; `slirp4netns` is only detected, not wired.
- Native Windows AppContainer sandbox backend (currently Docker fallback or `warn-only`).
- Go parity: Ed25519 manifest verification, `remote`, `ui`, `doctor`, registry, and OS sandbox wrapping are Python-only.
- Hosted/team community manifest registry service + approval UI.

### DNS exfiltration (case 7)
Tested with a fake DNS server that records every query for `<secret>.leak.test` (system resolver, direct UDP/TCP DNS to the machine's LAN address, pasta forwarding, and sentinel's own proxy).
- **Linux (bwrap + pasta): verified in CI** (Ubuntu runner; the unsandboxed control saw the lookup, the sandboxed run leaked nothing).
- **macOS (Seatbelt): verified in CI** (`macos-latest` runner, macOS 26 arm64; the unsandboxed control saw the lookup, the sandboxed run leaked nothing). Lookups there go through a system service outside the sandbox, so other macOS versions are untested rather than assumed safe.
- **Windows: no sandbox**, so a server can resolve any name directly. Only the proxy route is covered.
- **The proxy refuses non-allowlisted hosts before resolving them, but only when an allowlist exists.** With no `--allow-host`/manifest allowlist, the proxy resolves whatever name a server asks for and can itself leak data through DNS. Always run with an allowlist.

## Run Tests

```powershell
# Python (63 tests; case 6b is skipped without a hard-network sandbox)
python -m unittest discover -s tests -v

# Go static binary
cd go; go test -v ./...
```
