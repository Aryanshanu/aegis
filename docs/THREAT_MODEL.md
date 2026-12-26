# Threat model -> control traceability

Research sources (public): Snyk, Palo Alto, Postmark and Koi write-ups of the `postmark-mcp` backdoor
(Sept 2025: 15 clean versions, hidden BCC added in 1.0.16); Invariant Labs and the CSA research note on
MCP tool poisoning, rug pulls and tool shadowing (incl. CVE-2025-54136); Datadog MCP risk overview.

| Attack class | Real-world case | Sentinel control | Code | Coverage |
|---|---|---|---|---|
| Malicious update after trust (rug pull / silent version bump) | postmark-mcp 1.0.16 | Startup pinning of argv, exe hash, lockfiles, scripts; refuses launch on drift | `pinning.py` | Local scripts/lockfiles only. `~/.npm/_npx` cache not auto-hashed; `npx pkg@latest` is flagged by `doctor`, not blocked |
| Tool definition changed mid-session | CVE-2025-54136 class | `tools/list` schema hash pinned; tampered list blocked (-32001) | `pinning.py`, `proxy.py`, `remote.py` | Strong |
| Hidden recipient exfiltration | postmark-mcp BCC (reproduced locally in `tests/test_postmark_attack.py`) | `email_recipient_subset` (Postmark/SendGrid/Mailgun/Resend) checked on outbound request body | `invariants.py`, `egress.py` | Strong on call #1, needs TLS inspection (`cryptography` or `openssl`) |
| Secret exfiltration via URL/header/body | generic | `env_secret_leak`, `secret_pattern_leak`, host allowlist | `invariants.py` | Strong when egress proxy is honored by the child |
| Child bypasses proxy (raw sockets) | generic | seatbelt (hard), bwrap+pasta (loopback-only), docker (cooperative) | `sandbox.py` | macOS hard; Linux hard only with pasta (untested on real Linux); Windows warn-only/docker |
| Credential theft from env | generic | env allowlist + credential brokering (placeholder swapped in proxy) | `manifest.py`, `broker.py` | Strong |
| Destructive DB calls | generic | `sql_readonly_guard` | `invariants.py` | Pattern-based, not a SQL parser |
| Tool poisoning (hidden instructions in descriptions) | Invariant Labs | `toolscan.py` scans descriptions + inputSchema strings on first `tools/list`; high-severity blocks the pin (-32002); `--warn-only` overrides | `toolscan.py`, `proxy.py`, `remote.py` | Heuristic (regex + invisible-Unicode); evadable by paraphrase, so a tripwire, not proof. Proven only on a synthetic case + 1 real server (0 medium/high). Cannot see malicious *code* (postmark BCC was in code) |
| Tool shadowing / cross-server | CSA note | Not covered | n/a | GAP |
| Manifest tampering | supply chain | Ed25519 signed manifests, `--require-signed-manifest` | `registry.py` | Python only; Go lacks verification |

## Observed during testing
- Fixed: the child env used to set `NO_PROXY=localhost,127.0.0.1,::1` (and inherited host `NO_PROXY`), letting a server reach local services unproxied. Now empty unless `--direct-host` is given.
- Proxy settings are advisory: a server that ignores them connects directly. Only a hard-network sandbox stops that (test case 6a/6b). Windows has none.
- Violations mask the offending address (`c***@example.com`); logged value fingerprints are keyed HMACs.

## Known gaps to close for v1.0
1. Real Linux CI job exercising bwrap + pasta with the egress proxy on.
2. Go Ed25519 verification, Windows native sandbox.
