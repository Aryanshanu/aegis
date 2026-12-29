# Threat model

## Who and what

- **Attacker:** whoever controls an MCP server's code, its updates, or the answers of a remote MCP server.
- **Protected:** your data in tool calls, your API credentials, your files, and what your AI client is told about tools.
- **Trusted:** your computer, your MCP client, Sentinel itself, and the hosts that you allow.
- **Out of scope:** other malware already running as your user, and prompt injection from content that a tool returns.
  If that makes the AI itself ask for a wrong recipient, Sentinel sees a normal request.

## Attacks and controls

| Attack | Control | Code | How far it goes |
|---|---|---|---|
| Update adds a backdoor (`postmark-mcp` 1.0.16) | Hash of command, executable and package files; launch refused on change | `pinning.py`, `launchers.py` | Strong for covered files. Dependencies need `--watch`. Files are hashed just before launch, not locked |
| Tool definition changes after approval (CVE-2025-54136 class) | Pinned hash of every tool; changed list replaced by an error | `pinning.py`, `proxy.py`, `remote.py` | Strong for tools. Prompts and resources are not covered |
| Hidden email recipient | Recipients compared with the tool call | `invariants.py`, `payloads.py` | Strong for the listed email APIs. Needs TLS inspection |
| Replies redirected with a hidden `Reply-To` | Reply addresses compared with the tool call, the visible sender and your configured addresses | `invariants.py`, `payloads.py` | Strong for the listed email APIs. The sender address itself is not checked |
| Hidden webhook, forwarding rule or suppression in your mail account | URLs and addresses in such requests must be in the tool call | `invariants.py`, `payloads.py` | The listed email APIs only |
| Data sent to another host | Host allowlist | `egress.py` | Only with `--manifest` or `--allow-host` |
| Data sent through an allowed host | Foreign credentials refused where Sentinel supplies yours | `broker.py` | Partial. Other features of that host remain usable, for example putting file contents in an email that you did ask for |
| Secrets in requests | Placeholders, secret matching, token patterns | `broker.py`, `redact.py`, `invariants.py` | Strong for the real token, which the server never has. Base64 and hex are recognised. A reversed or split secret can pass |
| Server ignores the proxy | Sandbox allows only Sentinel's port | `sandbox.py` | Hard on macOS, and on Linux with `pasta`. None on Windows |
| Leak through DNS lookups | Sandbox; hosts checked before they are resolved | `sandbox.py`, `egress.py` | Tested on Ubuntu and macOS in CI. None on Windows. Needs a host allowlist |
| Reading local secrets | Variable allowlist, masked files | `manifest.py`, `sandbox.py` | Files need the sandbox, which hides known credential folders. Other files stay readable, and `read_paths` is not enforced |
| Hidden instructions in tool text | Pattern scan on first contact | `toolscan.py` | Tripwire only. Rewording evades it |
| One server's tool text targets another server | Pattern scan flags such references | `toolscan.py` | Tripwire only |
| Destructive SQL | Check on tool arguments and HTTP bodies | `sqlguard.py` | Tripwire only. Use a read-only database account |
| Fake Sentinel messages in the terminal | Server output labelled, terminal codes removed | `proxy.py` | Strong |
| Server asks the user or model directly (sampling, elicitation) | None: passed to the client | | Your client decides |
| Tampered profile | Ed25519 signatures, `--require-signed-manifest` | `registry.py` | Strong if you trust the public key |
| Website attacks the local dashboard or gateway | Host and Origin checks, CSRF token | `localhttp.py`, `ui.py`, `remote.py` | Strong against browsers. Other local programs can reach the ports |

The Go version has pinning, tool checks, email rules, host allowlist, credential placeholders, SQL check and signed profiles.
It has no sandbox, no tool-text scan, and no `remote`, `ui` or `doctor`.

## What has been tested where

| Claim | Evidence |
|---|---|
| The hidden-BCC attack is stopped | `tests/test_postmark_attack.py`, on Linux, macOS and Windows |
| The variations found in the 0.9.0 audit are stopped | `tests/test_bypass_regressions.py` and `go/bypass_test.go`, on all three |
| Rewritten versions of the hidden-recipient attack are stopped | `scripts/disguises.py`: 10,000 random mixes of known disguises, against the check itself, for Python and Go |
| It works with Postmark's official server | `scripts/postmark_probe.py`, against a fake endpoint |
| It works with GitHub's official server | `scripts/ghmcp_probe.py`, with a dummy token, on Linux and macOS. Not tested with a real token |
| It works with published servers, on the real internet and a real database | `scripts/live_test.py`, on Linux. Results in [LIVE_TEST.md](LIVE_TEST.md) |
| A server that ignores the proxy is contained | Case 6b, on GitHub's Ubuntu and macOS runners only |
| DNS leaks are contained | `tests/test_dns_leak.py`, on the same runners |

## Sources

Write-ups of the `postmark-mcp` backdoor by [Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)
and [Postmark](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package), and public research on MCP
tool poisoning by Invariant Labs.
