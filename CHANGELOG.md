# Changelog

## 0.10.0

The first version meant for public use. A from-scratch audit of 0.9.0 found ways past the main checks. All of them are fixed here and listed
with their tests in [docs/AUDIT.md](docs/AUDIT.md).

### Security fixes
- Hidden recipients are now found in batch requests, duplicate JSON keys, UTF-16 text, custom mail headers, multipart and
  compressed bodies, query strings, and Amazon SES, Microsoft Graph and Gmail requests. Unreadable mail bodies are blocked.
- An address only counts as requested when it was given as a recipient, not when it appears in the text of the email or in
  another call running at the same time.
- A server cannot use its own credentials on a host where Sentinel supplies yours.
- `"allow_hosts": []` now means no hosts. It used to mean every host.
- The proxy refuses a `Host` header that differs from the real destination, and ambiguous HTTP headers.
- Tool lists are checked in batches, across pages, with reused or mistyped ids, and with duplicate tool names.
- Pins cover all of a server's own source files, not only the file named in the command.
- `npx package` and similar launchers without an exact version are refused. `--allow-floating` overrides this.
- `--readonly-sql` also checks tool arguments, because database traffic does not pass through the HTTP proxy.
- The dashboard and the remote gateway refuse requests that other websites cause your browser to send.
- The Go proxy no longer follows redirects itself, which could leave the host allowlist.
- An installed but broken Linux sandbox is refused with an explanation instead of being silently weakened.

### Fixed
- Built-in profiles work when Sentinel is installed as a package.
- The official Postmark server starts under the `postmark-mcp` profile.
- Approving in a terminal and then starting from an MCP client no longer fails because the client also passes an API token.
- Clients that send `Expect: 100-continue` no longer hang.

### Proof
- `scripts/before_after.py` runs the same attacks without Sentinel, on 0.9.0 and on this version. See
  [docs/BEFORE_AFTER.md](docs/BEFORE_AFTER.md). The attacks live in [lab/](lab/README.md).

### Upgrading from 0.9.0
Approve each server again, because pins now cover more files.

## 0.9.0

Pre-release. Do not use it: the audit found ways past its main checks. The `v0.9.0` tag stays so that anyone can rerun the
comparison.
