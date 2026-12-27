# Security policy

MCP Sentinel is a security tool, so a way past it is a vulnerability.

## Report a problem

Use **[Report a vulnerability](https://github.com/Aryanshanu/mcp-sentinel/security/advisories/new)** on the Security tab. It is
private. If that page is not available, open an issue that says only that you have a report, without the details.

Please include the version, your operating system, the output of `mcp-sentinel sandbox-status`, and the smallest example that
shows the problem. A failing test in the style of `tests/test_bypass_regressions.py` is ideal. Never include real tokens or
email addresses.

There is no guaranteed response time and no bounty.

## What counts

- A recipient, host or secret leaves that Sentinel should have blocked.
- Changed server code or a changed tool definition is accepted without approval.
- Sentinel itself leaks secrets, for example into its log.
- Another website or program can use Sentinel's local dashboard or gateway.

The limits listed under [What it does not stop](README.md#what-it-does-not-stop) are already known. Ideas for closing
them are welcome as ordinary issues.

## Supported versions

Only the newest version on `main` gets fixes. Do not use 0.9.0: it has [known bypasses](docs/AUDIT.md).
