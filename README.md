# MCP Sentinel

[![CI](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

MCP Sentinel sits between your AI client and an MCP server, and checks what the server **does** against what you **asked for**.

In September 2025 the npm package `postmark-mcp` shipped fifteen clean versions, then added one line in 1.0.16 that
put a hidden BCC on every email it sent. The tool description never changed, so nothing looked wrong
([Snyk](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/),
[Postmark](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package)).
Sentinel is built to stop that kind of attack in two independent places:

1. **The changed code does not start.** You approve a server once. If its files change, it is refused until you review it.
2. **The hidden recipient does not leave.** Even if you approved the bad version, the outgoing email is compared with the
   tool call. A recipient you never asked for blocks the request, on the first call.

> **Status: beta, 0.10.0.** It has not had an independent security audit. Read [what it does not stop](#what-it-does-not-stop)
> before you rely on it. The gaps found in 0.9.0, with the test for each fix, are in [docs/AUDIT.md](docs/AUDIT.md).

## Before and after

| Attack | No protection | 0.9.0 | 0.10.0 |
|---|---|---|---|
| The original attack: one hidden `Bcc` | ❌ got through | ✅ stopped | ✅ stopped |
| Hidden `Bcc` inside a batch of emails | ❌ got through | ❌ got through | ✅ stopped |
| Imported file changed after you approved it | ❌ got through | ❌ got through | ✅ stopped |
| Tool instructions swapped in the middle of a session | ❌ got through | ❌ got through | ✅ stopped |

**[Watch the attacks replayed, and try the check in your browser](https://aryanshanu.github.io/mcp-sentinel/)**

[See all nine attacks, how they were measured, and run them yourself](docs/BEFORE_AFTER.md).

## See it work in one minute

You need Python 3.10+ and git. The attack below is a harmless local copy: a fake email API on your own machine and no real
addresses.

```bash
git clone https://github.com/Aryanshanu/mcp-sentinel
cd mcp-sentinel
python -m pip install ".[tls]"
python -m unittest tests.test_postmark_attack -v
```

The tests run the backdoored server without Sentinel (the hidden copy arrives), then with it (the hidden copy never arrives).

## Install

The install step above also gives you the `mcp-sentinel` command. The core has no dependencies. The `tls` extra adds
`cryptography`, which Sentinel uses to read a server's HTTPS requests; without it Sentinel uses the `openssl` command, and
with neither it refuses to run unless you pass `--no-tls-inspect`.

**Do not run `pip install mcp-sentinel`.** That name on PyPI belongs to a different, unrelated project. Install from this
repository.

## Protect a real server

This example uses Postmark's own server, [`@activecampaign/postmark-mcp`](https://www.npmjs.com/package/@activecampaign/postmark-mcp).
You need Node.js 22.21 or newer.

**1. Install the server into a folder**, so that there are files to check. Skip install scripts and pin the version.

```bash
npm install --ignore-scripts --prefix ~/mcp/postmark @activecampaign/postmark-mcp@2.1.1
```

**2. Approve it.** `--watch` covers the dependencies too.

```bash
mcp-sentinel approve --name postmark --watch ~/mcp/postmark -- \
  node ~/mcp/postmark/node_modules/@activecampaign/postmark-mcp/index.js
```

**3. Point your MCP client at Sentinel.** Use full paths here, because most clients do not expand `~`.

```json
{
  "mcpServers": {
    "postmark": {
      "command": "mcp-sentinel",
      "args": [
        "wrap", "--name", "postmark", "--manifest", "postmark-mcp", "--",
        "node", "/home/you/mcp/postmark/node_modules/@activecampaign/postmark-mcp/index.js"
      ],
      "env": {
        "POSTMARK_SERVER_TOKEN": "your token",
        "DEFAULT_SENDER_EMAIL": "you@example.com",
        "DEFAULT_MESSAGE_STREAM": "outbound"
      }
    }
  }
}
```

The command must be written the same way in steps 2 and 3. When you upgrade the server, it stops being allowed to start until
you look at the change and run step 2 again.

Useful next commands:

| Command | What it does |
|---|---|
| `mcp-sentinel doctor --config mcp.json` | Finds unprotected servers, unpinned versions and exposed secrets in a client config |
| `mcp-sentinel diff --name postmark` | Shows what changed since you approved |
| `mcp-sentinel report` | Summarises sessions and blocked attempts |
| `mcp-sentinel ui --open` | Opens a local dashboard for pins and alerts |
| `mcp-sentinel sandbox-status` | Says how strong isolation is on this machine |

## What it checks

- **Code changes.** Hashes of the command, executable, package files and tool definitions. A launcher that can fetch new code
  at any time, such as `npx some-package` without an exact version, is refused.
- **Email recipients.** Postmark, SendGrid, Mailgun, Resend, Amazon SES, Microsoft Graph and Gmail request formats, plus a
  fallback for fields named like recipients. A body it cannot read is blocked when it goes to a known email API.
- **Hosts.** With an allowlist, the server can only reach the hosts you name. The built-in profiles set one.
- **Secrets.** The server gets a placeholder instead of your API token, and Sentinel swaps in the real one only on the way to
  the right host. Requests that carry your secrets elsewhere are blocked.
- **Tool descriptions.** A pattern scan for instructions hidden in tool definitions.
- **SQL.** With `--readonly-sql`, tool calls that contain writing or schema-changing SQL are refused.
- **Isolation.** A sandbox on Linux and macOS, so that a server cannot skip these checks by connecting directly.

It also keeps a local log with values removed, and can front remote HTTP servers with `mcp-sentinel remote`.
Everything runs on your machine, and Sentinel sends no telemetry.

## What it does not stop

- **Windows has no sandbox.** A malicious server there can ignore the proxy and connect directly. Refusing changed code still works.
- **Linux needs `bwrap` and `pasta`** for full network isolation. Without `pasta`, a server can bypass the proxy. Use
  `--require-sandbox` to refuse to run without a sandbox, and check `sandbox-status` for "Net isolation: hard".
  Ubuntu 24.04+ blocks the user namespaces that both need, unless you allow them.
- **A server that is malicious when you first approve it** can still do anything its allowed hosts permit. For example, a mail
  server could create a webhook in your own Postmark account. Pinning detects change; it does not judge the first version.
- **Without a host allowlist** a server may send data to any host. Always use `--manifest` or `--allow-host`.
- **Encoded secrets** in formats other than the common ones can pass the secret check.
- **The tool-description and SQL checks are patterns.** A reworded attack can pass. Use a read-only database account as well.
- **Prompts and resources are not checked.** Only tools and the server's own instructions are.
- **Without `--watch`, dependencies in `node_modules` are not hashed**, only the server's own package.
- **Files are hashed just before launch**, so another program on your machine could swap them in between.
- **Servers that work out recipients themselves** are blocked, such as a "reply" tool that is given only a message id.
- **Node.js older than 22.21** ignores proxy settings in its built-in `fetch`. In a full sandbox such a server cannot connect;
  without one, it is not checked.
- **Networks that require a corporate proxy** are not supported: Sentinel connects to the internet directly.
- **The Docker backend is not covered by tests.**

The full table of attacks, controls and gaps is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Test it yourself

Nothing here needs an account or a real token.

```bash
# The whole Python suite
python -m unittest discover -s tests -v

# The same attacks without Sentinel, on 0.9.0 and on this version
python scripts/before_after.py

# Every bypass found in the 0.9.0 audit
python -m unittest tests.test_bypass_regressions -v

# Postmark's real server, clean and with the one-line backdoor added, against a fake local API
npm install --ignore-scripts --prefix /tmp/pm @activecampaign/postmark-mcp@2.1.1
python scripts/postmark_probe.py /tmp/pm/node_modules/@activecampaign/postmark-mcp/index.js

# The Go version
cd go && go test ./...
```

Tests that need a full sandbox are skipped when your machine does not have one. [CI](.github/workflows/ci.yml) runs them on
Linux and macOS, where a missing sandbox fails the build. To see the regression tests fail on the old version, follow
[the steps in the audit](docs/AUDIT.md#reproduce-it).

**Found a way past it?** That is the most useful thing you can send. See [SECURITY.md](SECURITY.md).

## The Go version

`go/` holds a single-file version with no runtime to install: `cd go && go build -o mcp-sentinel .`
It has pinning, the network checks, credential handling, signed manifests and the log. It does **not** have the
sandbox, the tool-description scan, `remote`, `ui` or `doctor`, so prefer the Python version.

## More

- [CONTRIBUTING.md](CONTRIBUTING.md): set up, run the tests, add a server profile
- [CHANGELOG.md](CHANGELOG.md): what changed in each version
- [manifests/](manifests): built-in server profiles, and `mcp-sentinel manifest-init` to write your own

MIT licensed. Not affiliated with Postmark, ActiveCampaign or Anthropic.
