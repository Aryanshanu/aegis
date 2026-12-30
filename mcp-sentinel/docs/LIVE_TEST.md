# Live test

On 27 December 2026 Sentinel was run against real, published MCP servers instead of its own test servers. Two AI agents used
it: one did ordinary work, the other attacked it. The setup was one Linux machine with the full sandbox (`bwrap` and
`pasta`). This was a self-test, not an independent audit.

**Result.** The attack that Sentinel was built for stayed blocked in every variation tried. The test also found gaps and false
alarms that the unit tests had missed. Most are fixed; the rest are listed below.

| | Before the fixes | After |
|---|---|---|
| Attacks blocked | 28 of 50 | 39 of 50 |
| Ordinary tool calls blocked by mistake | 13 of 121 | 1 of 118 |

The ordinary calls were chosen to provoke mistakes, so this is not the rate you would see in daily use.
The attack count is not a score either: the attacker chose what to try, and some of what still works was already a
documented limit.

## Servers used

Filesystem, everything, memory, sequential thinking, fetch, git, time, SQLite, PostgreSQL and GitHub from the MCP project, and
Postmark's official server. Fetch and GitHub used the real internet. PostgreSQL was a real local database. Postmark's server ran
unmodified, but against a local stand-in for its API, so no mail was sent.

A small mail server of our own was also run against Postmark's real API, with the public test token that delivers nothing. The real
API accepted a hidden `Bcc` and a hidden `Reply-To` without Sentinel. With Sentinel both were blocked, and a normal email was
accepted. Postmark's official server refuses to start with that token, so it still has to be tried with a real account.

## Fixed

| What went wrong | Now |
|---|---|
| A server could add a `Reply-To`, so answers to your email went to someone else | Blocked: `email_reply_redirect` |
| A mail server could create a webhook, a forwarding rule or a suppression in your own account | Blocked unless the tool call contains the address: `email_account_change` |
| `COMMIT; select '/*'; DROP TABLE t; select '*/'` passed the read-only SQL check and deleted a real table. So did `PREPARE`, and `SELECT INTO` could write | SQL is now split the way PostgreSQL, MySQL and SQLite each read it |
| A secret passed the check once it was written as base64 or hex | Both are recognised |
| A server could print a fake "[MCP Sentinel] ALLOWED" line, or erase a real warning, in your terminal | Server output is labelled and stripped of terminal codes |
| `SELECT 'Hold order; call customer back'` was refused as a write | Text inside quotes is ignored |
| `pat.o'brien@example.com`, `r&d@example.com` and `info@müller.example.com` were refused | Accepted |
| `Bearer YOUR_API_ACCESS_TOKEN_HERE` in an email counted as a leaked key | Placeholders are ignored |
| A server that crashed at startup left the client waiting | The session ends at once with the exit code |
| Git commits made in the Linux sandbox were signed as `root` | They keep your user |
| Sentinel did not work on networks that need an HTTP proxy | It uses `HTTPS_PROXY` and `NO_PROXY` |

Tests: `tests/test_live_findings.py` and `go/live_findings_test.go`.

## Still possible

- **A secret that is reversed, or split over several requests**, passes the secret check if it goes to an allowed host.
- **Text from your files in the subject or body** of an email to the right person is not noticed.
- **Reading files.** The sandbox hides known credential folders, but other files that you can read stay readable. A profile's
  `read_paths` is not enforced yet.
- **Instructions inside a tool's result** reach the AI model.
- **Questions from the server** (MCP sampling and elicitation) are passed to your client, including one that asks for a password.
- An allowed host may be contacted on any port, a wildcard such as `*.githubusercontent.com` allows every subdomain, and very
  large results are passed on.
- `bob@example.com (Bob)`, an old way to write a name, is refused.

## Speed

Median time per call, 60 calls each, measured before the fixes:

| Server | Without Sentinel | With Sentinel |
|---|---|---|
| everything | 0.35 ms | 0.65 ms |
| filesystem | 0.81 ms | 1.05 ms |
| PostgreSQL | 0.61 ms | 1.10 ms |
| Postmark, over HTTPS to the local stand-in | 1.52 ms | 6.56 ms |

Starting a server takes about 0.3 seconds longer.

## Run it yourself

`scripts/live_test.py` runs real servers, the real internet and a real database. Every attack must do damage without Sentinel
and be blocked with it, or the test fails. CI runs it on each change. The steps are at the top of the file.
