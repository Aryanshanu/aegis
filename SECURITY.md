# Security Policy

## Reporting a Vulnerability
Because Project Aegis is a Zero-Trust security gateway for autonomous AI agents, we take security vulnerabilities seriously.

**Please do not open public GitHub Issues for undisclosed security vulnerabilities.**

Instead:
1. Use **GitHub Private Vulnerability Reporting** (`Security` -> `Report a vulnerability`), or
2. Email the maintainers directly with:
   - Affected component (`gateway`, `sanitizer`, `policy`, `council`, `killswitch`, or `integrations`)
   - Minimal reproduction payload or Rego/Go test case
   - Assessed impact (e.g., policy bypass, IPI smuggling, JWT forgery, DoS)

We aim to acknowledge reports within 48 hours and provide a patched release + advisory as quickly as possible.

## Supported Versions
| Version | Supported |
| --- | --- |
| `1.x` | Yes |
| `< 1.0` | No |

## Security model

Aegis treats every agent as an untrusted, privileged service account. What it guarantees,
and what it does not:

| Guarantee | How it is enforced |
| --- | --- |
| An agent only reaches tools and targets in its token | OPA policy with an embedded Go twin; both pass one shared fixture |
| Agents cannot weaken their own checks | `risk_hint` only escalates; `upstream_url` is allow-listed; redirects are refused |
| Protective components fail closed | OPA errors, empty or unreachable council, unknown risk ceilings all deny |
| A compromised agent is cut off quickly | Kill switch revokes the agent and the exact token in well under 50 ms; Kubernetes mode quarantines its pods at the network layer |
| The control plane is not an attack surface | Admin token on every management route; strong secrets enforced at startup |
| The audit trail is tamper-evident | SHA-256 chain over every field, append-only triggers and checkpoints, `/v1/audit/verify` over the whole PostgreSQL ledger |

**Limits.** Prompt-injection detection is pattern-based with evasion normalisation; it raises
the cost of attacks but cannot catch every paraphrase, which is why high-risk calls also go to
the LLM Council and why policy, not detection, is the primary control. Redaction is regex-based
and will miss secrets with no recognisable shape. Without Redis, revocations are per replica.
An operator with database owner rights can bypass the append-only triggers; the hash chain
makes that detectable, not impossible. `/v1/audit/verify` walks every chain in PostgreSQL from
genesis and detects edited, deleted, inserted and reordered records. Deletion of the newest records
is detected against the gateway's own record of what it wrote and against stored checkpoints (every
100 records and on shutdown). Two gaps remain: newest records written after the last checkpoint and
deleted while the gateway was down, and a database owner who rewrites the ledger and its checkpoints
together. Pass a head hash kept outside the database as `anchor=` to close both. Without PostgreSQL
the gateway keeps only its newest 500 records, so only those can be verified. A token with `"*"` in `allowed_targets` may name any
target except the protected system paths. The SQL and shell rules are regular expressions, not
parsers: quoting and encoding tricks can get past them. Revocation is checked when a request
arrives and again just before the tool runs; a call already forwarded is not cancelled.
