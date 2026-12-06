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
