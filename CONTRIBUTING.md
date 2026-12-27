# Contributing

Bug reports, bypasses, server profiles and documentation fixes are all welcome. Report bypasses privately first, as described
in [SECURITY.md](SECURITY.md).

## Set up

```bash
git clone https://github.com/Aryanshanu/mcp-sentinel
cd mcp-sentinel
python -m pip install -e ".[tls]"
python -m unittest discover -s tests
cd go && go vet ./... && go test ./...
```

You need Python 3.10+, and Go 1.22+ for the Go version. On Linux, install `bubblewrap` and `passt` to run the sandbox tests.

## Rules for changes

1. **A security fix comes with a test that fails without it.** Put bypasses in `tests/test_bypass_regressions.py`.
2. **Block what you cannot read.** An unparseable email body or tool list is refused, not treated as empty.
3. **Keep the core free of dependencies.** Python's standard library only, with `cryptography` optional.
4. **Say what is not covered.** If a change has a limit, add it to the README and `docs/THREAT_MODEL.md`.
5. **Use fake data in tests**: `example.com` and `.example` addresses, dummy tokens, local servers.
6. If a check exists in both versions, change `sentinel/` and `go/` together.

## Add an attack

Write it in [`lab/`](lab/README.md#add-an-attack). If it gets past the current version, report it privately first.

## Add a server profile

Run `mcp-sentinel manifest-init --name my-server --allow-host api.example.com --allow-env API_KEY --out manifests/my-server.json`,
then trim it to the least the server needs. In the pull request, say which server version you ran it with and what you tried.

## Where things are

| Path | Purpose |
|---|---|
| `sentinel/pinning.py`, `launchers.py` | Approval and change detection |
| `sentinel/proxy.py`, `toolscan.py` | Traffic between client and server |
| `sentinel/egress.py`, `payloads.py`, `invariants.py` | Outgoing requests and the rules on them |
| `sentinel/broker.py` | Credential placeholders |
| `sentinel/sandbox.py` | Linux, macOS and Docker isolation |
| `sentinel/remote.py`, `ui.py`, `localhttp.py` | Local HTTP services |
| `lab/` | The bad server and the nine attacks. [How to add one](lab/README.md#add-an-attack) |
| `go/` | The Go version |
| `site/`, `scripts/build_site.py` | The project page. Preview: `python scripts/build_site.py _site && python -m http.server -d _site` |

By contributing you agree that your work is released under the [MIT License](LICENSE).
