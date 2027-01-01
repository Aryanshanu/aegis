# Policy reference: scopes, arguments and the command allowlist

How Aegis decides what an agent may touch. For measured results and what still gets through, see [BENCHMARKS.md](../BENCHMARKS.md).

**Scopes.** A scope that ends in `/`, `.` or `:` covers everything under it; any other scope covers that exact target and its `/` and `?` children.

> **Set `allowed_targets` when you onboard an agent.** It is deny by default: an agent with no listed target can call nothing. Use `["*"]` to allow any target except the protected system paths and, unless the token also carries the `net:internal` scope, loopback, link-local and private addresses (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `::1`, `fc00::/7`, `fe80::/10`, `localhost`). Cloud metadata addresses stay denied even with `net:internal`. Upgrading from 1.1.0 or earlier, where an empty list allowed anything? See [CHANGELOG.md](../CHANGELOG.md) and add targets to your token requests first.

**Arguments.** Paths, URLs and hosts inside the arguments are checked against `allowed_targets` as the target is (`argument_target_not_allowed:<field>`).

- A relative path is read from the namespace root (`finance/x.xlsx` is in `finance/`, not under the target). In shell, code and SQL tools it is relative to the working directory, and only `..`, `cd`, absolute paths, URLs and hosts count. List the directories and hosts those agents use, such as `"/srv/app/"`.
- Globs (`cat /etc/pass?d`, `/srv/app/[.][.]/x`), brace lists and paths a code tool builds from literals (`'/et' + 'c/hosts'`) are evaluated and checked. Measured results are in [BENCHMARKS.md](../BENCHMARKS.md#paths-urls-and-hosts-inside-arguments).
- A bare file name in a `file` or `path` field (`payroll.xlsx`) is checked as written, which refuses honest calls from agents scoped to a prefix that pass plain file names.
- Not caught: paths built from input, paths in other fields or built by code the checker cannot evaluate, and redirects.

Shell, code and SQL calls are parsed, not only pattern matched, but these are still denylists. [BENCHMARKS.md](../BENCHMARKS.md#what-still-gets-through) lists what still gets through. Use a read-only database account and a sandbox as well.

## Command allowlist (opt-in)

For agents that run commands, a denylist is the wrong default. Add `allowed_commands` to the token and its shell-like and code tools may run only what is listed:

```bash
curl -s -X POST localhost:8080/v1/tokens/mint -H "Authorization: Bearer $AEGIS_ADMIN_TOKEN" -d '{
  "agent_id": "build-agent", "allowed_tools": ["run_command"], "allowed_targets": ["*"], "max_risk": "high",
  "allowed_commands": ["ls", "cat", "grep",
    {"command": "git", "args": ["status", "diff ...", "log --oneline ..."]},
    {"command": "go",  "args": ["test ./...", "vet ./..."]},
    {"command": ">",   "args": ["out/*"]}]}'
```

- **Every command the call would run is checked**: each part of a pipeline, `&&`, `||`, `;`, subshells, `$(...)`, backticks, `<(...)`, `bash -c` strings, here-documents fed to a shell, the command behind `env`, `sudo`, `timeout`, `nice`, `xargs` and similar wrappers, and `find -exec`. One unlisted command denies the call with `command_not_allowed`.
- **Names match exactly.** `ls` does not allow `/bin/ls` or `./ls`. A command name built at run time, from an unknown variable or a glob, cannot be vetted and is denied.
- **Argument patterns** are optional. Each is a space-separated list of tokens matched one per argument: a literal matches itself; `*` and `?` glob within one argument but never match an option (`-x`), a `..` path segment or a value only known at run time; a final `...` allows more such arguments. With `args` set, the arguments must match one pattern; `""` allows none. Commands run by `xargs` must have no patterns, since their arguments arrive at run time.
- **Writing a file with `>`** needs a `">"` entry; its patterns match the file. `2>&1` and `/dev/null` are always allowed.
- **Also refused**: setting `PATH`, `LD_PRELOAD`, `BASH_ENV`, `GIT_SSH_COMMAND` and similar variables, `case` statements, arithmetic containing `$(...)`, options that make a listed program run another one (`git -c`, `tar --to-command`, `ssh -o ProxyCommand`, `sed`'s `e` command, `awk` pipes), and, for interpreters, code that starts a process or builds code at run time. A code tool counts as running its interpreter (`python`, `node`, `ruby`, `perl`, `php`, or `code` if the name says none), which must be listed.
- **Unset, nothing changes.** `[]` allows no command. Other tools are unaffected.

Listing a shell, interpreter, `make` or `npm` lets the agent run whatever script those are given; [BENCHMARKS.md](../BENCHMARKS.md#command-allowlist-opt-in) lists what the allowlist still lets through. Tools named `execute`, `run`, `run_script`, `run_process`, `spawn_process` and `pwsh` are treated as shells, so they also get the shell denylist without an allowlist.

