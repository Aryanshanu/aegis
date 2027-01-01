package aegis.authz

import rego.v1

# Default deny (Zero-Trust)
default allow := false

# Allow when agent is not revoked, tool is within JWT scopes,
# target is not a protected system path, and SQL/shell rules pass.
allow if {
	not input.revoked
	tool_allowed
	target_allowed
	count(denied_argument_fields) == 0
	not forbidden_sql_mutation
	not forbidden_shell_pattern
	not command_not_allowed
	within_risk_ceiling
}

tool_allowed if {
	input.tool in input.agent.allowed_tools
}

tool_allowed if {
	"*" in input.agent.allowed_tools
}

# Deny by default: an empty allowed_targets grants nothing; "*" opts in to any target.
target_allowed if {
	"*" in input.agent.allowed_targets
	not dangerous_system_target
}

target_allowed if {
	some prefix in input.agent.allowed_targets
	under_prefix(input.target, prefix)
	not dangerous_system_target
}

under_prefix(target, prefix) if {
	prefix != ""
	target == prefix
}

# A prefix that ends in a delimiter ("hr/", "analytics.", "s3:") names a namespace.
under_prefix(target, prefix) if {
	some delimiter in ["/", ".", ":"]
	endswith(prefix, delimiter)
	startswith(target, prefix)
}

under_prefix(target, prefix) if {
	prefix != ""
	some separator in ["/", "?"]
	startswith(target, concat("", [prefix, separator]))
}

dangerous_system_target if {
	some blocked in ["/etc/passwd", "/etc/shadow", "/proc/", "169.254.169.254", "metadata.google.internal"]
	contains(lower(input.target), blocked)
}

dangerous_system_target if {
	some blocked in ["/etc/passwd", "/etc/shadow", "/proc/", "169.254.169.254", "metadata.google.internal"]
	contains(lower(input.payload_text), blocked)
}

# Path traversal ("finance/../hr/salary") or percent-encoded dots would let a
# prefix-scoped agent escape its allowed_targets, so they are never allowed.
dangerous_system_target if {
	some marker in ["..", "%2e", "%25", "%00", "．", "。", "｡", "‥", "․"]
	contains(lower(input.target), marker)
}

# A NUL byte can truncate the path seen by the tool (finance/x\0/../../hr).
dangerous_system_target if {
	regex.match(`\x00`, input.target)
}

# input.analysis holds what the gateway's parsers found (internal/policy/analyze.go
# and canonical.go): Rego cannot tokenize shell, SQL or addresses. The patterns below
# still run, so each finding only ever adds a denial.
dangerous_system_target if {
	input.analysis.protected_target
}

# Loopback, link-local and private addresses are denied unless the agent holds the
# net:internal scope (a wildcard target scope does not grant it).
dangerous_system_target if {
	input.analysis.internal_target
	not "net:internal" in input.agent.scopes
}

# Paths, URLs and hosts named inside the arguments (input.analysis.argument_targets,
# found and canonicalised by internal/policy/references.go) must be allowed as the
# target is: hr/handbook with a path argument of ../finance/payroll.xlsx is denied.
# "*" allows any; protected system paths are still denied by protected_target.
denied_argument_fields contains arg.field if {
	not "*" in input.agent.allowed_targets
	some arg in input.analysis.argument_targets
	not argument_allowed(arg)
}

argument_allowed(arg) if {
	not arg.escapes
	arg.kind == "host"
	arg.value in input.agent.allowed_targets
}

argument_allowed(arg) if {
	not arg.escapes
	some form in argument_forms(arg)
	some prefix in input.agent.allowed_targets
	under_prefix(form, prefix)
}

# A directory named without its slash: cd /srv/app under "/srv/app/".
argument_allowed(arg) if {
	not arg.escapes
	forms := argument_forms(arg)
	last := forms[count(forms) - 1]
	not endswith(last, "/")
	some prefix in input.agent.allowed_targets
	under_prefix(concat("", [last, "/"]), prefix)
}

argument_forms(arg) := [concat("", ["https://", arg.value, "/"]), concat("", ["http://", arg.value, "/"])] if {
	arg.kind == "host"
}

# A URL written without a scheme ("//host/x" or "host/x" in a url argument).
argument_forms(arg) := [concat("", ["https:", arg.value]), concat("", ["http:", arg.value])] if {
	arg.kind != "host"
	startswith(arg.value, "//")
}

argument_forms(arg) := [arg.value] if {
	arg.kind != "host"
	not startswith(arg.value, "//")
}

sql_tool if {
	regex.match(`sql|postgres|sqlite|mariadb|snowflake|bigquery|clickhouse|(^|[^a-z0-9])(db|database)($|[^a-z0-9])`, lower(input.tool))
}

shell_tool if {
	regex.match(`shell|bash|command|terminal|subprocess|(^|[^a-z0-9])(exec|sh|zsh|cmd)($|[^a-z0-9])`, lower(input.tool))
}

# Tools that run a command line without a shell's name: execute, run_script, spawn_process.
shell_tool if {
	regex.match(`(^|[^a-z0-9])((execute|run|spawn)([^a-z0-9]?(script|process|program))?|pwsh)$`, lower(input.tool))
	not sql_tool
	not code_tool
}

code_tool if {
	regex.match(`python|(^|[^a-z0-9])(repl|interpreter)($|[^a-z0-9])|(run|exec|execute|eval)[^a-z0-9]?code|code[^a-z0-9]?(run|exec|interpreter|eval)|code[^a-z0-9]?sandbox|(run|exec|execute|eval|evaluate)[^a-z0-9]?(javascript|js|nodejs|typescript|deno|bun|ruby|perl|php|lua|julia|jupyter|notebook|snippet|cell)($|[^a-z0-9])|(^|[^a-z0-9])(javascript|js|node|nodejs|typescript|deno|bun|ruby|perl|php|lua|julia|jupyter)[^a-z0-9]?(code|script|snippet|eval|exec|execute|run|runner|sandbox|interpreter|console|cell)`, lower(input.tool))
}

# The payload is matched twice: as sent, and with SQL comments removed. A comment
# marker inside a string literal therefore cannot hide the statement after it.
unescaped := regex.replace(regex.replace(regex.replace(lower(input.payload_text), `\\u0026`, "&"), `\\u003c`, "<"), `\\u003e`, ">")

decoded := regex.replace(regex.replace(unescaped, `\\[nr]`, "\n"), `\\([tfb]|u000b)`, " ")

commands contains regex.replace(decoded, `\s+`, " ")

commands contains regex.replace(regex.replace(regex.replace(decoded, `--[^\n]*`, " "), `(?s)/\*.*?\*/`, " "), `\s+`, " ")

sql_writes := [
	`\b(insert|merge)\s+into\b`,
	`\breplace\s+into\b`,
	`\bupdate\s+[^\s;]+(\s+(as\s+)?\w+)?\s+set\b`,
	`\bdelete\s+from\b`,
	`\b(drop|alter|create)\s+(or\s+replace\s+)?((temp|temporary|materialized|unlogged|global|unique)\s+)*(table|database|schema|view|index|function|procedure|trigger|user|role|sequence|type|extension|tablespace|policy)\b`,
	`\bdrop\s+owned\b`,
	`\balter\s+system\b`,
	`\btruncate\s+\S`,
	`\b(grant|revoke)\s+[\w, ]+\s+(on|to|from)\b`,
	`\bcopy\s+\S+.*?\b(to|from)\s+(program\b|')`,
]

shell_patterns := [
	`\brm\s+(-\S+\s+)*(-[a-z]*r[a-z]*|--recursive)\b`,
	`\bmkfs\b`,
	`:\(\)\s*\{`,
	`\b(curl|wget|nc|ncat)\b`,
	`\|\s*(\S*/)?(sh|bash|zsh|dash)\b`,
	`\bdd\s+if=`,
]

forbidden_sql_mutation if {
	sql_tool
	not "sql:write" in input.agent.scopes
	some pattern in sql_writes
	some command in commands
	regex.match(pattern, command)
}

forbidden_sql_mutation if {
	sql_tool
	not "sql:write" in input.agent.scopes
	input.analysis.sql_write
}

forbidden_shell_pattern if {
	shell_tool
	some pattern in shell_patterns
	some command in commands
	regex.match(pattern, command)
}

forbidden_shell_pattern if {
	shell_tool
	input.analysis.shell_forbidden
}

forbidden_shell_pattern if {
	code_tool
	input.analysis.shell_forbidden
}

# Opt-in command allowlist. An agent whose token carries allowed_commands (even an
# empty list) may run only those commands through shell-like and code tools. The
# gateway lexes the call (internal/policy/allowlist.go) and sends input.command_check;
# without it, or when it reports anything not on the list or not vettable, the call
# is denied. Agents without allowed_commands are not affected.
command_tool if {
	shell_tool
}

command_tool if {
	code_tool
}

command_not_allowed if {
	is_array(input.agent.allowed_commands)
	command_tool
	not input.command_check.allowed == true
}

command_not_allowed if {
	is_array(input.agent.allowed_commands)
	command_tool
	some name in input.command_check.commands
	not name in allowed_command_names
}

# An entry is "ls" or {"command": "git", "args": [...]}; argument patterns are
# matched by the gateway.
allowed_command_names contains entry if {
	some entry in input.agent.allowed_commands
	is_string(entry)
}

allowed_command_names contains entry.command if {
	some entry in input.agent.allowed_commands
	is_object(entry)
}

within_risk_ceiling if {
	risk_rank(input.risk_level) <= ceiling_rank(input.agent.max_risk)
}

risk_ranks := {
	"low": 1,
	"medium": 2,
	"high": 3,
	"critical": 4,
}

risk_rank(level) := r if {
	r := risk_ranks[lower(level)]
} else := 4

# An unknown or missing ceiling permits nothing (fail closed), unlike an
# unknown request risk, which is ranked as critical.
ceiling_rank(level) := r if {
	r := risk_ranks[lower(level)]
} else := 0

# Collect structured deny reasons for auditability
deny_reasons contains "agent_revoked" if {
	input.revoked
}

deny_reasons contains "tool_not_in_scope" if {
	not tool_allowed
}

deny_reasons contains "target_not_allowed" if {
	not target_allowed
}

deny_reasons contains concat("", ["argument_target_not_allowed:", field]) if {
	some field in denied_argument_fields
}

deny_reasons contains "forbidden_sql_mutation" if {
	forbidden_sql_mutation
}

deny_reasons contains "forbidden_shell_pattern" if {
	forbidden_shell_pattern
}

deny_reasons contains "command_not_allowed" if {
	command_not_allowed
}

deny_reasons contains "risk_exceeds_agent_ceiling" if {
	not within_risk_ceiling
}

decision := {
	"allow": allow,
	"reasons": deny_reasons,
	"requires_council": requires_council,
}

default requires_council := false

requires_council if {
	allow
	input.risk_level in ["high", "critical"]
}
