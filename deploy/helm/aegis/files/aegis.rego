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
	not forbidden_sql_mutation
	not forbidden_shell_pattern
	within_risk_ceiling
}

tool_allowed if {
	input.tool in input.agent.allowed_tools
}

tool_allowed if {
	"*" in input.agent.allowed_tools
}

# Target allowlist check when agent specifies allowed_targets
target_allowed if {
	count(input.agent.allowed_targets) == 0
	not dangerous_system_target
}

target_allowed if {
	some prefix in input.agent.allowed_targets
	startswith(input.target, prefix)
	not dangerous_system_target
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
	some marker in ["..", "%2e", "%00"]
	contains(lower(input.target), marker)
}

# A NUL byte can truncate the path seen by the tool (finance/x\0/../../hr).
dangerous_system_target if {
	regex.match(`\x00`, input.target)
}

forbidden_sql_mutation if {
	input.tool == "execute_sql"
	not "sql:write" in input.agent.scopes
	some kw in ["drop table", "drop database", "truncate ", "delete from", "alter table", "grant all"]
	contains(lower(input.payload_text), kw)
}

forbidden_shell_pattern if {
	input.tool in ["execute_shell", "run_command", "bash"]
	some pat in ["rm -rf /", "mkfs.", ":(){:|:&};:", "curl ", "wget ", "| sh", "| bash", "nc -e"]
	contains(lower(input.payload_text), pat)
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

deny_reasons contains "forbidden_sql_mutation" if {
	forbidden_sql_mutation
}

deny_reasons contains "forbidden_shell_pattern" if {
	forbidden_shell_pattern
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
