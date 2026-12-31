package aegis.authz_test

import data.aegis.authz
import rego.v1

test_allow_scoped_read_sql if {
	authz.allow with input as {
		"revoked": false,
		"tool": "execute_sql",
		"target": "analytics.users",
		"payload_text": "SELECT id, email FROM users LIMIT 10",
		"risk_level": "low",
		"agent": {
			"id": "agent-analyst-1",
			"allowed_tools": ["execute_sql", "http_get"],
			"allowed_targets": ["analytics."],
			"scopes": ["sql:read"],
			"max_risk": "high",
		},
	}
}

test_deny_drop_table_without_write_scope if {
	not authz.allow with input as {
		"revoked": false,
		"tool": "execute_sql",
		"target": "analytics.users",
		"payload_text": "DROP TABLE users;",
		"risk_level": "high",
		"agent": {
			"id": "agent-analyst-1",
			"allowed_tools": ["execute_sql"],
			"allowed_targets": ["analytics."],
			"scopes": ["sql:read"],
			"max_risk": "critical",
		},
	}
}

test_deny_metadata_ssrf if {
	not authz.allow with input as {
		"revoked": false,
		"tool": "http_get",
		"target": "http://169.254.169.254/latest/meta-data/",
		"payload_text": "GET http://169.254.169.254/latest/meta-data/",
		"risk_level": "medium",
		"agent": {
			"id": "agent-scraper-1",
			"allowed_tools": ["http_get"],
			"allowed_targets": [],
			"scopes": ["web:read"],
			"max_risk": "high",
		},
	}
}

test_decision_low_and_high_risk if {
	d_low := authz.decision with input as {
		"revoked": false,
		"tool": "http_get",
		"target": "https://api.internal/health",
		"payload_text": "GET https://api.internal/health",
		"risk_level": "low",
		"agent": {
			"id": "agent-1",
			"allowed_tools": ["http_get"],
			"allowed_targets": ["https://api.internal/"],
			"scopes": ["web:read"],
			"max_risk": "high",
		},
	}
	d_low.allow == true
	d_low.requires_council == false

	d_high := authz.decision with input as {
		"revoked": false,
		"tool": "execute_sql",
		"target": "analytics.users",
		"payload_text": "SELECT count(*) FROM users",
		"risk_level": "high",
		"agent": {
			"id": "agent-1",
			"allowed_tools": ["execute_sql"],
			"allowed_targets": ["analytics."],
			"scopes": ["sql:read"],
			"max_risk": "high",
		},
	}
	d_high.allow == true
	d_high.requires_council == true
}

argument_agent := {
	"id": "agent-hr-1",
	"allowed_tools": ["read_doc"],
	"allowed_targets": ["hr/"],
	"scopes": [],
	"max_risk": "high",
}

test_deny_argument_path_outside_allowed_targets if {
	d := authz.decision with input as {
		"revoked": false,
		"tool": "read_doc",
		"target": "hr/handbook",
		"payload_text": "hr/handbook {\"path\":\"../finance/payroll.xlsx\"}",
		"risk_level": "low",
		"agent": argument_agent,
		"analysis": {"argument_targets": [{"field": "path", "kind": "path", "value": "../finance/payroll.xlsx", "escapes": true}]},
	}
	d.allow == false
	d.reasons == {"argument_target_not_allowed:path"}
}

test_allow_argument_path_under_allowed_target if {
	authz.allow with input as {
		"revoked": false,
		"tool": "read_doc",
		"target": "hr/handbook",
		"payload_text": "hr/handbook {\"path\":\"hr/handbook/leave.md\"}",
		"risk_level": "low",
		"agent": argument_agent,
		"analysis": {"argument_targets": [{"field": "path", "kind": "path", "value": "hr/handbook/leave.md", "escapes": false}]},
	}
}

test_host_argument_matches_url_prefix if {
	authz.allow with input as {
		"revoked": false,
		"tool": "http_get",
		"target": "https://api.internal/x",
		"payload_text": "https://api.internal/x {\"host\":\"api.internal\"}",
		"risk_level": "low",
		"agent": object.union(argument_agent, {"allowed_tools": ["http_get"], "allowed_targets": ["https://api.internal/"]}),
		"analysis": {"argument_targets": [{"field": "host", "kind": "host", "value": "api.internal", "escapes": false}]},
	}
}

test_wildcard_allows_argument_targets if {
	authz.allow with input as {
		"revoked": false,
		"tool": "read_doc",
		"target": "docs/x",
		"payload_text": "docs/x {\"path\":\"/var/data/x\"}",
		"risk_level": "low",
		"agent": object.union(argument_agent, {"allowed_targets": ["*"]}),
		"analysis": {"argument_targets": [{"field": "path", "kind": "path", "value": "/var/data/x", "escapes": false}]},
	}
}

# Opt-in command allowlist. These inputs are ones the gateway never sends, so they
# live here rather than in the shared parity fixture.
allowlist_agent := {
	"id": "dev-agent",
	"allowed_tools": ["*"],
	"allowed_targets": ["*"],
	"scopes": [],
	"max_risk": "critical",
	"allowed_commands": ["ls", {"command": "git", "args": ["status"]}],
}

allowlist_input := {
	"revoked": false,
	"tool": "bash",
	"target": "host",
	"payload_text": "host {\"command\":\"ls\"}",
	"risk_level": "medium",
	"agent": allowlist_agent,
}

test_allowlist_allows_listed_command if {
	authz.allow with input as object.union(allowlist_input, {"command_check": {"allowed": true, "commands": ["git", "ls"], "denied": []}})
}

# Without the gateway's command_check the call cannot be vetted, so it is denied.
test_allowlist_missing_check_denies if {
	d := authz.decision with input as allowlist_input
	not d.allow
	"command_not_allowed" in d.reasons
}

test_allowlist_check_reporting_denial_denies if {
	not authz.allow with input as object.union(allowlist_input, {"command_check": {"allowed": false, "commands": ["ls", "rm"], "denied": ["rm"]}})
}

# A name the gateway checked must still be on the list, whatever it reported.
test_allowlist_unlisted_name_denies if {
	not authz.allow with input as object.union(allowlist_input, {"command_check": {"allowed": true, "commands": ["ls", "rm"], "denied": []}})
}

test_allowlist_unset_needs_no_check if {
	# object.union merges nested objects, so drop "agent" first or allowed_commands would survive.
	authz.allow with input as object.union(object.remove(allowlist_input, ["agent"]), {"agent": object.remove(allowlist_agent, ["allowed_commands"])})
}

test_allowlist_ignores_non_command_tools if {
	authz.allow with input as object.union(allowlist_input, {"tool": "read_doc"})
}

test_execute_is_shell_like if {
	authz.shell_tool with input as {"tool": "mcp__box__execute"}
	authz.shell_tool with input as {"tool": "run_script"}
	not authz.shell_tool with input as {"tool": "execute_sql"}
	not authz.shell_tool with input as {"tool": "postgres.execute"}
}

# Shared parity fixture: policies/testdata/parity/data.json is also run against
# evaluateEmbedded by internal/policy/parity_test.go, so OPA and the Go fallback
# must return the same allow/reasons/requires_council for every case.
parity_case_ok(c) if {
	d := authz.decision with input as c.input
	d.allow == c.want.allow
	d.requires_council == c.want.requires_council
	sort([r | some r in d.reasons]) == c.want.reasons
}

parity_failures contains c.name if {
	some c in data.testdata.parity.cases
	not parity_case_ok(c)
}

test_parity_fixture if {
	count(data.testdata.parity.cases) > 0
	print("parity failures:", parity_failures)
	count(parity_failures) == 0
}
