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
