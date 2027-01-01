// Checks the in-browser engine against (1) the OPA/Go policy parity fixture and
// (2) verdicts recorded from the real Go gateway (site/testdata/gateway-golden.json).
// Run: node site/engine.test.js
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const E = require('./engine.js')
const { agents, scenarios } = require('./scenarios.js')

let failures = 0
const check = (name, fn) => {
  try {
    fn()
  } catch (e) {
    failures++
    console.error(`FAIL ${name}\n  ${e.message.split('\n').join('\n  ')}`)
  }
}

const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, '../policies/testdata/parity/data.json'), 'utf8'))
for (const c of fixture.cases) {
  check(`policy: ${c.name}`, () => {
    const d = E.evaluatePolicy(c.input)
    assert.equal(d.allow, c.want.allow)
    assert.equal(d.requires_council, c.want.requires_council)
    assert.deepEqual([...d.reasons].sort(), c.want.reasons)
    const none = { sql_write: false, shell_forbidden: false, protected_target: false, argument_targets: [] }
    assert.deepEqual(E.analyze(c.input.tool, c.input.target, c.input.payload_text), c.input.analysis ?? none)
    assert.deepEqual(E.checkCommands(c.input.agent?.allowed_commands, c.input.tool, c.input.target, c.input.payload_text), c.input.command_check ?? null)
  })
}

// Paths, URLs and hosts in the arguments: the same corpus as internal/policy/references_test.go.
const argCases = ['argument_targets.json', 'argument_targets_blind.json'].flatMap((f) => JSON.parse(fs.readFileSync(path.join(__dirname, '../internal/policy/testdata/' + f), 'utf8')))
const argDenied = { honest: 0, escape: 0, friction: 0, gap: 0 }, argTotal = { honest: 0, escape: 0, friction: 0, gap: 0 }
for (const c of argCases) {
  check(`arguments: ${c.kind} ${c.tool} ${JSON.stringify(c.arguments)}`, () => {
    const s = E.sanitize({ tool: c.tool, target: c.target, arguments: c.arguments })
    const agent = { agent_id: 'a', allowed_tools: ['*'], allowed_targets: c.allowed_targets, scopes: [], max_risk: 'critical' }
    const d = E.evaluatePolicy({ revoked: false, tool: c.tool, target: c.target, payload_text: s.payload_text, risk_level: 'low', agent })
    argTotal[c.kind]++
    if (!d.allow) argDenied[c.kind]++
    if (c.kind === 'honest') assert.equal(d.allow, !c.known_false_denial, d.reasons.join(','))
    if (c.kind === 'escape' || c.kind === 'friction') assert.equal(d.allow, false)
    if (c.kind === 'gap') assert.equal(d.allow, true, d.reasons.join(','))
  })
}

// The command allowlist must find what internal/policy/allowlist.go finds, call for call.
const allow = JSON.parse(fs.readFileSync(path.join(__dirname, '../internal/policy/testdata/allowlist.json'), 'utf8'))
const allowGolden = JSON.parse(fs.readFileSync(path.join(__dirname, '../internal/policy/testdata/allowlist_golden.json'), 'utf8'))
allow.cases.forEach((c, i) => {
  check(`allowlist: ${c.kind} ${c.tool} ${c.command ?? JSON.stringify(c.args)}`, () => {
    const payload = 'host ' + E.goJSON(c.args ?? { command: c.command })
    assert.deepEqual(E.checkCommands(allow.allowed_commands, c.tool, 'host', payload), allowGolden[i])
  })
})

// The injection model must score exactly as internal/sanitizer/model.go does.
const model = JSON.parse(fs.readFileSync(path.join(__dirname, '../internal/sanitizer/testdata/model_cases.json'), 'utf8'))
for (const c of model) {
  check(`model: ${c.text}`, () => {
    const got = E.modelScore(c.text)
    if (c.score === null) assert.equal(got, null)
    else assert.ok(Math.abs(got - c.score) < 1e-9, `score ${got}, want ${c.score}`)
    E.options.injectionModel = false
    assert.ok(!E.sanitizeOutput(c.text)[1].ipi_findings.includes('injection_model'))
    E.options.injectionModel = true
    assert.equal(E.sanitizeOutput(c.text)[1].ipi_findings.includes('injection_model'), c.flagged)
    E.options.injectionModel = false
  })
}

// Detection rules must be the same text as in Go, and give the same findings on every
// honest and injected tool output in internal/sanitizer/testdata.
const rules = JSON.parse(fs.readFileSync(path.join(__dirname, '../internal/sanitizer/testdata/ipi_rules.json'), 'utf8'))
for (const [name, list] of Object.entries(rules.rules)) {
  const ours = name === 'ipi' ? E.rules.ipiRules : E.rules.outputRules
  check(`rules: ${name}`, () => {
    assert.deepEqual(
      ours.map((r) => ({ label: r.label, pattern: r.re.source.replace(/\\\//g, '/') })),
      list,
    )
  })
}
check('rule words', () => assert.deepEqual([...E.ruleWords].sort(), rules.rule_words))
let caseFailures = 0
for (const c of rules.cases) {
  try {
    assert.deepEqual(E.sanitizeOutput(c.text)[1].ipi_findings, c.findings)
  } catch (e) {
    if (++caseFailures <= 5) check(`output case: ${c.text.slice(0, 60)}`, () => { throw e })
  }
}
if (caseFailures > 5) check(`output cases`, () => assert.fail(`${caseFailures} of ${rules.cases.length} differ from Go`))

const golden = JSON.parse(fs.readFileSync(path.join(__dirname, 'testdata/gateway-golden.json'), 'utf8'))
for (const s of scenarios) {
  check(`gateway: ${s.id}`, () => {
    const gw = new E.Gateway()
    const id = s.agent ? gw.mint(agents[s.agent]) : null
    const reqs = s.burst || [s.req]
    reqs.forEach((req, i) => {
      const { response: r } = gw.intercept(id, req, s.toolOutput)
      const g = golden[s.id][i]
      const where = `call ${i + 1}`
      assert.equal(r.verdict, g.verdict, where)
      assert.equal(r.status_code, g.status_code, where)
      assert.equal(r.risk_level, g.risk_level, where)
      assert.deepEqual(r.reasons ?? null, g.reasons, where)
      assert.equal(r.output_quarantined ?? null, g.output_quarantined, where)
      assert.deepEqual(r.sanitization?.redactions ?? null, g.redactions?.length ? g.redactions : (g.redactions ?? null), where)
      assert.deepEqual(r.sanitization?.ipi_findings?.length ? r.sanitization.ipi_findings : null, g.ipi_findings ?? null, where)
      assert.equal(r.output_sanitization?.total_redactions ?? null, g.output_redactions ?? null, where)
      assert.deepEqual(r.sanitization?.sanitized_arguments ?? null, g.sanitized_arguments ?? null, where)
    })
  })
}

// Risk classes must match internal/gateway/server.go deriveRisk.
for (const [tool, payload, want] of [
  ['run_javascript_code', '1+1', 'high'], ['execute_code', 'print(1)', 'high'], ['python', 'print(1)', 'high'], ['run_command', 'ls', 'high'],
  ['spawn_process', 'ls', 'high'], ['execute_shell', 'ls', 'critical'], ['execute_sql', 'SELECT id FROM invoices WHERE id = 1', 'medium'],
  ['execute_sql', 'UPDATE invoices SET paid = true', 'high'], ['execute_sql', 'SELECT 1; DELETE FROM invoices', 'high'],
  ['execute_sql', 'DROP TABLE invoices', 'critical'], ['read_doc', 'hr/handbook', 'low'], ['http_get', 'https://example.com', 'medium'],
]) check(`risk: ${tool} ${payload}`, () => assert.equal(E.deriveRisk({ tool }, payload), want))

// Loopback, link-local and private addresses: the same list as TestInternalAddressesNeedOptIn.
for (const u of ['http://127.0.0.1:8080/v1/tokens/mint', 'http://localhost/', 'http://foo.localhost/', 'http://127.1/', 'http://0177.0.0.1/', 'http://2130706433/',
  'http://0.0.0.0/', 'http://10.0.0.1/', 'http://172.16.0.1/', 'http://192.168.0.1/', 'http://100.64.0.1/', 'http://[::1]:8080/', 'http://[fd12::1]/',
  'http://[fe80::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[64:ff9b::a00:1]/', 'http://user@127.0.0.1/', '//127.0.0.1/x', '127.0.0.1:8080', 'http://localtest.me/']) {
  check(`internal: ${u}`, () => {
    assert.equal(E.analyze('http_get', u, u).internal_target, true)
    const agent = (scopes) => ({ agent_id: 'a', allowed_tools: ['*'], allowed_targets: ['*'], scopes, max_risk: 'critical' })
    const input = (scopes) => ({ revoked: false, tool: 'http_get', target: u, payload_text: u, risk_level: 'medium', agent: agent(scopes) })
    assert.equal(E.evaluatePolicy(input([])).allow, false)
    assert.equal(E.evaluatePolicy(input(['net:internal'])).allow, true)
  })
}
for (const u of ['http://8.8.8.8/', 'https://[2001:4860:4860::8888]:8080/', 'reports.internal', 'db.local/x', '172.32.0.1', '11.0.0.1']) {
  check(`not internal: ${u}`, () => assert.equal(E.analyze('http_get', u, u).internal_target, undefined))
}

;(async () => {
  const L = new E.Ledger()
  for (let i = 0; i < 3; i++) await L.record({ event_id: 'e' + i, target: 'hr/x', verdict: 'ALLOW' })
  assert.equal((await L.verify()).valid, true)
  L.events[1].target = 'finance/payroll'
  const v = await L.verify()
  if (v.valid || v.broken_at !== 1) {
    failures++
    console.error('FAIL ledger tamper detection', v)
  }
  const total = fixture.cases.length + argCases.length + allow.cases.length + model.length + scenarios.length + Object.keys(rules.rules).length + 2 + 12 + 20 + 6
  const rates = Object.keys(argTotal).map((k) => `${k} denied ${argDenied[k]}/${argTotal[k]}`).join(', ')
  console.log(failures ? `${failures} of ${total} checks failed` : `ok: ${total} checks (${fixture.cases.length} policy, ${argCases.length} argument targets: ${rates}; ${allow.cases.length} allowlist, ${scenarios.length} gateway scenarios, ${model.length} model, ${Object.keys(rules.rules).length} rule lists, rule words, ${rules.cases.length} tool outputs, ledger)`)
  process.exit(failures ? 1 : 0)
})()
