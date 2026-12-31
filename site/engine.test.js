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
    const none = { sql_write: false, shell_forbidden: false, protected_target: false }
    assert.deepEqual(E.analyze(c.input.tool, c.input.target, c.input.payload_text), c.input.analysis ?? none)
  })
}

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
  const total = fixture.cases.length + model.length + scenarios.length + 1
  console.log(failures ? `${failures} of ${total} checks failed` : `ok: ${total} checks (${fixture.cases.length} policy, ${scenarios.length} gateway scenarios, ${model.length} model, ledger)`)
  process.exit(failures ? 1 : 0)
})()
