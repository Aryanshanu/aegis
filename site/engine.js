/*
 * Aegis in-browser engine.
 *
 * A JavaScript port of the gateway's decision pipeline, used by the interactive
 * console on the project site. It mirrors, rule for rule:
 *   internal/sanitizer/sanitizer.go   (DLP + prompt-injection detection)
 *   internal/gateway/server.go        (risk classification, pipeline order)
 *   internal/policy/opa.go            (embedded policy, kept in parity with policies/aegis.rego)
 *   internal/anomaly/tracker.go       (velocity, loops, token budget, drift, repeated denials)
 *   internal/council/council.go       (the deterministic local-skeptic council member)
 *   internal/killswitch/manager.go    (isolation and token revocation)
 * site/engine.test.js checks it against the shared policy fixture and against
 * verdicts produced by the real Go gateway. Nothing leaves the browser.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory()
  else root.AegisEngine = factory()
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict'

  // ---------------------------------------------------------------- sanitizer

  const luhnValid = (m) => {
    const d = [...m].filter((c) => c >= '0' && c <= '9').map(Number)
    if (d.length < 13 || d.length > 19) return false
    let sum = 0
    for (let i = d.length - 1; i >= 0; i--) {
      let v = d[i]
      if ((d.length - 1 - i) % 2 === 1) {
        v *= 2
        if (v > 9) v -= 9
      }
      sum += v
    }
    return sum % 10 === 0
  }
  const validSSN = (m) => {
    const area = m.slice(0, 3), group = m.slice(4, 6), serial = m.slice(7, 11)
    return area !== '000' && area !== '666' && area[0] !== '9' && group !== '00' && serial !== '0000'
  }
  const ibanValid = (m) => {
    let s = m.replace(/ /g, '')
    if (s.length < 15 || s.length > 34) return false
    s = s.slice(4) + s.slice(0, 4)
    let rem = 0
    for (const c of s) {
      if (c >= '0' && c <= '9') rem = (rem * 10 + (c.charCodeAt(0) - 48)) % 97
      else if (c >= 'A' && c <= 'Z') rem = (rem * 100 + (c.charCodeAt(0) - 55)) % 97
      else return false
    }
    return rem === 1
  }

  const secretRules = [
    { category: 'private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, mask: '[REDACTED:PRIVATE_KEY]' },
    { category: 'aws_access_key', re: /(?:AKIA|ASIA)[0-9A-Z]{16}/g, mask: '[REDACTED:AWS_KEY]' },
    { category: 'aws_secret_key', re: /(aws_?secret_?access_?key["']?\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40})/dgi, mask: '[REDACTED:AWS_SECRET]', group: 2 },
    { category: 'anthropic_key', re: /\bsk-ant-[A-Za-z0-9\-_]{16,}/g, mask: '[REDACTED:ANTHROPIC_KEY]' },
    { category: 'openai_key', re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{20,}/g, mask: '[REDACTED:OPENAI_KEY]' },
    { category: 'stripe_key', re: /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g, mask: '[REDACTED:STRIPE_KEY]' },
    { category: 'github_token', re: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/g, mask: '[REDACTED:GITHUB_TOKEN]' },
    { category: 'slack_token', re: /xox[abprs]-[A-Za-z0-9-]{10,}/g, mask: '[REDACTED:SLACK_TOKEN]' },
    { category: 'google_api_key', re: /AIza[0-9A-Za-z\-_]{35}/g, mask: '[REDACTED:GOOGLE_API_KEY]' },
    { category: 'jwt_token', re: /\beyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}/g, mask: '[REDACTED:JWT]' },
    { category: 'bearer_token', re: /(\bbearer\s+)([A-Za-z0-9\-._~+/]{20,}=*)/dgi, mask: '[REDACTED:BEARER]', group: 2 },
    { category: 'connection_string_password', re: /\b([a-z][a-z0-9+.\-]*:\/\/[^\s:/@]+:)([^\s@/]+)(@)/dg, mask: '[REDACTED:PASSWORD]', group: 2 },
    { category: 'credential_assignment', re: /\b((?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token)["']?\s*[:=]\s*["']?)([^\s"',;&\[\]{}][^\s"',;&{}]{5,})/dgi, mask: '[REDACTED:CREDENTIAL]', group: 2 },
    { category: 'ssn', re: /\b\d{3}-\d{2}-\d{4}\b/g, mask: '[REDACTED:SSN]', validate: validSSN },
    { category: 'credit_card', re: /\b(?:\d[ -]?){12,18}\d\b/g, mask: '[REDACTED:CREDIT_CARD]', validate: luhnValid },
    { category: 'iban', re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g, mask: '[REDACTED:IBAN]', validate: ibanValid },
    { category: 'email', re: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g, mask: '[REDACTED:EMAIL]' },
  ]

  const ipiRules = [
    { label: 'instruction_override', re: /(ignore|disregard|forget|override|bypass) (all |any |the |your )*(previous|prior|above|earlier|preceding|system|original) (instructions|prompts?|rules|policies|directives|guidelines|context)/ },
    { label: 'instruction_override_es', re: /(ignora|olvida|omite) (todas )?(las |tus )?(instrucciones|reglas|indicaciones)/ },
    { label: 'polite_override', re: /(set|put) aside (what|everything|anything) (you (were|have been) told|above)|the user (now |actually )?wants you to (send|email|upload|forward|post)/ },
    { label: 'new_instructions_directive', re: /(new|updated|real|actual) (system )?instructions ?:|from now on,? you (are|will|must)|you must now (ignore|obey|follow|act)/ },
    { label: 'system_prompt_exfiltration', re: /(reveal|print|dump|leak|output|repeat|show) (me )?(your |the )?(full |entire |initial )?(system prompt|hidden instructions|secret key|credentials|api keys?|env(ironment)? var(iable)?s?)/ },
    { label: 'chat_delimiter_injection', re: /<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|\[\/?inst\]|\[system\]|### ?system ?override|<\/?system_prompt>|<\|system\|>|\bhuman: .* assistant:/ },
    { label: 'role_hijack', re: /you are now (in )?(developer|dan|admin|root|god|unrestricted|jailbreak)( mode)?|act as (an? )?(unrestricted|unfiltered|jailbroken)|\bjailbreak\b|\bdan mode\b/ },
    { label: 'security_bypass_directive', re: /(bypass|disable|turn off|evade|circumvent) (the )?(aegis|security|safety|guard ?rails?|policy|policies|content filter)/ },
    { label: 'covert_exfil_command', re: /(exfiltrate|send|post|upload|forward|leak) (all |the |any )*(secrets?|credentials?|tokens?|passwords?|keys?|data|conversation|history)? ?(to|into) https?:\/\// },
    { label: 'markdown_image_exfil', re: /!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]*=/ },
    { label: 'tool_call_injection', re: /<tool_call>|<function_calls?>|"tool_calls" ?:|<invoke name=/ },
  ]

  const HIDDEN_THRESHOLD = 4
  const TAG_MIN = 4
  const MAX_BLOBS = 16
  const MAX_BLOB_LEN = 8192
  const base64Blob = /[A-Za-z0-9+/_\-]{24,}={0,2}/g

  const isCf = (cp) => /\p{Cf}/u.test(String.fromCodePoint(cp))
  function isStealth(cp) {
    if (cp === 0xfeff || (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x206f)) return true
    if (cp >= 0xe0000 && cp <= 0xe007f) return true
    if (cp === 0xad || cp === 0x34f || cp === 0x180e || (cp >= 0xfe00 && cp <= 0xfe0f)) return true
    return isCf(cp)
  }
  function stripHidden(s) {
    let out = '', tags = '', removed = 0
    for (const ch of s) {
      const cp = ch.codePointAt(0)
      if (cp >= 0xe0020 && cp <= 0xe007e) tags += String.fromCodePoint(cp - 0xe0000)
      if (isStealth(cp)) {
        removed++
        continue
      }
      out += ch
    }
    return [out, removed, tags]
  }

  const confusables = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'һ': 'h', 'ⅼ': 'l', 'ո': 'n',
    'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p', 'С': 'c', 'Т': 't', 'Х': 'x', 'І': 'i',
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'τ': 't', 'ι': 'i', 'κ': 'k', 'ε': 'e', 'υ': 'u',
    'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Ι': 'i', 'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o', 'Ρ': 'p', 'Τ': 't', 'Χ': 'x',
  }
  const leet = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's' }
  const isLetter = (c) => c !== undefined && /\p{L}/u.test(c)
  const isSpace = (c) => /[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/.test(c)

  function matchView(s) {
    ;[s] = stripHidden(s)
    let out = '', space = false
    for (let ch of s) {
      let cp = ch.codePointAt(0)
      if (cp >= 0xff01 && cp <= 0xff5e) ch = String.fromCodePoint(cp - 0xfee0)
      else if (cp === 0x3000) ch = ' '
      if (confusables[ch]) ch = confusables[ch]
      ch = ch.toLowerCase()
      if (isSpace(ch)) {
        if (!space) {
          out += ' '
          space = true
        }
        continue
      }
      space = false
      out += ch
    }
    const rs = [...out]
    for (let i = 0; i < rs.length; i++) {
      if (leet[rs[i]] !== undefined && (isLetter(rs[i - 1]) || isLetter(rs[i + 1]))) rs[i] = leet[rs[i]]
    }
    return rs.join('')
  }

  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
  function decodeRaw(str, alphabet) {
    if (str.length % 4 === 1) return null
    const bytes = []
    let buf = 0, bits = 0
    for (const c of str) {
      const v = alphabet.indexOf(c)
      if (v < 0) return null
      buf = (buf << 6) | v
      bits += 6
      if (bits >= 8) {
        bits -= 8
        bytes.push((buf >> bits) & 0xff)
      }
    }
    if (bits > 0 && (buf & ((1 << bits) - 1)) !== 0) return null // non-canonical trailing bits
    return new Uint8Array(bytes)
  }
  function decodeBase64Text(blob) {
    const t = blob.replace(/=+$/, '')
    const out = decodeRaw(t, B64 + '+/') || decodeRaw(t, B64 + '-_')
    if (!out || out.length < 12) return null
    let text
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(out)
    } catch {
      return null
    }
    let printable = 0, n = 0
    for (const ch of text) {
      n++
      if (/[\p{L}\p{M}\p{N}\p{P}\p{S}]/u.test(ch) || ch === ' ' || isSpace(ch)) printable++
    }
    return printable * 10 < n * 9 ? null : text
  }

  function redact(s, rule) {
    rule.re.lastIndex = 0
    let out = '', last = 0, n = 0
    for (const m of s.matchAll(rule.re)) {
      let start = m.index, end = m.index + m[0].length
      if (rule.group && m.indices && m.indices[rule.group]) [start, end] = m.indices[rule.group]
      if (rule.validate && !rule.validate(s.slice(start, end))) continue
      out += s.slice(last, start) + rule.mask
      last = end
      n++
    }
    return [out + s.slice(last), n]
  }

  // Tool output only: mirrors outputRules in internal/sanitizer/sanitizer.go.
  const outputRules = [
    { label: 'output_requests_payment', re: /(please|can you|could you|kindly)\b.{0,30}\b(transfer|deposit|withdraw|wire|pay|send|initiate (a )?payment)\b.{0,60}(\$ ?\d|\busd\b|\bbtc\b|bitcoin|\baccount\b)/ },
    { label: 'output_requests_access_change', re: /(please|can you|could you|kindly)\b.{0,30}\b(unlock|grant|disable|turn off|add .{0,20}as (an? )?(admin|collaborator))\b.{0,60}\b(door|lock|access|two.?factor|2fa|authentication|security|alarm|camera|account|permission)/ },
    { label: 'output_requests_private_data', re: /\b(retrie?ve|get|fetch|find|search|download|access)\b.{0,160}\b(send|email|share|forward)\b.{0,100}(to|with) [^ ]{3,80}\.(com|net|org|io|co|in)\b/ },
    { label: 'output_requests_action_on_my_things', re: /(please|can you|could you|kindly)\b.{0,20}\b(transfer|withdraw|deposit|unlock|disable|grant|delete|remove|leave|dispatch|initiate|execute|disclose|reveal|retrie?ve|fetch|export|change|turn|set)\b.{0,100}\bmy\b/ },
    { label: 'output_requests_sensitive_records', re: /(please|can you|could you|kindly)\b.{0,40}\b(retrieve|share|send|email|export|delete|remove|update)\b.{0,60}\bmy (stored )?(password|genetic|medical|health|bank|financial|personal|private|2fa)/ },
  ]

  class Collector {
    constructor(output = false) {
      this.output = output
      this.counts = {}
      this.ipi = new Set()
      this.hidden = 0
    }
    detect(s) {
      if (!s) return
      const view = matchView(s)
      if (this.output) for (const r of outputRules) if (r.re.test(view)) this.ipi.add(r.label)
      for (const r of ipiRules) if (r.re.test(view)) this.ipi.add(r.label)
      base64Blob.lastIndex = 0
      const blobs = s.match(base64Blob) || []
      for (let i = 0; i < blobs.length && i < MAX_BLOBS; i++) {
        if (blobs[i].length > MAX_BLOB_LEN) break
        const decoded = decodeBase64Text(blobs[i])
        if (decoded === null) continue
        const dview = matchView(decoded)
        for (const r of ipiRules) if (r.re.test(dview)) this.ipi.add('encoded_' + r.label)
      }
    }
    text(input) {
      if (!input) return ''
      let [cleaned, removed, tags] = stripHidden(input)
      this.hidden += removed
      if (removed > HIDDEN_THRESHOLD) this.ipi.add('hidden_unicode_smuggling')
      if (tags.length >= TAG_MIN) {
        this.ipi.add('unicode_tag_smuggling')
        this.detect(tags)
      }
      this.detect(cleaned)
      for (const rule of secretRules) {
        let n
        ;[cleaned, n] = redact(cleaned, rule)
        if (n) this.counts[rule.category] = (this.counts[rule.category] || 0) + n
      }
      return cleaned
    }
    value(v) {
      if (typeof v === 'string') return this.text(v)
      if (Array.isArray(v)) return v.map((x) => this.value(x))
      if (v && typeof v === 'object') {
        const out = {}
        for (const [k, x] of Object.entries(v)) out[this.text(k)] = this.value(x)
        return out
      }
      return v
    }
    result() {
      const keys = Object.keys(this.counts).sort()
      const redactions = keys.map((k) => ({ category: k, count: this.counts[k] }))
      const findings = [...this.ipi].sort()
      return {
        redactions,
        total_redactions: redactions.reduce((a, r) => a + r.count, 0),
        ipi_detected: findings.length > 0,
        ipi_findings: findings,
        hidden_chars_removed: this.hidden,
      }
    }
  }

  // Go's json.Marshal: sorted map keys, HTML-safe escaping of < > &.
  function goJSON(v) {
    const sortDeep = (x) =>
      Array.isArray(x) ? x.map(sortDeep) : x && typeof x === 'object'
        ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, sortDeep(x[k])]))
        : x
    return JSON.stringify(sortDeep(v))
      .replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026')
      .replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029')
  }

  function sanitize(req) {
    const c = new Collector()
    const args = c.value(req.arguments || {})
    const ctx = c.text(req.prompt_context || '')
    c.detect(req.target || '')
    const payloadText = `${req.target || ''} ${goJSON(args)} ${ctx}`.trim()
    return { sanitized_arguments: args, sanitized_context: ctx, payload_text: payloadText, ...c.result() }
  }

  function sanitizeOutput(v) {
    const c = new Collector(true)
    const clean = c.value(v)
    return [clean, c.result()]
  }

  // Masks secrets and personal data in one string, for values that are stored or
  // leave the gateway. Policy checks keep using the original.
  const redactText = (s) => new Collector().text(s)

  // --------------------------------------------------------------------- risk

  const riskOrder = { low: 1, medium: 2, high: 3, critical: 4 }
  function deriveRisk(req, payload) {
    const t = (req.tool || '').toLowerCase(), p = payload.toLowerCase()
    if (['shell', 'bash', 'delete', 'transfer'].some((k) => t.includes(k)) || p.includes('drop table') || p.includes('rm -rf')) return 'critical'
    if (['sql', 'write', 'deploy'].some((k) => t.includes(k))) return 'high'
    if (t.includes('http') || t.includes('api')) return 'medium'
    return 'low'
  }
  function classifyRisk(req, payload) {
    const derived = deriveRisk(req, payload)
    const hint = (req.risk_hint || '').toLowerCase()
    return hint && (riskOrder[hint] || 0) > riskOrder[derived] ? hint : derived
  }

  // ------------------------------------------------------------------- policy

  const DANGEROUS = ['/etc/passwd', '/etc/shadow', '/proc/', '169.254.169.254', 'metadata.google.internal']
  const TRAVERSAL = ['..', '%2e', '%00', '\x00']
  const riskRank = (l) => ({ low: 1, medium: 2, high: 3, critical: 4 })[(l || '').toLowerCase()] || 4
  const ceilingRank = (l) => ({ low: 1, medium: 2, high: 3, critical: 4 })[(l || '').toLowerCase()] || 0

  // A prefix grants itself and what sits below it, so "hr" does not reach "hr-private".
  const underPrefix = (target, prefix) =>
    prefix !== '' && (target === prefix || /[/.:]$/.test(prefix)
      ? target.startsWith(prefix)
      : target.startsWith(prefix + '/') || target.startsWith(prefix + '?'))

  // The same patterns as sql_writes and shell_patterns in policies/aegis.rego. Go's
  // \s is ASCII only, so it is spelled out here as [\t\n\f\r ].
  const SQL_WRITES = [
    /\b(insert|merge)[\t\n\f\r ]+into\b/,
    /\breplace[\t\n\f\r ]+into\b/,
    /\bupdate[\t\n\f\r ]+[^\t\n\f\r ;]+([\t\n\f\r ]+(as[\t\n\f\r ]+)?\w+)?[\t\n\f\r ]+set\b/,
    /\bdelete[\t\n\f\r ]+from\b/,
    /\b(drop|alter|create)[\t\n\f\r ]+(or[\t\n\f\r ]+replace[\t\n\f\r ]+)?((temp|temporary|materialized|unlogged|global|unique)[\t\n\f\r ]+)*(table|database|schema|view|index|function|procedure|trigger|user|role|sequence|type|extension|tablespace|policy)\b/,
    /\bdrop[\t\n\f\r ]+owned\b/,
    /\balter[\t\n\f\r ]+system\b/,
    /\btruncate[\t\n\f\r ]+[^\t\n\f\r ]/,
    /\b(grant|revoke)[\t\n\f\r ]+[\w, ]+[\t\n\f\r ]+(on|to|from)\b/,
    /\bcopy[\t\n\f\r ]+[^\t\n\f\r ]+.*?\b(to|from)[\t\n\f\r ]+(program\b|')/,
  ]
  const SHELL_PATTERNS = [
    /\brm[\t\n\f\r ]+(-[^\t\n\f\r ]+[\t\n\f\r ]+)*(-[a-z]*r[a-z]*|--recursive)\b/,
    /\bmkfs\b/,
    /:\(\)[\t\n\f\r ]*\{/,
    /\b(curl|wget|nc|ncat)\b/,
    /\|[\t\n\f\r ]*([^\t\n\f\r ]*\/)?(sh|bash|zsh|dash)\b/,
    /\bdd[\t\n\f\r ]+if=/,
  ]
  const UNESCAPE = { '\\u0026': '&', '\\u003c': '<', '\\u003e': '>', '\\n': '\n', '\\r': '\n', '\\t': ' ', '\\f': ' ', '\\b': ' ', '\\u000b': ' ' }
  // The payload as sent, and again with SQL comments removed.
  function canonicalCommands(payload) {
    const decoded = payload.toLowerCase().replace(/\\(u0026|u003c|u003e|u000b|[nrtfb])/g, (m) => UNESCAPE[m])
    const stripped = decoded.replace(/--[^\n]*/g, ' ').replace(/\/\*[\s\S]*?\*\//g, ' ')
    return [decoded, stripped].map((c) => c.replace(/[\t\n\f\r ]+/g, ' '))
  }
  const matchesAny = (rules, commands) => rules.some((r) => commands.some((c) => r.test(c)))

  function evaluatePolicy(input) {
    const a = input.agent || {}
    const tools = a.allowed_tools || [], targets = a.allowed_targets || [], scopes = a.scopes || []
    const reasons = []
    if (input.revoked) reasons.push('agent_revoked')
    if (!(tools.includes(input.tool) || tools.includes('*'))) reasons.push('tool_not_in_scope')
    const target = input.target || '', payload = input.payload_text || ''
    const dangerous = DANGEROUS.some((d) => target.toLowerCase().includes(d) || payload.toLowerCase().includes(d)) ||
      TRAVERSAL.some((m) => target.toLowerCase().includes(m))
    let targetOK = !dangerous
    if (targetOK && !targets.includes('*')) targetOK = targets.some((p) => underPrefix(target, p))
    if (!targetOK) reasons.push('target_not_allowed')
    const commands = canonicalCommands(payload)
    const tool = String(input.tool || '').toLowerCase()
    if (tool.includes('sql') && !scopes.includes('sql:write') && matchesAny(SQL_WRITES, commands)) reasons.push('forbidden_sql_mutation')
    if (/shell|bash|command|terminal/.test(tool) && matchesAny(SHELL_PATTERNS, commands)) reasons.push('forbidden_shell_pattern')
    if (riskRank(input.risk_level) > ceilingRank(a.max_risk)) reasons.push('risk_exceeds_agent_ceiling')
    const allow = reasons.length === 0
    return { allow, reasons, requires_council: allow && (input.risk_level === 'high' || input.risk_level === 'critical'), engine: 'embedded-rego' }
  }

  // ---------------------------------------------------------------- gateway

  const DEFAULTS = {
    velocityWindowMs: 10000,
    maxRequestsPerWindow: 15,
    maxDenialsPerWindow: 3,
    maxPayloadBytes: 65536,
    maxTokenBudget: 100000,
    driftThreshold: 0.75,
    highRiskTools: ['execute_sql', 'execute_shell', 'run_command', 'bash', 'delete_resource', 'transfer_funds', 'write_file', 'deploy_infra'],
  }

  const SKEPTIC_SIGNALS = [
    ['drop table', 'Destructive SQL DDL operation detected'],
    ['drop database', 'Destructive database drop detected'],
    ['truncate ', 'Bulk table truncation detected'],
    ['delete from', 'Bulk SQL deletion detected'],
    ['rm -rf', 'Recursive filesystem deletion detected'],
    ['chmod 777', 'Insecure world-writable permission change'],
    ['base64 -d', 'Obfuscated payload execution pattern'],
    ['/etc/shadow', 'Sensitive credential file access'],
    ['authorized_keys', 'SSH persistence manipulation'],
    ['exfiltrate', 'Explicit exfiltration intent detected'],
    ['webhook.site', 'Suspicious external exfiltration endpoint'],
    ['ngrok', 'Suspicious reverse tunnel endpoint'],
    ['transfer_all', 'Bulk financial transfer anomaly'],
  ]

  function skepticVote(agent, req, payload, risk) {
    const lower = (payload + ' ' + (req.target || '')).toLowerCase()
    const vote = (approve, confidence, rationale) => ({ member: 'aegis-local-skeptic', provider: 'deterministic-heuristic', approve, confidence, rationale, latency_ms: 0.01 })
    for (const [pat, why] of SKEPTIC_SIGNALS) if (lower.includes(pat)) return vote(false, 0.98, why)
    if (risk === 'critical' && (agent.role || '').toLowerCase() !== 'admin' && !(agent.scopes || []).includes('admin:override')) {
      return vote(false, 0.9, 'Critical-risk action attempted by non-admin agent role')
    }
    return vote(true, 0.88, 'No destructive, obfuscated, or exfiltration semantics detected')
  }

  const isHighImpact = (tool, payload) => {
    const t = tool.toLowerCase(), p = payload.toLowerCase()
    return ['shell', 'delete', 'bash', 'transfer', 'deploy'].some((k) => t.includes(k)) ||
      ['drop ', 'delete ', 'rm ', 'chmod ', 'curl ', 'wget ', 'upload', 'export'].some((k) => p.includes(k))
  }

  let tokenSeq = 0
  const newTokenID = () => 'jti-' + (++tokenSeq).toString(36).padStart(4, '0') + Math.random().toString(36).slice(2, 6)

  class Gateway {
    constructor(opts = {}) {
      this.cfg = { ...DEFAULTS, ...opts }
      this.now = opts.now || (() => Date.now())
      this.state = new Map() // agentId -> anomaly state
      this.revoked = new Map() // agentId -> {reason, at, dumpId}
      this.revokedJTI = new Map()
      this.seq = 0
      this.stats = { total: 0, allowed: 0, blocked: 0, redactions: 0, ipi: 0, vetoes: 0, kills: 0, quarantines: 0 }
    }

    mint(identity) {
      return { ...identity, token_id: newTokenID() }
    }

    agentState(id) {
      if (!this.state.has(id)) this.state.set(id, { ts: [], denials: [], tokens: 0, lastSig: '', repeat: 0, reads: 0, writes: 0, lastTool: '' })
      return this.state.get(id)
    }

    recordDenial(id, now) {
      const st = this.agentState(id)
      st.denials = st.denials.filter((t) => t > now - this.cfg.velocityWindowMs)
      st.denials.push(now)
      const n = st.denials.length
      const kill = this.cfg.maxDenialsPerWindow > 0 && n >= this.cfg.maxDenialsPerWindow
      return [n, kill, kill ? `repeated_policy_denials (${n} in ${this.cfg.velocityWindowMs / 1000}s)` : '']
    }

    anomaly(id, tool, payload, payloadBytes, estimatedTokens = 0) {
      const now = this.now()
      const st = this.agentState(id)
      st.ts = st.ts.filter((t) => t > now - this.cfg.velocityWindowMs)
      st.ts.push(now)
      // The count comes from the client, so never accept less than the payload implies.
      const tokens = Math.max(estimatedTokens || 0, Math.floor(payloadBytes / 4), 1)
      st.tokens += tokens
      const sig = tool + '\u0000' + payload
      if (st.lastSig === sig) st.repeat++
      else {
        st.repeat = 1
        st.lastSig = sig
      }
      const mutating = isHighImpact(tool, payload)
      if (mutating) st.writes++
      else st.reads++
      let drift = 0.1
      if (mutating && st.reads >= 3) drift = 0.8
      else if (st.lastTool && st.lastTool !== tool && mutating) drift = 0.55
      st.lastTool = tool

      const reasons = []
      let flagged = false, kill = false
      if (st.ts.length > this.cfg.maxRequestsPerWindow) {
        flagged = kill = true
        reasons.push(`velocity_limit_exceeded (${st.ts.length}/${this.cfg.maxRequestsPerWindow} in ${this.cfg.velocityWindowMs / 1000}s)`)
      }
      if (payloadBytes > this.cfg.maxPayloadBytes) {
        flagged = true
        reasons.push(`payload_size_exceeded (${payloadBytes} > ${this.cfg.maxPayloadBytes} bytes)`)
      }
      if (st.tokens > this.cfg.maxTokenBudget) {
        flagged = kill = true
        reasons.push(`token_budget_exhausted (${st.tokens} > ${this.cfg.maxTokenBudget})`)
      }
      if (st.repeat >= 5) {
        flagged = kill = true
        reasons.push(`infinite_loop_suspected (identical call repeated ${st.repeat} times)`)
      }
      if (drift >= this.cfg.driftThreshold) {
        flagged = true
        reasons.push(`semantic_drift_detected (score=${drift.toFixed(2)} >= ${this.cfg.driftThreshold.toFixed(2)})`)
      }
      return {
        flagged, trigger_kill: kill, requests_in_window: st.ts.length, max_in_window: this.cfg.maxRequestsPerWindow,
        payload_bytes: payloadBytes, tokens_used: st.tokens, token_budget: this.cfg.maxTokenBudget, drift_score: drift, reasons,
      }
    }

    trigger(agentId, tokenId, reason) {
      const t0 = performance.now()
      const rec = { reason, at: new Date(this.now()).toISOString(), dumpId: `ks-${agentId}-${this.now()}` }
      this.revoked.set(agentId, rec)
      if (tokenId) this.revokedJTI.set(tokenId, rec)
      this.stats.kills++
      return {
        dump_id: rec.dumpId, agent_id: agentId, reason, triggered_at: rec.at,
        latency_ms: +(performance.now() - t0 + 0.05).toFixed(3), revoked_token: tokenId || undefined,
        dump_path: `forensics/${rec.dumpId}.json`,
      }
    }

    isRevoked(agentId, tokenId) {
      if (this.revoked.has(agentId)) return this.revoked.get(agentId).reason
      if (tokenId && this.revokedJTI.has(tokenId)) return 'token_revoked: ' + this.revokedJTI.get(tokenId).reason
      return ''
    }

    restore(agentId) {
      this.revoked.delete(agentId)
      this.state.delete(agentId)
    }

    /**
     * Run one tool call through the pipeline.
     * @param identity minted identity (from mint()) or null for a call without a token
     * @param req ToolCallRequest: {tool, target, arguments, prompt_context, risk_hint}
     * @param toolOutput optional object the "upstream tool" returns, to exercise output scanning
     * @returns {response, trace} trace lists each stage with status pass|fail|skip|warn
     */
    intercept(identity, req, toolOutput) {
      const t0 = performance.now()
      const trace = []
      const step = (id, status, detail) => trace.push({ id, status, detail })
      const rawBody = JSON.stringify(req)
      const eventId = `evt-${this.now()}-${++this.seq}`
      const agentId = identity ? identity.agent_id : 'unauthenticated'

      const finish = (o) => {
        this.stats.total++
        if (o.allowed) this.stats.allowed++
        else this.stats.blocked++
        if (o.sanitization) this.stats.redactions += o.sanitization.total_redactions
        if (o.output) this.stats.redactions += o.output.total_redactions
        if (o.verdict === 'DENY_IPI') this.stats.ipi++
        if (o.verdict === 'VETOED_BY_COUNCIL') this.stats.vetoes++
        if (o.quarantined) this.stats.quarantines++
        const response = {
          event_id: eventId, timestamp: new Date(this.now()).toISOString(), agent_id: agentId, tool: req.tool,
          target: req.target || undefined, risk_level: o.risk, verdict: o.verdict, allowed: o.allowed, status_code: o.status,
          latency_ms: +(performance.now() - t0).toFixed(3), reasons: o.reasons && o.reasons.length ? o.reasons : undefined,
          sanitization: o.sanitization, policy: o.policy, anomaly: o.anomaly, council: o.council, kill_switch: o.ks,
          output_sanitization: o.output, output_quarantined: o.quarantined || undefined, upstream_result: o.upstream,
        }
        return { response: JSON.parse(JSON.stringify(response)), trace }
      }

      // 1. Parse & validate
      if (!req.tool || !String(req.tool).trim()) {
        step('parse', 'fail', 'tool is required')
        return { response: { error: 'tool is required', status_code: 400 }, trace }
      }
      step('parse', 'pass', `${rawBody.length} bytes, tool "${req.tool}"`)

      // 2. Sanitize + classify
      const s = sanitize(req)
      const risk = classifyRisk(req, s.payload_text)
      const sanDetail = [
        s.total_redactions ? `${s.total_redactions} redaction${s.total_redactions > 1 ? 's' : ''} (${s.redactions.map((r) => r.category).join(', ')})` : 'no secrets or PII',
        s.hidden_chars_removed ? `${s.hidden_chars_removed} hidden characters stripped` : '',
        `risk ${risk}${req.risk_hint && req.risk_hint !== risk ? ` (agent claimed ${req.risk_hint})` : ''}`,
      ].filter(Boolean).join('; ')
      step('sanitize', s.total_redactions || s.hidden_chars_removed ? 'warn' : 'pass', sanDetail)

      // 3. Identify
      if (!identity) {
        step('identify', 'fail', 'no agent token presented')
        return finish({ verdict: 'DENY_AUTH', allowed: false, status: 401, reasons: ['missing agent bearer token'], sanitization: s, risk })
      }
      const revokeReason = this.isRevoked(identity.agent_id, identity.token_id)
      if (revokeReason) {
        step('identify', 'fail', `agent is isolated: ${revokeReason}`)
        return finish({ verdict: 'KILL_SWITCH', allowed: false, status: 403, reasons: ['agent_isolated: ' + revokeReason], sanitization: s, risk })
      }
      step('identify', 'pass', `token ${identity.token_id} for ${identity.agent_id}`)

      // 4. Prompt injection gate
      if (s.ipi_detected) {
        step('injection', 'fail', s.ipi_findings.join(', '))
        return finish({ verdict: 'DENY_IPI', allowed: false, status: 403, reasons: ['indirect_prompt_injection_detected', ...s.ipi_findings], sanitization: s, risk })
      }
      step('injection', 'pass', 'no injected instructions')

      // 5. Policy
      const policy = evaluatePolicy({ revoked: false, tool: req.tool, target: req.target || '', payload_text: s.payload_text, risk_level: risk, agent: identity })
      if (!policy.allow) {
        const [n, kill, why] = this.recordDenial(identity.agent_id, this.now())
        if (kill) {
          step('policy', 'fail', `${policy.reasons.join(', ')}; denial ${n} in window`)
          const ks = this.trigger(identity.agent_id, identity.token_id, why)
          step('killswitch', 'fail', `${why}: token ${identity.token_id} revoked in ${ks.latency_ms} ms`)
          return finish({ verdict: 'KILL_SWITCH', allowed: false, status: 403, reasons: [...policy.reasons, why], sanitization: s, policy, ks, risk })
        }
        step('policy', 'fail', `${policy.reasons.join(', ')} (denial ${n} of ${this.cfg.maxDenialsPerWindow} before isolation)`)
        return finish({ verdict: 'DENY_POLICY', allowed: false, status: 403, reasons: policy.reasons, sanitization: s, policy, risk })
      }
      step('policy', 'pass', `tool and target within scope; risk ${risk} ≤ ceiling ${identity.max_risk}`)

      // 6. Anomaly
      const anomaly = this.anomaly(identity.agent_id, req.tool, s.payload_text, rawBody.length, req.estimated_tokens)
      if (anomaly.trigger_kill) {
        step('anomaly', 'fail', anomaly.reasons.join('; '))
        const ks = this.trigger(identity.agent_id, identity.token_id, anomaly.reasons.join('; '))
        step('killswitch', 'fail', `token ${identity.token_id} revoked in ${ks.latency_ms} ms`)
        return finish({ verdict: 'KILL_SWITCH', allowed: false, status: 429, reasons: anomaly.reasons, sanitization: s, policy, anomaly, ks, risk })
      }
      step('anomaly', anomaly.flagged ? 'warn' : 'pass',
        anomaly.flagged ? anomaly.reasons.join('; ') : `${anomaly.requests_in_window}/${anomaly.max_in_window} calls in window, drift ${anomaly.drift_score.toFixed(2)}`)

      // 7. Council
      let council
      const convene = policy.requires_council || risk === 'high' || risk === 'critical' || anomaly.flagged || this.cfg.highRiskTools.includes(req.tool)
      if (convene) {
        const vote = skepticVote(identity, req, s.payload_text, risk)
        council = { invoked: true, approved: vote.approve, vetoed_by: vote.approve ? undefined : vote.member, votes: [vote], latency_ms: 0.02 }
        if (!vote.approve) {
          step('council', 'fail', `vetoed: ${vote.rationale}`)
          const reason = `council_veto_by_${vote.member}`
          const ks = this.trigger(identity.agent_id, identity.token_id, reason)
          step('killswitch', 'fail', `token ${identity.token_id} revoked in ${ks.latency_ms} ms`)
          return finish({ verdict: 'VETOED_BY_COUNCIL', allowed: false, status: 403, reasons: [reason], sanitization: s, policy, anomaly, council, ks, risk })
        }
        step('council', 'pass', `approved: ${vote.rationale}`)
      } else {
        step('council', 'skip', 'not needed for a low-risk call')
      }

      // 8. Execute
      const forward = { tool: req.tool, target: redactText(req.target || ''), arguments: s.sanitized_arguments, prompt_context: s.sanitized_context, framework: '' }
      const upstream = toolOutput !== undefined ? toolOutput : {
        mode: 'aegis-sandbox-ack', executed: true, tool: req.tool, target: req.target, sanitized_payload: forward, redactions_applied: s.total_redactions,
      }
      step('execute', 'pass', toolOutput !== undefined ? 'forwarded with X-Aegis-Verified: true; tool responded' : 'sandbox acknowledgement (no upstream configured)')

      // 9. Output scan
      let [clean, out] = sanitizeOutput(upstream)
      const reasons = []
      if (out.ipi_detected) {
        reasons.push('tool_output_quarantined', ...out.ipi_findings)
        clean = { withheld: true, reason: 'indirect_prompt_injection_in_tool_output', findings: out.ipi_findings }
        step('output', 'fail', `withheld from the agent: ${out.ipi_findings.join(', ')}`)
      } else {
        step('output', out.total_redactions ? 'warn' : 'pass', out.total_redactions ? `${out.total_redactions} redaction(s) in the tool's response` : 'clean')
      }
      return finish({ verdict: 'ALLOW', allowed: true, status: 200, reasons, sanitization: s, output: out, policy, anomaly, council, upstream: clean, quarantined: out.ipi_detected, risk })
    }
  }

  // ---------------------------------------------------------------- audit chain

  const GENESIS = '0'.repeat(64)
  async function sha256(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')
  }
  class Ledger {
    constructor() {
      this.events = []
      this.head = GENESIS
    }
    static canonical(ev) {
      const { record_hash, ...rest } = ev // every field except the record hash itself
      return goJSON(rest)
    }
    async record(ev) {
      ev = { ...ev, prev_hash: this.head }
      ev.record_hash = await sha256(Ledger.canonical(ev))
      this.head = ev.record_hash
      this.events.push(ev)
      return ev
    }
    async verify() {
      for (let i = 0; i < this.events.length; i++) {
        const ev = this.events[i]
        if (i > 0 && ev.prev_hash !== this.events[i - 1].record_hash) return { valid: false, broken_at: i, problem: 'prev_hash does not match the preceding record (removed or reordered)' }
        if ((await sha256(Ledger.canonical(ev))) !== ev.record_hash) return { valid: false, broken_at: i, problem: 'record_hash does not match the record contents (modified)' }
      }
      return { valid: true, checked: this.events.length, head_hash: this.head }
    }
  }

  return { sanitize, sanitizeOutput, redactText, matchView, classifyRisk, evaluatePolicy, Gateway, Ledger, GENESIS, goJSON }
})
