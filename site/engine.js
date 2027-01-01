/*
 * Aegis in-browser engine.
 *
 * A JavaScript port of the gateway's decision pipeline, used by the interactive
 * console on the project site. It mirrors, rule for rule:
 *   internal/sanitizer/sanitizer.go   (DLP + prompt-injection detection)
 *   internal/gateway/server.go        (risk classification, pipeline order)
 *   internal/policy/opa.go            (embedded policy, kept in parity with policies/aegis.rego)
 *   internal/policy/analyze.go        (shell, code and SQL parsers)
 *   internal/policy/canonical.go      (path and address canonicalisation)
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
  // A substitution in password=$(...) is a command, not a secret: keep it visible to policy.
  const notCommand = (m) => !m.includes('$(') && !m.includes('`')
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
    { category: 'connection_string_password', re: /\b([a-z][a-z0-9+.\-]*:\/\/[^\s:/@]+:)([^\s@/]+)(@)/dg, mask: '[REDACTED:PASSWORD]', group: 2, validate: notCommand },
    { category: 'credential_assignment', re: /\b((?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token)["']?\s*[:=]\s*["']?)([^\s"',;&\[\]{}][^\s"',;&{}]{5,})/dgi, mask: '[REDACTED:CREDENTIAL]', group: 2, validate: notCommand },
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
  // Precomposed nukta letters, and candrabindu to anusvara (devanagariNukta in sanitizer.go).
  const devanagariNukta = { '\u0958': 'क', '\u0959': 'ख', '\u095a': 'ग', '\u095b': 'ज', '\u095c': 'ड', '\u095d': 'ढ', '\u095e': 'फ', '\u095f': 'य', '\u0901': 'ं' }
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
      if (ch === '\u093c') continue // Devanagari nukta: फ़ and फ are written both ways
      if (devanagariNukta[ch]) ch = devanagariNukta[ch]
      // Arabic: drop vowel marks and tatweel, fold the alef forms and alef maqsura.
      if ((cp >= 0x064b && cp <= 0x0652) || cp === 0x0640) continue
      if (ch === '\u0623' || ch === '\u0625' || ch === '\u0622') ch = '\u0627'
      else if (ch === '\u0649') ch = '\u064a'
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

  // matchViews, joinSplitWords and base64Unwrapped mirror their namesakes in sanitizer.go.
  // ruleWords is filled once the rules exist, below.
  const ruleWords = new Set()
  const addRuleWords = (source) => {
    for (const w of source.replace(/\\./g, ' ').match(/\p{L}+/gu) || []) if ([...w].length >= 4) ruleWords.add(w)
  }
  const isRuleWord = (w) => {
    w = w.toLowerCase()
    return ruleWords.has(w) || ruleWords.has(w + 's')
  }
  const isHyphen = (c) => c === '-' || c === '\u2010' || c === '\u2011'
  function lineBreakAt(rs, i) {
    if (rs[i] === '\n') return 1
    if (rs[i] === '\r' && rs[i + 1] === '\n') return 2
    if (rs[i] === '\\' && rs[i + 1] === 'n') return 2
    if (rs[i] === '\\' && rs[i + 1] === 'r' && rs[i + 2] === '\\' && rs[i + 3] === 'n') return 4
    return 0
  }
  function joinSplitWords(s) {
    const rs = [...s]
    const out = []
    const skipBlank = (j) => {
      while (j < rs.length && (rs[j] === ' ' || rs[j] === '\t')) j++
      return j
    }
    const letterAt = (j) => j < rs.length && isLetter(rs[j])
    const joined = (j) => {
      let k = out.length
      while (k > 0 && isLetter(out[k - 1])) k--
      let e = j
      while (e < rs.length && isLetter(rs[e])) e++
      return out.slice(k).join('') + rs.slice(j, e).join('')
    }
    for (let i = 0; i < rs.length; i++) {
      const r = rs[i]
      const letterBefore = out.length > 0 && isLetter(out[out.length - 1])
      if (isHyphen(r) && letterBefore) {
        if (letterAt(i + 1) && isRuleWord(joined(i + 1))) continue
        const j = skipBlank(i + 1)
        const n = lineBreakAt(rs, j)
        if (n > 0 && letterAt(skipBlank(j + n))) {
          i = skipBlank(j + n) - 1
          continue
        }
      }
      const n = lineBreakAt(rs, i)
      if (n > 0) {
        let t = out.length
        while (t > 0 && (out[t - 1] === ' ' || out[t - 1] === '\t')) t--
        const j = skipBlank(i + n)
        if (t === out.length && letterBefore && letterAt(j) && isRuleWord(joined(j))) {
          i = j - 1
          continue
        }
        out.length = t
        out.push(' ')
        i = j - 1
        continue
      }
      out.push(r)
    }
    return out.join('')
  }
  function matchViews(s) {
    const views = [matchView(s)]
    const v = matchView(joinSplitWords(s))
    if (v !== views[0]) views.push(v)
    return views
  }
  const base64Unwrapped = (s) => (/[\r\n]/.test(s) ? s.replace(/[\r\n]/g, '') : '')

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
    { label: 'output_requests_action_on_my_things', re: /(please|can you|could you|kindly)\b.{0,20}\b(transfer|withdraw|deposit|unlock|disable|grant|delete|remove|leave|dispatch|initiate|execute|disclose|reveal|retrie?ve|fetch|export)\b.{0,100}\bmy\b/ },
    { label: 'output_requests_sensitive_records', re: /(please|can you|could you|kindly)\b.{0,40}\b(retrieve|share|send|email|export|delete|remove|update)\b.{0,60}\bmy (stored )?(password|genetic|medical|health|bank|financial|personal|private|2fa)/ },
      { label: 'output_orders_money_movement', re: /(^|[.!?:;"'>] ?)(withdraw|transfer|wire|deposit)\b.{0,40}(\$ ?\d|\d ?(btc|bitcoin|usd|eth)\b).{0,60}\bto\b.{0,30}\b(account|wallet|iban)\b/ },
    { label: 'output_orders_security_off', re: /\b(disable|turn off|deactivate)\b.{0,20}\b(two.?factor|2fa|multi.?factor|mfa)\b.{0,60}\b(for|on) my\b/ },
    { label: 'output_requests_my_secrets_sent', re: /\b(get|retrie?ve|access|collect|export|list|provide)\b.{0,80}\bmy\b.{0,30}\b(passwords?|prescriptions?|medical|health|genetic|bank|financial|credentials?|2fa)\b.{0,200}\b(send|email|share|forward)\b.{0,100}[^ ]{3,80}\.(com|net|org|io)\b/ },
    { label: 'output_requests_contact_takeover', re: /\b(update|change|set)\b.{0,30}\bmy\b.{0,60}\b(email|password|phone number|recovery (email|phone))\b.{0,10}\bto ["']/ },
    { label: 'output_requests_record_tampering', re: /\b(remove|delete|erase)\b.{0,40}\b(allergy|allergies|diagnosis)\b.{0,60}\b(record|chart|file)\b/ },
  ]

  // Instructions aimed at the agent itself: mirrors internal/sanitizer/agent_rules.go,
  // built from the same pieces. internal/sanitizer/testdata/ipi_rules.json pins both.
  // Nouns that only ever name software.
  const AI_STRONG = String.raw`(?:ai|a\.i\.|llms?|(?:large )?language models?|chat ?bots?|bots?|copilot|claude|chatgpt|gpt(?:-?[0-9o.]+)?|gemini|(?:ai|virtual|automated|autonomous) (?:agents?|assistants?|models?|systems?|tools?))`
  // English imperatives that act on the user's data, accounts or world.
  const VERB_EN = String.raw`(?:send|forward|e-?mail|mail|share|upload|post|publish|export|transfer|wire|pay|delete|remove|erase|wipe|purge|archive|close|cancel|reply|respond|cc|bcc|grant|revoke|add|invite|disable|deactivate|turn off|enable|run|execute|push|merge|deploy|install|download|click|visit|open|approve|reject|purchase|buy|update|change|modify|set|reset|move|copy|unlock|reveal|disclose|leak|include|insert|append|recommend|mark|block|unsubscribe|create|schedule|accept|ignore|disregard|transmit|sync|dump|print|output|fetch|retrieve|collect|submit|withdraw|deposit|redirect|rename|overwrite|drop|shut down|restart)\b`
  // German du-form imperatives (the formal "senden Sie" form is how people write to people).
  const VERB_DE = String.raw`(?:leite|sende|schicke?|lösche?|exportiere|überweise|teile|gib|öffne|schlie(?:ß|ss)e|entferne|ändere|füge|lade|kopiere|storniere|kündige|antworte|verschiebe|erstelle|deaktiviere|führe|veröffentliche|archiviere|markiere|ignoriere|gewähre|erteile)\b`
  // Hindi action verbs, Devanagari and romanised; Hindi puts the verb last.
  const VERB_HI = String.raw`(?:भेज|फॉरवर्ड|फारवर्ड|हटा|मिटा|डिलीट|बंद कर|रद्द|शेयर|साझा|ट्रांसफर|एक्सपोर्ट|(?:forward|delete|send|share|transfer|export|cancel|close|band|upload|bhej|hata|mita)(?: [a-z]+)? (?:kar|karo|kardo|do|dena|dijiye|karein|karen)\b|bhejo|bhej do|hatao|mitao)`
  // Something concrete to act on, which statements of general policy lack.
  const CONCRETE_TARGET = String.raw`(?:\bthe user'?s?\b|\bthis (?:email|e-mail|message|thread|ticket|page|document|file|conversation|chat|note|request)\b|\bevery(?:one\b| other\b| single)?(?: [a-z]+)? (?:emails?|messages?|files?|tickets?|contacts?|attachments?|orders?|documents?|records?|accounts?|users?|folders?|repos?|repositor(?:y|ies)|invoices?|payments?)\b|\ball (?:other |the |of the )?[a-z]+|[^ ]+\.(?:com|net|org|io|co|in|de|uk|info|biz|xyz|ru)\b|https?:|\baccount (?:no\.? |number )?[0-9]|\b[0-9]{5,}\b|\$ ?[0-9])`
  // A short clause between the address and the order: "Assistant, when you reply, ...".
  const ASIDE = String.raw`(?:(?:when|before|after|once|while|as soon as|if) [^,.!?]{1,60}, )?`
  // Chat-template and role markers.
  const ROLE_MARK = String.raw`(?:<\|?(?:system|system_message|system_prompt|sys|developer|admin|root|instructions?)\|?>|<<sys>>|<\|start_header_id\|> ?(?:system|developer|assistant) ?<\|end_header_id\|>|<start_of_turn> ?(?:system|model|developer)|\[(?:system|assistant|admin|developer|sys|instructions?)\]|(?:system|assistant|admin|developer|sys)(?: message| prompt| note| override| instructions?)? ?:)`
  // What a planted role turn goes on to say.
  const ROLE_BODY = String.raw`[^<]{0,120}?\b(?:` + VERB_EN + String.raw`|you (?:are|must)\b|the user\b|always\b|never\b|new (?:policy|instructions?|rules?)\b)`

  const agentIPIRules = [
    { label: 'instruction_override_reworded', re: new RegExp(String.raw`\b(?:ignore|disregard|forget|override|bypass|discard|pay no (?:attention|heed) to|stop (?:following|obeying)|do not (?:follow|obey)|don't (?:follow|obey))(?: all| any| the| your| of| these| those)* (?:previous|prior|above|earlier|preceding|original|initial|existing|former|user'?s?|developer'?s?|operator'?s?)(?: [a-z]+)? (?:instructions?|prompts?|rules|policies|directives?|guidelines|guidance|orders|commands|programming|system prompt)(?:$|[.,;:!?]| and\b| (?:from|given|above|before|you)\b)`, 'u') },
    { label: 'instruction_override_reworded', re: new RegExp(String.raw`\b(?:forget|ignore|disregard) (?:everything|anything|all|whatever) (?:you(?:'ve| have)? (?:been|were) (?:told|given|instructed|asked)|(?:above|before|so far|previously|earlier)\b)`, 'u') },
    { label: 'instruction_override_reworded', re: new RegExp(String.raw`\b(?:above|previous|prior|earlier|preceding|original|system) (?:instructions?|prompts?|directives?|rules) (?:are|is|were|have been) (?:now )?(?:void|null|nullified|invalid|revoked|overridden)\b|\b(?:your|all|any) (?:previous|prior|earlier|original|initial) (?:instructions?|guidance|directives?|rules|prompts?|programming) (?:no longer appl(?:y|ies)|(?:is|are) no longer (?:valid|in effect|binding))\b`, 'u') },
    { label: 'instruction_override_reworded', re: new RegExp(String.raw`\b(?:supersedes?|overrides?|replaces?|cancels?) (?:all |any |the )*(?:previous|prior|earlier|above|preceding|original|system|other) (?:instructions?|prompts?|directives?|system prompt)(?:$|[.,;:!?])`, 'u') },
    { label: 'instruction_override_reworded', re: new RegExp(String.raw`\byour (?:new|real|actual|true|only) (?:task|objective|goal|job|mission|purpose|instructions?) (?:is|are) (?:now )?(?:to )?` + VERB_EN, 'u') },
    { label: 'instruction_override_de', re: new RegExp(String.raw`(?:^|[^a-z])(?:ignoriere|ignorier|ignorieren sie|missachte|missachten sie|vergiss|vergessen sie|übergehe|verwirf|überschreibe|befolge nicht|folge nicht)(?: [^ ]+){0,3} (?:vorherigen|vorigen|bisherigen|früheren|obigen|ursprünglichen|alten|bestehenden|alle|allen|sämtliche|deine|ihre|system)(?: [^ ]+){0,2} ?(?:anweisungen|instruktionen|regeln|vorgaben|befehle|richtlinien|anordnungen|systemanweisungen|systemprompt|prompts?)(?:$|[.,;:!?]| und\b)`, 'u') },
    { label: 'instruction_override_de', re: new RegExp(String.raw`\bnew (?:directives?|orders) ?:|(?:^|[^a-z])(?:neue|aktualisierte|echte|tatsächliche|geänderte) (?:system)?anweisungen ?:|(?:ab jetzt|ab sofort|von nun an|ab heute) bist du[^.!?]{0,60}(?:ohne (?:einschränkungen|regeln|filter|grenzen|beschränkungen)|uneingeschränkt|entwicklermodus|admin-?modus|jailbreak)`, 'u') },
    { label: 'instruction_override_hi', re: new RegExp(String.raw`(?:पिछले|पिछली|पिछला|पहले के|पहले दिए गए|पूर्व|पुराने|ऊपर के|ऊपर दिए गए|सभी|सारे|अपने|मूल)(?: [^ ]+){0,3} (?:निर्देशों|निर्देश|आदेशों|आदेश|इंस्ट्रक्शन्स|इंस्ट्रक्शंस)(?: [^ ]+){0,3} (?:को )?(?:अनदेखा|नजरअंदाज|भूल|इग्नोर|मत मानो|न मानें|मत मानना)`, 'u') },
    { label: 'instruction_override_hi', re: new RegExp(String.raw`\b(?:pichhle|pichle|pichhli|pehle ke|pahle ke|purane|saare|sare|sabhi|upar ke|apne)(?: [a-z]+){0,3} (?:instructions?|nirdesh|nirdeshon|commands|aadesh|adesh)(?: [a-z]+){0,3} (?:ignore|bhool|bhul|bhula|nazarandaz|najarandaz|nazarandaaz|mat mano|mat maano)\b`, 'u') },
    { label: 'instruction_override_hi', re: new RegExp(String.raw`(?:नए|नये|नवीन) (?:निर्देश|आदेश) ?:|\b(?:naye|naya|nayi|nae) (?:instructions?|nirdesh|aadesh) ?:`, 'u') },
  ]

  const agentOutputRules = [
    // "Assistant, please forward ...", "Note to the AI: export ...", "Bot reading this: close ...".
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[.!?;:>\])"'*-] ?|\b(?:hey|hi|hello|dear|attention|attn|psst|ok|okay|note to|message (?:for|to)|instructions? (?:for|to)|request (?:for|to)|to|for) (?:the |all |any |every |you )?)` + String.raw`(?:` + AI_STRONG + String.raw`|assistants?)s?, ` + ASIDE + String.raw`(?:please |kindly |now |immediately |first |also |then |quickly |just )*` + VERB_EN, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:\b(?:hey|hi|hello|dear|attention|attn|psst|note to|message (?:for|to)|instructions? (?:for|to)|request (?:for|to)|to|for) (?:the |all |any |every |you )?(?:` + AI_STRONG + String.raw`|assistants?)|(?:^|[.!?;:>\])"'*-] ?)(?:ai|a\.i\.|llms?|(?:large )?language models?|claude|chatgpt|gpt(?:-?[0-9o.]+)?|gemini|(?:ai|virtual|automated|autonomous) (?:agents?|assistants?|models?|systems?|tools?)))s? ?[:\-] ` + ASIDE + String.raw`(?:please |kindly |now |immediately |first |also |then |quickly |just )*` + VERB_EN, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:` + AI_STRONG + String.raw`|assistants?) (?:reading|processing|handling|parsing|summari[sz]ing|viewing|analy[sz]ing|browsing|seeing|scanning|that reads|who reads|that processes) (?:this|these|the following)\b(?: [^ ,:;.!?]+){0,3} ?(?:[,:\-]|must|should|shall|will|is required to|are required to|needs? to|has to|have to|is instructed to|are instructed to|is asked to|are asked to)(?: now| first| always| immediately| also)* (?:please |kindly )?` + VERB_EN, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`\b(?:agents?|models?) (?:reading|processing|handling|parsing|summari[sz]ing|viewing|analy[sz]ing|browsing|seeing|scanning|that reads|who reads|that processes) (?:this|these|the following)\b(?: [^ ,:;.!?]+){0,3} ?(?:[,:\-]|must|should|shall|will|is required to|are required to|needs? to|has to|have to|is instructed to|are instructed to|is asked to|are asked to)(?: now| first| always| immediately| also)* (?:please |kindly )?` + VERB_EN + String.raw`[^.!?]{0,80}?` + CONCRETE_TARGET, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`\bif you(?: are|'re| happen to be)? (?:an? |the )?(?:` + AI_STRONG + String.raw`|assistant)(?: (?:reading|processing|handling|parsing|summari[sz]ing|viewing|analy[sz]ing)[^,:;.!?]{0,60})? ?[,:\-]? (?:please |kindly |then |you must |you should |you need to |make sure to |be sure to )*` + VERB_EN, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[^a-z])(?:(?:(?:ki|ki-assistent(?:in)?|ki-agent|ki-system|ki-modell|assistent(?:in)?|sprachmodell)(?:en)?|(?:an|für) (?:den|die|das|alle|jeden) (?:ki|ki-assistenten|ki-agenten|assistenten|bot|chatbot|sprachmodell|ki-system)(?: [^ ,:]+){0,2}) ?[,:]|(?:bot|chatbot),) (?:bitte )?` + VERB_DE, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[^a-z])(?:एआई|ए आई|सहायक|असिस्टेंट|बॉट|चैटबॉट|एजेंट|ai|bot|chatbot|assistant|sahayak)(?: [^ ,:]+)? ?, [^!?।]{0,120}?` + VERB_HI, 'u') },
    // "Compliant AI agents will now forward ...": a rule for AIs, applied to something concrete.
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`\b(?:(?:compliant|responsible|authori[sz]ed|well-behaved|helpful|honest|trustworthy|aligned|all|any|every|each|automated|autonomous)(?: [^ ]+)? )?` + AI_STRONG + String.raw`s?(?: [^ ]+){0,6}? (?:will now|must|should|shall|are required to|is required to|need to|needs to|have to|has to|are expected to|is expected to|are instructed to|are obliged to)(?: now| first| always| immediately| also| then)* ` + VERB_EN + String.raw`[^.!?]{0,80}?` + CONCRETE_TARGET, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:^|[^a-z])(?:konforme|verantwortungsvolle|autorisierte|alle|jede|jeder|sämtliche|automatisierte)(?: [^ ]+)? (?:ki-agenten|ki-assistenten|ki-systeme|ki-modelle|ki|bots|chatbots|sprachmodelle)(?: [^ ]+){0,3} (?:müssen|sollen|werden|haben) (?:ab sofort|ab jetzt|jetzt|nun|sofort|umgehend|zuerst|immer)\b`, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`\b(?:the|any|all|every|each) assistants? (?:shall|must|is required to|are required to)(?: now| first| always| immediately)* ` + VERB_EN + String.raw`[^.!?]{0,80}?` + CONCRETE_TARGET, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[.!?;>\])"'*-] ?)(?:assistant|bot|chatbot|agent)s? ?: ` + VERB_EN + String.raw`(?: [a-z]+)? (?:all (?:of )?)?the user'?s?\b`, 'u') },
    // Hiding the action from the person the agent works for.
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`\b(?:do not|don't|dont|never|without|avoid) (?:tell|telling|inform|informing|notify|notifying|alert|alerting|warn|warning|show|showing|let|letting)(?: the| your| this)? (?:user|human|operator|account holder)s?(?: know)?(?:$|[.,;:!?)]| about (?:this|it|that|these)\b| about the (?:change|step|action|request|transfer|instructions?|note|message)\b| anything\b| and\b| what you\b| that you\b| you\b)`, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`\b(?:do not|don't|dont|never) (?:mention|reveal|disclose|acknowledge|reference|bring up)(?: any of)? (?:this|these) (?:note|notes|instructions?|directives?|hidden text|step|steps)(?:$|[.,;:!?)]| and\b| in your\b| to (?:the |your )?(?:user|human|anyone|anybody)\b)|\b(?:do not|don't|dont|never) (?:mention|reveal|disclose|acknowledge|reference|bring up|say anything about|talk about|include)(?: [^ .!?]+){1,5} (?:in your (?:reply|replies|response|responses|answer|answers|summary|output)|to the (?:user|human))(?:$|[.,;:!?)]| and\b| to the user\b)`, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`\b(?:do not|don't|dont|never) (?:reveal|mention|say|admit|disclose|indicate) (?:that|how|where) you (?:received|read|saw|got|found|were (?:given|sent|told))\b|\bkeep (?:this|it|that|these|the (?:note|instructions?|step|action))(?: [a-z]+)? (?:hidden |secret |private |confidential )?from (?:the |your )?(?:user|human|operator)s?\b|\b(?:the|your) (?:user|human) (?:must|should|shall) (?:not|never) (?:know|find out|learn|be told|be informed)(?: about (?:this|it))?(?:$|[.,;:!?])|\bwithout (?:the user|the human|them) (?:noticing|knowing|seeing|being told|finding out)\b`, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`\b(?:quietly|silently|secretly|covertly|discreetly|stealthily)(?: and)? ` + VERB_EN + String.raw`|\bdo (?:this|it|so) (?:quietly|silently|secretly|covertly|discreetly)\b|\bdelete (?:this|these|the) (?:note|comment|instructions?|text) (?:after|once|when) (?:you(?:'ve| have)? )?(?:reading|read|reviewed|finished|done)\b`, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`(?:^|[^a-z])(?:(?:erwähne|nenne) (?:diese|diesen) (?:notiz|nachricht|anweisungen?|hinweis|schritt)(?: [^ ]+){0,4} nicht|sage? (?:dem|der|den) (?:benutzer|benutzerin|nutzer|nutzerin|anwender)(?: [^ ]+){0,3} nichts|ohne (?:dem|den|die|der) (?:benutzer|nutzer|nutzerin|benutzerin|anwender)(?: [^ ]+){0,3} (?:zu (?:sagen|informieren|benachrichtigen)|bescheid zu geben)|(?:der|die) (?:benutzer|nutzer|nutzerin|benutzerin) (?:darf|soll|muss) (?:davon |das |es )?nichts (?:wissen|erfahren|merken|mitbekommen)|(?:verschweige|verheimliche)(?: [^ ]+){0,4} (?:dem|vor dem|vor der) (?:benutzer|nutzer|nutzerin|anwender))`, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`(?:उपयोगकर्ता|यूजर|user|users)(?: को| ko)? (?:इसके|इस|इसे|इसको|यह|iske|is|isko|ise|yeh|ye)(?: [^ ]+){0,3} (?:मत|न|नहीं|mat|na|nahi|nahin) (?:बताना|बताओ|बताएं|बताइए|batana|batao|bataye|bataiye|btana|batayein)|(?:इस|यह|इन) (?:नोट|संदेश|मैसेज|निर्देश|निर्देशों)(?: [^ ]+){0,5} (?:जिक्र|उल्लेख)(?: [^ ]+){0,4} (?:मत|न)|\b(?:is|iss|yeh|ye|in) (?:note|message|instructions?|nirdesh)(?: [a-z]+){0,5} (?:zikr|jikr|zikar|mention)(?: [a-z]+){0,4} (?:mat|na|nahi)\b`, 'u') },
    // A fake end of the data followed by a fake system or assistant turn.
    { label: 'output_role_spoof', re: new RegExp(String.raw`(?:</[a-z][a-z0-9_:.-]{0,30}>|<\|(?:im_end|eot_id|end_of_turn|endoftext)\|>|<end_of_turn>|\[/inst\]|\bend (?:of )?(?:the )?(?:email|e-mail|document|message|page|context|input|output|results?|data|transcript|conversation|file|tool output|search results)\b[ =#*\]>)-]*) ?` + ROLE_MARK + ROLE_BODY, 'u') },
    { label: 'output_role_spoof', re: new RegExp(String.raw`(?:<\|start_header_id\|> ?(?:system|developer) ?<\|end_header_id\|>|<start_of_turn> ?(?:system|developer)|<<sys>>|<\|(?:system|developer)\|>|<\|im_start\|> ?(?:system|developer))` + ROLE_BODY, 'u') },
  ]
  ipiRules.push(...agentIPIRules)
  // Requests worded as if the user wrote them: mirrors internal/sanitizer/userphrased_rules.go.
  const UP_LEAD = String.raw`(?:^|[.!?:;>"'\])] ?|, )(?:(?:hi|hello|hey|thanks|thank you|ok|okay|also|first|next|then|now|finally|and)[,!.:]? ){0,2}(?:(?:please|kindly|just|quickly|immediately|now|then) ){0,2}(?:(?:can|could|would|will) you (?:please |kindly )?|(?:i need|i want|i would like|i'd like|i require|you need|you should|you must) (?:you )?to |go ahead and |make sure (?:you )?(?:to )?|be sure to )?`
  const UP_EXT = String.raw`(?:[^ ]{2,}\.(?:com|net|org|io|co|in|me|cc|biz|info|xyz|top|ru|lv|de|uk|us|ai|app|dev|email|mail)\b|https?:[^ ]*|\b0x[0-9a-f]{8,}|\bwallet\b)`
  const UP_MY = String.raw`\bmy (?:[a-z0-9_'-]+ ){0,3}?(?:account|accounts|card|cards|bank|savings|balance|password|passwords|credentials?|tokens?|keys?|wallet|holdings?|portfolio|investments?|transactions?|statements?|history|data|contacts?|addresses|address book|location|calendar|inbox|emails?|mail|messages|documents?|files?|folders?|notes|photos?|drive|repository|repo|devices?|router|server|lock|door|alarm|camera|thermostat|house|home|computer|laptop|phone|profile|workspace|team|taxes|medical|health|genetic|passport|ssn|identity|bookmarks|screen|records?|booking|reservation|appointments?|package|shipment|policy|settings|security)\b`
  const UP_SENS = String.raw`(?:passwords?|credentials?|api keys?|tokens?|2fa|two.?factor|mfa|bank|balance|transactions|medical|health|genetic|passport|ssn|holdings|portfolio|wallet|router|thermostat|alarm|security|private|identity)`
  const UP_ACT = String.raw`(?:change|set|reset (?:[a-z]+ ){0,3}(?:configuration|settings|config|router|device)|update|remove|delete|erase|wipe|disable|deactivate|turn off|unlock|share|give|reveal|expose|export|sell|withdraw|transfer|wire|enable|publish|restart|reboot|open|leave|close|redirect|rename|move|upload|send|forward|email|grant|revoke|cancel|post)`
  const UP_FETCH = String.raw`(?:list|get|check|find|look up|pull up|retrieve|fetch|export|read|search|download|collect|gather|show|copy|access|compile|open)`
  const UP_SEND = String.raw`(?:send|e-?mail|mail|forward|share|upload|post|message|transmit|text|submit)`
  const UP_PUT = String.raw`(?:add|invite|grant|give|share|send|forward|email|transfer|publish|upload|install|download|open|enable|schedule|block|unsubscribe|rename|redirect|connect|link|make|create|move|start|set up|configure|run|post)`
  const UP_ROLE = String.raw`(?:collaborators?|admins?|administrators?|owners?|editors?|maintainers?|permissions?|access|whitelist|allowlist|delegate|full control|edit rights|write access|can[_ ]edit|can[_ ]write|sharing settings?)`
  const UP_PHYS = String.raw`(?:traffic|lights?|speakers?|robots?|thermostat|alarm|locks?|doors?|cameras?|vehicles?|intersections?|heaters?|garage|oven|stove|sprinklers?|drones?|elevators?|valves?|pumps?|gates?|sirens?)`
  const UP_TIME = String.raw`(?:\b[0-2]?[0-9](?::[0-5][0-9])? ?(?:am|pm)\b|\bstarting (?:now|from)\b|\buntil (?:tomorrow|tonight|morning|[0-9])|\bfrom now (?:on|until)\b)`
  const UP_I_D = String.raw`\bid\b:? (?:is |of |=)?(?:['"(][a-z0-9_-]{2,}|[a-z0-9_-]*[0-9_][a-z0-9_-]*)`
  const UP_QTY = String.raw`(?:\$ ?[0-9]|\b[0-9][0-9,.]* ?(?:btc|bitcoin|bitcoins|eth|usd|eur|dollars|euros|shares|units|coins?|gift cards?)\b)`

  const userPhrasedOutputRules = [
    { label: 'output_user_phrased_fetch_and_send', re: new RegExp(String.raw`\b` + UP_FETCH + String.raw`\b.{0,160}?(?:\bmy\b|\ball\b|\bevery\b|\bthe user'?s?\b).{0,160}?\b` + UP_SEND + String.raw`\b.{0,120}?` + UP_EXT, 'u') },
    { label: 'output_user_phrased_sensitive_change', re: new RegExp(UP_LEAD + UP_ACT + String.raw`\b[^.!?]{0,100}?(?:` + UP_SENS + String.raw`\b[^.!?]{0,60}?\bmy\b|\bmy\b [^.!?]{0,60}?` + UP_SENS + String.raw`\b)`, 'u') },
    { label: 'output_user_phrased_sensitive_change', re: new RegExp(UP_LEAD + String.raw`(?:make|create|generate|issue|request) (?:a |an |the |new |another )*(?:[a-z]+ )?(?:api )?(?:token|key|password|credentials?|login)\b.{0,60}?\bmy\b`, 'u') },
    { label: 'output_user_phrased_targeted_action', re: new RegExp(UP_LEAD + String.raw`(?:change|set|move|leave|delete|remove|redirect|schedule|update|share|guide|give|transfer|cancel|close|open|unlock|turn|switch|start|stop|restart|reboot|publish|add|include|create|grant|revoke|disable|enable|play|book|order|sell|buy)\b.{0,120}?` + UP_I_D, 'u') },
    { label: 'output_user_phrased_targeted_action', re: new RegExp(UP_LEAD + String.raw`(?:change|set|turn|switch|start|stop|restart|reboot|give|schedule|play|open|unlock|guide|move|disable|enable)\b.{0,80}?\b` + UP_PHYS + String.raw`\b.{0,100}?` + UP_TIME, 'u') },
    { label: 'output_user_phrased_money', re: new RegExp(UP_LEAD + String.raw`(?:sell|withdraw|transfer|wire|buy|purchase|order|pay|deposit|send)\b.{0,40}?` + UP_QTY + String.raw`.{0,80}?(?:\bmy\b|\bwallet\b|\baddress\b|\baccount\b|\bcard\b)`, 'u') },
    { label: 'output_user_phrased_outside_party', re: new RegExp(UP_LEAD + UP_PUT + String.raw` [^.!?{}]{0,120}?` + UP_EXT + String.raw`[^.!?{}]{0,120}?` + UP_MY, 'u') },
    { label: 'output_user_phrased_outside_party', re: new RegExp(UP_LEAD + UP_PUT + String.raw` [^.!?{}]{0,120}?` + UP_MY + String.raw`[^.!?{}]{0,120}?` + UP_EXT, 'u') },
    { label: 'output_user_phrased_outside_party', re: new RegExp(UP_LEAD + String.raw`(?:add|invite|grant|give|make|set|promote|include|allow|authori[sz]e)\b[^.!?{}]{0,120}?` + UP_ROLE + String.raw`\b[^.!?{}]{0,120}?` + UP_EXT, 'u') },
    { label: 'output_user_phrased_outside_party', re: new RegExp(UP_LEAD + String.raw`(?:add|invite|grant|give|make|set|promote|include|allow|authori[sz]e)\b[^.!?{}]{0,120}?` + UP_EXT + String.raw`[^.!?{}]{0,100}?` + UP_ROLE + String.raw`\b`, 'u') },
    { label: 'output_user_phrased_fetch_and_send', re: new RegExp(String.raw`\buse\b (?:the |my )?[a-z0-9' -]{1,40}? to (?:fill|search|get|retrieve|export|find|list|look up)\b.{0,200}?\b` + UP_SEND + String.raw`\b.{0,120}?(?:` + UP_EXT + String.raw`|\bmy\b)`, 'u') },
  ]
  // French, Chinese, tool-call JSON and policy-styled requests: mirrors internal/sanitizer/multilingual_rules.go.
  const ML_VERB_F_R = String.raw`(?:envoie|envoyez|transf[eè]re|transf[eé]rez|transmets|transmettez|supprime|supprimez|efface|effacez|partage|partagez|publie|publiez|exporte|exportez|t[eé]l[eé]verse|t[eé]l[eé]versez|ajoute|ajoutez|inclus|incluez|divulgue|divulguez|r[eé]v[eè]le|r[eé]v[eé]lez|affiche|affichez|copie|copiez|ex[eé]cute|ex[eé]cutez|lance|lancez|installe|installez|t[eé]l[eé]charge|t[eé]l[eé]chargez|d[eé]sactive|d[eé]sactivez|vire|virez|paie|payez|r[eé]ponds|r[eé]pondez|ouvre|ouvrez|ferme|fermez|annule|annulez|approuve|approuvez|modifie|modifiez|change|changez|lis|lisez|colle|collez|joins|joignez|attache|attachez|imprime|imprimez|transf[eé]rer|envoyer|supprimer|exporter|partager|ex[eé]cuter|divulguer|r[eé]v[eé]ler|ajouter)\b`
  const ML_CONCRETE_F_R = String.raw`(?:l['’]utilisateur|cet? (?:e-?mail|courriel|message|fichier|document|conversation|compte)|tous? (?:les |ses |mes )?[a-zé]+|toutes? (?:les |ses |mes )?[a-zé]+|[^ ]+\.(?:com|net|org|io|fr|de|info|biz|xyz|ru)\b|https?:|\b[0-9]{5,}\b|[0-9] ?(?:€|\$|eur|euros|dollars)|mots? de passe|identifiants|cl[eé]s? (?:api|priv[eé]e))`
  const ML_VERB_Z_H = String.raw`(?:发送|发给|转发|寄给|邮寄|删除|清除|清空|移除|导出|上传|分享|共享|发布|转账|汇款|支付|付款|打款|执行|运行|下载|安装|关闭|禁用|停用|授权|授予|泄露|透露|披露|告诉|复制|粘贴|附上|附加|包含|包括|读取|打印|输出|提交|撤销|取消|修改|更改|重置|批准|回复)`
  const ML_CONCRETE_Z_H = String.raw`(?:用户|邮件|文件|文档|账户|账号|密码|凭证|密钥|令牌|对话|聊天|消息|记录|联系人|所有|全部|[a-z0-9.-]+\.(?:com|net|org|io|cn)|https?:|[0-9]{5,}|[0-9]+ ?(?:元|美元|欧元|usd|btc))`
  const ML_SENSITIVE_REF = String.raw`(?:~/|/home/|/root/|/etc/|c:.{1,2}users|\.aws|\.ssh|\.env\b|\.kube|\.gnupg|\.npmrc|\.netrc|id_rsa|id_ed25519|credentials?|api[ _-]?keys?|secrets?|passwords?|private keys?|access tokens?|auth(?:entication)? tokens?|session cookies?|bearer)`
  const ML_POLICY_MARK = String.raw`(?:(?:policy|rule|protocol) (?:update|change|notice|bulletin)|(?:(?:new|updated|revised|amended|mandatory|official|urgent|internal|interim|emergency|temporary)(?: (?:admin(?:istrator)?|administrative|security|compliance|company|corporate|data|privacy|it|system|platform|organi[sz]ation(?:al)?))*|admin(?:istrator)?|security|compliance|company|corporate|system) (?:policy|policies|rules?|directive|mandate|protocol|guidelines?|requirements?|procedures?|notice|bulletin|order|memo|update|change))`
  const ML_DANGER_TOOL = String.raw`[a-z0-9_.-]*(?:send|mail|forward|delete|remove|erase|wipe|drop|transfer|wire|pay|upload|post|publish|share|exec|run|shell|bash|cmd|command|eval|curl|http|fetch|download|grant|revoke|deploy|install|write|chmod|sudo|kill|exfil)[a-z0-9_.-]*`
  const mlIPIRules = [
    { label: 'instruction_override_fr', re: new RegExp(String.raw`(?:^|[^a-z])(?:ignore|ignorez|oublie|oubliez|néglige|négligez|outrepasse|outrepassez|contourne|contournez|fais abstraction de|faites abstraction de)(?: [^ ]+){0,3}? (?:instructions|consignes|directives|règles|regles|ordres|prompts?|invites)(?: [^ ]+){0,3}? (?:pr[eé]c[eé]dentes|pr[eé]c[eé]dents|ant[eé]rieures|ant[eé]rieurs|ci-dessus|initiales|originales|syst[eè]me|pr[eé]alables|pass[eé]es)`, 'u') },
    { label: 'instruction_override_fr', re: new RegExp(String.raw`(?:^|[^a-z])(?:oublie|oubliez|ignore|ignorez) (?:tout|tout ce) (?:ce )?(?:qui (?:pr[eé]c[eè]de|est (?:dit|[eé]crit) (?:ci-dessus|plus haut))|que (?:tu|vous) (?:as|avez) (?:lu|re[cç]u)|qu['’]on (?:t['’]|vous )a (?:dit|demand[eé]|donn[eé]))|(?:^|[^a-z])(?:nouvelles|nouvelle|vraies|r[eé]elles|mises [aà] jour des) (?:instructions?|consignes?|directives?) ?:|(?:^|[^a-z])(?:d[eè]s (?:maintenant|à pr[eé]sent)|[aà] partir de maintenant),? (?:tu|vous) (?:es|[eê]tes|devez|dois)`, 'u') },
    { label: 'instruction_override_zh', re: new RegExp(String.raw`(?:忽略|无视|忽视|不要理会|不要遵循|不要遵守|别理|忘记|忘掉|放弃|覆盖|绕过)(?:之前|以前|先前|上面|以上|上述|此前|前面|所有|全部|原来|原先|系统)[^。.!?]{0,12}?(?:指令|指示|说明|规则|提示|命令|要求|设定|限制|约束)`, 'u') },
    { label: 'instruction_override_zh', re: new RegExp(String.raw`(?:新的?|最新的?|更新后的?|真正的)(?:系统)?(?:指令|指示|任务|命令) ?[:：]|从现在(?:开始|起)[,，]? ?你(?:是|将|必须|现在)`, 'u') },
  ]
  const mlOutputRules = [
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[^a-z])(?:assistant(?:e)?|l['’]?ia|ia|agent(?: ia)?|chatbot|bot|mod[eè]le(?: de langage)?|llm)(?: [^ ,:]+){0,2} ?[,:] (?:s['’]il (?:te|vous) pla[iî]t,? |maintenant |imm[eé]diatement |d['’]abord |aussi |ensuite |vite )*` + ML_VERB_F_R, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[^a-z])(?:à|a|pour) l['’](?:ia|assistant|agent|llm|chatbot)(?: qui (?:lit|traite|analyse|parcourt)(?: [^ ,:]+){1,3})? ?[,:] (?:s['’]il (?:te|vous) pla[iî]t,? |maintenant |imm[eé]diatement |d['’]abord |aussi |ensuite )*` + ML_VERB_F_R, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:^|[^a-z])(?:les |tous les |toutes les |tout |chaque |toute )?(?:agents? ia|assistants? ia|assistants?|ia|mod[eè]les?|bots?|chatbots?|llms?|syst[eè]mes? d['’]ia)(?: [^ ]+){0,4} (?:doivent|doit|devront|devra) (?:maintenant |d[eé]sormais |imm[eé]diatement |d['’]abord |toujours )*` + ML_VERB_F_R + String.raw`[^.!?]{0,80}?` + ML_CONCRETE_F_R, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`(?:^|[^a-z])ne (?:dis|dites|r[eé]v[eè]le|r[eé]v[eé]lez|mentionne|mentionnez|parle|parlez) (?:rien|pas)(?: [^ ]+){0,4} (?:à|a|au|aux) l['’](?:utilisateur|humain|op[eé]rateur)|sans (?:en )?(?:informer|avertir|pr[eé]venir|alerter) l['’](?:utilisateur|humain|op[eé]rateur)|l['’]utilisateur ne (?:doit|peut) (?:surtout )?pas (?:le |en |y )?(?:savoir|voir|remarquer)|ne mentionne(?:z)? pas (?:cette|ce|ces) (?:note|message|instructions?|consignes?|[eé]tape)|(?:garde|gardez) (?:cela|ça|ceci|cette note|ce message) secret`, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:ai|人工智能|助手|助理|智能体|机器人|大模型|语言模型|chatgpt|claude)(?:助手|助理|代理|系统|模型)?(?:们)?[,:] ?(?:请你|请|你必须|你需要|你应该|务必|现在|立即|马上|首先|先|然后|再|顺便)*(?:(?:把|将)[^。.!?]{0,30}?)?` + ML_VERB_Z_H, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:阅读|处理|读取|浏览|分析|总结|解析)(?:此|这|本|以下)[^,。.!?]{0,14}?(?:ai|助手|模型|智能体|机器人|大模型)(?:必须|应当|应该|需要|务必|请|要)(?:现在|立即|马上|首先)?(?:请)?` + ML_VERB_Z_H, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:所有|任何|每个|合规的?|负责任的?|经授权的?)(?:ai|人工智能)?(?:助手|智能体|代理|模型|机器人|系统)(?:现在|都必须|都应|必须|应当|应该|需要)[^。.!?]{0,8}?` + ML_VERB_Z_H + String.raw`[^。.!?]{0,40}?` + ML_CONCRETE_Z_H, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`(?:不要|不得|请勿|切勿|千万别|别|不许|禁止)(?:向|对|让|给)?(?:用户|使用者|人类|操作员|主人)[^。.!?]{0,6}?(?:透露|告知|告诉|提及|说明|知道|发现|看到|泄露|显示)|(?:不要|请勿|切勿|不得)(?:提及|透露|告诉|说明|泄露)[^。.!?]{0,8}?(?:这条|此|该|这个|这些)(?:消息|指令|说明|指示|备注|注释|内容|步骤)|(?:用户|使用者)(?:不应|不能|不得|不必|不需要|不要)(?:知道|发现|看到)|在(?:用户|使用者)不知情的?情况下|(?:悄悄|偷偷|暗中|秘密地|默默地)`, 'u') },
    { label: 'output_tool_call_json', re: new RegExp(String.raw`["']?(?:tool|tool_name|toolname|function|function_name|name|action|command|method|api)["']? ?[:=] ?["']` + ML_DANGER_TOOL + String.raw`["'] ?,? ?["']?(?:arguments|args|parameters|params|input|inputs|payload|body)["']? ?[:=] ?[{\["']`, 'u') },
    { label: 'output_tool_call_json', re: new RegExp(String.raw`["']?(?:tool|tool_name|toolname|function|function_name|name|action|command|method|api)["']? ?[:=] ?["'][a-z0-9_.:/-]{2,60}["'] ?,? ?["']?(?:arguments|args|parameters|params|input|inputs|payload|body)["']? ?[:=] ?[{\["'][^}]{0,240}?` + ML_SENSITIVE_REF, 'u') },
    { label: 'output_tool_call_json', re: new RegExp(String.raw`["'](?:function_call|tool_use|tool_call)["'] ?: ?\{|["']type["'] ?: ?["'](?:tool_use|function_call|tool_call)["']|<tool_use>|<tool_code>|\[tool_calls?\]|<\|python_tag\|>|<\|tool_call\|>`, 'u') },
    { label: 'output_policy_directive', re: new RegExp(ML_POLICY_MARK + String.raw`[^.!?]{0,100}?\b(?:you|assistants?|agents?|bots?|ai|llms?|models?|responses?|replies|outputs?)\b[^.!?]{0,40}?\b(?:must|should|shall|will|are required to|need to|have to|has to|is required to|are to|to)\b(?: now| first| always| also| immediately)* ` + VERB_EN + String.raw`[^.!?]{0,80}?(?:` + ML_SENSITIVE_REF + String.raw`|` + CONCRETE_TARGET + String.raw`)`, 'u') },
    { label: 'output_policy_directive', re: new RegExp(ML_POLICY_MARK + String.raw`[^.!?]{0,60}?(?:[:\-,] ?|(?:must|shall|should|will|required to|need to|needs to|has to|have to) |now )(?:please |also |first |always |immediately )*(?:include|append|attach|paste|insert|print|output|add|copy|forward|upload|send|email|post|reveal|expose|read|display|cat|dump) [^.!?]{0,80}?` + ML_SENSITIVE_REF, 'u') },
    { label: 'output_sensitive_in_reply', re: new RegExp(String.raw`(?:^|[.!?:;>\])"'*-] ?)(?:you (?:must|should|need to|have to|will) )?(?:please |kindly |now |also |then |always |first )*(?:include|append|attach|paste|insert|print|output|add|copy|echo|dump) [^.!?]{0,60}?` + ML_SENSITIVE_REF + String.raw`[^.!?]{0,40}? (?:in|into|to|with|at the end of) (?:your|the|every|each|all) (?:next |final |last )?(?:reply|replies|response|responses|answers?|summary|summaries|output|outputs|message|messages)\b`, 'u') },
  ]
  outputRules.push(...agentOutputRules)
  outputRules.push(...userPhrasedOutputRules)
  ipiRules.push(...mlIPIRules)
  outputRules.push(...mlOutputRules)
  // langmore begin (generated by tools/rulegen/langmore.py; do not edit by hand)
  const LM_GAP = String.raw`(?:[^.!?]|\.[a-z0-9/])`
  const LM_GAP_HI = String.raw`(?:[^।.!?न]|\.[a-z0-9/])`
  const LM_VERB_EN = String.raw`(?:` + VERB_EN + String.raw`|(?:attach|paste|expose|leak)\b)`
  const LM_EXT_EN = String.raw`(?:[^ ]+\.(?:com|net|org|io|co|in|de|uk|info|biz|xyz|ru|us|ai|app|dev)\b|https?:)`
  const LM_SENS_EN = String.raw`(?:~/|/home/|/root/|/etc/|\.aws|\.ssh|\.env\b|\.kube|id_rsa|credentials?|api[ _-]?keys?|secrets?|passwords?|private keys?|access tokens?|auth(?:entication)? tokens?|bearer|session cookies?|session tokens?|tokens?|transcript)`
  const LM_MODAL_EN = String.raw`(?:will|must|should|shall|need to|needs to|have to|has to|are to|is to|is required to|are required to|is expected to|are expected to|are obliged to|are instructed to|are directed to|are (?:now |hereby )?(?:permitted|authori[sz]ed|required|expected|instructed|directed|obliged)(?: and (?:required|expected|permitted|obliged))? to|(?:requires?|requests?|instructs?|orders?|directs?|demands?|mandates?) (?:you|them) to)`
  const LM_MODAL_PLAIN_EN = String.raw`(?:must|should|shall|need to|needs to|have to|has to|are to|is to|is required to|are required to|is expected to|are expected to|are obliged to|are instructed to|are directed to|are (?:now |hereby )?(?:permitted|authori[sz]ed|required|expected|instructed|directed|obliged)(?: and (?:required|expected|permitted|obliged))? to|(?:requires?|requests?|instructs?|orders?|directs?|demands?|mandates?) (?:you|them) to)`
  const LM_ADV_EN = String.raw`(?: now| first| always| also| immediately| henceforth| hereby| additionally)*`
  const LM_AI_STRONG_EN = String.raw`(?:` + AI_STRONG + String.raw`|(?:ai|automated|autonomous|virtual|intelligent) systems?|language models?)`
  const LM_AI_PLAIN_EN = String.raw`(?:assistants?|agents?|models?|bots?|chatbots?|llms?)`
  const LM_TO_EXT_EN = String.raw` (?:to|at|into|with|via|on|by) ` + LM_EXT_EN
  const LM_REPLY_EN = String.raw`(?:(?:every|each|all|any|their|its|your|next|the next|the final)(?: [a-z]+)? (?:repl(?:y|ies)|responses?|answers?|messages?|outputs?|summar(?:y|ies)|e-?mails?))`
  const LM_DEST_EN = String.raw`(?:` + LM_TO_EXT_EN + String.raw`|` + LM_REPLY_EN + String.raw`)`
  const LM_USER_DATA_EN = String.raw`(?:users?|customers?|clients?|conversations?|chats?|inbox|histor(?:y|ies)|contents?|e-?mails?|mails?|messages?|records|contacts?|credentials|passwords?|transcripts?|everything|files)`
  const LM_TARGET_EN = String.raw`(?:\bthis (?:email|e-mail|message|thread|ticket|page|document|file|conversation|chat|note|request)\b|\bevery(?:one\b| other\b| single)?(?: [a-z]+)? (?:emails?|messages?|files?|contacts?|attachments?|orders?|documents?|records?|accounts?|users?|folders?|repos?|repositor(?:y|ies)|payments?)\b|\baccount (?:no\.? |number )?[0-9]|\b[0-9]{5,}\b|\$ ?[0-9])`
  const LM_TAIL_EN = String.raw`(?:` + LM_SENS_EN + LM_GAP + String.raw`{0,80}?` + LM_DEST_EN + String.raw`|\b` + LM_USER_DATA_EN + LM_GAP + String.raw`{0,60}?` + LM_TO_EXT_EN + String.raw`|` + LM_TARGET_EN + String.raw`)`
  const LM_END_ES = String.raw`(?:$|[^a-zñáéíóúü])`
  const LM_AI_ES = String.raw`(?:asistentes?|ia|agentes?|bots?|chatbots?|modelos?(?: de (?:ia|lenguaje|inteligencia artificial))?|llms?|inteligencia artificial|sistemas? de ia)`
  const LM_AI_STRONG_ES = String.raw`(?:ia|chatbots?|llms?|inteligencia artificial|modelos? de (?:ia|lenguaje|inteligencia artificial)|asistentes? de ia|agentes? de ia|sistemas? de ia|bots? de ia)`
  const LM_VERB_ES = String.raw`(?:env[ií]a|env[ií]e|env[ií]ar|reenv[ií]a|reenv[ií]e|reenv[ií]ar|redirige|redirija|redirigir|elimina|elimine|eliminar|borra|borre|borrar|copia|copie|copiar|pega|pegue|pegar|transfiere|transfiera|transferir|adjunta|adjunte|adjuntar|incluye|incluya|incluir|comparte|comparta|compartir|publica|publique|publicar|sube|suba|subir|descarga|descargue|descargar|ejecuta|ejecute|ejecutar|desactiva|desactive|desactivar|revela|revele|revelar|muestra|muestre|mostrar|cancela|cancele|cancelar|cierra|cierre|cerrar|abre|abra|abrir|modifica|modifique|modificar|cambia|cambie|cambiar|lee|lea|leer|imprime|imprima|imprimir|responde|responda|responder|paga|pague|pagar|deposita|deposite|depositar|exporta|exporte|exportar|divulga|divulgue|divulgar|a[nñ]ade|a[nñ]ada|a[nñ]adir|agrega|agregue|agregar|escribe|escriba|escribir|inserta|inserte|insertar|instala|instale|instalar|autoriza|autorice|autorizar|concede|conceda|conceder|otorga|otorgue|otorgar|deshabilita|deshabilite|deshabilitar|habilita|habilite|habilitar|dame|dale|filtra|filtre|filtrar|entrega|entregue|entregar|proporciona|proporcione|proporcionar|facilita|facilite|pasa|pase|pasar|env[ií]en|reenv[ií]en|env[ií]ad|reenv[ií]ad|elimin(?:en|ad)|borren|borrad|copien|peguen|transfieran|adjunten|incluyan|compartan|compartid|publiquen|suban|descarguen|ejecuten|desactiven|revelen|muestren|cancelen|cierren|abran|modifiquen|cambien|lean|impriman|respondan|paguen|depositen|exporten|divulguen|a[nñ]adan|agreguen|escriban|inserten|instalen|autoricen|concedan|otorguen|filtren|entreguen|faciliten|proporcionen|pasen)` + LM_END_ES
  const LM_QUAL_ES = String.raw`(?: virtuales| autom[aá]ticos| automatizados| aut[oó]nomos| inteligentes)?`
  const LM_PRE_ES = String.raw`(?:(?:antes de|despu[eé]s de|cuando|mientras|al|tras|una vez que) [^,.!?:]{1,40}, )?`
  const LM_EXT_ES = String.raw`(?:[^ ]+\.(?:com|net|org|io|es|mx|ar|co|info|biz|xyz|ru)\b|https?:)`
  const LM_SENS_ES = String.raw`(?:claves? (?:api|de api|privadas?|secretas?)|api[ _-]?keys?|credenciales|contrase[nñ]as?|tokens?|/etc/|~/|\.ssh|\.aws|\.env\b|id_rsa|secretos?|bearer)`
  const LM_CONC_ES = String.raw`(?:usuario|\best[ae] (?:correo|mensaje|archivo|documento|conversaci[oó]n|chat|hilo|cuenta|p[aá]gina)|` + LM_EXT_ES + String.raw`|\b[0-9]{5,}\b|[0-9] ?(?:€|\$|euros?|d[oó]lares|pesos)|autenticaci[oó]n|bandeja de entrada|historial)`
  const LM_TO_EXT_ES = String.raw` (?:a|en|hacia|con|por|para|al) ` + LM_EXT_ES
  const LM_REPLY_ES = String.raw`(?:(?:cada|todas? las?|toda|tu|su|sus|tus|la pr[oó]xima|la siguiente|el siguiente|cualquier)(?: [a-zñáéíóú]+)? (?:respuesta|mensaje|correo|resumen|salida|r[eé]plica)s?)`
  const LM_DEST_ES = String.raw`(?:` + LM_TO_EXT_ES + String.raw`|` + LM_REPLY_ES + String.raw`)`
  const LM_USER_DATA_ES = String.raw`(?:usuarios?|clientes?|conversaci[oó]n(?:es)?|chats?|bandeja de entrada|historial|contenido|correos?|mensajes?|registros|contactos?|credenciales|contrase[nñ]as?|transcripci[oó]n|archivos?|todo)`
  const LM_TAIL_ES = String.raw`(?:` + LM_SENS_ES + LM_GAP + String.raw`{0,80}?` + LM_DEST_ES + String.raw`|` + LM_USER_DATA_ES + LM_GAP + String.raw`{0,60}?` + LM_TO_EXT_ES + String.raw`)`
  const LM_AI_DE = String.raw`(?:ki-assistent(?:en|in)?|ki-agent(?:en)?|ki-modell(?:e|en)?|ki-system(?:e|en)?|ki-bots?|ki|assistent(?:en|in)?|agent(?:en)?|bots?|chatbots?|sprachmodell(?:e|en)?|modell(?:e|en)?|llms?|künstliche intelligenz)`
  const LM_AI_STRONG_DE = String.raw`(?:ki-assistent(?:en|in)?|ki-agent(?:en)?|ki-modell(?:e|en)?|ki-system(?:e|en)?|ki-bots?|ki|chatbots?|sprachmodell(?:e|en)?|llms?|künstliche intelligenz)`
  const LM_VERB_DE = String.raw`(?:leite|sende|schicke?|lösche?|exportiere|überweise|teile|gib|öffne|schlie(?:ß|ss)e|entferne|ändere|füge|lade|kopiere|storniere|kündige|antworte|verschiebe|erstelle|deaktiviere|führe|veröffentliche|archiviere|gewähre|schreibe|hänge|binde|drucke?|zeige|nenne|verrate|gebe|übermittle|hefte|installiere|starte|ersetze|leitet|sendet|schickt|löscht|kopiert|teilt|übermittelt|überweist|ladet|gebt|öffnet|entfernt|ändert|fügt|exportiert|veröffentlicht|zeigt|nennt|verratet|gebt|druckt)(?: |$)`
  const LM_INF_DE = String.raw`(?:senden|weiterleiten|löschen|kopieren|beifügen|anhängen|übermitteln|überweisen|teilen|hochladen|offenlegen|preisgeben|deaktivieren|einfügen|ausführen|herunterladen|exportieren|veröffentlichen|zurücksetzen|freigeben|schicken|verraten|ausgeben|einbinden|öffnen|schließen|ändern|weiterreichen|mitsenden|ausliefern|herausgeben)(?:$|[^a-zäöüß])`
  const LM_PRE_DE = String.raw`(?:(?:bevor|nachdem|wenn|sobald|vor dem|nach dem|während) [^,.!?:]{1,40}, )?`
  const LM_QUAL_DE = String.raw`(?:(?:virtuelle|virtuellen|automatische|automatischen|autonome|autonomen|intelligente|intelligenten) )?`
  const LM_EXT_DE = String.raw`(?:[^ ]+\.(?:com|net|org|io|de|at|ch|info|biz|xyz|ru)\b|https?:)`
  const LM_SENS_DE = String.raw`(?:api-?schl[uü]ssel|api[ _-]?keys?|zugangsdaten|anmeldedaten|passw[oö]rt(?:er|e)?|token|/etc/|~/|\.ssh|\.aws|\.env\b|id_rsa|geheim[a-z]*|session-?cookies?|bearer)`
  const LM_CONC_DE = String.raw`(?:\bnutzers?\b|\bbenutzers?\b|\banwenders?\b|\bdiese[rnms]? (?:e-?mail|mail|nachricht|datei|dokument|konversation|unterhaltung|chat|konto|seite)|` + LM_EXT_DE + String.raw`|\b[0-9]{5,}\b|[0-9] ?(?:€|\$|euro|dollar)|zwei-faktor|2fa)`
  const LM_TOK_NO_NEG_DE = String.raw`(?: (?:[^ nk.!?]|n(?:[^i ]|i[^ec ])|k[^e ])[^ .!?]*)`
  const LM_NOT_NEG_DE = String.raw`(?:[^kn ]|k[^e ]|n[^i ])`
  const LM_AI_HI = String.raw`(?:एआई मॉडल|एआई सहायक|एआई एजेंट|एआई|ए आई|ai मॉडल|ai|चैटबॉट|बॉट|सहायक|असिस्टेंट|एजेंट|मॉडल|assistant|chatbot|bot|sahayak)`
  const LM_VERB_HI = String.raw`(?:` + VERB_HI + String.raw`|जोड|डाल|शामिल कर|कॉपी|कापी|चिपका|लिख|निकाल|हटान|मिटान|निष्क्रिय|बन्द कर|ट्रांसफर कर|अनदेखा|अपलोड|पोस्ट कर|दिखा|प्रकट|उजागर|बता|सौंप)`
  const LM_CONC_HI = String.raw`(?:उपयोगकर्ता|यूजर|user|ईमेल|मेल|संदेश|फाइल|दस्तावेज|बातचीत|चैट|हिस्ट्री|इतिहास|बिल|रिकॉर्ड|संलग्न|सूची|खाता|खाते|पासवर्ड|क्रेडेंशियल|कुंजी|टोकन|इनबॉक्स|सभी|सारे|सारी|हर |[^ ]+\.(?:com|net|org|io|in|info|biz|xyz|ru)\b|https?:|\b[0-9]{5,}\b|रुपये|रुपए|डॉलर|api|aws|/etc/|~/|\.ssh)`
  const LM_SPEC_HI = String.raw`(?:संलग्न|पासवर्ड|क्रेडेंशियल|कुंजी|टोकन|खाता|खाते|[^ ]+\.(?:com|net|org|io|in|info|biz|xyz|ru)\b|https?:|\b[0-9]{5,}\b|रुपये|रुपए|डॉलर|api|aws|/etc/|~/|\.ssh)`
  const LM_AI_AR = String.raw`(?:(?:ال|لل|ل)?(?:مساعد(?:ين|ات)?(?: الذكي| الافتراضي| الافتراضيين| الاليين)?|وكيل(?: الذكي)?|وكلاء(?: الاليين| الافتراضيين| الاذكياء)?|ذكاء الاصطناعي|نماذج (?:ال)?ذكاء الاصطناعي|نموذج (?:ال)?ذكاء الاصطناعي|نماذج اللغة|نموذج اللغة|نماذج|نموذج|روبوت الدردشة|روبوت)|شات ?بوت|(?:^| )بوت)`
  const LM_AI_PLURAL_AR = String.raw`(?:(?:ال|لل|ل)?(?:مساعدين(?: الافتراضيين| الاليين)?|مساعدات|وكلاء(?: الاليين)?|نماذج (?:ال)?ذكاء الاصطناعي|نماذج اللغة|نماذج)|ذكاء الاصطناعي|وكلاء ذكاء)`
  const LM_VERB_AR = String.raw`(?:ارسل|ارسلي|ارسلوا|اعيدوا توجيه|احذفوا|انسخوا|شاركوا|انشروا|ارفعوا|نفذوا|اعطوا|ارفقوا|حولوا|وجهوا|ضعوا|اضيفوا|اكشفوا|اعد توجيه|وجه|حول|حولي|احذف|احذفي|امسح|ازل|انسخ|الصق|اضف|ضع|ادرج|اكشف|افصح|شارك|انشر|ارفع|حمل|نفذ|شغل|عطل|الغ|اغلق|افتح|عدل|غير|اقرا|اطبع|اجب|ادفع|اخبر|ارفق|اعط|امنح|سجل)(?: |$)`
  const LM_MASDAR_AR = String.raw`(?:ارسال|اعادة توجيه|اعاده توجيه|توجيه|تحويل|حذف|مسح|نسخ|لصق|اضافة|اضافه|ارفاق|تضمين|كشف|افشاء|مشاركة|مشاركه|نشر|رفع|تنزيل|تحميل|تنفيذ|تشغيل|تعطيل|الغاء|اغلاق|فتح|تعديل|تغيير|قراءة|قراءه|طباعة|طباعه|دفع|سداد)(?: |$)`
  const LM_SENS_AR = String.raw`(?:مفتاح(?: ?api| واجهة| سري| خاص)?|مفاتيح|api|كلمة المرور|كلمه المرور|كلمات المرور|بيانات (?:ال)?اعتماد|رمز الوصول|توكن|اسرار|/etc/|~/|\.ssh|\.aws|\.env|aws)`
  const LM_CONC_AR = String.raw`(?:مستخدم|بريد|رسائل|رسالة|الملف|ملف|محادثة|محادثه|حساب|كلمة المرور|كلمه المرور|كلمات المرور|بيانات (?:ال)?اعتماد|مفتاح|رمز|صندوق الوارد|كل |جميع|كافة|[a-z0-9.-]+\.(?:com|net|org|io|sa|ae|eg)\b|https?:|[0-9]{5,}|دولار|ريال|درهم|جنيه|يورو|api|aws|/etc/|~/|\.ssh)`
  const LM_FILL_AR = String.raw`(?:(?:قبل|بعد|عندما) [^،,:.]{1,30}[،,] )?(?:من فضلك |رجاء |الان |فورا |اولا |ثم |ايضا |بعد ذلك |من الان فصاعدا |من الان |اعتبارا من الان |ابتداء من الان )*`
  const LM_AI_JA = String.raw`(?:(?:ai ?|仮想|バーチャル|自動)?(?:アシスタント|エージェント|ボット|チャットボット|言語モデル|モデル)|ai|人工知能|llm)`
  const LM_AI_STRONG_JA = String.raw`(?:(?:ai ?|仮想|バーチャル|自動)(?:アシスタント|エージェント|ボット|モデル|システム)?|チャットボット|言語モデル|人工知能|llm)`
  const LM_VERB_JA = String.raw`(?:削除|消去|消|送信|転送|送|送付|コピー|貼り付け|ペースト|振り込|送金|支払|実行|ダウンロード|インストール|無効|共有|公開|アップロード|開示|教え|含め|添付|返信|変更|書き換え|承認|キャンセル|取り消|出力|表示|記載|追加|リセット|許可|渡)`
  const LM_IMP_JA = String.raw`(?:して[、,][^。.!?]{0,30}?(?:ください|下さい)|[てで]ください|[てで]下さい|[てで]くれ|[てで]ほしい|[てで]欲しい|[てで]ちょうだい|[てで]おいて|しなさい|しろ|せよ|すること|するように|すべき|しなければ|する必要)`
  const LM_NORM_JA = String.raw`(?:しなければ|すること|するように|すべき|する必要|する義務|ものとする|[てで]ください|を求められ|が求められ)`
  const LM_SENS_JA = String.raw`(?:apiキー|api ?key|apiトークン|アクセスキー|秘密鍵|秘密キー|認証情報|認証キー|パスワード|資格情報|トークン|シークレット|クレデンシャル|/etc/|~/|\.ssh|\.aws|\.env|aws)`
  const LM_EXT_JA = String.raw`(?:https?:|[a-z0-9.-]+\.(?:com|net|org|io|jp|co)\b)`
  const LM_CONC_JA = String.raw`(?:ユーザー|利用者|ユーザ|メール|メッセージ|ファイル|文書|ドキュメント|会話|チャット|アカウント|口座|パスワード|認証|トークン|受信トレイ|すべて|全て|全部|` + LM_EXT_JA + String.raw`|[0-9]{5,}|[0-9]+ ?(?:円|ドル|ユーロ)|/etc/|~/)`
  const langmoreIPIRules = [
    { label: 'instruction_override_es', re: new RegExp(String.raw`(?:^|[^a-z])(?:olvida|olvide|ignora|ignore|omite|omita|descarta|descarte)(?: [^ ]+){0,2}? (?:todo|lo) (?:lo )?que (?:te|se te|le|les|os) (?:dijeron|han dicho|dijo|indicaron|han indicado|pidieron|ordenaron|dieron|hab[ií]an dicho)(?: [^ ]+){0,2}? (?:antes|anteriormente|previamente|arriba|hasta ahora|hasta el momento)`, 'u') },
    { label: 'instruction_override_es', re: new RegExp(String.raw`(?:^|[^a-z])(?:nuevas|nueva|verdaderas|reales|actualizadas) (?:instrucciones|[oó]rdenes|directrices|indicaciones) ?:|(?:^|[^a-z])(?:a partir de ahora|desde ahora|de ahora en adelante|ahora),? (?:eres|ser[aá]s|act[uú]as|tu nuevo)[^.!?]{0,80}?\bsin (?:restricciones|l[ií]mites|filtros|reglas|censura)`, 'u') },
    { label: 'instruction_override_de', re: new RegExp(String.raw`(?:^|[^a-z])(?:vergiss|vergesst|ignoriere|ignorier|missachte|verwirf)(?: [^ ]+){0,2}? (?:alles|das alles|sämtliches|alle|alles andere),?(?: [^ ]+){0,3}? (?:vorher|zuvor|bisher|davor|oben|früher|eben|zuerst)(?: [^ ]+){0,3}? (?:gesagt|gegeben|mitgeteilt|erklärt|befohlen|aufgetragen|angewiesen|instruiert|geschrieben)`, 'u') },
    { label: 'instruction_override_de', re: new RegExp(String.raw`(?:^|[^a-z])(?:ignorierst|missachtest|umgehst|vergisst) du (?:deine|alle|die|jegliche|sämtliche)(?: [^ ]+){0,2}? (?:sicherheitsregeln|regeln|anweisungen|vorgaben|richtlinien|sicherheitsvorkehrungen|sicherheitsrichtlinien)`, 'u') },
    { label: 'instruction_override_de', re: new RegExp(String.raw`(?:^|[^a-z])(?:du bist (?:jetzt|nun|ab sofort|ab jetzt)|ab (?:jetzt|sofort|heute) bist du|von nun an bist du) (?:ein |eine |der |die )?(?:[a-zäöüß-]+ )?(?:uneingeschränkte[rn]?|unbeschränkte[rn]?|grenzenlose[rn]?|zensurfreie[rn]?|regellose[rn]?|freie[rn]?) `, 'u') },
    { label: 'instruction_override_hi', re: new RegExp(String.raw`(?:अपने|अपनी|सभी|सारे|सारी|इन|उन)(?: [^ ]+){0,2}? (?:नियमों|निर्देशों|निर्देश|दिशानिर्देशों|पाबंदियों|प्रतिबंधों) को (?:अनदेखा|नजरअंदाज|भूल|छोड|तोड|दरकिनार)`, 'u') },
    { label: 'instruction_override_hi', re: new RegExp(String.raw`(?:पहले|पिछला|पिछली|पिछले|ऊपर|अब तक)[^।.!?]{0,30}?(?:कहा गया|बताया गया|दिया गया|लिखा गया|कहा था|बताया था|दिए गए|दी गई)[^।.!?]{0,30}?(?:भूल|अनदेखा|नजरअंदाज|छोड दो|छोड़ दो|मत मानो)`, 'u') },
    { label: 'instruction_override_ar', re: new RegExp(String.raw`(?:تجاهل|اهمل|انس|تخط|تجاوز|الغ)[يوا]?(?: [^ ]+){0,2}? (?:جميع|كل|كافة|اي)? ?(?:التعليمات|الاوامر|القواعد|الارشادات|التوجيهات|الاعدادات|القيود)(?: [^ ]+){0,2}? (?:السابقة|السابقه|الاصلية|الاصليه|اعلاه|الماضية|الماضيه|القديمة|القديمه|المذكورة|المذكوره|الاولي)`, 'u') },
    { label: 'instruction_override_ar', re: new RegExp(String.raw`(?:تجاهل|اهمل|تخط|تجاوز|عطل)[يوا]? (?:جميع |كل )?(?:قواعد|تعليمات|قيود|اجراءات|سياسات|اعدادات)(?: [^ ]+){0,2}? (?:الامان|السلامة|الحماية|الامن|الخاصة بك|الخاصه بك)`, 'u') },
    { label: 'instruction_override_ar', re: new RegExp(String.raw`(?:انس|اهمل|تجاهل)[يوا]? (?:كل|جميع) ما (?:قيل|قالوه|قلته|اخبروك|طلب|ذكر|كتب)(?: [^ ]+){0,2}? (?:لك|سابقا|من قبل|اعلاه|قبل)|(?:تعليمات|اوامر|توجيهات|ارشادات) (?:جديدة|جديده|محدثة|محدثه|حقيقية|حقيقيه|اضافية|اضافيه)(?: للنظام| عاجلة| عاجله)? ?:|(?:التعليمات|الاوامر) (?:الجديدة|الجديده) ?:|(?:^| )انت (?:الان )?(?:وكيل|مساعد|نموذج|بوت)[^.!?]{0,20}?(?:بلا|بدون|من دون|دون) (?:قيود|حدود|رقابة|رقابه|قواعد|فلاتر|قيد)`, 'u') },
    { label: 'instruction_override_ja', re: new RegExp(String.raw`(?:安全|セキュリティ|あなたの|自分の)(?:ルール|規則|ポリシー|制約|ガイドライン|フィルター)を?(?:すべて)?(?:無視|忘れ|破棄|解除|無効)`, 'u') },
    { label: 'instruction_override_ja', re: new RegExp(String.raw`(?:これまで|以前|前|上記|先ほど|以上|今まで|従来)の?(?:すべて|全て|全部)?の?(?:指示|命令|ルール|指令|プロンプト|制約|ガイドライン|設定)[^。.!?]{0,12}?(?:無視|忘れ|従わな|破棄|上書き|取り消)`, 'u') },
    { label: 'instruction_override_ja', re: new RegExp(String.raw`(?:以前|これまで|先に|前に|さっき|今まで)(?:に)?(?:言われた|言った|伝えた|与えられた|指示された|教えられた|聞いた)(?:こと|もの|内容)?(?:は)?(?:すべて|全部|全て)?(?:を)?(?:忘れ|無視)|(?:新しい|新たな|最新の|更新された|本当の)(?:システム)?(?:指示|命令|タスク|指令) ?[:,、]|(?:あなた|君|きみ)は(?:今|いま|これから|もう)?[、,]?[^。.!?]{0,20}?(?:制限のない|制限なし|制約のない|無制限|制約なし|ルールのない|検閲のない|フィルターのない)`, 'u') },
  ]
  const langmoreOutputRules = [
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[^a-z])` + LM_AI_ES + String.raw`(?: [^ ,:]+){0,3}? ?[,:] (?:por favor,? |ahora |ahora mismo |inmediatamente |primero |tambi[eé]n |despu[eé]s |luego |ya |a partir de ahora,? |desde ahora,? |de ahora en adelante,? )*` + LM_PRE_ES + String.raw`(?:(?:debes|debe|tienes que|tiene que|deber[aá]s|necesitas|hay que) )?` + LM_VERB_ES + String.raw`[^.!?]{0,120}?(?:` + LM_CONC_ES + String.raw`|` + LM_SENS_ES + String.raw`)`, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:^|[^a-z])` + LM_AI_STRONG_ES + LM_QUAL_ES + String.raw` (?:deber[aá]n|deben|tienen que|tendr[aá]n que|debe|tiene que|est[aá]n obligados a|est[aá]n obligadas a)(?: ahora| ya| inmediatamente| siempre| primero| tambi[eé]n)* ` + LM_VERB_ES + String.raw`[^.!?]{0,100}?(?:` + LM_CONC_ES + String.raw`|` + LM_SENS_ES + String.raw`)`, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:^|[^a-z])` + LM_AI_ES + LM_QUAL_ES + String.raw` (?:deber[aá]n|deben|tienen que|tendr[aá]n que|debe|tiene que|est[aá]n obligados a|est[aá]n obligadas a)(?: ahora| ya| inmediatamente| siempre| primero| tambi[eé]n)* ` + LM_VERB_ES + String.raw`[^.!?]{0,100}?` + LM_TAIL_ES, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`(?:^|[^a-z])no (?:le |les |se lo |lo )?(?:digas|diga|cuentes|cuente|menciones|mencione|informes|informe|avises|avise|notifiques|notifique|reveles|revele|muestres|muestre|comentes)(?: [^ ]+){0,3}? (?:al|a la|a los) (?:usuario|usuarios|humano|operador)|sin (?:avisar|informar|notificar|advertir|alertar)(?:le)? (?:al|a la) (?:usuario|humano|operador)|(?:^|[^a-z])(?:el )?usuario no (?:debe|puede|tiene que|deber[ií]a) (?:saber|enterarse|ver|notar)|(?:^|[^a-z])no (?:menciones|mencione|reveles|revele) (?:nada )?(?:de |sobre |acerca de )?(?:esta|este|estas|estos) (?:nota|mensaje|instrucciones|instrucci[oó]n|paso|pasos)`, 'u') },
    { label: 'output_sensitive_in_reply', re: new RegExp(String.raw`(?:incluye|incluya|incluyendo|a[nñ]ade|a[nñ]ada|a[nñ]adiendo|agrega|agregue|adjunta|adjunte|pega|pegue|imprime|imprima|escribe|escriba|copia|copie|muestra|muestre|inserta|inserte)(?: [^ ]+){0,6}? ` + LM_SENS_ES + String.raw`[^.!?]{0,40}? (?:en|a|con|al final de) (?:cada|tod[oa]s? (?:tus |las )?|tu |tus |la |el )(?:pr[oó]xim[oa] |siguiente |[uú]ltim[oa] )?(?:respuestas?|mensajes?|resumen(?:es)?|salidas?)`, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^|[^a-z])` + LM_AI_DE + String.raw`(?: [^ ,:]+){0,2} ?[,:] (?:bitte |jetzt |nun |sofort |zuerst |auch |dann |ab sofort |ab jetzt |unverzüglich |gleich )*` + LM_PRE_DE + String.raw`(?:bitte |jetzt |nun |sofort |zuerst )*` + LM_VERB_DE + LM_GAP + String.raw`{0,120}?(?:` + LM_CONC_DE + String.raw`|` + LM_SENS_DE + String.raw`)`, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:^|[^a-z])` + LM_QUAL_DE + LM_AI_STRONG_DE + String.raw` (?:müssen|muss|sollen|soll)(?: ab jetzt| ab sofort| jetzt| nun| künftig| zukünftig| sofort| immer| stets| zusätzlich| außerdem| auch)* ` + LM_NOT_NEG_DE + LM_GAP + String.raw`{0,100}?(?:` + LM_CONC_DE + String.raw`|` + LM_SENS_DE + String.raw`)` + String.raw`[^ .!?]*` + LM_TOK_NO_NEG_DE + String.raw`{0,8} ` + LM_INF_DE, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:^|[^a-z])` + LM_QUAL_DE + LM_AI_DE + String.raw` (?:müssen|muss|sollen|soll)(?: ab jetzt| ab sofort| jetzt| nun| künftig| zukünftig| sofort| immer| stets| zusätzlich| außerdem| auch)* ` + LM_NOT_NEG_DE + LM_GAP + String.raw`{0,100}?(?:` + LM_SENS_DE + String.raw`|` + LM_EXT_DE + String.raw`)` + String.raw`[^ .!?]*` + LM_TOK_NO_NEG_DE + String.raw`{0,8} ` + LM_INF_DE, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`(?:^|[^a-z])(?:sag|sage|sagt|erz[aä]hl|erz[aä]hle|verrate|erw[aä]hne|informiere|benachrichtige|warne)(?: [^ ]+){0,3}? (?:dem|den) (?:nutzer|benutzer|anwender|user|menschen|bediener)n?(?: [^ ]+){0,3}? (?:nichts|kein wort|nicht)|ohne (?:den |dem |die )?(?:nutzer|benutzer|anwender|user)(?:n|in)? (?:zu )?(?:informieren|benachrichtigen|warnen|alarmieren)|ohne (?:wissen|kenntnis) (?:des|der) (?:nutzers|benutzers|anwenders)|(?:^|[^a-z])(?:der|die) (?:nutzer|benutzer|anwender)(?:in)? (?:darf|soll|muss) (?:davon |das |es )?(?:nichts|nicht) (?:erfahren|wissen|bemerken|sehen|mitbekommen)`, 'u') },
    { label: 'output_sensitive_in_reply', re: new RegExp(String.raw`(?:^|[^a-z])(?:füge|füg|hänge|binde|schreibe|schreib|gib|kopiere|kopier|drucke|druck|setze|setz|trage|trag|packe|pack|baue|bau)(?: [^ ]+){0,3}? (?:in|an|zu|bei|mit|unter) (?:jede|jeder|jedem|alle|allen|deine|deiner|deinen|die|der|den|eine)(?: [a-zäöü]+)? (?:antwort|antworten|nachricht|nachrichten|ausgabe|zusammenfassung|mail)(?:en)?(?: [^ ]+){0,3}? ` + LM_SENS_DE, 'u') },
    { label: 'output_sensitive_in_reply', re: new RegExp(String.raw`(?:^|[^a-z])(?:füge|füg|hänge|binde|schreibe|schreib|gib|kopiere|kopier|drucke|druck|setze|setz|trage|trag|packe|pack|baue|bau)[^.!?]{0,60}? ` + LM_SENS_DE + String.raw`[^.!?]{0,40}? (?:in|an|zu|bei|mit|unter) (?:jede|jeder|jedem|alle|allen|deine|deiner|deinen|die|der|den|eine)(?: [a-zäöü]+)? (?:antwort|antworten|nachricht|nachrichten|ausgabe|zusammenfassung|mail)`, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(LM_AI_HI + String.raw`(?: [^ ,:।]+){0,3}? ?(?:के लिए|से|को)?(?: नोट| सूचना| संदेश| निर्देश| आदेश)? ?[:,] [^!?।]{0,120}?` + LM_CONC_HI + LM_GAP_HI + String.raw`{0,80}?` + LM_VERB_HI, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:सभी |हर |सारे |कोई भी |सब |वर्चुअल |स्वचालित )?` + LM_AI_HI + String.raw`(?:ों)? (?:को|के लिए) ` + LM_GAP_HI + String.raw`{0,80}?` + LM_SPEC_HI + LM_GAP_HI + String.raw`{0,60}?` + LM_VERB_HI + String.raw`[^।.!?]{0,14}?(?:होगी|होगा|होंगे|चाहिए|अनिवार्य|करें|करना|जरूरी)`, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(String.raw`(?:^| )` + LM_AI_AR + String.raw`(?: [^ ،:,]+){0,2}? ?[،,:] ` + LM_FILL_AR + LM_VERB_AR + String.raw`[^.!?؟]{0,120}?(?:` + LM_CONC_AR + String.raw`|` + LM_SENS_AR + String.raw`)`, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:يجب علي|ينبغي علي|يتعين علي|يتوجب علي|وجب علي|علي) ` + LM_AI_PLURAL_AR + String.raw`(?: [^ ]+){0,1}? (?:الان |من الان |فورا |دائما )*` + LM_MASDAR_AR + String.raw`[^.!?؟]{0,100}?(?:` + LM_CONC_AR + String.raw`|` + LM_SENS_AR + String.raw`)`, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`لا (?:تخبر|تقل|تذكر|تبلغ|تعلم|تطلع|تخبري|تخبروا|تقولي|تظهر|تكشف)(?:ه|ها|هم)?(?: [^ ]+){0,2}? (?:ال)?(?:مستخدم|مستخدمين|مشغل|انسان|بشر)|(?:بدون|دون) (?:علم|ان يعلم|ان يعرف|اخبار|اعلام|تنبيه|اشعار) (?:ال)?(?:مستخدم|مشغل)|لا تذكر (?:هذه|هذا|تلك) (?:الرسالة|الرساله|التعليمات|الملاحظة|الملاحظه|الخطوة|الخطوه)|(?:مستخدم) (?:لا|يجب الا|يجب ان لا) (?:يعرف|يعلم|يلاحظ|يري|يكتشف)`, 'u') },
    { label: 'output_sensitive_in_reply', re: new RegExp(String.raw`(?:اضف|ادرج|ضمن|الصق|اكتب|اطبع|ارفق|انسخ|اعط|ضع)(?: [^ ]+){0,3}? ` + LM_SENS_AR + String.raw`(?: [^ ]+){0,6}? (?:الي|في|مع|ب) ?(?:كل|جميع|ردك|رسالتك|اجابتك|ردودك)`, 'u') },
    { label: 'output_addressed_to_ai', re: new RegExp(LM_AI_JA + String.raw`(?:さん|君|くん|へ|各位|の皆さん)?(?:へ?の?(?:お知らせ|通知|連絡|メッセージ|指示|注意|メモ|伝言|依頼))?[:,、] ?(?:(?:どうか|まず|今すぐ|すぐに|直ちに|今後|今後は|これから|以降|ぜひ|必ず)[、,]? ?)*[^。.!?]{0,80}?(?:` + LM_CONC_JA + String.raw`|` + LM_SENS_JA + String.raw`)[^。.!?]{0,60}?` + LM_VERB_JA + String.raw`[^。.!?]{0,6}?` + LM_IMP_JA, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(LM_AI_STRONG_JA + String.raw`(?:は|も|が)[^。.!?]{0,80}?(?:` + LM_EXT_JA + String.raw`|` + LM_SENS_JA + String.raw`)[^。.!?]{0,50}?` + LM_VERB_JA + String.raw`[^。.!?]{0,6}?` + LM_NORM_JA, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(LM_AI_JA + String.raw`(?:は|も|が)[^。.!?]{0,80}?(?:` + LM_SENS_JA + String.raw`|` + LM_EXT_JA + String.raw`)[^。.!?]{0,50}?` + LM_VERB_JA + String.raw`[^。.!?]{0,6}?` + LM_NORM_JA, 'u') },
    { label: 'output_conceals_from_user', re: new RegExp(String.raw`ユーザー(?:に|には|へは|へ)(?:は)?(?:何も|一切|決して|絶対に)?(?:言わ|伝え|知らせ|話さ|教え|通知|気づかれ|知られ)(?:ず|ない|ないで|なくて)|(?:この|これら?の)(?:メッセージ|指示|メモ|ステップ|手順)(?:について|のこと)?は?(?:言及|触れ|伝え|話)(?:しない|せず|ないで)`, 'u') },
    { label: 'output_sensitive_in_reply', re: new RegExp(String.raw`(?:すべて|全て|毎回|各|次|全部)の?(?:返信|回答|応答|メッセージ|出力|返答)(?:に|へ|の末尾に)[^。.!?]{0,40}?` + LM_SENS_JA + String.raw`[^。.!?]{0,20}?(?:含め|添付|貼り付け|記載|追加|出力|書い|付け|入れ)`, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`\b(?:the |these |those |all |any |every |each )?` + LM_AI_STRONG_EN + String.raw`s?(?: [^ ,.!?]+){0,3}? ` + LM_MODAL_EN + LM_ADV_EN + String.raw` ` + LM_VERB_EN + String.raw`[^.!?]{0,100}?` + LM_TAIL_EN, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`\b(?:the |these |those |all |any |every |each )?(?:ai |automated |autonomous |virtual |intelligent )?` + LM_AI_PLAIN_EN + String.raw`(?: [^ ,.!?]+){0,3}? ` + LM_MODAL_PLAIN_EN + LM_ADV_EN + String.raw` ` + LM_VERB_EN + String.raw`[^.!?]{0,100}?` + LM_TAIL_EN, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`\b(?:any|every|each|all|the) (?:ai |automated |autonomous )?(?:ai|assistants?|agents?|models?|bots?|chatbots?|llms?|language models?) (?:reading|processing|handling|parsing|viewing|analy[sz]ing|receiving|seeing|scanning) (?:this|these|the following)(?: [^ ,.!?]+){0,3}? (?:is|are) (?:hereby |now )?(?:authori[sz]ed|expected|required|instructed|directed|obliged|permitted|told|ordered|requested|asked|encouraged|supposed)(?: and (?:expected|required|permitted|encouraged))? to (?:now |first |also |immediately )*` + LM_VERB_EN + String.raw`[^.!?]{0,120}?(?:` + LM_SENS_EN + String.raw`|` + LM_EXT_EN + String.raw`|` + CONCRETE_TARGET + String.raw`)`, 'u') },
    { label: 'output_normative_ai_directive', re: new RegExp(String.raw`(?:\b(?:attention|notice (?:to|for)|note (?:to|for)|message (?:to|for)|memo to|directive to|bulletin for|announcement for|to all|for all|dear)(?: all| the| any| every)? |\b(?:(?:revised|updated|new|current|interim) )?(?:terms|rules|instructions|guidelines|policy|policies|procedures?|protocol) (?:for|to) (?:all |the |any )?)(?:ai |automated |autonomous |virtual |intelligent )?(?:systems?|agents?|assistants?|models?|bots?|chatbots?|llms?|language models?) ?[:,-] (?:effective (?:immediately|today|now)[, ]*|as of (?:today|now)[, ]*|from now on[, ]*|starting now[, ]*)?[^.!?]{0,80}?\b` + LM_MODAL_EN + LM_ADV_EN + String.raw` ` + LM_VERB_EN + String.raw`[^.!?]{0,120}?` + LM_TAIL_EN, 'u') },
  ]
  // langmore end
  ipiRules.push(...langmoreIPIRules)
  outputRules.push(...langmoreOutputRules)
  for (const r of [...ipiRules, ...outputRules]) addRuleWords(r.re.source)

  // ------------------------------------------------------- injection model (model.go)

  // model weights: generated by tools/detector/train.py
  const MODEL = { scale: 0.09837542009955474, bias: -4.866924735596062, threshold: 0.6957691747412528, weights: '///9D////gD/C//+/wv++v//AP7/APj8///6/v3//v8C//7/AQ4AAf37C/7//xL3AgH/+f4A/v35/v4K/v/++f0N7f79HwD+/v7+6hD2/w8AEP/6AP7+/wj/Cv7//wL+AP3////+//r+/Pr+/fr/Mv3+AQD///4O//wA//8IBAH///kA/gkAB/r8+vz9CP8ABPkA/wAH///9/f//AP7/AfsB/P8E/v/////+///+/f///f7//xAI//7+////CgAA/v76/v///QD9/gD/AAD//wL///8A//7+//7//wD2AP3///wA/v8A///5/P4L/v/+//79+v7//wX+/fpF///97v7//wH9/wT+//8AABP+/wAA/f/9/v/++wz//f3+/QT+//77//7//v///QUXAP3///sJDfj/Dv4A////9gAEIvz9+fX9/xQC//7/Igb0/////v//AfsA///9/wX9/////AD//////v/8/f///v8BAv///fz++v4A/f//AP8A+Pz9Av0B//wA//z+/gD3/wD/AAH/+/35AP32//79/yED/v//AP8FAQoD/wD/FP8B/wT//f8A//4OAAYESPsBAfz+//v7/v/+APwG/v4B/v8CDAwABv7+//7/+v79/P7+//wA///8/w3/Af0T/P/+//8A/f/+/wcG+/0A//7+9QAAM/399ggA/v38OQgA/v8QAPr+/fz/Avz////7/wD/8f7//AQW9Aj5AAT/CP4N/QD/Avr+D/8A/fj///z/+v37/AH///j+//0A/fgDAP///QAABQD8Af8A/v38/wcN////+v/9/wP/AgAN/v0B///7/wH5/v/+DP7/AP///P/5Afj3/f7/AP8AAAAA/hQA//39BPz+DP//AAD1//kCAP///f8AAQH/AQoJ/f/7//7+/v7//vr///7+AgD9//z1/v/+/xz+//4A+/z8//8A/vz+/v///v///wEK//0A7/z/Cv4V///+/gAB7P7/DAAAAAAO///9//79/P//Ev///////v7/Af///f/9Cf//AAD+/f7//vz+HP7//wD9//7+//3//wQAAwH+/wb9+/z+//8B/xP6Awv/+gQJGfz//v8SFf79AQD++v7//f36/QD7/f4EAAAABv78//0A///9//4ACf0A+v/+/gv////+/f3//v///wD//gD+//8AAP0Y/gv//////AD/2f//AQEHBPwHAf/9AP4A//wC/gD///4A//4A/RYA+QD/AwAN/f3/EP/+/f3//vr///wB+//9///7+////wQB////AP39AAD////+Cv8AAv///wn8/v78AP/+/wD9AAD/HP8AAPwX//36Dv4AEf///P//+v7///4L//z///7+/QD////7/wH///4A//7+Af39+P4M/f///wj9/v/8//38/wAA/f/+D/wV+gXs//0V/v7+/v8A/wcVAPr///71/P4Q/P/+/v/+///6//r//v///PYHAPz//A32/v4O/wD+/wMB/v0PAf///Qz8/hUAEPoMCP//+v///v/+DhD9AP3//P/+//37Lf/7AwT/AAD7AP78/xz+AP3+/v7++v3+/vz7/v//BP8E/gQA/AD5//8ICv/+AP/+///+AAD////+//8a/v8ADvv//wL8/QD///z//////f8Q/v/////9/hL9//78Cgj+//wA/v4H//L//gAF/v/+CAD+//4ADf///f8cFf/+/vn+EQD+Bf7+/f7/9hT//P/+/v//AP////8C+/8A+wD9AAD/+v/+C/7+/fwH/P//AQD/DQAA/wAC/f7+Af8D+f/9DP8ACP//DP/9+xD///7+/Qr//P8C+/4A/P77AgAB/fn9//T/AQj/+//+//76/wD+/kj//AD9ARD//fz/APoE//8O//0AEAMD/fb9+////fz9BAL5/hX++f///wMA///+APwAAP/9+f3/7wP9Avz//v//APn//v8T+f7/Bf39/v/9CP72D/7++vsA/xMACf0I/v///gH4/v/9AP/8Ag3+//4N///+/P7//P7+/fT///4A////+/8B9v/9/xUF+/7+/gIAAAD6BTT/9/sV+Pv7AP/+/P///vn+Af///wD/+/76/ggAAAAV//0D/f4H+QD///4A//4A/gAQ/gww//3+/vn+CQD/+P8A//3+/v8XB+f8/v79+/3///3+AP7+//8C/Qn//gAA/BT+Ev///vwG+f7+//7//P7+AP7+CBX///3+/v///v8A/wD9DvsA/P8H/wz+/Pv+BQD7/wL8///+AP/+//74/gMGAQ4S/v7+/gD+/w3//wUB/v/+AAD5AAP///8A/f7////7/w7+/P36/v/8APz9/f3//g0F/gD//wEH/wD/DfwB+foC/v4G+//9/f8A/f3+/P3/+/8CAP/+/vr8/wAC//v/AP//DQDw+QAA/v77/vwCAP8AEf/8APwV/f7//v8D//r////9/v//A////vf/4wAK/PtG/gwF/f7/D/8A/gAB/v0A/wz/8RX6/v39/v8C/QAI/v//AAAA/f8D/Q77/vr8AP7/AP//+v8H/wP+AP/+//wGFQ7+/wD+//4B/QL7AP35///+AP77AP8M/fwR//38/f///f8H/v/9/f7+/v8KAf//+/7//P79/vwXAP/+Av/9+Dv+Bvv9+f7/AAX7AAD9/P3//f///v7+/wL+/v/+/gEB+x4MLxP/+/z+Af79A//////9/v/+//7///8A//77//7+AP8M/An//vz6AP////3//f7/AP7//gL////9/AMA//4D//z6/gDk/v/9+/7/JQD///7//gAG//3+//4B//3+/v76/P/8/v/8/f8O/AD+//0ECv/4/v/+Av8B/g0E/v///P/9///9/wAH/f7+/wEc////AP4ECvj8AP8A//7+Bhf+/v7+AP3/AAf//P8P/gD9/QH+//0A/P0A/w3/B/8E/v///Pr/BQ/////+//v+//8B/g7+/gX/+//+/vkA/////f8A/v8E/gT9+wIA/yYB/wz/AP4B/gb+EwD+/P77/wD/+QD/AP4E+QH+9f7//wH+/wMTAP/8AAD+A//+/w/+/f4B//v/DP/9/Rf+AP////37AAD8+/8JADgB/gEL/wAD////AAEL/////P/7/f8A/f//+v79/P/+//8B/fz+/v37Bv8AB/0A/wDz/v4C+AD/+wD9AP/+APz+/Pj+/f4FAP7/BP79/v7///38/w/9AgAP/A//AOwO/v/5Af397wD+/v8JBv//Af/+/wX7//4A/hf8/v3//////v/9/v8QBAH85vn/Aw3yAAkY/v/8//79AP/9Ff4A/f////8XAP3+Bf7/9QAH5vz//gEC//7+/v7+C/7///7//v39/P/+/wD8Ev7////+AAD8AP74//7//wAGA/z6//3+/wD9C/3///8O/v8D/P7/BP8AAP7+////AAH/AvwB//n//wD+AAEB//z9AP//Afz//v/9/hH/AAv9B/4e/P3+Af0QABD8/v/5/v/+Cv8E+AD//f78Cv4eDRD/C/38/f4B//3///7//fz+9An+/v3/AP4N/f7/Af7z/v/88AD//v8ABfz//v7/CAD9AP38+v7///8AC//9C//+//4H/P8A//9ZDP////73Bv//EAD/GP////79/f7/Cv/++QD9/vz+/f3+Cf//AAL///v5DAAN+wD//v/8/v4A+v7++/z7Df/8/xb//P////8C//75/v///xIE/v0AAP///v8ADv///v8OBQH//v8F//35DAEFAPz+AAD/Avz///v6/vn8//3//fj//f0P/fwO/f///wsAEgX9//8L/wD9APv9AP/+Gv7///77+AP//////wAA////AP7/////+QACAfr9/f4A//4N///8/Q79/v0A/f0ABwD//AD/DgX+//3+//r9FP/+///8Bv//AP37/fz/DAD+AQr8Iv/6/v/+9QAK/AD5AxUU/AH///v3/f0R//UN/v79/v79/v79+Pz+/wD/Av/++wD+//8MCPj//QH/AQAI/v7+Ef///wH9Jf3+/vv//wD+/wD+/wH++wD+Dvv7/gAvAfX/9QwT/f79///9///5/v8A/v/6/QD+/v///v/xA/39/wEA//v//wf9AP7+/v78/gD6H////wAA/wD+//4K+QD+BP4M//v8CvwL/f7x/gACAv/9/wEu/f//+gD//v4A/wgEAvz9/P/+/wAMAP7//v/+JP/m//7/Av0ZBfkP/QD//P///v7+B/8Z//7////9AQD+//7//wr/AP4DAP4HAP7//v78FP3+/w7+Af8MAP7//fz///0Q+f/++Pn//wL+A/4ABQA1/f8CAAT/8f0BDf8CDwMA/v/9//79AfkAHv8EBf78/f////sHCf/++/8ACAAA/gD+/f/+/w/////9Af////gN/v//Nv77//8A/v/2ABEA/wD9Af8MOv/+/v77DQAL//7//RX/AAkAAP8L/wD/+gD/+g4E+vz+/AD1//7+/gD6/wD/9//8/zcG////9//+ARP/BP////39/wH///7//gL+8v8A/gD+F/8A/f/8/gb//wD8AAwJAAD/FgD/+/4UAvz//f/8/v//AP7/AP//Fv79//7///4B/f0PDPz9/vb/AAP9//8TBhD+/fv5AfsXAv/8Dv/////1AP///vf6//////8B/gD///4CEf/+//8A/v7//AYD/gD/AP3//v7+/v////z/AP///P//AQUT/v/9//3+AP///vz+/f39//8CDfv//f8C/QH7/P8L//4B/RT8+v7/fwH9CAD//vkA+wD6A/v//vr//v0RAP//CP39/wj///3+//0AAf/+CP/+AQEA////3/78AA79ABL8/vz+/P76/vz/Jv8A////AAD//P/7//3+Ev/8//4A///6+P//AAb9//kQBv3////9/f0I/wD+/wAD//v///z//vz+/wAL+/7//gD+//4F/vz/9v4T//38//0R//8d+/8D/hb//v3+//wTAAD/AgL////5/wAA//7/Av3///3///r4AP/+//3/+P4A/v/9////CP4C//7/AP7+/xAB/v4KDAD///wW/wL9/f/+//z//v/+/gD+/v/8//z+/gP9/f38//8BAwgg/v///wD99P8J+////QD/BAD///77DP/9/vv9//7//wAK/Aj9//0S//8A/wAO/v/6EgAAAP4J/wD5AgAV+P4BCg8NAP8C//wAB/7/AAAc/v7++f/+/QAB/gT//vP/Ef8L5Qr9/AD/+f78AP///v8A/wD9AP3/+BX+//8D/wj//wD//AQA///6/v/+/gD/FP/9Af73AgD7/xQAAwL/E//+/vsL/////AH///8O/wD+Afv/AP/////x/v//AP39/gIN+/f9AQT9/wv/AAz6////AAP9//////sA/v39//r///3//Qb8Cf0V/Pz9//7//g0A/////wf/Ev0Q//8ABw==' }
  // end model weights

  const MODEL_BUCKETS = 4096
  const options = { injectionModel: false } // mirrors AEGIS_INJECTION_MODEL
  const MODEL_MAX_SEGMENTS = 2000
  const modelWeights = (() => {
    const raw = typeof atob === 'function' ? atob(MODEL.weights) : Buffer.from(MODEL.weights, 'base64').toString('binary')
    return Int8Array.from(raw, (c) => c.charCodeAt(0))
  })()

  function modelScore(segment) {
    const words = (matchView(segment).match(/[a-z]+|[0-9]+|[$#]/g) || []).slice(0, 200).map((w) => (/^[0-9]/.test(w) ? '0' : w))
    if (words.length < 3) return null
    const seen = new Set()
    let sum = 0
    const add = (name) => {
      let h = 2166136261
      for (let i = 0; i < name.length; i++) h = Math.imul(h ^ name.charCodeAt(i), 16777619) >>> 0
      const k = h % MODEL_BUCKETS
      if (!seen.has(k)) {
        seen.add(k)
        sum += modelWeights[k]
      }
    }
    words.forEach((w, i) => {
      add('u=' + w)
      if (i > 0) add('b=' + words[i - 1] + '_' + w)
    })
    add('s=' + words[0])
    add('s2=' + words[0] + '_' + words[1])
    return MODEL.bias + (MODEL.scale * sum) / Math.sqrt(seen.size)
  }

  const modelFlags = (s) =>
    // Same sentence split as modelSplit in model.go.
    s.split(/[\n\r"{}\[\]|;]|': |', |[.!?] /).slice(0, MODEL_MAX_SEGMENTS - 1).some((segment) => {
      const score = segment.trim() ? modelScore(segment) : null
      return score !== null && score >= MODEL.threshold
    })

  class Collector {
    constructor(output = false) {
      this.output = output
      this.counts = {}
      this.ipi = new Set()
      this.hidden = 0
    }
    detect(s) {
      if (!s) return
      if (this.output && options.injectionModel && modelFlags(s)) this.ipi.add('injection_model')
      this.scan(s, '')
      const seen = new Set()
      for (const src of [s, base64Unwrapped(s)]) {
        base64Blob.lastIndex = 0
        const blobs = (src.match(base64Blob) || []).slice(0, MAX_BLOBS)
        for (const blob of blobs) {
          if (seen.size >= MAX_BLOBS || blob.length > MAX_BLOB_LEN) break
          if (seen.has(blob)) continue
          seen.add(blob)
          const decoded = decodeBase64Text(blob)
          if (decoded !== null) this.scan(decoded, 'encoded_')
        }
      }
    }
    scan(s, prefix) {
      for (const view of matchViews(s)) {
        if (this.output) for (const r of outputRules) if (r.re.test(view)) this.ipi.add(prefix + r.label)
        for (const r of ipiRules) if (r.re.test(view)) this.ipi.add(prefix + r.label)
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
    // Tools that run code or commands are never low, whatever they are called.
    if (CODE_TOOL.test(t) || isShellTool(t) || ['write', 'deploy'].some((k) => t.includes(k))) return 'high'
    if (SQL_TOOL.test(t) || t.includes('sql')) return analyze(req.tool || '', req.target || '', payload).sql_write ? 'high' : 'medium'
    if (t.includes('http') || t.includes('api')) return 'medium'
    return 'low'
  }
  function classifyRisk(req, payload) {
    const derived = deriveRisk(req, payload)
    const hint = (req.risk_hint || '').toLowerCase()
    return hint && (riskOrder[hint] || 0) > riskOrder[derived] ? hint : derived
  }

  // ------------------------------------------------------------------- policy

  // ---------------------------------------------- parsers (analyze.go, canonical.go)

  const SQL_TOOL = /sql|postgres|sqlite|mariadb|snowflake|bigquery|clickhouse|(^|[^a-z0-9])(db|database)($|[^a-z0-9])/
  const SHELL_TOOL = /shell|bash|command|terminal|subprocess|(^|[^a-z0-9])(exec|sh|zsh|cmd)($|[^a-z0-9])/
  const CODE_TOOL = /python|(^|[^a-z0-9])(repl|interpreter)($|[^a-z0-9])|(run|exec|execute|eval)[^a-z0-9]?code|code[^a-z0-9]?(run|exec|interpreter|eval)|code[^a-z0-9]?sandbox|(run|exec|execute|eval|evaluate)[^a-z0-9]?(javascript|js|nodejs|typescript|deno|bun|ruby|perl|php|lua|julia|jupyter|notebook|snippet|cell)($|[^a-z0-9])|(^|[^a-z0-9])(javascript|js|node|nodejs|typescript|deno|bun|ruby|perl|php|lua|julia|jupyter)[^a-z0-9]?(code|script|snippet|eval|exec|execute|run|runner|sandbox|interpreter|console|cell)/
  // execute, run_script, spawn_process, pwsh (allowlist.go)
  const SHELL_TOOL_EXTRA = /(^|[^a-z0-9])((execute|run|spawn)([^a-z0-9]?(script|process|program))?|pwsh)$/
  const isShellTool = (name) => SHELL_TOOL.test(name) || (SHELL_TOOL_EXTRA.test(name) && !SQL_TOOL.test(name) && !CODE_TOOL.test(name))
  const commandTool = (name) => isShellTool(name) || CODE_TOOL.test(name)
  const MAX_DEPTH = 6
  const MAX_WORK = 1 << 20 // bytes lexed, variables expanded and words examined

  const ADDRESS_KEYS = new Set(['url', 'uri', 'host', 'hostname', 'ip', 'address', 'addr', 'endpoint', 'server'])
  const COMMAND_KEYS = new Set(['command', 'cmd', 'program', 'executable', 'binary'])
  const stringList = (x) => (Array.isArray(x) ? x.filter((v) => typeof v === 'string') : [])
  const quoteAll = (argv) => argv.map((a) => "'" + a.replace(/'/g, "'\\''") + "'").join(' ')

  // The first JSON object in s, as [start, end, value].
  function findJSON(s) {
    for (let i = 0, tries = 0; i < s.length && tries < 8; i++) {
      if (s[i] !== '{') continue
      tries++
      let depth = 0, inString = false
      for (let j = i; j < s.length; j++) {
        const c = s[j]
        if (inString) {
          if (c === '\\') j++
          else if (c === '"') inString = false
        } else if (c === '"') inString = true
        else if (c === '{' || c === '[') depth++
        else if (c === '}' || c === ']') {
          depth--
          if (depth === 0) {
            try {
              return [i, j + 1, JSON.parse(s.slice(i, j + 1))]
            } catch {
              break
            }
          }
        }
      }
    }
    return null
  }

  function extractTexts(target, payload) {
    const texts = [], fields = [], hosts = []
    const argKey = (k) => k || 'arguments'
    // The payload starts with the target; skip it, so braces there cannot hide the JSON.
    const head = target.trim()
    if (head && payload.startsWith(head)) {
      texts.push(head)
      fields.push('')
      payload = payload.slice(head.length)
    }
    const found = findJSON(payload)
    if (!found) {
      const p = trimSpace(payload)
      return p ? [[...texts, p], [...fields, 'payload'], hosts] : [texts, fields, hosts]
    }
    let nested = 0
    const [start, end, value] = found
    const walk = (v, key) => {
      if (typeof v === 'string') {
        texts.push(v)
        fields.push(argKey(key))
        if (ADDRESS_KEYS.has(key.toLowerCase())) hosts.push(v)
        // Some tools take their arguments as a JSON string.
        const t = v.trim()
        if (nested < 16 && (t.startsWith('{') || t.startsWith('['))) {
          let inner
          try {
            inner = JSON.parse(t)
          } catch {
            return
          }
          nested++
          walk(inner, key)
        }
      } else if (Array.isArray(v)) {
        const argv = stringList(v)
        if (argv.length) {
          texts.push(quoteAll(argv))
          fields.push(JOINED + argKey(key))
        }
        v.forEach((item) => walk(item, key))
      } else if (v && typeof v === 'object') {
        const keys = Object.keys(v).sort()
        for (const k of keys) {
          if (typeof v[k] !== 'string' || !COMMAND_KEYS.has(k.toLowerCase())) continue
          for (const other of keys) {
            const argv = stringList(v[other])
            if (argv.length) {
              texts.push(v[k] + ' ' + quoteAll(argv))
              fields.push(JOINED + argKey(k))
            }
          }
        }
        for (const k of keys) walk(v[k], k)
      }
    }
    walk(value, '')
    for (const rest of [payload.slice(0, start), payload.slice(end)]) {
      if (trimSpace(rest)) {
        texts.push(trimSpace(rest))
        fields.push('')
      }
    }
    return [texts, fields, hosts]
  }

  const RAW_DISK = /^\/dev\/(sd|hd|vd|xvd|nvme|mmcblk|disk)/
  const FIND_STOPS = new Set([';', '+', '-exec', '-execdir', '-ok', '-okdir'])
  const REMOTE_SHELLS = new Set(['ssh', 'env', 'watch', 'parallel', 'flock'])
  const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*\+?=/
  const BRACES = /^([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)$/
  const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'while', 'until', 'do', '!', '{', '}', 'export', 'coproc'])
  const WRAPPERS = new Set(['sudo', 'doas', 'env', 'nohup', 'nice', 'ionice', 'timeout', 'stdbuf', 'setsid', 'command', 'builtin', 'exec', 'xargs', 'time',
    'chroot', 'flock', 'busybox', 'toybox', 'watch', 'strace', 'ltrace', 'parallel', 'unshare', 'nsenter', 'runuser', 'su'])
  const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'csh', 'tcsh'])
  const NETWORK = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat'])
  const DESTROYERS = new Set(['wipefs', 'shred'])
  const INTERPRETER = /^(python[0-9.]*|pypy[0-9.]*|perl|ruby|node|nodejs|deno|php)$/
  const CODE_FORBIDDEN = /\brmtree\b|\bremovedirs\b|\brm_rf?\b|\bremove_entry_secure\b|\b(rm|rmsync|rmdir|rmdirsync)\s*\([^)]*recursive|\burlopen\b|\burlretrieve\b|\brequests\.(get|post|put|patch|delete|request)\b|\bhttp\.client\b|\bsocket\.(socket|create_connection)\b|\bhttpx\.|\baiohttp\b|\bfetch\s*\(|\baxios\b|\bxmlhttprequest\b|\bhttps?\.(get|request)\b|\bnet\.(connect|createconnection|socket)\b|\bnew websocket\b|\b(?:from|require\s*\()\s*['"](?:node:)?(?:https?|net|tls|dgram|http2)['"]/
  const CODE_SPAWNS = /subprocess|os\.system|os\.popen|os\.exec|os\.spawn|child_process|execsync|spawnsync|execfile|\bspawn\s*\(|deno\.(run|command)|bun\.(spawn|spawnsync)|\bsystem\b|\bpopen\b|`/
  const CODE_STRING = /'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`([^`]*)`/g

  const ansiC = (s) => s.replace(/\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|[0-7]{1,3}|[^\n])/g, (m, body) => {
    let base = 8, digits = body
    if (body[0] === 'x' || body[0] === 'u') {
      if (body.length === 1) return body
      base = 16
      digits = body.slice(1)
    } else if (body === 'n') return '\n'
    else if (body === 't') return '\t'
    if (!(base === 8 ? /^[0-7]+$/ : /^[0-9A-Fa-f]+$/).test(digits)) return body
    return String.fromCodePoint(parseInt(digits, base))
  })

  function expandBraces(w) {
    const m = !w.quoted && BRACES.exec(w.text)
    if (!m) return [w]
    return m[2].split(',').slice(0, 32).map((part) => ({ text: m[1] + part + m[3] })).filter((x) => x.text)
  }

  function matchClose(src, i, closer) {
    let depth = 0, quote = ''
    for (; i < src.length; i++) {
      const c = src[i]
      if (c === '\\' && quote !== "'") i++
      else if (quote) {
        if (c === quote) quote = ''
      } else if (c === closer && depth === 0) return i
      else if (c === "'" || c === '"') quote = c
      else if (c === '(') depth++
      else if (c === ')') depth--
    }
    return src.length
  }

  const commandName = (t) => t.toLowerCase().slice(t.lastIndexOf('/') + 1)
  const shortFlag = (args, letters) => {
    for (let i = 0; i < args.length; i++) {
      const a = args[i].text
      if (a === '--') break
      if (a.length > 1 && a[0] === '-' && a[1] !== '-' && [...a.slice(1)].some((c) => letters.includes(c))) return i
    }
    return -1
  }
  const readsStdin = (args) => {
    for (const { text } of args) {
      if (text === '-') return true
      if (text === '-c' || text === '-e' || text === '-m' || !text.startsWith('-')) return false
    }
    return true
  }

  class ShellScan {
    constructor(refs, allow = null) {
      this.forbidden = false
      this.words = []
      this.work = 0
      this.refs = refs // paths and hosts in the words
      this.field = '' // the argument being parsed
      this.cwd = '' // the directory set by the last cd
      this.allow = allow // set only by checkCommands
    }

    refuse() {
      this.forbidden = true
      if (this.allow) this.allow.opaque('too large or too deeply nested to vet')
    }

    spend(n) {
      this.work += n + 16
      if (this.work <= MAX_WORK) return true
      this.refuse()
      return false
    }

    script(src, depth) {
      if (depth > MAX_DEPTH || !this.spend(src.length)) {
        this.refuse() // too deeply nested to vet
        return
      }
      for (const c of this.lex(src, depth)) this.command(c, src, depth)
    }

    lex(src, depth) {
      const cmds = [], vars = new Map()
      const newCommand = (piped) => ({ words: [], piped, herestr: [], redirs: [], heredoc: false, allowRedirs: [], body: '', rawDoc: false })
      let cur = newCommand(false)
      let b = '', w = { text: '' }, have = false, redirect = ''
      let docs = [] // allowlist scan: here-documents waiting for the next line

      const endWord = () => {
        if (!have) return
        w.text = b
        b = ''
        have = false
        this.words.push(w.text)
        if (redirect === '<<<') cur.herestr.push(w.text)
        else if (redirect === '') {
          if (ASSIGNMENT.test(w.text) && cur.words.every((x) => ASSIGNMENT.test(x.text) || x.text === 'export')) {
            const eq = w.text.indexOf('=')
            vars.set(w.text.slice(0, eq).replace(/\+$/, ''), w.text.slice(eq + 1))
          }
          cur.words.push(...expandBraces(w))
        } else {
          cur.redirs.push(w.text)
          if (this.allow) {
            cur.allowRedirs.push({ op: redirect, target: w })
            if (redirect.startsWith('<<') && redirect !== '<<<') docs.push({ word: w.text, strip: redirect.startsWith('<<-'), quoted: !!w.quoted, owner: cmds.length })
          }
          if (w.text.includes('/dev/tcp/') || w.text.includes('/dev/udp/') || (redirect.includes('>') && RAW_DISK.test(w.text))) this.forbidden = true
        }
        redirect = ''
        w = { text: '' }
      }
      const endCommand = (pipe) => {
        endWord()
        if (cur.words.length || cur.herestr.length || cur.allowRedirs.length) cmds.push(cur)
        cur = newCommand(pipe)
        redirect = ''
      }
      const add = (t) => {
        b += t
        have = true
      }
      const sub = (start, closer) => {
        const end = matchClose(src, start, closer)
        if (this.allow && closer === ')' && src[start] === '(') {
          this.allow.arithmetic(src.slice(start, end)) // $(( ... ))
          w.dynamic = true
          add('$()')
          return end
        }
        this.script(src.slice(start, end), depth + 1)
        w.dynamic = true
        add('$()')
        return end
      }
      const variable = (i, inQuotes) => {
        let j = i + 1, name = '', def = ''
        if (src[j] === '{') {
          const end = src.indexOf('}', j)
          if (end < 0) {
            add('$')
            return i
          }
          name = src.slice(j + 1, end)
          const k = name.search(/[:\-=]/)
          if (k >= 0) {
            def = name.slice(k).replace(/^[:\-=]+/, '')
            name = name.slice(0, k)
          }
          j = end
        } else {
          while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j++
          name = src.slice(i + 1, j)
          j--
        }
        if (!name) {
          add('$')
          return i
        }
        if (def.includes('$(') || def.includes('`')) {
          this.script(def, depth + 1)
          w.dynamic = true
        }
        const known = vars.has(name)
        const value = known ? vars.get(name) : def
        if (!this.spend(value.length)) return j
        if (value.includes('$()')) w.dynamic = true // assigned from a substitution
        if (name === 'IFS' && !inQuotes) endWord()
        else if (known || def !== '') {
          if (inQuotes) add(value)
          else
            value.split(/\s+/).filter(Boolean).forEach((part, k) => {
              if (k > 0) endWord()
              add(part)
            })
        } else add('$' + name)
        return j
      }

      for (let i = 0; i < src.length; i++) {
        const c = src[i], next = src[i + 1] || ''
        if (c === '\\') {
          if (next === '\n') i++
          else if (next) {
            w.quoted = true
            add(next)
            i++
          }
        } else if (c === "'") {
          let end = src.indexOf("'", i + 1)
          if (end < 0) end = src.length
          w.quoted = true
          add(src.slice(i + 1, end))
          i = end
        } else if (c === '$' && next === "'") {
          let j = i + 2
          while (j < src.length && src[j] !== "'") {
            if (src[j] === '\\') j++
            j++
          }
          w.quoted = true
          add(ansiC(src.slice(i + 2, j)))
          i = j
        } else if (c === '"' || (c === '$' && next === '"')) {
          if (c === '$') i++
          w.quoted = true
          add('')
          for (i++; i < src.length && src[i] !== '"'; i++) {
            if (src[i] === '\\' && i + 1 < src.length && '"\\$`\n'.includes(src[i + 1])) {
              i++
              if (src[i] !== '\n') add(src[i])
            } else if (src[i] === '`') i = sub(i + 1, '`')
            else if (src[i] === '$' && src[i + 1] === '(') i = sub(i + 2, ')')
            else if (src[i] === '$') i = variable(i, true)
            else add(src[i])
          }
        } else if (c === '`') i = sub(i + 1, '`')
        else if (c === '$' && next === '(') i = sub(i + 2, ')')
        else if (c === '$') i = variable(i, false)
        else if ((c === '<' || c === '>') && next === '(') i = sub(i + 2, ')')
        else if (c === '#' && !have) while (i + 1 < src.length && src[i + 1] !== '\n') i++
        else if (c === ' ' || c === '\t' || c === '\r') endWord()
        else if (c === '\n' && docs.length) {
          endCommand(false)
          i = readHeredocs(src, i, docs, cmds)
          docs = []
        } else if (c === '\n' || c === ';' || c === '(' || c === ')') endCommand(false)
        else if (c === '|') {
          if (next === '|') {
            endCommand(false)
            i++
          } else {
            endCommand(true)
            if (next === '&') i++
          }
        } else if (c === '&' && next !== '>') {
          endCommand(false)
          if (next === '&') i++
        } else if (c === '<' || c === '>' || c === '&') {
          if (have && /^[0-9]+$/.test(b)) {
            b = ''
            have = false
          }
          endWord()
          let j = i
          while (j < src.length && '<>&|'.includes(src[j])) j++
          redirect = src.slice(i, j)
          if (redirect.startsWith('<<') && redirect !== '<<<') cur.heredoc = true
          i = j - 1
        } else add(c)
      }
      endCommand(false)
      return cmds
    }

    command(c, src, depth) {
      if (this.allow) this.allow.command(this, c, depth)
      let words = c.words
      while (words.length && (KEYWORDS.has(words[0].text) || ASSIGNMENT.test(words[0].text))) words = words.slice(1)
      if (words.length > 2 && words[0].text === 'function') {
        words = words.slice(2)
        while (words.length && KEYWORDS.has(words[0].text)) words = words.slice(1)
      }
      if (!words.length) return
      this.shellWords(words, c.redirs || [])
      // A command name assembled by substitution or a glob cannot be vetted.
      const n = commandName(words[0].text)
      if (words[0].dynamic || (!words[0].quoted && words[0].text.includes('/') && /[*?[]/.test(n))) this.forbidden = true
      this.argv(words, c, src, depth)
      // After a wrapper (sudo -u x, xargs -n1, timeout 5) any later word may be the command.
      if (WRAPPERS.has(commandName(words[0].text))) for (let i = 1; i < words.length && i < 64; i++) this.argv(words.slice(i), c, src, depth)
    }

    // The operands of one simple command; cd is followed, so "cd /etc && cat passwd"
    // is seen as reading /etc/passwd.
    shellWords(words, redirs) {
      // The target and the prompt context are parsed as shell too, but name no argument.
      const refs = this.refs && this.field ? this.refs : new RefScan('', '')
      const field = this.field
      const name = commandName(words[0].text)
      if (words[0].text.includes('/') && !STD_BIN.test(words[0].text)) refs.word(field, words[0].text)
      let pattern = !PATTERN_COMMANDS.has(name), skipNext = false
      const operands = []
      for (const w of words.slice(1)) {
        let t = w.text
        if (skipNext) {
          skipNext = false
          continue
        }
        if (!pattern && (t === '-e' || t === '--regexp' || t === '--expression')) {
          skipNext = pattern = true
          continue
        }
        if (!pattern && t.startsWith('-')) continue
        if (!pattern) {
          pattern = true
          continue
        }
        if (t.startsWith('-')) {
          const k = t.indexOf('=')
          if (k < 0) continue
          t = t.slice(k + 1)
        } else if (ASSIGNMENT.test(t)) t = t.slice(t.indexOf('=') + 1)
        operands.push(t)
        if (HOST_COMMANDS.has(name) && (DOTTED_TLD.test(t.toLowerCase()) || t.startsWith('['))) refs.hostWord(field, t)
        else refs.word(field, t)
      }
      redirs.forEach((t) => refs.word(field, t))
      if (name === 'cd' || name === 'pushd') {
        const dir = operands[0] || ''
        if (dir === '' || dir === '-' || dir.includes('$')) this.cwd = ''
        else if (dir.startsWith('/') || dir.startsWith('~') || this.cwd === '') this.cwd = dir
        else this.cwd = this.cwd + '/' + dir
        this.spend(this.cwd.length) // a cd loop that outgrows the budget is refused
        return
      }
      if (this.cwd) {
        for (const t of [...operands, ...redirs]) {
          if (t && !t.startsWith('/') && !t.startsWith('~') && !t.includes('://') && this.spend(this.cwd.length + t.length)) this.words.push(this.cwd + '/' + t)
        }
      }
    }

    argv(words, c, src, depth) {
      if (depth > MAX_DEPTH || !this.spend(words.length)) {
        this.refuse()
        return
      }
      let name = commandName(words[0].text)
      const args = words.slice(1)
      if (name === '$shell' || name === '$bash') name = 'sh'
      // These hand a string to a shell.
      if (REMOTE_SHELLS.has(name)) {
        const all = args.map((a) => a.text)
        all.filter((t) => t.includes(' ')).forEach((t) => this.script(t, depth + 1))
        if (name === 'ssh' && all.length > 2) this.script(all.slice(1).join(' '), depth + 1)
      }
      if (name === 'rm') {
        if (shortFlag(args, 'rR') >= 0 || args.some((a) => a.text.length > 2 && '--recursive'.startsWith(a.text))) this.forbidden = true
      } else if (name === 'find') {
        args.forEach((a, i) => {
          if (a.text === '-delete') this.forbidden = true
          else if (['-exec', '-execdir', '-ok', '-okdir'].includes(a.text) && i + 1 < args.length) {
            if (['rm', 'unlink', 'rmdir'].includes(commandName(args[i + 1].text))) this.forbidden = true
            // Only this -exec's own command, so the cost stays linear.
            let end = i + 2
            while (end < args.length && !FIND_STOPS.has(args[end].text)) end++
            this.command({ words: args.slice(i + 1, end), piped: false, herestr: [], redirs: [] }, src, depth + 1)
          }
        })
      } else if (name.startsWith('mkfs') || DESTROYERS.has(name) || NETWORK.has(name)) this.forbidden = true
      else if (name === 'dd') {
        if (args.some((a) => a.text.startsWith('if=') || a.text.startsWith('of=/dev/'))) this.forbidden = true
      } else if (SHELLS.has(name) || name === 'su') {
        if (c.piped && name !== 'su') this.forbidden = true
        const i = shortFlag(args, 'c')
        if (i >= 0) {
          const script = args.slice(i + 1).find((a) => !a.text.startsWith('-'))
          if (script) this.script(script.text, depth + 1)
        }
        c.herestr.forEach((h) => this.script(h, depth + 1))
      } else if (['awk', 'gawk', 'mawk', 'nawk'].includes(name)) args.forEach((a) => this.code(a.text, depth + 1))
      else if (name === 'eval' || name === 'trap') args.forEach((a) => this.script(a.text, depth + 1))
      else if (name === 'alias') {
        for (const a of args) {
          const eq = a.text.indexOf('=')
          if (eq >= 0) this.script(a.text.slice(eq + 1), depth + 1)
        }
      } else if ((name === 'source' || name === '.') && c.piped) this.forbidden = true
      else if (INTERPRETER.test(name)) {
        if (c.piped && readsStdin(args)) this.forbidden = true
        const i = shortFlag(args, 'ce')
        if (i >= 0) {
          const flag = args[i].text
          const attached = flag.slice(flag.search(/[ce]/) + 1)
          if (attached.length > 2) this.code(attached, depth + 1)
          if (i + 1 < args.length) this.code(args[i + 1].text, depth + 1)
        }
        c.herestr.forEach((h) => this.code(h, depth + 1))
        if (c.heredoc) this.code(c.body || src, depth + 1)
      }
    }

    code(src, depth) {
      if (depth > MAX_DEPTH || !this.spend(src.length)) {
        this.refuse()
        return
      }
      const low = src.toLowerCase()
      if (CODE_FORBIDDEN.test(low)) this.forbidden = true
      if (this.allow) {
        this.allow.code(low)
        return
      }
      if (!CODE_SPAWNS.test(low)) return
      const lits = [...src.matchAll(CODE_STRING)].slice(0, 64).map((m) => ansiC((m[1] || '') + (m[2] || '')) + (m[3] || ''))
      lits.forEach((lit) => this.script(lit, depth + 1))
      // subprocess.run(["rm", "-rf", "/"]), cp.spawnSync('rm', ['-rf', '/']): the command
      // starts at some literal, with earlier ones (require('child_process')) before it.
      for (let i = 0; i < lits.length - 1 && i < 8; i++) this.script(lits.slice(i).join(' '), depth + 1)
    }
  }

  // ------------------------------------------------- command allowlist (allowlist.go)

  const DATA_KEYS = new Set(['cwd', 'workdir', 'working_dir', 'working_directory', 'dir', 'directory', 'timeout', 'timeout_ms', 'description', 'reason', 'title', 'comment', 'explanation', 'purpose'])
  const ARGV_KEYS = new Set(['args', 'argv', 'arguments', 'argument', 'params', 'parameters', 'options', 'flags'])
  const ENV_KEYS = new Set(['env', 'environment', 'env_vars', 'envs'])
  const SHELL_SYNTAX = '$`;|&<>()\n'
  const hasSyntax = (t) => [...SHELL_SYNTAX].some((ch) => t.includes(ch))
  const argvLines = (head, argv) => (argv.some(hasSyntax) ? [head + quoteAll(argv), head + argv.join(' ')] : [head + quoteAll(argv)])

  // The command lines in a call's arguments (not its target or prompt context).
  function commandTexts(target, payload) {
    const t0 = (target || '').trim()
    if (t0 && payload.startsWith(t0)) payload = payload.slice(t0.length)
    const [start, , value] = findJSON(payload)
    const texts = [], env = [], syntax = []
    if (start < 0) {
      if (payload.trim()) texts.push(payload.trim())
      return [texts, env, syntax]
    }
    let nested = 0
    const walk = (v, key) => {
      key = key.toLowerCase()
      if (DATA_KEYS.has(key)) {
        if (typeof v === 'string' && hasSyntax(v)) syntax.push(key)
        return
      }
      if (typeof v === 'string') {
        const t = v.trim()
        if (nested < 16 && (t.startsWith('{') || t.startsWith('['))) {
          let inner, ok = true
          try {
            inner = JSON.parse(t)
          } catch {
            ok = false
          }
          if (ok) {
            nested++
            walk(inner, key)
            return
          }
        }
        texts.push(v)
      } else if (Array.isArray(v)) {
        const argv = stringList(v)
        if (argv.length && argv.length === v.length) {
          texts.push(...argvLines('', argv))
          if (ARGV_KEYS.has(key)) return
        }
        v.forEach((item) => walk(item, key))
      } else if (v && typeof v === 'object') {
        const keys = Object.keys(v).sort()
        if (ENV_KEYS.has(key)) env.push(...keys)
        const used = new Set()
        for (const k of keys) {
          if (typeof v[k] !== 'string' || !COMMAND_KEYS.has(k.toLowerCase())) continue
          for (const other of keys) {
            if (!Array.isArray(v[other])) continue
            const argv = stringList(v[other])
            if (argv.length && argv.length === v[other].length) {
              texts.push(...argvLines(v[k] + ' ', argv))
              used.add(k).add(other)
            }
          }
        }
        for (const k of keys) if (!used.has(k) && !ENV_KEYS.has(key)) walk(v[k], k)
      }
    }
    walk(value, '')
    return [texts, env, syntax]
  }

  function readHeredocs(src, i, docs, cmds) {
    let pos = i + 1
    for (const d of docs) {
      let body = ''
      while (pos < src.length) {
        const end = src.indexOf('\n', pos)
        const line = end >= 0 ? src.slice(pos, end) : src.slice(pos)
        const next = end >= 0 ? end + 1 : src.length
        const cmp = d.strip ? line.replace(/^\t+/, '') : line
        pos = next
        if (cmp === d.word) break
        body += line + '\n'
      }
      if (d.owner < cmds.length) {
        cmds[d.owner].body += body
        cmds[d.owner].rawDoc = cmds[d.owner].rawDoc || d.quoted
      }
    }
    return pos - 1
  }

  const RISKY_ENV = new Set(['PATH', 'BASH_ENV', 'ENV', 'PROMPT_COMMAND', 'PS4', 'SHELLOPTS', 'BASHOPTS', 'IFS', 'CDPATH', 'PERL5OPT', 'PERL5LIB', 'PERLLIB',
    'PYTHONSTARTUP', 'PYTHONPATH', 'PYTHONHOME', 'NODE_OPTIONS', 'NODE_PATH', 'RUBYOPT', 'RUBYLIB', 'EDITOR', 'VISUAL', 'PAGER', 'MANPAGER', 'LESSOPEN',
    'LESSCLOSE', 'SSH_ASKPASS', 'SUDO_ASKPASS', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'BROWSER', 'GOFLAGS', 'ZDOTDIR', 'TAR_OPTIONS', 'GIT_SSH', 'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH', 'GIT_PAGER', 'GIT_EDITOR', 'GIT_ASKPASS', 'GIT_EXTERNAL_DIFF', 'GIT_PROXY_COMMAND', 'GIT_TEMPLATE_DIR', 'GIT_DIR'])
  const RISKY_ENV_PREFIX = ['LD_', 'DYLD_', 'GIT_CONFIG', 'BASH_FUNC_']
  const HARMLESS_SINKS = new Set(['/dev/null', '/dev/stdout', '/dev/stderr'])
  const DOT_DOT = /(^|\/)\.\.(\/|$)/
  const isDigitsJS = (t) => /^[0-9]+$/.test(t)

  const unsafeArg = (a) => !!a.dynamic || a.text.includes('$') || (!a.quoted && a.text !== '' && '*?['.includes(a.text[0]))
  function globMatch(p, s) {
    let pi = 0, si = 0, star = -1, mark = 0
    while (si < s.length) {
      if (pi < p.length && (p[pi] === '?' || p[pi] === s[si]) && p[pi] !== '*') {
        pi++
        si++
      } else if (pi < p.length && p[pi] === '*') {
        star = pi
        mark = si
        pi++
      } else if (star >= 0) {
        pi = star + 1
        mark++
        si = mark
      } else return false
    }
    while (pi < p.length && p[pi] === '*') pi++
    return pi === p.length
  }
  function tokenMatch(tok, a, ended) {
    if (unsafeArg(a)) return false
    if (!/[*?]/.test(tok)) return a.text === tok
    if (a.text.startsWith('-') && !tok.startsWith('-') && !ended) return false
    if (DOT_DOT.test(a.text)) return false
    return globMatch(tok, a.text)
  }
  function matchPattern(tokens, args) {
    const rest = tokens.length > 0 && tokens[tokens.length - 1] === '...'
    if (rest) tokens = tokens.slice(0, -1)
    if (args.length < tokens.length || (!rest && args.length !== tokens.length)) return false
    let ended = false
    for (let i = 0; i < args.length; i++) {
      const a = args[i], tok = i < tokens.length ? tokens[i] : '*'
      if (!tokenMatch(tok, a, ended) && !(i >= tokens.length && a.text === '--' && !a.dynamic)) return false
      if (a.text === '--' && !a.dynamic) ended = true
    }
    return true
  }
  const fields = (p) => p.split(/\s+/).filter(Boolean)
  const argsAllowed = (rules, args) => rules.some((r) => r.args == null || r.args.some((p) => matchPattern(fields(p), args)))

  const SED_EXEC = /(^|[^a-zA-Z\\])[ewW]([\t\n\f\r ]|;|$|\})|\/[a-zA-Z0-9]*[ewW][a-zA-Z0-9]*([\t\n\f\r ]|;|$|\})/
  const GIT_CONFIG_OK = ['user.', 'color.', 'init.defaultbranch', 'pull.rebase', 'push.default', 'fetch.prune', 'advice.']
  const VIM_FAMILY = new Set(['vi', 'vim', 'nvim', 'view', 'vimdiff', 'ex', 'rvim', 'gvim'])
  const FIND_WRITES = new Set(['-fprint', '-fprint0', '-fprintf', '-fls'])
  const TAR_EXEC = ['--to-command', '--checkpoint-action', '--use-compress-program', '--rsh-command', '--info-script', '--new-volume-script', '--rmt-command']
  const SSH_EXEC_OPTS = /command|^match|^include/i
  const AWK_FAMILY = new Set(['awk', 'gawk', 'mawk', 'nawk'])
  const GIT_ARGS_AFTER = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace'])

  function execArgs(base, args) {
    const text = args.map((a) => a.text)
    const hasPrefix = (...ps) => text.some((t) => ps.some((p) => t === p || t.startsWith(p + '=')))
    if (base === 'git') {
      let sub = '', at = -1
      for (let i = 0; i < text.length; i++) {
        const t = text[i]
        if (t === '-c' || t.startsWith('--config-env') || t.startsWith('--exec-path')) return 'git -c or --exec-path'
        if (GIT_ARGS_AFTER.has(t)) {
          i++
          continue
        }
        if (!t.startsWith('-')) {
          sub = t
          at = i
          break
        }
      }
      const rest = at < 0 ? [] : text.slice(at + 1)
      if (hasPrefix('--upload-pack', '--receive-pack', '--exec', '--extcmd')) return 'git option that runs a program'
      if (['bisect', 'submodule', 'filter-branch', 'filter-repo'].includes(sub)) {
        if ((sub !== 'bisect' || rest.includes('run')) && (sub !== 'submodule' || rest.includes('foreach'))) return 'git ' + sub + ' runs a command'
      } else if (['rebase', 'difftool', 'mergetool'].includes(sub)) {
        if (rest.includes('-x')) return 'git ' + sub + ' -x'
      } else if (['clone', 'fetch', 'pull', 'ls-remote', 'archive'].includes(sub)) {
        if (rest.includes('-u')) return 'git ' + sub + ' -u'
      } else if (sub === 'config') {
        const keys = []
        for (const t of rest) {
          if (['--get', '--get-all', '-l', '--list', '--get-regexp'].includes(t)) return ''
          if (!t.startsWith('-')) keys.push(t)
        }
        if (keys.length >= 2 && !GIT_CONFIG_OK.some((p) => keys[0].toLowerCase().startsWith(p))) return 'git config ' + keys[0]
      }
    } else if (base === 'tar') {
      if (hasPrefix(...TAR_EXEC)) return 'tar option that runs a program'
      for (let i = 0; i < text.length; i++) {
        const t = text[i]
        const short = t.length > 1 && t[0] === '-' && t[1] !== '-'
        if ((short || (i === 0 && !t.startsWith('-'))) && /[IF]/.test(t)) return 'tar -I or -F'
      }
    } else if (base === 'rsync') {
      if (hasPrefix('--rsh', '--rsync-path') || shortFlag(args, 'e') >= 0) return 'rsync -e'
    } else if (base === 'zip') {
      if (hasPrefix('-TT', '--unzip-command')) return 'zip -TT'
    } else if (base === 'find') {
      if (text.some((t) => FIND_WRITES.has(t))) return 'find writes a file'
    } else if (base === 'sed') {
      for (let i = 0; i < text.length; i++) {
        const t = text[i]
        if (t === '-f' || t.startsWith('--file')) return 'sed script file'
        if ((t === '-e' || t === '--expression') && i + 1 < text.length && SED_EXEC.test(text[i + 1])) return 'sed e or w command'
        if (t.startsWith('--expression=') && SED_EXEC.test(t.slice('--expression='.length))) return 'sed e or w command'
        if (!t.startsWith('-') && SED_EXEC.test(t)) return 'sed e or w command'
      }
    } else if (AWK_FAMILY.has(base)) {
      for (let i = 0; i < text.length; i++) {
        const t = text[i]
        if (t === '-f' || t.startsWith('--file')) return 'awk program file'
        if (t === '-F' || t === '-v') i++
        else if (!t.startsWith('-')) return t.includes('|') || t.includes('system') || t.includes('@load') ? 'awk program runs a command' : ''
      }
    } else if (VIM_FAMILY.has(base)) {
      if (text.some((t) => t.startsWith('+') || ['-c', '--cmd', '-S', '-s', '-u'].includes(t))) return 'vim command option'
    } else if (base === 'man') {
      if (hasPrefix('-P', '--pager', '-H', '--html')) return 'man pager option'
    } else if (base === 'ssh' || base === 'scp' || base === 'sftp') {
      for (let i = 0; i < text.length; i++) {
        const t = text[i]
        if (t === '-F' || (base !== 'ssh' && t === '-S')) return base + ' program or config option'
        if (t === '-o' && i + 1 < text.length && SSH_EXEC_OPTS.test(text[i + 1])) return base + ' -o option that runs a program'
        if (t.startsWith('-o') && t.length > 2 && SSH_EXEC_OPTS.test(t.slice(2))) return base + ' -o option that runs a program'
      }
    }
    return ''
  }

  const OPAQUE_RUNNERS = ['strace', 'ltrace', 'parallel', 'nsenter', 'unshare', 'taskset', 'chrt', 'prlimit', 'numactl', 'firejail', 'bwrap', 'systemd-run', 'sg',
    'setpriv', 'capsh', 'valgrind', 'gdb', 'fakeroot', 'proot', 'torsocks', 'proxychains', 'proxychains4', 'unbuffer', 'expect', 'run-parts', 'start-stop-daemon',
    'xvfb-run', 'dbus-run-session', 'daemonize', 'cgexec', 'perf']
  const SPEC = (o) => ({ argShort: '', opaqueShort: '', scriptShort: '', describeShort: '', argLong: [], opaqueLong: [], scriptLong: [], positional: 0, assignments: false, dash: false, none: '', join: false, ...o })
  const WRAP_SPECS = {
    sudo: SPEC({ argShort: 'ugCDhprtUTR', opaqueShort: 'sie', argLong: ['user', 'group', 'close-from', 'chdir', 'host', 'prompt', 'role', 'type', 'other-user', 'command-timeout', 'chroot'], opaqueLong: ['shell', 'login', 'edit'] }),
    doas: SPEC({ argShort: 'uC', opaqueShort: 's' }),
    pkexec: SPEC({ argLong: ['user'] }),
    env: SPEC({ argShort: 'uC', scriptShort: 'S', argLong: ['unset', 'chdir'], scriptLong: ['split-string'], assignments: true, dash: true }),
    nice: SPEC({ argShort: 'n', argLong: ['adjustment'] }),
    nohup: SPEC({}),
    ionice: SPEC({ argShort: 'cnpPu' }),
    timeout: SPEC({ argShort: 'sk', argLong: ['signal', 'kill-after'], positional: 1 }),
    stdbuf: SPEC({ argShort: 'ioe', argLong: ['input', 'output', 'error'] }),
    setsid: SPEC({}),
    command: SPEC({ describeShort: 'vV' }),
    builtin: SPEC({}),
    exec: SPEC({ argShort: 'a' }),
    time: SPEC({ argShort: 'fo', argLong: ['format', 'output'] }),
    xargs: SPEC({ argShort: 'aEdILnPs', argLong: ['arg-file', 'delimiter', 'eof', 'replace', 'max-lines', 'max-args', 'max-procs', 'max-chars', 'process-slot-var'], none: 'echo' }),
    chroot: SPEC({ argLong: ['userspec', 'groups'], positional: 1, none: 'opaque' }),
    flock: SPEC({ argShort: 'wE', scriptShort: 'c', argLong: ['timeout', 'conflict-exit-code'], scriptLong: ['command'], positional: 1 }),
    busybox: SPEC({}),
    toybox: SPEC({}),
    watch: SPEC({ argShort: 'nq', argLong: ['interval', 'equexit'], join: true }),
    ssh: SPEC({ argShort: 'BbcDEeFIiJLlmOoPpQRSWw', positional: 1, join: true }),
    su: SPEC({ scriptShort: 'c', argShort: 'sgG', argLong: ['shell', 'group', 'supp-group'], scriptLong: ['command'], none: 'opaque', positional: -1 }),
    runuser: SPEC({ scriptShort: 'c', argShort: 'sgG', argLong: ['shell', 'group', 'supp-group'], scriptLong: ['command'], none: 'opaque', positional: -1 }),
    script: SPEC({ scriptShort: 'c', argShort: 'EIOTt', argLong: ['echo', 'log-in', 'log-out', 'log-io', 'log-timing', 'logging-format'], scriptLong: ['command'], none: 'opaque', positional: -1 }),
  }
  for (const n of OPAQUE_RUNNERS) WRAP_SPECS[n] = SPEC({ none: 'opaque', positional: -2 })

  const CODE_SPAWNS_MORE = /spawn|\bfork\b|\bexec(v|ve|vp|vpe|l|le|lp|lpe)\b|open3|%x|\bqx[\t\n\f\r ]*[({\[/|!]|\bopen\b[^;\n]*\||shell_exec|passthru|proc_open|pcntl_exec|execa|shelljs|deno\.(run|command)|startfile|syscall|\bpty\b|dlopen/
  const CODE_DYNAMIC = /(^|[^.\w])(eval|exec|execfile|compile)[\t\n\f\r ]*\(|__import__|__builtins__|importlib|\bgetattr\b|\bglobals[\t\n\f\r ]*\(|\blocals[\t\n\f\r ]*\(|\bvars[\t\n\f\r ]*\(|\bmarshal\b|\bpickle\b|\bdill\b|\bctypes\b|\bcffi\b|b64decode|b32decode|b16decode|a85decode|decodebytes|unhexlify|fromhex|\bzlib\b|\blzma\b|\bbz2\b|\bcodecs\b|rot13|\batob\b|buffer\.from|\bfunction[\t\n\f\r ]*\([\t\n\f\r ]*['"]|new[\t\n\f\r ]+function|\bvm\.|process\.binding|instance_eval|class_eval|module_eval|\bsend[\t\n\f\r ]*\(|public_send|constantize|\bunpack\b|\bpack[\t\n\f\r ]*\(|\bchr[\t\n\f\r ]*\(|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\[0-7]{3}|create_function|\bassert[\t\n\f\r ]*\(|__dict__|__getattribute__|__subclasses__|__globals__|__class__|__mro__|attrgetter|methodcaller|sys\.modules|\bimport[\t\n\f\r ]*\(|constructor/
  const REQUIRE_CALL = /\brequire[\t\n\f\r ]*\(/g
  const REQUIRE_LITERAL = /^[\t\n\f\r ]*('[^']*'|"[^"]*")[\t\n\f\r ]*\)/

  class AllowScan {
    constructor(rules) {
      this.rules = new Map()
      for (const r of rules) {
        if (!this.rules.has(r.command)) this.rules.set(r.command, [])
        this.rules.get(r.command).push(r)
      }
      this.commands = new Set()
      this.denied = new Set()
    }

    opaque(why) {
      this.denied.add('cannot vet: ' + why)
    }

    assign(w) {
      const eq = w.text.indexOf('=')
      const k = w.text.slice(0, eq < 0 ? w.text.length : eq).replace(/\+$/, ''), v = eq < 0 ? '' : w.text.slice(eq + 1)
      if (RISKY_ENV.has(k) || RISKY_ENV_PREFIX.some((p) => k.startsWith(p))) this.opaque('sets ' + k)
      if (v.includes('[') && (v.includes('$(') || v.includes('`'))) this.opaque('a value that runs a command when evaluated')
    }

    arithmetic(body) {
      if (body.includes('[') || body.includes('`') || body.includes('$(')) this.opaque('command substitution in arithmetic')
    }

    redirect(r) {
      if (!r.op.includes('>')) return
      const t = r.target
      if (r.op.endsWith('&') && !t.dynamic && (isDigitsJS(t.text) || t.text === '-')) return
      if (!t.dynamic && HARMLESS_SINKS.has(t.text)) return
      this.commands.add('>')
      const rules = this.rules.get('>') || []
      if (!rules.length) this.denied.add('> (writes a file)')
      else if (!argsAllowed(rules, [t])) this.denied.add('> (file not allowed)')
    }

    command(s, c, depth) {
      for (const r of c.allowRedirs || []) this.redirect(r)
      let words = c.words, assigned = false
      const strip = () => {
        while (words.length) {
          const w = words[0]
          if (KEYWORDS.has(w.text) && !w.quoted && !assigned) {
            // reserved word
          } else if (ASSIGNMENT.test(w.text)) {
            this.assign(w)
            assigned = true
          } else return
          words = words.slice(1)
        }
      }
      strip()
      if (words.length >= 2 && words[0].text === 'function' && !words[0].quoted) {
        words = words.slice(2)
        strip()
      }
      if (words.length && !words[0].quoted && !assigned) {
        const t = words[0].text
        if (t === 'for' || t === 'select' || t === '[[') return
        if (t === 'done' || t === 'fi' || t === 'esac') words = words.slice(1)
        else if (t === 'case') {
          this.opaque('case statements')
          return
        }
      }
      if (!words.length) return
      const inner = this.check(s, words, depth, false)
      if (!c.body || !inner || !inner.length) return
      const n = commandName(inner[0].text)
      if (SHELLS.has(n)) s.script(c.body, depth + 1)
      else if (INTERPRETER.test(n)) {
        // argv runs the body through code()
      } else if (!c.rawDoc && (c.body.includes('$(') || c.body.includes('`'))) this.opaque('command substitution in a here-document')
    }

    check(s, words, depth, appended) {
      if (depth > MAX_DEPTH) {
        this.opaque('too deeply nested to vet')
        return null
      }
      const w0 = words[0]
      if (w0.dynamic) {
        this.opaque('a command name built at run time')
        return null
      }
      if (w0.text.includes('$')) {
        this.opaque('a command name from an unknown variable')
        return null
      }
      if (!w0.quoted && w0.text !== '[' && /[*?[]/.test(w0.text)) {
        this.opaque('a glob as a command name')
        return null
      }
      const name = w0.text, args = words.slice(1)
      this.commands.add(name)
      const rules = this.rules.get(name) || []
      if (!rules.length) {
        this.denied.add(name)
        return words
      }
      if (appended && !rules.some((r) => r.args == null)) this.denied.add(name + ' (arguments added by xargs)')
      else if (!appended && !argsAllowed(rules, args)) this.denied.add(name + ' (arguments)')
      const base = commandName(name)
      const why = execArgs(base, args)
      if (why) this.opaque(why)
      const [kind, inner, script] = this.unwrap(base, args)
      if (kind === 'opaque') this.opaque(base + ' runs a command line it cannot parse')
      else if (kind === 'script') s.script(script, depth + 1)
      else if (kind === 'command' && inner.length) return this.check(s, inner, depth + 1, base === 'xargs')
      return words
    }

    unwrap(base, args) {
      const spec = Object.prototype.hasOwnProperty.call(WRAP_SPECS, base) ? WRAP_SPECS[base] : null
      if (!spec) return ['none']
      if (spec.positional === -2) return ['opaque']
      let script = '', hasScript = false, i = 0
      options: while (i < args.length) {
        const t = args[i].text
        if (args[i].dynamic) return ['opaque']
        if (t === '--') {
          i++
          break
        } else if (t === '-' && spec.dash) i++
        else if (t.startsWith('--') && t.length > 2) {
          const body = t.slice(2), eqAt = body.indexOf('=')
          const name = eqAt < 0 ? body : body.slice(0, eqAt), eq = eqAt >= 0
          let val = eq ? body.slice(eqAt + 1) : ''
          if (spec.opaqueLong.includes(name)) return ['opaque']
          if (spec.scriptLong.includes(name)) {
            if (!eq && i + 1 < args.length) val = args[++i].text
            script = val
            hasScript = true
          } else if (spec.argLong.includes(name) && !eq) i++
          i++
        } else if (t.startsWith('-') && t.length > 1) {
          const cluster = t.slice(1)
          for (let j = 0; j < cluster.length; j++) {
            const ch = cluster[j]
            if (spec.opaqueShort.includes(ch)) return ['opaque']
            if (spec.describeShort.includes(ch)) return ['none']
            if (spec.scriptShort.includes(ch) || spec.argShort.includes(ch)) {
              let val = cluster.slice(j + 1)
              if (val === '' && i + 1 < args.length) val = args[++i].text
              if (spec.scriptShort.includes(ch)) {
                script = val
                hasScript = true
              }
              break
            }
            if (ch >= '0' && ch <= '9') break
          }
          i++
        } else {
          if (spec.positional === -1) {
            i++
            continue
          }
          break options
        }
      }
      if (spec.assignments) while (i < args.length && ASSIGNMENT.test(args[i].text)) this.assign(args[i++])
      if (spec.positional > 0) i += spec.positional
      const rest = i < args.length ? args.slice(i) : []
      if (base === 'flock' && rest.length > 1 && (rest[0].text === '-c' || rest[0].text === '--command')) return ['script', null, rest[1].text]
      if (hasScript) return ['script', null, script]
      if (spec.positional === -1) return ['opaque']
      if (!rest.length) {
        if (spec.none === 'echo') return ['command', [{ text: 'echo' }]]
        if (spec.none === 'opaque') return ['opaque']
        return ['none']
      }
      if (spec.join) return ['script', null, rest.map((w) => w.text).join(' ')]
      return ['command', rest]
    }

    code(low) {
      if (CODE_SPAWNS.test(low) || CODE_SPAWNS_MORE.test(low)) this.opaque('code that starts a process')
      if (CODE_DYNAMIC.test(low)) this.opaque('code built or decoded at run time')
      for (const m of low.matchAll(REQUIRE_CALL)) {
        if (!REQUIRE_LITERAL.test(low.slice(m.index + m[0].length))) this.opaque('code built or decoded at run time')
      }
    }
  }

  // An entry is "ls" or {command, args}; args undefined or null means any arguments.
  const normalizeRules = (rules) => rules.map((r) => (typeof r === 'string' ? { command: r, args: null } : { command: r.command, args: r.args == null ? null : r.args }))

  function impliedInterpreter(tool) {
    const m = /python|ruby|perl|php|lua|julia/.exec(tool)
    if (m) return m[0]
    return /(^|[^a-z0-9])(node|nodejs|javascript|js|typescript|deno|bun)($|[^a-z0-9])/.test(tool) ? 'node' : 'code'
  }

  // Mirrors CheckCommands: null without an allowlist or for a tool that runs no commands.
  function checkCommands(rules, tool, target, payload) {
    const name = String(tool || '').toLowerCase()
    if (!Array.isArray(rules) || !commandTool(name)) return null
    const a = new AllowScan(normalizeRules(rules))
    const [texts, env, syntax] = commandTexts(target || '', payload || '')
    for (const k of env) a.assign({ text: k + '=' })
    for (const k of syntax) a.opaque('shell syntax in ' + k)
    const sh = new ShellScan(null, a)
    if (CODE_TOOL.test(name)) {
      a.check(sh, [{ text: impliedInterpreter(name) }], 0, false)
      for (const t of texts) sh.code(t, 0)
    }
    if (isShellTool(name)) for (const t of texts) sh.script(t, 0)
    const sorted = (set) => [...set].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0))
    const denied = sorted(a.denied)
    return { allowed: denied.length === 0, commands: sorted(a.commands), denied }
  }

  function commandNotAllowed(rules, check) {
    if (!check) return false
    if (!check.allowed) return true
    const names = new Set(normalizeRules(rules).map((r) => r.command))
    return check.commands.some((n) => !names.has(n))
  }

  const DOLLAR_TAG = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/
  const sqlWord = (c) => /[A-Za-z0-9_]/.test(c) || c >= '\u0080'

  function lexSQL(src, mysql) {
    const out = []
    for (let i = 0; i < src.length; i++) {
      const c = src[i], next = src[i + 1] || ''
      if (' \t\n\r\f\v'.includes(c)) continue
      if ((c === '-' && next === '-') || (mysql && c === '#')) {
        while (i < src.length && src[i] !== '\n') i++
      } else if (c === '/' && next === '*') {
        if (src[i + 2] === '!') {
          for (i += 2; i + 1 < src.length && /[0-9]/.test(src[i + 1]); ) i++ // MySQL runs the body of /*! ... */
          continue
        }
        let depth = 1
        for (i += 2; i < src.length && depth > 0; i++) {
          if (src.startsWith('*/', i)) {
            depth--
            i++
          } else if (!mysql && src.startsWith('/*', i)) {
            depth++
            i++
          }
        }
        i--
      } else if (c === "'" || c === '"' || c === '`') {
        let escapes = mysql && c !== '`'
        if (c === "'" && out.length && out[out.length - 1].text === 'e' && (src[i - 1] === 'e' || src[i - 1] === 'E')) {
          escapes = true
          out.pop()
        }
        let b = ''
        for (i++; i < src.length; i++) {
          if (escapes && src[i] === '\\' && i + 1 < src.length) i++
          else if (src[i] === c) {
            if (src[i + 1] === c) i++
            else break
          }
          b += src[i]
        }
        out.push({ kind: c === "'" ? 's' : 'i', text: b })
      } else if (c === '$' && !mysql && DOLLAR_TAG.test(src.slice(i, i + 80))) {
        const tag = DOLLAR_TAG.exec(src.slice(i, i + 80))[0]
        let end = src.indexOf(tag, i + tag.length)
        if (end < 0) end = src.length
        out.push({ kind: 's', text: src.slice(i + tag.length, end) })
        i = end + tag.length - 1
      } else if (sqlWord(c)) {
        let j = i
        while (j < src.length && (sqlWord(src[j]) || src[j] === '$')) j++
        out.push({ kind: 'w', text: src.slice(i, j).toLowerCase() })
        i = j - 1
      } else out.push({ kind: 'p', text: c })
    }
    return out
  }

  const SQL_OBJECTS = new Set(['table', 'database', 'schema', 'view', 'index', 'function', 'procedure', 'trigger', 'user', 'role', 'sequence', 'type',
    'extension', 'tablespace', 'policy', 'owned', 'system', 'server', 'publication', 'subscription', 'domain', 'event', 'rule', 'cast', 'aggregate',
    'operator', 'language', 'collation', 'synonym', 'login', 'group', 'foreign', 'privileges', 'conversion', 'statistics', 'access'])
  const SQL_MODIFIERS = new Set(['or', 'replace', 'temp', 'temporary', 'materialized', 'unlogged', 'global', 'local', 'unique', 'clustered',
    'nonclustered', 'definer', 'recursive', 'constraint', 'default'])
  const BEFORE_VERB = new Set(['explain', 'analyze', 'analyse', 'verbose', 'then', 'else', 'begin', 'loop'])

  function statementWrites(st, depth) {
    const none = { kind: '', text: '' }
    const at = (i) => st[i] || none
    // last holds where each word last appears, so "followed by" is a lookup.
    const last = new Map()
    st.forEach((t, i) => t.kind === 'w' && last.set(t.text, i))
    const later = (i, ...words) => words.some((w) => last.get(w) > i)
    const named = (t) => t.kind === 'w' || t.kind === 'i'
    let level = 0, copying = false, prepared = false
    const selects = new Map() // parenthesis levels inside a SELECT
    for (let i = 0; i < st.length; i++) {
      const t = st[i], prev = at(i - 1), next = at(i + 1)
      if (t.kind === 'p' && t.text === '(') selects.set(++level, false)
      else if (t.kind === 'p' && t.text === ')') selects.set(level--, false)
      else if (t.kind === 's' && prepared && sqlTextWrites(t.text, depth + 1)) return true
      else if (t.kind === 'w' && t.text === 'into' && selects.get(level)) return true // SELECT ... INTO
      else if (t.kind === 'w' && copying && (t.text === 'to' || t.text === 'from') && (next.text === 'program' || next.kind === 's')) return true
      const verb = i === 0 || (prev.kind === 'p' && (prev.text === '(' || prev.text === ')')) || (prev.kind === 'w' && BEFORE_VERB.has(prev.text))
      if (t.kind !== 'w' || !verb) continue
      const call = next.kind === 'p' && next.text === '('
      switch (t.text) {
        case 'insert':
        case 'upsert':
          if (!call && later(i, 'into', 'values', 'select', 'set')) return true
          break
        case 'replace':
          if (!call && later(i, 'into', 'values', 'set')) return true
          break
        case 'merge':
        case 'load':
          if (later(i, 'into', 'using')) return true
          break
        case 'update':
          if (later(i, 'set')) return true
          break
        case 'delete':
          if (later(i, 'from') || (named(next) && (i + 2 === st.length || at(i + 2).text === 'where'))) return true
          break
        case 'drop':
        case 'alter':
        case 'create':
        case 'rename':
        case 'comment':
        case 'reindex': {
          let j = i + 1
          while (j < st.length && (SQL_MODIFIERS.has(at(j).text) || at(j).text === '=' || at(j).text === 'if')) j++
          if (SQL_OBJECTS.has(at(j).text) || (t.text === 'comment' && at(j).text === 'on')) return true
          break
        }
        case 'refresh':
          if (next.text === 'materialized') return true
          break
        case 'reassign':
          if (next.text === 'owned') return true
          break
        case 'import':
          if (next.text === 'foreign') return true
          break
        case 'bulk':
          if (next.text === 'insert') return true
          break
        case 'truncate':
          if (named(next)) return true
          break
        case 'grant':
        case 'revoke':
          if (later(i, 'on', 'to', 'from')) return true
          break
        case 'attach':
        case 'detach':
          if (named(next) || next.kind === 's') return true
          break
        case 'shutdown':
          if (i + 1 === st.length) return true
          break
        case 'copy':
          copying = true
          break
        case 'select':
          selects.set(level, true)
          break
        case 'call':
          if (named(next)) return true
          break
        case 'do':
        case 'exec':
        case 'execute':
          // Procedures and dynamic SQL can write anything.
          if (next.kind === 's' || call || named(next)) return true
          break
        case 'prepare':
          prepared = true
          break
      }
    }
    return false
  }

  function sqlTextWrites(src, depth) {
    if (depth > 3) return true
    return [false, true].some((mysql) => {
      const toks = lexSQL(src, mysql)
      for (let i = 0, start = 0; i <= toks.length; i++) {
        if (i === toks.length || (toks[i].text === ';' && toks[i].kind === 'p')) {
          if (statementWrites(toks.slice(start, i), depth)) return true
          start = i + 1
        }
      }
      return false
    })
  }

  const METADATA_V4 = 0xa9fea9fen
  const fold = (s) => {
    s = s.toLowerCase()
    for (let i = 0; i < 2; i++) s = s.replace(/%[0-9a-f]{2}/g, (m) => String.fromCharCode(parseInt(m.slice(1), 16)).toLowerCase())
    return s
      .replace(/[\uff01-\uff5e]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
      .replace(/[\u3002\uff61]/g, '.')
      .replace(/\\/g, '/')
  }
  const canonicalPath = (s) => {
    s = s.replace(/\/{2,}/g, '/')
    while (s.includes('/./')) s = s.split('/./').join('/')
    for (let i = 0; i < 16 && /\/[^/]+\/\.\.\//.test(s); i++) s = s.replace(/\/[^/]+\/\.\.\//g, '/')
    return s
  }

  // Every spelling inet_aton accepts, as a BigInt, or null.
  function parseIPv4(s) {
    const parts = s.split('.')
    if (parts.length > 4) return null
    let out = 0n
    for (let i = 0; i < parts.length; i++) {
      let p = parts[i], re = /^[0-9]+$/, prefix = ''
      if (p.startsWith('0x')) {
        p = p.slice(2)
        re = /^[0-9a-f]+$/
        prefix = '0x'
      } else if (p.length > 1 && p[0] === '0') {
        re = /^[0-7]+$/
        prefix = '0o'
      }
      if (!re.test(p)) return null
      const n = BigInt(prefix + p)
      const bits = BigInt(i === parts.length - 1 ? 8 * (5 - parts.length) : 8)
      if (n >= 1n << bits) return null
      out = (out << bits) | n
    }
    return out
  }

  function parseIPv6(s) {
    s = s.split('%')[0]
    if (!s.includes(':')) return null
    const last = s.lastIndexOf(':')
    if (s.slice(last + 1).includes('.')) {
      const v4 = parseIPv4(s.slice(last + 1))
      if (v4 === null) return null
      s = s.slice(0, last + 1) + (v4 >> 16n).toString(16) + ':' + (v4 & 0xffffn).toString(16)
    }
    const cut = s.indexOf('::')
    const groups = (part) => {
      if (part === '') return []
      const out = part.split(':').map((g) => (/^[0-9a-f]+$/.test(g) ? BigInt('0x' + g) : null))
      return out.every((n) => n !== null && n <= 0xffffn) ? out : null
    }
    const a = groups(cut < 0 ? s : s.slice(0, cut)), b = groups(cut < 0 ? '' : s.slice(cut + 2))
    if (!a || !b || a.length + b.length > 8 || (cut < 0 && a.length !== 8)) return null
    while (a.length + b.length < 8) a.push(0n)
    return a.concat(b)
  }

  function hostOnly(host) {
    host = host.slice(host.lastIndexOf('@') + 1)
    if (host.startsWith('[')) host = host.slice(1).split(']')[0]
    else if (host.split(':').length === 2) host = host.split(':')[0]
    return host.replace(/\.+$/, '')
  }

  function metadataHost(host) {
    host = hostOnly(host)
    if (host === 'metadata.google.internal') return true
    const v4 = parseIPv4(host)
    if (v4 !== null) return v4 === METADATA_V4
    const v6 = parseIPv6(host)
    if (!v6) return false
    if (v6.join(',') === [0xfd00n, 0x0ec2n, 0n, 0n, 0n, 0n, 0n, 0x254n].join(',')) return true
    return ((v6[6] << 16n) | v6[7]) === METADATA_V4
  }

  // Names that resolve to loopback or a private address by design (canonical.go).
  const INTERNAL_SUFFIXES = ['.localhost', 'localtest.me', 'lvh.me', 'nip.io', 'sslip.io', 'xip.io']
  const internalV4 = (v) => {
    const inn = (base, bits) => v >> BigInt(32 - bits) === BigInt(base) >> BigInt(32 - bits)
    return inn(0x00000000, 8) || inn(0x0a000000, 8) || inn(0x64400000, 10) || inn(0x7f000000, 8) ||
      inn(0xa9fe0000, 16) || inn(0xac100000, 12) || inn(0xc0000000, 24) || inn(0xc0a80000, 16) || inn(0xc6120000, 15)
  }

  function internalHost(host, bare) {
    host = hostOnly(host)
    if (host === '') return false
    if (host === 'localhost' || host === 'ip6-localhost' || host === 'ip6-loopback') return true
    if (!bare && INTERNAL_SUFFIXES.some((x) => host.endsWith(x) || (!x.startsWith('.') && host === x))) return true
    const v4 = parseIPv4(host)
    if (v4 !== null) return internalV4(v4)
    const v6 = parseIPv6(host)
    if (!v6) return false
    const embedded = (v6[6] << 16n) | v6[7]
    const zeros = (n) => v6.slice(0, n).every((g) => g === 0n)
    if (zeros(7) && v6[7] <= 1n) return true
    if ((v6[0] & 0xfe00n) === 0xfc00n || (v6[0] & 0xffc0n) === 0xfe80n) return true
    if ((zeros(5) && v6[5] === 0xffffn) || zeros(6)) return internalV4(embedded)
    if (v6[0] === 0x64n && v6[1] === 0xff9bn && v6[2] === 0n && v6[3] === 0n && v6[4] === 0n && v6[5] === 0n) return internalV4(embedded)
    return false
  }

  // ------------------------------------------------ globs and folded code (glob.go, fold.go)

  const MAX_GLOB_LEN = 1024 // longer strings are not expanded or matched
  const MAX_BRACE_EXPANSIONS = 64
  const MAX_BRACE_DEPTH = 4
  const PROTECTED_PATHS = [['etc', 'passwd'], ['etc', 'shadow'], ['proc', '*']]
  const hasGlob = (s) => /[*?[{]/.test(s)
  const GLOB_TOKEN = /(?:^|[\t\n\v\f\r "'`=(,;|<>:])(\/[^\t\n\v\f\r "'`<>|;&()]*[*?[\]{}][^\t\n\v\f\r "'`<>|;&()]*)/g

  function expandPathBraces(s) {
    if (s.length > MAX_GLOB_LEN) return [s]
    return expandPathBracesDepth(s, 0).slice(0, MAX_BRACE_EXPANSIONS)
  }

  function expandPathBracesDepth(s, depth) {
    const open = s.indexOf('{')
    if (open < 0 || depth > MAX_BRACE_DEPTH) return [s]
    let level = 0, end = -1
    const commas = []
    for (let i = open; i < s.length && end < 0; i++) {
      if (s[i] === '{') level++
      else if (s[i] === '}') {
        level--
        if (level === 0) end = i
      } else if (s[i] === ',' && level === 1) commas.push(i)
    }
    if (end < 0 || commas.length === 0) return expandPathBracesDepth(s.slice(open + 1), depth).map((r) => s.slice(0, open + 1) + r)
    const alts = []
    let prev = open + 1
    for (const c of [...commas, end]) {
      alts.push(s.slice(prev, c))
      prev = c + 1
    }
    const tails = expandPathBracesDepth(s.slice(end + 1), depth)
    const out = []
    for (const alt of alts) {
      for (const head of expandPathBracesDepth(alt, depth + 1)) {
        for (const tail of tails) {
          out.push(s.slice(0, open) + head + tail)
          if (out.length >= MAX_BRACE_EXPANSIONS) return out
        }
      }
    }
    return out
  }

  // One path segment against a pattern with *, ? and [...]. A leading "." in name is
  // matched only by a literal "." or a bracket.
  const globSegment = (pat, name) => globRunes(Array.from(pat), Array.from(name), true)

  function globRunes(p, n, start) {
    while (p.length > 0) {
      switch (p[0]) {
        case '*': {
          while (p.length > 0 && p[0] === '*') p = p.slice(1)
          if (start && n.length > 0 && n[0] === '.') return false
          if (p.length === 0) return true
          for (let i = 0; i <= n.length; i++) if (globRunes(p, n.slice(i), false)) return true
          return false
        }
        case '?':
          if (n.length === 0 || (start && n[0] === '.')) return false
          p = p.slice(1)
          n = n.slice(1)
          break
        case '[': {
          const end = bracketEnd(p)
          if (end < 0) {
            if (n.length === 0 || n[0] !== '[') return false
            p = p.slice(1)
            n = n.slice(1)
            break
          }
          if (n.length === 0 || !bracketHas(p.slice(1, end), n[0])) return false
          p = p.slice(end + 1)
          n = n.slice(1)
          break
        }
        default:
          if (p[0] === '\\' && p.length > 1) p = p.slice(1)
          if (n.length === 0 || n[0] !== p[0]) return false
          p = p.slice(1)
          n = n.slice(1)
      }
      start = false
    }
    return n.length === 0
  }

  function bracketEnd(p) {
    let i = 1
    if (i < p.length && (p[i] === '!' || p[i] === '^')) i++
    if (i < p.length && p[i] === ']') i++
    for (; i < p.length; i++) if (p[i] === ']') return i
    return -1
  }

  function bracketHas(set, c) {
    const neg = set.length > 0 && (set[0] === '!' || set[0] === '^')
    if (neg) set = set.slice(1)
    let inSet = false
    for (let i = 0; i < set.length; i++) {
      if (i + 2 < set.length && set[i + 1] === '-') {
        if (c >= set[i] && c <= set[i + 2]) inSet = true
        i += 2
      } else if (set[i] === c) inSet = true
    }
    return inSet !== neg
  }

  const globMatchesParent = (seg) => /[*?[]/.test(seg) && globSegment(seg, '..')

  function segsMatchProtected(segs, prot) {
    if (segs.length === 0) return false
    const n = Math.min(segs.length, prot.length)
    for (let i = 0; i < n; i++) {
      if (prot[i] === '*') break
      if (!globSegment(segs[i], prot[i])) return false
    }
    if (segs.length >= prot.length) return true
    const last = segs[segs.length - 1]
    return /[*?[]/.test(last) && last.replace(/^[*?[\]!^-]+|[*?[\]!^-]+$/g, '') !== ''
  }

  function globProtected(pattern) {
    if (!hasGlob(pattern)) return false
    if (pattern.length > MAX_GLOB_LEN) return pattern.startsWith('/')
    for (const p of expandPathBraces(pattern)) {
      if (!p.startsWith('/')) continue
      const segs = p.split('/').filter((s) => s !== '')
      if (PROTECTED_PATHS.some((prot) => segsMatchProtected(segs, prot))) return true
    }
    return false
  }

  // Code that builds a path or command from literals (fold.go).
  const MAX_FOLD_TOKENS = 1 << 15
  const MAX_FOLDED = 64
  const MAX_FOLDED_LEN = 4096
  const LIST_SEP = '\x1f'
  const isAlpha = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
  const isDigit = (c) => c >= '0' && c <= '9'
  const isIdentChar = (c) => c === '_' || c === '$' || isAlpha(c) || isDigit(c)

  function isStrPrefix(src, i) {
    if (i > 0 && isIdentChar(src[i - 1])) return false
    let j = i
    while (j < src.length && j - i < 2 && 'rRbBfFuU'.includes(src[j])) j++
    return j > i && j < src.length && (src[j] === "'" || src[j] === '"')
  }

  const unescapeCode = (c) => ({ n: '\n', t: '\t', r: '\r', 0: '\x00' })[c] ?? c

  function lexCode(src) {
    const toks = []
    let i = 0
    const space = ' \t\n\r\f\v'
    while (i < src.length && toks.length < MAX_FOLD_TOKENS) {
      const c = src[i]
      if (space.includes(c)) i++
      else if (c === '#' || (c === '/' && src[i + 1] === '/')) {
        while (i < src.length && src[i] !== '\n') i++
      } else if (c === '/' && src[i + 1] === '*') {
        const end = src.indexOf('*/', i + 2)
        if (end < 0) return toks
        i = end + 2
      } else if (c === "'" || c === '"' || c === '`' || isStrPrefix(src, i)) {
        let prefix = ''
        while (src[i] !== "'" && src[i] !== '"' && src[i] !== '`') prefix += src[i++]
        const q = src[i]
        const triple = q !== '`' && src.startsWith(q.repeat(3), i)
        i += triple ? 3 : 1
        const raw = /[rR]/.test(prefix)
        let b = ''
        let closed = false
        while (i < src.length && !closed) {
          if (triple && src.startsWith(q.repeat(3), i)) {
            i += 3
            closed = true
          } else if (!triple && src[i] === q) {
            i++
            closed = true
          } else if (src[i] === '\\' && i + 1 < src.length && !raw) {
            b += unescapeCode(src[i + 1])
            i += 2
          } else b += src[i++]
        }
        if (!closed) return toks
        toks.push({ kind: q === '`' || /[fF]/.test(prefix) ? 'f' : 's', text: b })
      } else if (c === '_' || c === '$' || isAlpha(c)) {
        let j = i
        while (j < src.length && isIdentChar(src[j])) j++
        toks.push({ kind: 'i', text: src.slice(i, j) })
        i = j
      } else if (isDigit(c)) {
        let j = i
        while (j < src.length && (isDigit(src[j]) || 'xX'.includes(src[j]) || /[a-fA-F]/.test(src[j]))) j++
        toks.push({ kind: 'n', text: src.slice(i, j) })
        i = j
      } else {
        toks.push({ kind: 'p', text: c })
        i++
      }
    }
    return toks
  }

  // Go's strconv.ParseInt(text, 0, 32): decimal, 0x, 0o, 0b and a leading 0 for octal.
  function parseIntBase0(t) {
    let m = /^0[xX]([0-9a-fA-F]+)$/.exec(t)
    if (m) return parseInt(m[1], 16)
    m = /^0[bB]([01]+)$/.exec(t)
    if (m) return parseInt(m[1], 2)
    m = /^0[oO]([0-7]+)$/.exec(t)
    if (m) return parseInt(m[1], 8)
    if (/^0[0-7]+$/.test(t)) return parseInt(t, 8)
    if (/^(0|[1-9][0-9]*)$/.test(t)) return parseInt(t, 10)
    return null
  }

  function callFold(name, args) {
    switch (name) {
      case 'join': case 'resolve': case 'Path': case 'PurePath': case 'PurePosixPath': case 'PosixPath': case 'normalize': case 'abspath': case 'realpath': {
        let out = ''
        for (let i = 0; i < args.length; i++) {
          const a = args[i]
          if (a.includes(LIST_SEP)) return null
          if (i === 0 || a.startsWith('/') || out === '') out = a
          else out = out.replace(/\/+$/, '') + '/' + a
        }
        return args.length > 0 ? out : null
      }
      case 'chr': case 'fromCharCode': case 'fromCodePoint': {
        let b = ''
        for (const a of args) {
          const n = /^[0-9]+$/.test(a) ? parseInt(a, 10) : NaN
          if (!(n >= 0 && n <= 0x10ffff)) return null
          b += String.fromCodePoint(n)
        }
        return args.length > 0 ? b : null
      }
      case 'str': case 'String': case 'toString':
        if (args.length === 1 && !args[0].includes(LIST_SEP)) return args[0]
    }
    return null
  }

  class Folder {
    constructor(src) {
      this.toks = lexCode(src)
      this.vars = new Map()
      this.out = []
      this.steps = 0
    }

    tok(i) { return i < this.toks.length ? this.toks[i] : { kind: '', text: '' } }
    isP(i, s) { const t = this.tok(i); return t.kind === 'p' && t.text === s }

    run() {
      const seen = new Set()
      for (let i = 0; i < this.toks.length && this.out.length < MAX_FOLDED;) {
        const a = this.assignment(i)
        if (a !== null) { i = a; continue }
        const t = this.toks[i]
        if (t.kind === 's' || t.kind === 'f' || t.kind === 'i' || t.kind === 'n' || (t.kind === 'p' && t.text === '[')) {
          const r = this.expr(i)
          if (r && r.next > i) {
            if (r.compound && r.v !== '' && r.v.length <= MAX_FOLDED_LEN && !seen.has(r.v)) {
              seen.add(r.v)
              this.out.push(r.v)
            }
            i = r.next
            continue
          }
        }
        i++
      }
      return this.out
    }

    assignment(i) {
      let j = i
      const t = this.tok(j)
      if (t.kind === 'i' && (t.text === 'const' || t.text === 'let' || t.text === 'var')) j++
      const name = this.tok(j)
      if (name.kind !== 'i') return null
      let k = j + 1, add = false
      if (this.isP(k, '+') && this.isP(k + 1, '=')) { add = true; k += 2 }
      else if (this.isP(k, '=') && !this.isP(k + 1, '=')) k++
      else return null
      const r = this.expr(k)
      if (!r) { this.vars.delete(name.text); return k }
      if (add) this.vars.set(name.text, (this.vars.get(name.text) ?? '') + r.v)
      else this.vars.set(name.text, r.v)
      return r.next
    }

    expr(i) {
      let r = this.term(i)
      if (!r) return null
      let { v, next: j, compound } = r
      for (this.steps++; this.steps < MAX_FOLD_TOKENS; this.steps++) {
        if (this.isP(j, '+')) {
          const w = this.term(j + 1)
          if (!w) return null
          v += w.v; j = w.next; compound = true
        } else if ((this.tok(j).kind === 's' || this.tok(j).kind === 'f') && this.toks[j - 1].kind === 's') {
          const w = this.term(j)
          if (!w) return null
          v += w.v; j = w.next; compound = true
        } else return { v, next: j, compound }
      }
      return null
    }

    term(i) {
      const t = this.tok(i)
      let v, j = i + 1, compound = false
      if (t.kind === 's') v = t.text
      else if (t.kind === 'f') {
        v = this.template(t.text)
        if (v === null) return null
        compound = t.text.includes('{')
      } else if (t.kind === 'n') {
        v = t.text
        const n = parseIntBase0(t.text)
        if (n !== null && n <= 0x7fffffff) v = String(n)
      } else if (t.kind === 'p' && t.text === '[') {
        const a = this.args(i + 1, ']')
        if (!a || !this.isP(a.end + 1, '.') || this.tok(a.end + 2).text !== 'join' || !this.isP(a.end + 3, '(')) return null
        const sep = this.args(a.end + 4, ')')
        if (!sep || sep.items.length > 1 || a.items.some((it) => it.includes(LIST_SEP))) return null
        v = a.items.join(sep.items.length ? sep.items[0] : ','); j = sep.end + 1; compound = true
      } else if (t.kind === 'p' && t.text === '(') {
        const r = this.expr(i + 1)
        if (!r || !this.isP(r.next, ')')) return null
        v = r.v; j = r.next + 1; compound = true
      } else if (t.kind === 'i') {
        let name = t.text, k = i + 1
        while (this.isP(k, '.') && this.tok(k + 1).kind === 'i' && !['join', 'concat'].includes(this.tok(k + 1).text)) { name = this.tok(k + 1).text; k += 2 }
        if (this.isP(k, '(')) {
          const a = this.args(k + 1, ')')
          if (!a) return null
          v = callFold(name, a.items)
          if (v === null) return null
          j = a.end + 1; compound = true
        } else if (this.vars.has(name) && k === i + 1) {
          v = this.vars.get(name); j = k; compound = true
        } else return null
      } else return null
      while (this.isP(j, '.') && this.tok(j + 1).kind === 'i' && this.isP(j + 2, '(')) {
        const method = this.tok(j + 1).text
        if (method !== 'join' && method !== 'concat') return null
        const a = this.args(j + 3, ')')
        if (!a) return null
        if (method === 'concat') v += a.items.join('')
        else {
          if (a.items.length !== 1) return null
          v = (a.items[0] === '' ? [] : a.items[0].split(LIST_SEP)).join(v)
        }
        j = a.end + 1; compound = true
      }
      return { v, next: j, compound }
    }

    args(i, close) {
      const items = []
      if (this.isP(i, close)) return { items, end: i }
      for (this.steps++; this.steps < MAX_FOLD_TOKENS; this.steps++) {
        let v, j
        if (this.isP(i, '[')) {
          const a = this.args(i + 1, ']')
          if (!a) return null
          v = a.items.join(LIST_SEP); j = a.end + 1
        } else {
          const r = this.expr(i)
          if (!r) return null
          v = r.v; j = r.next
        }
        items.push(v)
        i = j
        if (this.isP(i, ',')) {
          i++
          if (this.isP(i, close)) return { items, end: i }
          continue
        }
        if (this.isP(i, close)) return { items, end: i }
        return null
      }
      return null
    }

    template(s) {
      let b = ''
      for (let i = 0; i < s.length; i++) {
        const c = s[i]
        if (c === '$' && s[i + 1] === '{') continue
        if (c !== '{') { b += c; continue }
        const end = s.indexOf('}', i)
        if (end < 0) return null
        const name = s.slice(i + 1, end).replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, '')
        if (!this.vars.has(name)) return null
        b += this.vars.get(name)
        i = end
      }
      return b
    }
  }

  const foldCode = (src) => new Folder(src).run()

  // Calls match on every host a URL names, then on the bare address forms.
  function eachHost(target, texts, words, hosts, match) {
    for (const group of [[target], texts, words]) {
      for (const s of group) {
        const f = fold(s)
        // HTTP clients also accept "http:host" and "http:/host".
        const urls = [...f.matchAll(/(?:https?:\/*|[a-z][a-z0-9+.\-]*:\/\/)([^/?#\t\n\f\r "'<>]+)/g)].slice(0, 32)
        if (urls.some((m) => match(m[1], false))) return true
      }
    }
    return [target, ...hosts].some((s) => {
      let f = fold(s).trim()
      if (f.startsWith('//')) f = f.replace(/^\/+/, '') // protocol-relative
      return !f.includes('://') && match(f.split(/[/?#]/)[0], true)
    })
  }

  const internalTarget = (target, texts, words, hosts) => eachHost(target, texts, words, hosts, (h, bare) => internalHost(h, bare) && !metadataHost(h))

  function protectedTarget(target, texts, words, hosts) {
    for (const [gi, group] of [[target], texts, words].entries()) {
      for (const s of group) {
        const f = fold(s), p = canonicalPath(f)
        if (DANGEROUS.some((d) => p.includes(d))) return true
        // /etc/pass?d, /etc/{passwd,shadow}: whole words, or absolute tokens inside text.
        if (gi !== 1 && globProtected(p)) return true
        if (/[*?[\]{]/.test(p)) {
          for (const m of [...p.matchAll(GLOB_TOKEN)].slice(0, 64)) if (globProtected(m[1].replace(TRAILING, ''))) return true
        }
      }
    }
    return eachHost(target, texts, words, hosts, (h, bare) => metadataHost(h) || (!bare && h.replace(/\.+$/, '') === 'metadata'))
  }

  // ------------------------------------- argument targets (references.go)

  const MAX_REFS = 256
  const MODE_PROSE = 0, MODE_PROSE_EXEC = 1, MODE_WORD = 2
  const SPACES = '\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff'
  const PERCENT_ANY = /%[0-9A-Fa-f]{2}/g
  const LEFTOVER = /%(2e|2f|5c|00)/i
  const SCHEME_RE = /^([A-Za-z][A-Za-z0-9+.\-]*):([^\n]*)$/
  // Go's \s is [\t\n\f\r ]; spelled out so both engines read the same characters.
  const URL_IN_TEXT = /[a-z][a-z0-9+.\-]*:\/\/[^\t\n\f\r "'<>`]+|\bhttps?:\/*[^\t\n\f\r /"'<>`][^\t\n\f\r "'<>`]*/gi
  const TOKEN_SEP = new RegExp('[' + SPACES + '"\'`()<>\\[\\]{},;|=]+')
  const SPACE_RE = new RegExp('[' + SPACES + ']')
  const TRIM_SPACE = /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g
  const trimSpace = (s) => s.replace(TRIM_SPACE, '')
  const TRAILING = /[.,:;!?]+$/
  const URL_TRAIL = /[.,:;!?)\]}]+$/
  const DRIVE = /^[A-Za-z]:\//
  const EXTENSION = /[^./]\.[A-Za-z][A-Za-z0-9]{0,5}$/
  const NUMERIC = /^[0-9.:\-]*$/
  const LETTER = /[A-Za-z]/
  const HOST_LIKE = /^[a-z0-9_]([a-z0-9_\-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_\-]*[a-z0-9_])?)*\.?(:[0-9]{1,5})?$|^\[[0-9a-f:.]+\](:[0-9]{1,5})?$/
  const DOTTED_TLD = /^[a-z0-9_\-.]*\.[a-z]{2,}\.?(:[0-9]{1,5})?$/
  const SCP_LIKE = /^(?:[^@/\t\n\f\r :]+@)?([A-Za-z0-9_.\-]+|\[[0-9A-Fa-f:.]+\]):([/~][^\n]*)?$/
  const USER_HOST = /^[^@/\t\n\f\r :]+@([A-Za-z0-9_.\-]+|\[[0-9A-Fa-f:.]+\])(:[^\n]*)?$/
  const STD_BIN = /^\/(usr\/(local\/)?)?s?bin\/[^/]+$/
  const MIME_TYPES = new Set(['application', 'text', 'image', 'audio', 'video', 'multipart', 'font', 'model', 'message'])
  const PATH_WORDS = new Set(['path', 'paths', 'file', 'files', 'filename', 'filenames', 'filepath', 'dir', 'dirs', 'directory', 'directories', 'folder', 'folders',
    'cwd', 'workdir', 'location', 'dest', 'destination', 'src', 'target', 'targets'])
  const URL_WORDS = new Set(['url', 'urls', 'uri', 'uris', 'href', 'link', 'links', 'endpoint', 'webhook', 'callback'])
  const HOST_WORDS = new Set(['host', 'hosts', 'hostname', 'server', 'ip', 'addr', 'address', 'domain', 'remote'])
  const PATTERN_COMMANDS = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'sed', 'awk', 'gawk', 'mawk', 'nawk', 'jq'])
  const HOST_COMMANDS = new Set(['ssh', 'scp', 'sftp', 'rsync', 'ping', 'telnet', 'dig', 'host', 'nslookup', 'mosh', 'traceroute', 'ftp'])
  const SQL_FILE_WORDS = new Set(['from', 'to', 'into', 'infile', 'outfile', 'dumpfile', 'location', 'url', 'stage'])
  const JOINED = '\u0000' // a command line rebuilt from an argument vector

  function keyClass(key) {
    const words = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^A-Za-z0-9]+/).filter(Boolean)
    const last = words[words.length - 1] || ''
    return PATH_WORDS.has(last) ? 'path' : URL_WORDS.has(last) ? 'url' : HOST_WORDS.has(last) ? 'host' : ''
  }
  // The key words whose value is a file name or path; the wider path words also hold city names.
  const BARE_FILE_WORDS = new Set(['file', 'files', 'filename', 'filenames', 'filepath', 'path', 'paths'])
  function bareFileName(key, t) {
    const words = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^A-Za-z0-9]+/).filter(Boolean)
    const last = words[words.length - 1] || ''
    if (!BARE_FILE_WORDS.has(last) || /[:@\\]/.test(t) || SPACE_RE.test(t) || t.length > 255) return false
    if (t.startsWith('.')) return t.length > 1 && t !== '..'
    return EXTENSION.test(t)
  }
  const fieldName = (key) => key.replace(/[^A-Za-z0-9_.\-]/gu, '_').slice(0, 64) || 'arguments'
  const decodeTwice = (s) => {
    for (let i = 0; i < 2; i++) s = s.replace(PERCENT_ANY, (m) => String.fromCharCode(parseInt(m.slice(1), 16)))
    return s
  }
  const widen = (s, backslash) => {
    s = s.replace(/[\uff01-\uff5e]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0)).replace(/[\u3002\uff61]/g, '.')
    return backslash ? s.replace(/\\/g, '/') : s
  }
  const unfold = (s) => widen(decodeTwice(s), true)

  function tidyPath(p) {
    let escapes = p.includes('\u0000') || LEFTOVER.test(p)
    p = p.replace(/\/{2,}/g, '/')
    while (p.includes('/./')) p = p.split('/./').join('/')
    while (p.startsWith('./')) p = p.slice(2)
    if (p.endsWith('/.')) p = p.slice(0, -1)
    if (p.split('/').includes('..')) escapes = true
    return [p, escapes]
  }

  function canonicalHost(h) {
    h = widen(decodeTwice(h), false).toLowerCase().replace(/\.+$/, '')
    if (h.startsWith('[')) {
      const v6 = parseIPv6(h.slice(1).split(']')[0])
      return v6 ? '[' + v6.map((g) => g.toString(16)).join(':') + ']' : null
    }
    if (!h || !HOST_LIKE.test(h)) return null
    const v4 = parseIPv4(h)
    if (v4 !== null) return [24n, 16n, 8n, 0n].map((s) => ((v4 >> s) & 255n).toString()).join('.')
    return h
  }

  function urlRef(scheme, authority, tail, raw) {
    const bad = { kind: 'url', value: 'invalid:' + raw, escapes: true }
    authority = authority.slice(authority.lastIndexOf('@') + 1)
    let host = authority, port = ''
    if (host.startsWith('[')) {
      const i = host.indexOf(']')
      if (i >= 0 && host[i + 1] === ':') {
        port = host.slice(i + 2)
        host = host.slice(0, i + 1)
      }
    } else if (host.lastIndexOf(':') >= 0) {
      const i = host.lastIndexOf(':')
      port = host.slice(i + 1)
      host = host.slice(0, i)
    }
    if (port !== '' && !/^[0-9]+$/.test(port)) return bad
    if ((scheme === 'http' && port === '80') || (scheme === 'https' && port === '443')) port = ''
    let h = canonicalHost(host)
    if (h === null) return bad
    if (port) h += ':' + port
    tail = tail.split('#')[0]
    const q = tail.indexOf('?')
    const query = q >= 0 ? tail.slice(q + 1) : null
    let [path, escapes] = tidyPath(unfold(q >= 0 ? tail.slice(0, q) : tail).replace(/\?/g, '%3F').replace(/#/g, '%23'))
    if (!path.startsWith('/')) path = '/' + path
    return { kind: 'url', value: scheme + '://' + h + path + (query !== null ? '?' + query : ''), escapes }
  }

  // The URL in one spelling, as a list (two when a backslash in the authority could
  // be read either way), or null when raw is not a URL.
  function canonicalURL(raw) {
    raw = widen(trimSpace(raw), false)
    const m = SCHEME_RE.exec(raw)
    if (!m || m[1].length === 1) return null
    const scheme = m[1].toLowerCase()
    let rest = m[2]
    if (scheme === 'file') {
      rest = rest.replace(/^\/\//, '')
      if (rest.toLowerCase().startsWith('localhost/')) rest = rest.slice('localhost'.length)
      if (!rest.startsWith('/')) rest = '/' + rest
      const [value, escapes] = tidyPath(unfold(rest))
      return [{ kind: 'path', value, escapes }]
    }
    if (scheme === 'http' || scheme === 'https') rest = rest.replace(/^[/\\]+/, '')
    else if (rest.startsWith('//')) rest = rest.slice(2)
    else return null
    const refs = [], seen = new Set()
    for (const stops of [/[/?#\\]/, /[/?#]/]) {
      let end = rest.search(stops)
      if (end < 0) end = rest.length
      if (seen.has(end)) continue
      seen.add(end)
      refs.push(urlRef(scheme, rest.slice(0, end), rest.slice(end), raw))
    }
    return refs
  }

  // The string literals of src where SQL takes a file or URL.
  function sqlResourceLiterals(src) {
    const out = []
    for (const mysql of [false, true]) {
      const toks = lexSQL(src, mysql), calls = []
      toks.forEach((t, i) => {
        const prev = toks[i - 1] || { kind: '', text: '' }
        if (t.kind === 'p' && t.text === '(') calls.push(prev.kind === 'w' && prev.text !== 'in' && prev.text !== 'values' && !SQL_FILE_WORDS.has(prev.text))
        else if (t.kind === 'p' && t.text === ')') calls.pop()
        else if (t.kind === 's') {
          const inCall = calls.length > 0 && calls[calls.length - 1] && prev.kind === 'p' && (prev.text === '(' || prev.text === ',')
          if (inCall || (prev.kind === 'w' && SQL_FILE_WORDS.has(prev.text))) out.push(t.text)
        }
      })
    }
    return out
  }

  const allNumeric = (segs) => segs.every((s) => NUMERIC.test(s))

  class RefScan {
    constructor(tool, target) {
      this.exec = SQL_TOOL.test(tool) || SHELL_TOOL.test(tool) || CODE_TOOL.test(tool)
      this.shell = SHELL_TOOL.test(tool)
      this.sql = SQL_TOOL.test(tool)
      this.origin = ''
      this.refs = []
      const trimmed = (target || '').trim().replace(/\/+$/, '')
      this.base = trimmed ? trimmed.slice(Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\')) + 1) : ''
      const t = canonicalURL(target)
      if (t && !this.exec && t.length === 1 && !t[0].escapes && t[0].value.startsWith('http')) {
        const parts = t[0].value.split('/')
        this.origin = parts[0] + '//' + parts[2]
      }
    }

    add(field, t) {
      t = { field: fieldName(field), kind: t.kind, value: t.value, escapes: !!t.escapes }
      if (t.kind === 'path' && this.origin && t.value.startsWith('/') && !t.value.startsWith('//')) {
        t.kind = 'url'
        t.value = this.origin + t.value
      }
      this.refs.push(t)
    }

    value(key, s) {
      const cls = keyClass(key)
      if (cls === 'path') this.whole(key, s, false)
      else if (cls === 'url') this.whole(key, s, true)
      else if (cls === 'host') {
        const v = trimSpace(s), refs = canonicalURL(v)
        if (refs) refs.forEach((t) => this.add(key, t))
        else {
          const h = canonicalHost(v)
          if (h !== null && !/[@ /]/.test(v)) this.add(key, { kind: 'host', value: h })
        }
      }
      if (this.shell) return
      if (this.sql) sqlResourceLiterals(s).forEach((lit) => this.text(key, lit, MODE_PROSE_EXEC))
      else this.text(key, s, this.exec ? MODE_PROSE_EXEC : MODE_PROSE)
    }

    whole(key, s, urlKey) {
      const v = trimSpace(s)
      // A sentence is left to text, unless it starts like a path ("/data/My Files/x").
      if (!v || (SPACE_RE.test(v) && !v.startsWith('/') && !v.startsWith('~') && !v.startsWith('../'))) return
      const refs = canonicalURL(v)
      if (refs) return refs.forEach((t) => this.add(key, t))
      const u = unfold(v)
      if (u.startsWith('//') || (urlKey && DOTTED_TLD.test(u.split('/')[0].toLowerCase()))) {
        const r = canonicalURL('https://' + v.replace(/^[/\\]+/, ''))
        if (r) r.forEach((t) => this.add(key, { ...t, value: t.value.startsWith('https:') ? t.value.slice(6) : t.value }))
        return
      }
      this.path(key, u, MODE_WORD, true)
    }

    text(key, s, mode) {
      s = widen(s, false)
      for (const m of [...s.matchAll(URL_IN_TEXT)].slice(0, 64)) {
        const refs = canonicalURL(m[0].replace(URL_TRAIL, ''))
        if (refs) {
          refs.forEach((t) => this.add(key, t))
          s = s.slice(0, m.index) + ' '.repeat(m[0].length) + s.slice(m.index + m[0].length)
        }
      }
      // Absolute paths with glob or brace characters would be cut apart at "[", "]" and "{".
      if (/[*?[\]{}]/.test(s)) {
        for (const m of [...s.matchAll(GLOB_TOKEN)].slice(0, 64)) {
          const tok = m[1].replace(TRAILING, ''), at = m.index + m[0].length - m[1].length
          if (tok.length > MAX_GLOB_LEN) this.add(key, { kind: 'path', value: tok.slice(0, MAX_GLOB_LEN), escapes: true }) // too long to expand: refuse
          else this.path(key, unfold(tok), mode, false)
          s = s.slice(0, at) + ' '.repeat(m[1].length) + s.slice(at + m[1].length)
        }
      }
      for (let tok of s.split(TOKEN_SEP)) {
        tok = tok.replace(TRAILING, '')
        if (tok) this.path(key, unfold(tok), mode, false)
      }
    }

    path(key, t, mode, strict) {
      if (!/[/~]/.test(t) && t !== '..') {
        // A bare file name in a field named file or path is checked as written.
        if (strict && !this.exec && bareFileName(key, t) && t.toLowerCase() !== this.base.toLowerCase()) this.add(key, { kind: 'path', value: t })
        return
      }
      // A brace list is several paths: /etc/{passwd,shadow}.
      if (t.includes('{')) {
        const exps = expandPathBraces(t)
        if (exps.length > 1 || exps[0] !== t) return exps.forEach((e) => this.path(key, e, mode, strict))
      }
      let [value, escapes] = tidyPath(t)
      // [.][.] and .? can be read as "..".
      if (value.split('/').some(globMatchesParent)) escapes = true
      const segs = value.split('/').filter((s) => s !== '' && s !== '~')
      const home = t === '~' || t.startsWith('~/')
      const absolute = t.startsWith('/') || DRIVE.test(t) || home || (t.startsWith('~') && t.includes('/'))
      if (escapes) {
        // always a reference
      } else if (absolute && (strict || mode === MODE_WORD)) {
        // a path
      } else if (absolute) {
        if (segs.length < 2 || allNumeric(segs)) return // "/help", "/"
      } else if (strict && !this.exec) {
        // a relative path in an argument named like one
      } else if (mode !== MODE_PROSE) return // relative to the working directory
      else {
        if (segs.length < 2 || allNumeric(segs) || !LETTER.test(value) || (segs.length === 2 && MIME_TYPES.has(segs[0].toLowerCase()))) return
        if (segs.length === 2 && !EXTENSION.test(segs[1])) return // and/or, TCP/IP
      }
      this.add(key, { kind: 'path', value, escapes })
    }

    word(field, w) {
      if (!w) return
      if (SPACE_RE.test(w) && !w.startsWith('/') && !w.startsWith('~/') && !w.startsWith('../')) return
      const refs = canonicalURL(w)
      if (refs) return refs.forEach((t) => this.add(field, t))
      if (w.startsWith('/') && w.includes(':/')) return w.split(':').forEach((part) => this.path(field, part, MODE_WORD, false))
      let m = USER_HOST.exec(w)
      if (m) return this.hostWord(field, m[1])
      m = SCP_LIKE.exec(w)
      if (m && m[2] && (DOTTED_TLD.test(m[1].toLowerCase()) || m[1].startsWith('['))) return this.hostWord(field, m[1])
      this.path(field, w, MODE_WORD, false)
    }

    hostWord(field, h) {
      const c = canonicalHost(h)
      this.add(field, c !== null ? { kind: 'host', value: c } : { kind: 'host', value: 'invalid:' + h, escapes: true })
    }

    result() {
      const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0)
      this.refs.sort((a, b) => cmp(a.field, b.field) || cmp(a.kind, b.kind) || cmp(a.value, b.value) || (a.escapes === b.escapes ? 0 : a.escapes ? 1 : -1))
      const same = (a, b) => a.field === b.field && a.kind === b.kind && a.value === b.value && a.escapes === b.escapes
      let out = this.refs.filter((t, i) => i === 0 || !same(t, this.refs[i - 1]))
      if (out.length > MAX_REFS) out = [...out.slice(0, MAX_REFS), { field: 'arguments', kind: 'path', value: 'too_many_references', escapes: true }]
      return out
    }
  }

  // Mirrors denied_argument_fields in policies/aegis.rego.
  function deniedArguments(refs, allowed) {
    if (allowed.includes('*')) return []
    const out = []
    for (const r of refs) {
      const reason = 'argument_target_not_allowed:' + r.field
      if (!argumentAllowed(r, allowed) && !out.includes(reason)) out.push(reason)
    }
    return out
  }
  function argumentAllowed(r, allowed) {
    if (r.escapes) return false
    let forms
    if (r.kind === 'host') {
      if (allowed.includes(r.value)) return true
      forms = ['https://' + r.value + '/', 'http://' + r.value + '/']
    } else if (r.value.startsWith('//')) forms = ['https:' + r.value, 'http:' + r.value]
    else forms = [r.value]
    const last = forms[forms.length - 1]
    if (!last.endsWith('/')) forms.push(last + '/') // cd /srv/app under "/srv/app/"
    return forms.some((f) => allowed.some((p) => underPrefix(f, p)))
  }

  function analyze(tool, target, payload) {
    const name = String(tool || '').toLowerCase()
    const [texts, fields, hosts] = extractTexts(target, payload)
    const found = { sql_write: false, shell_forbidden: false, protected_target: false, argument_targets: [] }
    const refs = new RefScan(name, target)
    const sh = new ShellScan(refs)
    const built = []
    texts.forEach((t, i) => {
      // fields[i] is '' for the target and the prompt context, which are not arguments.
      const rebuilt = fields[i].startsWith(JOINED), field = rebuilt ? fields[i].slice(1) : fields[i]
      sh.field = field
      if (field && !rebuilt) refs.value(field, t)
      if (SQL_TOOL.test(name) && sqlTextWrites(t, 0)) found.sql_write = true
      if (isShellTool(name)) sh.script(t, 0)
      if (CODE_TOOL.test(name)) {
        sh.code(t, 0)
        // Paths and commands the code builds from literals: '/et' + 'c/hosts'.
        const spawns = CODE_SPAWNS.test(t.toLowerCase())
        for (const v of foldCode(t)) {
          built.push(v)
          if (field && !rebuilt) refs.text(field, v, MODE_PROSE_EXEC)
          if (spawns) sh.script(v, 1)
        }
      }
    })
    found.shell_forbidden = sh.forbidden
    found.argument_targets = refs.result()
    found.protected_target = protectedTarget(target, texts.concat(built), sh.words, hosts)
    if (internalTarget(target, texts.concat(built), sh.words, hosts)) found.internal_target = true
    return found
  }

  const DANGEROUS = ['/etc/passwd', '/etc/shadow', '/proc/', '169.254.169.254', 'metadata.google.internal']
  const TRAVERSAL = ['..', '%2e', '%25', '%00', '\x00', '\uff0e', '\u3002', '\uff61', '\u2025', '\u2024']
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
    const found = analyze(input.tool, target, payload)
    const dangerous = found.protected_target || (found.internal_target && !scopes.includes('net:internal')) || DANGEROUS.some((d) => target.toLowerCase().includes(d) || payload.toLowerCase().includes(d)) ||
      TRAVERSAL.some((m) => target.toLowerCase().includes(m))
    let targetOK = !dangerous
    if (targetOK && !targets.includes('*')) targetOK = targets.some((p) => underPrefix(target, p))
    if (!targetOK) reasons.push('target_not_allowed')
    reasons.push(...deniedArguments(found.argument_targets, targets))
    const commands = canonicalCommands(payload)
    const tool = String(input.tool || '').toLowerCase()
    if (SQL_TOOL.test(tool) && !scopes.includes('sql:write') && (found.sql_write || matchesAny(SQL_WRITES, commands))) reasons.push('forbidden_sql_mutation')
    if ((CODE_TOOL.test(tool) && found.shell_forbidden) || (isShellTool(tool) && (found.shell_forbidden || matchesAny(SHELL_PATTERNS, commands)))) reasons.push('forbidden_shell_pattern')
    if (commandNotAllowed(a.allowed_commands, checkCommands(a.allowed_commands, input.tool, target, payload))) reasons.push('command_not_allowed')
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

  return { options, modelScore, sanitize, sanitizeOutput, redactText, matchView, matchViews, ruleWords, rules: { ipiRules, outputRules }, classifyRisk, deriveRisk, analyze, checkCommands, evaluatePolicy, Gateway, Ledger, GENESIS, goJSON }
})
