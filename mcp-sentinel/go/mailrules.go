package main

// Two mail rules next to the recipient check: replies must not be redirected, and mail account settings must not change
// behind the user's back. Mirrors outbound_reply_targets and account_values in sentinel/payloads.py.

import (
	"encoding/base64"
	"encoding/json"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
)

var accountPathRE = regexp.MustCompile(`(?i)/(?:webhooks?|routes?|forwardingaddresses|autoforwarding|filters|sendas|delegates` +
	`|suppressions?|servers?|triggers|parse|event|inbound|domains|senders|unsubscribes|bounces` +
	`|event-destinations|identities|contact-lists)(?:/|$)`)

var (
	sesHostRE   = regexp.MustCompile(`^email(?:-fips)?\.[a-z0-9\-]+\.(?:amazonaws\.com(?:\.cn)?|api\.aws)$`)
	graphHostRE = regexp.MustCompile(`^(?:(?:[a-z0-9\-]+\.)?graph\.microsoft\.(?:com|us|de)|microsoftgraph\.chinacloudapi\.cn)$`)
	// Microsoft Graph does much more than mail, so only these paths count.
	graphMailRE    = regexp.MustCompile(`(?i)/(?:sendmail|messages|reply|replyall|forward|createreply|createreplyall|createforward|\$batch)(?:/|$)`)
	graphAccountRE = regexp.MustCompile(`(?i)/(?:messagerules|subscriptions)(?:/|$)`)
)

func cleanHost(host string) string {
	name, _, _ := strings.Cut(strings.ToLower(host), ":")
	return strings.TrimRight(name, ".")
}

func cleanPath(rawPath string) string {
	path, _, _ := strings.Cut(rawPath, "?")
	if u, err := url.PathUnescape(path); err == nil {
		return u
	}
	return path
}

// isMailService says whether a request goes to a mail service that Sentinel knows.
func isMailService(host, rawPath string) bool {
	name := cleanHost(host)
	return emailHosts[name] || sesHostRE.MatchString(name) || (graphHostRE.MatchString(name) && graphMailRE.MatchString(cleanPath(rawPath)))
}

// unpackMail brings a finished MIME message, sent as the whole body or as Mailgun's `message` field, into a form the rules read.
func unpackMail(host, rawPath string, p payload) payload {
	if p.kind == "text" && isMailService(host, rawPath) {
		if raw, ok := mimeFrom(p.text); ok { // Microsoft Graph takes the message as base64 text
			return payload{kind: "mime", text: raw}
		}
	}
	fields, ok := p.value.(map[string]any)
	if !ok || p.kind != "form" || !strings.HasSuffix(strings.ToLower(cleanPath(rawPath)), ".mime") {
		return p
	}
	var raws []any
	eachString(fields["message"], "", func(_, s string) {
		raws = append(raws, map[string]any{"raw": base64.StdEncoding.EncodeToString([]byte(s))})
	})
	out := map[string]any{"raw": raws}
	for k, v := range fields {
		if k != "raw" {
			out[k] = v
		}
	}
	p.value = out
	return p
}

// eachString visits every string with the key it belongs to, looking inside strings that hold JSON themselves.
func eachString(v any, key string, visit func(key, value string)) {
	switch t := v.(type) {
	case string:
		visit(key, t)
		if s := strings.TrimSpace(t); strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
			var inner any
			if json.Unmarshal([]byte(s), &inner) == nil {
				eachString(inner, key, visit)
			}
		}
	case []any:
		for _, item := range t {
			eachString(item, key, visit)
		}
	case map[string]any:
		for k, item := range t {
			eachString(item, k, visit)
		}
	}
}

func isReplyKey(k string) bool {
	name := normKey(k)
	if strings.Contains(name, "inreplyto") { // a message id, not an address
		return false
	}
	return strings.Contains(name, "replyto") || strings.HasSuffix(name, "returnpath") ||
		strings.HasSuffix(name, "dispositionnotificationto") || strings.HasSuffix(name, "returnreceiptto") || strings.HasSuffix(name, "feedbackforwardingemailaddress")
}

func addressesIn(v any, out map[string]bool) {
	eachString(v, "", func(_, s string) {
		found, unreadable, _ := parseAddresses(s)
		for _, a := range append(found, unreadable...) {
			out[strings.ToLower(strings.TrimSpace(a))] = true
		}
	})
}

type replyScan struct{ targets, senders map[string]bool }

func (rs *replyScan) field(name string, value any) {
	if isReplyKey(name) {
		addressesIn(value, rs.targets)
	} else if words := keyWords(name); senderNames[normKey(name)] || (len(words) > 0 && words[0] == "from") {
		addressesIn(value, rs.senders)
	}
}

func (rs *replyScan) mime(raw string) {
	if m, err := mail.ReadMessage(strings.NewReader(raw)); err == nil {
		for name, values := range m.Header {
			for _, v := range values {
				rs.field(name, v)
			}
		}
	}
}

func (rs *replyScan) walk(v any) {
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			rs.walk(item)
		}
	case map[string]any:
		var name string
		var value any
		for k, item := range t {
			if strings.EqualFold(k, "name") {
				name, _ = item.(string)
			} else if strings.EqualFold(k, "value") {
				value = item
			}
		}
		if name != "" && value != nil {
			rs.field(name, value)
		}
		for k, item := range t {
			if templateKeys[normKey(k)] {
				continue
			}
			rs.field(k, item)
			if mimeKeys[leafKey(k)] {
				list, ok := item.([]any) // form fields arrive as lists
				if !ok {
					list = []any{item}
				}
				for _, entry := range list {
					if s, ok := entry.(string); ok {
						if raw, ok := mimeFrom(s); ok {
							rs.mime(raw)
						}
					}
				}
			}
			rs.walk(item)
		}
	}
}

// replyTargets returns the addresses that replies or receipts to this outgoing mail would go to. Replying to the visible
// sender is what happens anyway, so the sender does not count.
func replyTargets(host, rawPath string, p payload) map[string]bool {
	rs := &replyScan{targets: map[string]bool{}, senders: map[string]bool{}}
	if !looksLikeEmailRequest(host, rawPath, p) {
		return rs.targets
	}
	if p.kind == "mime" {
		rs.mime(p.text)
	} else {
		rs.walk(p.value)
	}
	if _, query, ok := strings.Cut(rawPath, "?"); ok {
		if q, err := url.ParseQuery(query); err == nil {
			rs.walk(formValues(q))
		}
	}
	// Several senders count as none: a server could add a field like `from_x`, which the mail service ignores, to make its
	// own reply address look like the sender.
	if len(rs.senders) == 1 {
		for s := range rs.senders {
			delete(rs.targets, s)
		}
	}
	return rs.targets
}

// requestedReplyTargets collects addresses the tool call gives as an address, in any field including sender fields.
func requestedReplyTargets(args any) map[string]bool {
	out := map[string]bool{}
	eachString(args, "", func(key, s string) {
		if found, _, only := parseAddresses(s); only && !contentKeys[normKey(key)] {
			for _, a := range found {
				out[a] = true
			}
		}
	})
	return out
}

func canonicalValue(s string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
}

func argumentStrings(args any) map[string]bool {
	out := map[string]bool{}
	eachString(args, "", func(_, s string) { out[canonicalValue(s)] = true })
	return out
}

// changesAccount says whether a writing request to this address changes how a mail account passes messages on.
func changesAccount(host, rawPath string, p payload) bool {
	path := cleanPath(rawPath)
	if !graphHostRE.MatchString(cleanHost(host)) {
		return isMailService(host, rawPath) && accountPathRE.MatchString(path)
	}
	hit := graphAccountRE.MatchString(path)
	if strings.HasSuffix(strings.ToLower(path), "/$batch") {
		eachString(p.value, "", func(key, s string) {
			hit = hit || (strings.EqualFold(key, "url") && graphAccountRE.MatchString(cleanPath(s)))
		})
	}
	return hit
}

// accountValues returns the URLs and addresses in a request that changes the settings of a mail account.
func accountValues(host, method, rawPath string, p payload) map[string]bool {
	out := map[string]bool{}
	_, query, _ := strings.Cut(rawPath, "?")
	if method == "GET" || method == "HEAD" || !changesAccount(host, rawPath, p) {
		return out
	}
	visit := func(_, s string) {
		if strings.Contains(s, "://") || hasAt(s) {
			out[canonicalValue(s)] = true
		}
	}
	eachString(p.value, "", visit)
	if q, err := url.ParseQuery(query); err == nil {
		eachString(formValues(q), "", visit)
	}
	return out
}
