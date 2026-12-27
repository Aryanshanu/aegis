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
	`|suppressions?|servers?|triggers|parse|event|inbound|domains|senders|unsubscribes|bounces)(?:/|$)`)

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
		strings.HasSuffix(name, "dispositionnotificationto") || strings.HasSuffix(name, "returnreceiptto")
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
	} else if words := keyWords(name); len(words) > 0 && words[0] == "from" {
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
			if s, ok := item.(string); ok && mimeKeys[normKey(k)] {
				std := strings.NewReplacer("-", "+", "_", "/", "=", "", "\r", "", "\n", "").Replace(s)
				if raw, err := base64.RawStdEncoding.DecodeString(std); err == nil && mimeStartRE.Match(raw) {
					rs.mime(string(raw))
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
	for s := range rs.senders {
		delete(rs.targets, s)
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

// accountValues returns the URLs and addresses in a request that changes the settings of a mail account.
func accountValues(host, method, rawPath string, p payload) map[string]bool {
	out := map[string]bool{}
	path, query, _ := strings.Cut(rawPath, "?")
	if u, err := url.PathUnescape(path); err == nil {
		path = u
	}
	if method == "GET" || method == "HEAD" || !emailHosts[strings.ToLower(strings.TrimRight(host, "."))] || !accountPathRE.MatchString(path) {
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
