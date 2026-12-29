package main

// Outbound body decoding and recipient extraction. Mirrors sentinel/payloads.py: whatever cannot be read is reported
// so the caller can block it, never treated as empty.

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxBodyBytes = 16 << 20
const maxDecodedBytes = 64 << 20

var (
	// One complete address: the RFC 5322 characters (pat.o'brien@, r&d@) and international domain names.
	emailFullRE = regexp.MustCompile("^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\\-]+@(?:[\\pL\\pN](?:[\\pL\\pN\\pM_\\-]*[\\pL\\pN\\pM])?\\.)+\\pL[\\pL\\pN\\pM_\\-]*$")
	quotedRE    = regexp.MustCompile(`"(?:[^"\\]|\\.)*"\s*<`)
	angleRE     = regexp.MustCompile(`<([^<>]*)>\s*$`)
	acronymRE   = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`) // CCAddresses -> CC Addresses
	wordRE      = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+|\d+`)
	listSepRE   = regexp.MustCompile(`[,;\r\n]`)
	notAlnumRE  = regexp.MustCompile(`[^a-z0-9]`)
	mimeStartRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9\-]*:[ \t]?[^\r\n]*\r?\n`)
	// The recipient fields in any mix of capitals (cC, TORECIPIENTS), where splitting into words does not work.
	recipientNameRE = regexp.MustCompile(`^(?:h?(?:resent)?(?:to|cc|bcc)(?:recipients?|address(?:es)?|emails?|mail|addr|full|list|users?)*|destinations)$`)
	awsMemberRE     = regexp.MustCompile(`(?i)\.member\.\d+$`)

	emailPathRE = regexp.MustCompile(`(?i)/(?:email|mail|messages?|send)(?:/|$|\?)`)

	emailHosts = set("api.postmarkapp.com", "api.sendgrid.com", "api.eu.sendgrid.com", "api.resend.com",
		"api.mailgun.net", "api.eu.mailgun.net", "gmail.googleapis.com")
	addressWords = set("email", "emails", "mail", "address", "addresses", "addr", "full", "list", "user", "users")
	contentKeys  = set("body", "text", "html", "subject", "content", "message", "description", "textbody", "htmlbody",
		"bodytext", "bodyhtml", "plaintext", "note", "notes", "snippet", "title", "comment", "signature", "footer", "preheader")
	templateKeys = set("templatemodel", "dynamictemplatedata", "templatedata", "metadata")
	senderNames  = set("from", "fromemail", "fromaddress", "fromemailaddress")
	mimeKeys     = set("raw", "data", "rawmessage", "mime")
	mimeHeaders  = []string{"To", "Cc", "Bcc", "Resent-To", "Resent-Cc", "Resent-Bcc"}
)

func set(items ...string) map[string]bool {
	out := map[string]bool{}
	for _, i := range items {
		out[i] = true
	}
	return out
}

func readCapped(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxDecodedBytes+1))
	if err == nil && len(b) > maxDecodedBytes {
		return nil, errors.New("decompressed body is too large")
	}
	return b, err
}

func decodeBody(body []byte, encoding string) ([]byte, error) {
	encs := strings.Split(strings.ToLower(encoding), ",")
	for i := len(encs) - 1; i >= 0 && len(body) > 0; i-- {
		var err error
		switch enc := strings.TrimSpace(encs[i]); enc {
		case "", "identity":
		case "gzip", "x-gzip":
			var zr *gzip.Reader
			if zr, err = gzip.NewReader(bytes.NewReader(body)); err == nil {
				body, err = readCapped(zr)
			}
		case "deflate":
			if zr, zerr := zlib.NewReader(bytes.NewReader(body)); zerr == nil {
				body, err = readCapped(zr)
			} else {
				body, err = readCapped(flate.NewReader(bytes.NewReader(body)))
			}
		default:
			err = fmt.Errorf("unsupported Content-Encoding %.20q", enc)
		}
		if err != nil {
			return nil, err
		}
	}
	return body, nil
}

// toUTF8 converts UTF-16 (with or without a byte order mark) and strips a UTF-8 byte order mark.
func toUTF8(b []byte) []byte {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if len(b) < 2 || len(b)%2 != 0 {
		return b
	}
	var order binary.ByteOrder
	switch {
	case b[0] == 0xff && b[1] == 0xfe, b[1] == 0:
		order = binary.LittleEndian
	case b[0] == 0xfe && b[1] == 0xff, b[0] == 0:
		order = binary.BigEndian
	default:
		return b
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return []byte(strings.TrimPrefix(string(utf16.Decode(units)), "\ufeff"))
}

// parseJSONAllKeys keeps every value of a duplicated key (as a list), because parsers disagree on which one wins.
func parseJSONAllKeys(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid UTF-8")
	}
	if !json.Valid(raw) { // also bounds the nesting depth
		return nil, errors.New("invalid JSON")
	}
	return jsonValue(json.NewDecoder(bytes.NewReader(raw)))
}

func jsonValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		out, count := map[string]any{}, map[string]int{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := jsonValue(dec)
			if err != nil {
				return nil, err
			}
			key := k.(string)
			switch count[key]++; count[key] {
			case 1:
				out[key] = v
			case 2:
				out[key] = []any{out[key], v}
			default:
				out[key] = append(out[key].([]any), v)
			}
		}
		_, err = dec.Token()
		return out, err
	case json.Delim('['):
		out := []any{}
		for dec.More() {
			v, err := jsonValue(dec)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		_, err = dec.Token()
		return out, err
	}
	return tok, nil
}

func formValues(v map[string][]string) map[string]any {
	out := map[string]any{}
	for k, vals := range v {
		list := make([]any, len(vals))
		for i, s := range vals {
			list[i] = s
		}
		out[k] = list
	}
	return out
}

type payload struct {
	kind  string // empty, json, form, mime, text
	value any
	text  string
}

func parsePayload(body []byte, hdr http.Header) (payload, error) {
	if len(body) == 0 {
		return payload{kind: "empty"}, nil
	}
	if len(hdr.Values("Content-Type")) > 1 || len(hdr.Values("Content-Encoding")) > 1 {
		return payload{}, errors.New("conflicting content headers")
	}
	raw, err := decodeBody(body, hdr.Get("Content-Encoding"))
	if err != nil {
		return payload{}, err
	}
	p := payload{kind: "text", text: string(raw)}
	ct, params, _ := mime.ParseMediaType(hdr.Get("Content-Type"))
	if ct == "multipart/form-data" {
		if form, err := multipart.NewReader(bytes.NewReader(raw), params["boundary"]).ReadForm(maxDecodedBytes); err == nil {
			fields := formValues(form.Value)
			for name, files := range form.File { // Mailgun takes a finished message as an uploaded file
				if normKey(name) != "message" && !isRecipientKey(name) && !isReplyKey(name) {
					continue
				}
				list, _ := fields[name].([]any)
				for _, file := range files {
					f, err := file.Open()
					if err != nil {
						return payload{}, err
					}
					data, err := io.ReadAll(f)
					_ = f.Close()
					if err != nil {
						return payload{}, err
					}
					list = append(list, string(data))
				}
				fields[name] = list
			}
			p.kind, p.value = "form", fields
			_ = form.RemoveAll()
			return p, nil
		}
	}
	utf := toUTF8(raw)
	if trimmed := bytes.TrimSpace(utf); strings.Contains(ct, "json") || bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("[")) {
		if v, err := parseJSONAllKeys(utf); err == nil {
			p.kind, p.value, p.text = "json", v, string(utf)
			return p, nil
		}
	}
	switch ct {
	case "application/x-www-form-urlencoded":
		q, err := url.ParseQuery(string(raw))
		if err != nil {
			return payload{}, errors.New("malformed form body")
		}
		p.kind, p.value = "form", formValues(q)
	case "message/rfc822":
		p.kind = "mime"
	}
	return p, nil
}

// --- Recipients ---

func normKey(k string) string { return notAlnumRE.ReplaceAllString(strings.ToLower(k), "") }

func keyWords(k string) []string {
	words := wordRE.FindAllString(acronymRE.ReplaceAllString(k, "$1 $2"), -1)
	for i := range words {
		words[i] = strings.ToLower(words[i])
	}
	return words
}

// leafKey is the field's own name in AWS form keys: ToAddresses for `Destination.ToAddresses.member.1`.
func leafKey(k string) string {
	k = awsMemberRE.ReplaceAllString(k, "")
	return normKey(k[strings.LastIndex(k, ".")+1:])
}

// mimeFrom decodes a base64 field that holds a finished MIME message.
func mimeFrom(s string) (string, bool) {
	std := strings.NewReplacer("-", "+", "_", "/", "=", "", "\r", "", "\n", "", " ", "", "\t", "").Replace(s)
	raw, err := base64.RawStdEncoding.DecodeString(std)
	return string(raw), err == nil && mimeStartRE.Match(raw)
}

func isRecipientKey(k string) bool {
	if strings.Contains(strings.ToLower(k), "bcc") || recipientNameRE.MatchString(leafKey(k)) {
		return true
	}
	words := keyWords(k)
	for _, w := range words {
		if w == "cc" || w == "recipient" || w == "recipients" || w == "rcpt" {
			return true
		}
	}
	return len(words) > 0 && words[0] == "to" && (len(words) == 1 || addressWords[words[1]])
}

func isSenderKey(k string) bool {
	words := keyWords(k)
	for i, w := range words {
		if w == "sender" || w == "reply" || w == "replyto" || (i == 0 && w == "from") {
			return true
		}
	}
	return normKey(k) == "returnpath"
}

func hasAt(s string) bool { return strings.ContainsAny(s, "@\uff20\ufe6b") }

// parseAddresses splits an address list into addresses and unreadable parts, and says whether s is only such a list.
func parseAddresses(s string) (found []string, unreadable []string, onlyList bool) {
	loose := false
	for _, part := range listSepRE.Split(quotedRE.ReplaceAllString(s, "<"), -1) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		addr, angle := part, angleRE.FindStringSubmatch(part)
		if angle != nil {
			addr = strings.TrimSpace(angle[1])
		}
		if emailFullRE.MatchString(addr) {
			found = append(found, strings.ToLower(addr))
			loose = loose && angle == nil
		} else if hasAt(part) {
			unreadable = append(unreadable, part)
		} else {
			loose = true
		}
	}
	return found, unreadable, len(found) > 0 && len(unreadable) == 0 && !loose
}

// requestedRecipients collects addresses the caller asked for: arguments whose whole value is an address list. Addresses
// mentioned in a subject or body, and sender/reply-to addresses, do not count.
func requestedRecipients(v any, key string, out map[string]bool) {
	switch t := v.(type) {
	case string:
		if contentKeys[normKey(key)] {
			return
		}
		if s := strings.TrimSpace(t); strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
			var inner any
			if json.Unmarshal([]byte(s), &inner) == nil {
				requestedRecipients(inner, key, out)
				return
			}
		}
		if addrs, _, only := parseAddresses(t); only {
			for _, a := range addrs {
				out[a] = true
			}
		}
	case []any:
		for _, item := range t {
			requestedRecipients(item, key, out)
		}
	case map[string]any:
		for k, item := range t {
			if !isSenderKey(k) {
				requestedRecipients(item, k, out)
			}
		}
	}
}

type recipientScan struct {
	strict     bool // a known email request: report recipient fields that cannot be read
	found      map[string]bool
	unreadable bool
}

func (rs *recipientScan) add(v any) {
	switch t := v.(type) {
	case string:
		addrs, bad, _ := parseAddresses(t)
		if !rs.strict {
			for _, part := range bad {
				for _, m := range emailRE.FindAllString(part, -1) {
					addrs = append(addrs, strings.ToLower(m))
				}
			}
		} else if len(bad) > 0 {
			rs.unreadable = true
		}
		for _, a := range addrs {
			rs.found[a] = true
		}
	case []any:
		for _, item := range t {
			rs.add(item)
		}
	case map[string]any:
		for k, item := range t {
			if n := normKey(k); n != "name" && n != "displayname" {
				rs.add(item)
			}
		}
	}
}

func (rs *recipientScan) addMIME(raw string) {
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		rs.unreadable = true
		return
	}
	for _, h := range mimeHeaders {
		for _, v := range m.Header[h] {
			rs.add(v)
		}
	}
}

// addField reads a field that may hold a MIME message.
func (rs *recipientScan) addField(key, s string) {
	if raw, ok := mimeFrom(s); ok {
		rs.addMIME(raw)
	} else if n := leafKey(key); rs.strict && strings.TrimSpace(s) != "" && (n == "raw" || n == "rawmessage") {
		rs.unreadable = true
	}
}

func (rs *recipientScan) walk(v any) {
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			rs.walk(item)
		}
	case map[string]any:
		// {"Name": "Bcc", "Value": "..."} pairs, as in Postmark `Headers`.
		var name string
		var value any
		for k, item := range t {
			if strings.EqualFold(k, "name") {
				name, _ = item.(string)
			} else if strings.EqualFold(k, "value") {
				value = item
			}
		}
		if name != "" && value != nil && isRecipientKey(name) {
			rs.add(value)
		}
		for k, item := range t {
			if isSenderKey(k) || (rs.strict && templateKeys[normKey(k)]) {
				continue
			}
			if isRecipientKey(k) {
				rs.add(item)
				continue
			}
			if s, ok := item.(string); ok && mimeKeys[leafKey(k)] {
				rs.addField(k, s)
				continue
			}
			if list, ok := item.([]any); ok && mimeKeys[leafKey(k)] { // form fields arrive as lists
				for _, entry := range list {
					if s, ok := entry.(string); ok {
						rs.addField(k, s)
					} else {
						rs.walk(entry)
					}
				}
				continue
			}
			rs.walk(item)
		}
	}
}

func looksLikeEmailRequest(host, path string, p payload) bool {
	if isMailService(host, path) || p.kind == "mime" {
		return true
	}
	v := p.value
	if list, ok := v.([]any); ok && len(list) > 0 {
		v = list[0]
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if _, ok := obj["personalizations"].([]any); ok {
		return true
	}
	for k := range obj {
		switch k {
		case "To", "Cc", "Bcc", "ToFull", "CcFull", "BccFull":
			return true
		}
		if l := strings.ToLower(k); (l == "to" || l == "cc" || l == "bcc") && (p.kind == "form" || emailPathRE.MatchString(path)) {
			return true
		}
	}
	return false
}

// outboundRecipients returns every recipient of the request and whether some recipient field could not be read.
func outboundRecipients(host, rawPath string, p payload) (map[string]bool, bool) {
	rs := &recipientScan{strict: looksLikeEmailRequest(host, rawPath, p), found: map[string]bool{}}
	if p.kind == "mime" {
		rs.addMIME(p.text)
	} else {
		rs.walk(p.value)
	}
	if _, query, ok := strings.Cut(rawPath, "?"); ok && rs.strict {
		q, err := url.ParseQuery(query)
		rs.unreadable = rs.unreadable || err != nil
		rs.walk(formValues(q))
	}
	return rs.found, rs.unreadable
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
