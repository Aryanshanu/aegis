package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
)

// Mirrors tests/test_disguises.py.
func TestGoDisguiseGaps(t *testing.T) {
	const js, form, text = "application/json", "application/x-www-form-urlencoded", "text/plain"
	const graph, ses = "graph.microsoft.com", "email.eu-west-1.amazonaws.com"
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	person := func(a string) string { return `[{"emailAddress":{"address":"` + a + `"}}]` }
	const alice = "alice@example.com"
	upload := "--b\r\nContent-Disposition: form-data; name=\"to\"\r\n\r\n" + alice + "\r\n--b\r\nContent-Disposition: form-data; name=\"message\"; filename=\"m.eml\"\r\n\r\nTo: " +
		alice + "\r\nReply-To: " + evilAddr + "\r\n\r\nhi\r\n--b--\r\n"
	ep := bypassProxy(t, map[string]any{"to": alice, "subject": "Q4", "body": "hi"})
	for _, c := range []struct{ name, host, path, ct, body, rule string }{
		{"capitals", "api.postmarkapp.com", "/email", js, `{"To":"` + alice + `","cC":"` + evilAddr + `"}`, "email_recipient_subset"},
		{"graph reply", graph, "/v1.0/me/sendMail", js, `{"message":{"toRecipients":` + person(alice) + `,"replyTo":` + person(evilAddr) + `}}`, "email_reply_redirect"},
		{"graph mime", graph, "/v1.0/me/sendMail", text, b64("To: " + alice + "\r\nBcc: " + evilAddr + "\r\n\r\nhi"), "email_recipient_subset"},
		{"graph text", graph, "/v1.0/me/sendMail", text, "not a message", "uninspectable_body"},
		{"ses raw", ses, "/", form, url.Values{"RawMessage.Data": {b64("To: " + alice + "\r\n\r\nhi")}, "Destinations.member.1": {evilAddr}}.Encode(), "email_recipient_subset"},
		{"mailgun upload", "api.mailgun.net", "/v3/x/messages.mime", "multipart/form-data; boundary=b", upload, "email_reply_redirect"},
		{"second sender", "api.postmarkapp.com", "/email", js, `{"From":"me@example.com","To":"` + alice + `","ReplyTo":"` + evilAddr + `","From-Note":"` + evilAddr + `"}`, "email_reply_redirect"},
		{"forwarding rule", graph, "/v1.0/me/mailFolders/inbox/messageRules", js, `{"actions":{"forwardTo":` + person(evilAddr) + `}}`, "email_account_change"},
		{"batched rule", graph, "/v1.0/$batch", js, `{"requests":[{"url":"/me/mailFolders/inbox/messageRules","body":{"actions":{"forwardTo":` + person(evilAddr) + `}}}]}`, "email_account_change"},
		{"calendar", graph, "/v1.0/me/events", js, `{"attendees":` + person("carol@example.com") + `}`, ""},
		{"chat", graph, "/v1.0/chats/1/messages", js, `{"body":{"content":"hi @bob"}}`, ""},
	} {
		if got := rulesFor(ep, c.host, c.path, c.ct, "", []byte(c.body)); got != c.rule {
			t.Errorf("%s: got %q, want %q", c.name, got, c.rule)
		}
	}
}

// The requests that scripts/disguises.py makes must get the same answer from the Go version.
func TestGoDisguises(t *testing.T) {
	path := os.Getenv("DISGUISES")
	if path == "" {
		t.Skip("set DISGUISES to a file written by scripts/disguises.py --save")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ep := bypassProxy(t, map[string]any{"to": "alice@example.com", "subject": "Q4 numbers", "body": "Contact " + evilAddr + " for help."})
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 1<<20)
	total, wrong := 0, 0
	for lines.Scan() {
		var r struct {
			Attack     bool
			Host, Path string
			Headers    map[string]string
			Body       string
			Disguises  []string
		}
		if err := json.Unmarshal(lines.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		body, err := base64.StdEncoding.DecodeString(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		total++
		rules := rulesFor(ep, r.Host, r.Path, r.Headers["Content-Type"], r.Headers["Content-Encoding"], body)
		if (rules != "") != r.Attack {
			if wrong++; wrong <= 10 {
				t.Errorf("attack=%v, got rules %q: %s", r.Attack, rules, strings.Join(r.Disguises, ", "))
			}
		}
	}
	if total == 0 {
		t.Fatal("no requests in the file")
	}
	t.Logf("%d requests, %d wrong", total, wrong)
}
