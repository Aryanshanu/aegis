package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit"
)

const auditUsage = `usage:
  aegis audit anchor [--gateway URL] [--out FILE]
      Fetch the chain head signed with AEGIS_AUDIT_HMAC_KEY (set on the gateway). Ship the
      output to storage the gateway and database admins cannot write.
  aegis audit verify [--gateway URL] [--anchor FILE]... [--scope full|window]
      Verify the ledger on the gateway. With --anchor, the signature is checked here with
      AEGIS_AUDIT_HMAC_KEY (set it in this shell too) and the anchored record must still be
      in the chain. Exit 0: verified. 1: verification failed. 2: could not run.
Uses AEGIS_ADMIN_TOKEN for the gateway's control plane.`

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// runAuditCommand implements `aegis audit ...` and returns the process exit code.
func runAuditCommand(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, auditUsage)
		return 2
	}
	fs := flag.NewFlagSet("audit "+args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	gw := fs.String("gateway", "http://localhost:8080", "Aegis Gateway base URL")
	outFile := fs.String("out", "", "write the anchor to this file instead of stdout")
	scope := fs.String("scope", "full", "verify scope: full or window")
	var anchorFiles multiFlag
	fs.Var(&anchorFiles, "anchor", "signed anchor file (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	base := strings.TrimRight(*gw, "/")
	client := &http.Client{Timeout: 30 * time.Second}
	token := strings.TrimSpace(os.Getenv("AEGIS_ADMIN_TOKEN"))
	get := func(u string) (int, []byte, error) {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return 0, nil, err
		}
		if token != "" {
			req.Header.Set("X-Aegis-Admin-Token", token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		return resp.StatusCode, b, err
	}

	switch args[0] {
	case "anchor":
		code, body, err := get(base + "/v1/audit/anchor")
		if err != nil {
			fmt.Fprintln(errw, "audit anchor:", err)
			return 2
		}
		if code != http.StatusOK {
			fmt.Fprintf(errw, "audit anchor: gateway answered %d: %s\n", code, strings.TrimSpace(string(body)))
			return 2
		}
		var a audit.SignedAnchor
		if err := json.Unmarshal(body, &a); err != nil {
			fmt.Fprintln(errw, "audit anchor: unreadable answer:", err)
			return 2
		}
		pretty, _ := json.MarshalIndent(a, "", "  ")
		pretty = append(pretty, '\n')
		if *outFile == "" {
			out.Write(pretty)
			return 0
		}
		if err := os.WriteFile(*outFile, pretty, 0o600); err != nil {
			fmt.Fprintln(errw, "audit anchor:", err)
			return 2
		}
		_ = os.Chmod(*outFile, 0o600) // a pre-existing file keeps its old mode otherwise
		fmt.Fprintf(errw, "anchor for position %d written to %s; copy it somewhere the gateway cannot write\n", a.Position, *outFile)
		return 0

	case "verify":
		if *scope != "full" && *scope != "window" {
			fmt.Fprintln(errw, "audit verify: --scope must be full or window")
			return 2
		}
		q := url.Values{"scope": {*scope}}
		if len(anchorFiles) > 0 {
			key := strings.TrimSpace(os.Getenv(audit.HMACKeyEnv))
			if key == "" {
				fmt.Fprintln(errw, "audit verify: set "+audit.HMACKeyEnv+" to check signed anchors")
				return 2
			}
			for _, f := range anchorFiles {
				raw, err := os.ReadFile(f)
				if err != nil {
					fmt.Fprintln(errw, "audit verify:", err)
					return 2
				}
				var a audit.SignedAnchor
				if err := json.Unmarshal(raw, &a); err != nil {
					fmt.Fprintf(errw, "audit verify: %s: %v\n", f, err)
					return 2
				}
				if err := audit.VerifyAnchorSignature([]byte(key), a); err != nil {
					fmt.Fprintf(out, "FAILED: anchor %s is not valid: %v\n", f, err)
					return 1
				}
				q.Add("anchor", a.FormatAnchorParam())
			}
		}
		code, body, err := get(base + "/v1/audit/verify?" + q.Encode())
		if err != nil {
			fmt.Fprintln(errw, "audit verify:", err)
			return 2
		}
		out.Write(body)
		switch code {
		case http.StatusOK:
			fmt.Fprintf(out, "\nOK: chain verified (%d anchors checked)\n", len(anchorFiles))
			return 0
		case http.StatusConflict:
			fmt.Fprintln(out, "\nFAILED: the audit chain does not verify")
			return 1
		default:
			fmt.Fprintf(errw, "\naudit verify: gateway answered %d\n", code)
			return 2
		}
	}
	fmt.Fprintln(errw, auditUsage)
	return 2
}
