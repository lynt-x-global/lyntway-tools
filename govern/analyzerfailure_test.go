package govern

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// An analyzer is an interface a customer may implement, and whatever its
// error says was signed into the receipt as the component's detail. The
// acceptance walk of December 2026 found a deployment's internal host,
// address and port there. Whatever an analyzer returns, the receipt carries
// one of a few fixed sentences and the error itself goes to the operator.
func TestAnAnalyzersErrorTextNeverReachesTheReceipt(t *testing.T) {
	const raw = `Post "http://host.docker.internal:9460/scan": dial tcp 192.168.65.254:9460: connect: connection refused`
	cases := []struct {
		name string
		err  error
		want AnalyzerFailure
	}{
		{"an error nobody classified", errors.New(raw), AnalyzerFailed},
		{"a deadline", fmt.Errorf("calling %s: %w", "http://10.1.2.3:9460/scan", context.DeadlineExceeded), AnalyzerTimedOut},
		{"a connection that could not be made", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}, AnalyzerUnreachable},
		{"the analyzer's own classification", &AnalyzerError{Reason: AnalyzerAnsweredError, Err: errors.New(raw)}, AnalyzerAnsweredError},
		// A reason of the analyzer's own wording is free text again.
		{"a classification that is not one of ours", &AnalyzerError{Reason: AnalyzerFailure("down at 10.1.2.3:9460"), Err: errors.New(raw)}, AnalyzerFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &fakeAnalyzer{name: "presidio", health: receipt.HealthHealthy, err: tc.err}
			signer, err := receipt.GenerateEd25519Signer("test-key-1")
			if err != nil {
				t.Fatal(err)
			}
			var told []AnalyzerFailureEvent
			e, err := New(Config{Signer: signer, Analyzers: []Analyzer{a},
				OnAnalyzerFailure: func(ev AnalyzerFailureEvent) { told = append(told, ev) }})
			if err != nil {
				t.Fatal(err)
			}
			res, err := e.Govern(req("rcpt_detail", "mail priya@acme.co.in", testScope(t)))
			if err != nil {
				t.Fatal(err)
			}
			var detail string
			for _, c := range res.Receipt.Governance.Detector.Components {
				if c.Name == "presidio" {
					detail = c.Detail
				}
			}
			if detail != string(tc.want) {
				t.Errorf("the signed detail is %q, want %q", detail, tc.want)
			}
			signed, err := json.Marshal(res.Receipt)
			if err != nil {
				t.Fatal(err)
			}
			// ":9460", not "9460": four digits turn up by chance in the
			// hex of a digest about one receipt in seven hundred, which
			// failed the deploy's own tests for a leak that was not there.
			// An address in an error always carries the colon.
			for _, leak := range []string{"host.docker.internal", "192.168.65.254", "10.1.2.3", ":9460", "http://", "dial tcp", "connection refused"} {
				if strings.Contains(string(signed), leak) {
					t.Errorf("the signed receipt contains %q: %s", leak, signed)
				}
			}
			if len(told) != 1 || told[0].Err != tc.err || told[0].ReceiptID != "rcpt_detail" ||
				told[0].ChainID != res.Receipt.Chain.ID || told[0].Analyzer != "presidio" || told[0].Reason != tc.want {
				t.Errorf("the operator was not handed the error beside its receipt: %+v", told)
			}
		})
	}
}
