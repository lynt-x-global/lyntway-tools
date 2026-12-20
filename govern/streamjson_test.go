package govern

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
)

// A tool call's arguments are a JSON document, and a restored value lands
// inside one of its strings. Put back byte for byte, a value holding a
// quote ends the string early and the customer's tool fails on arguments
// this service broke.
func TestAValueRestoredIntoAJSONStreamStaysLegalInsideAString(t *testing.T) {
	engine, scope := streamEngine(t)

	cases := []struct {
		name string
		// value is what was substituted, exactly as it was captured.
		value string
		// want is what the tool must read once the arguments are parsed.
		want string
	}{
		{"a plain value", "priya@acme.co.uk", "priya@acme.co.uk"},
		// Captured from somewhere that was not JSON, so the quote and the
		// backslash are raw and would break the document.
		{"a raw quote", `"priya"@acme.co.uk`, `"priya"@acme.co.uk`},
		{"a raw line break", "priya\n@acme.co.uk", "priya\n@acme.co.uk"},
		{"an ampersand is not escaped for a browser that is not there", "a&b@acme.co.uk", "a&b@acme.co.uk"},
		// Captured from a JSON request body, which is the ordinary case:
		// already escaped once, and escaping it again would hand the tool
		// literal backslashes.
		{"already escaped where it was captured", `\"priya\"@acme.co.uk`, `"priya"@acme.co.uk`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			token, err := scope.Tokenize(detect.Class("pii.email"), c.value)
			if err != nil {
				t.Fatal(err)
			}
			arguments := `{"to":"` + token + `","subject":"Receipt","retries":2}`

			for _, chunk := range []int{1, 5, 200} {
				got, _, err := streamAllWith(t, engine.NewRestoringStreamGovernor(scope, WithJSONStringContext()), arguments, chunk)
				if err != nil {
					t.Fatalf("chunk %d: %v", chunk, err)
				}
				var parsed struct {
					To      string `json:"to"`
					Subject string `json:"subject"`
					Retries int    `json:"retries"`
				}
				if err := json.Unmarshal([]byte(got), &parsed); err != nil {
					t.Fatalf("chunk %d: the restored arguments are not JSON: %v\n%s", chunk, err, got)
				}
				if parsed.To != c.want || parsed.Subject != "Receipt" || parsed.Retries != 2 {
					t.Errorf("chunk %d: the tool would read %+v, want to = %q", chunk, parsed, c.want)
				}
				if strings.Contains(got, "\\u"+"0026") {
					t.Errorf("chunk %d: the value was escaped for HTML: %s", chunk, got)
				}
			}
		})
	}

	// Without the option nothing changes: prose gets the value as it is.
	token, _ := scope.Tokenize(detect.Class("pii.email"), `"priya"@acme.co.uk`)
	got, _, err := streamAllWith(t, engine.NewRestoringStreamGovernor(scope), "Write to "+token+" today.", 3)
	if err != nil || !strings.Contains(got, `Write to "priya"@acme.co.uk today.`) {
		t.Errorf("a prose stream was escaped as though it were JSON: %q (%v)", got, err)
	}
}
