package main

import (
	"strings"
	"testing"
)

// VERIFIED over a receipt a deployment signed for itself is true and easy
// to over-read. The line a reader decides on says what such a key can show,
// and a key named any other way gets no note rather than a promotion.
func TestTheVerifierSaysWhenAKeySignedForItself(t *testing.T) {
	for _, tc := range []struct {
		keyID, want string
	}{
		{"selfhosted-3c1f00aa11bb22cc", "a self-hosted deployment generated for itself"},
		{"local-3c1f00aa11bb22cc", "one machine generated for itself"},
	} {
		r, res := signedReceipt(t, nil)
		res.KeyID = tc.keyID
		text := captureStdout(t, func() { report(false, res, r, nil) })
		if !strings.Contains(text, tc.want) || !strings.Contains(text, "not that Lyntway did") {
			t.Errorf("%s: the output does not say who signed it:\n%s", tc.keyID, text)
		}
		if js := captureStdout(t, func() { report(true, res, r, nil) }); !strings.Contains(js, `"signer_note"`) {
			t.Errorf("%s: the JSON output carries no signer note:\n%s", tc.keyID, js)
		}
	}
	r, res := signedReceipt(t, nil)
	if text := captureStdout(t, func() { report(false, res, r, nil) }); strings.Contains(text, "generated for itself") {
		t.Errorf("a key with neither prefix was described as self-signed:\n%s", text)
	}
}
