package detect

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Vendor breadth: the credential formats a benchmark run on 15 Dec 2026
// found this ruleset did not recognise at all.
//
// bench/detect plants 299 credential formats. This ruleset caught 77 of
// them, and on those 77 it caught 99.6% of the samples — so the gap was
// never depth, it was that a GitLab token, a Vault token or a Databricks
// token matched no rule whatever. The rules in the rules_vendors_*.go
// files close that, in three tiers that make three different claims:
//
//   - rules_vendors_prefixed.go: the value carries a prefix or a
//     structure its issuer allocated (glpat-, hvs., dapi…). The value
//     alone is the evidence. Exact or High.
//   - rules_vendors_keyword.go: the vendor's format is generic — thirty-two
//     hex characters, a UUID — so the value is reported only beside a
//     name that says whose it is (CONFLUENT_API_SECRET=, "my Okta API
//     token is"). High, because the name and an exact shape together are
//     as specific as a prefix; never on the value alone.
//   - rules_vendors_context.go: credentials found by where they sit rather
//     than whose they are — an Authorization header, curl -u, a
//     Kubernetes Secret, a password assignment. The vendor is not named
//     because it cannot be known, and the generic ones are Moderate, so
//     the default policy records them and does not block on them.
//
// # Why the classes are strings in tables, not constants in rules.go
//
// There are more than a hundred of them, and rules.go is edited by several
// people at once. Each table row carries its class and its label together,
// so a class cannot exist without a name (TestEveryRuleClassHasAName) and
// adding a vendor touches one line in one file. The string is what a
// receipt carries, which is the identifier that matters; nothing outside
// this package needs a constant for a class it only displays.
//
// # Format knowledge from gitleaks
//
// Many of the formats here — prefixes, alphabets, lengths — were learned
// from gitleaks' default configuration, which is MIT-licensed. The
// expressions were rewritten for this engine (RE2, a "target" group, a
// named validator) rather than copied, but the knowledge is theirs and is
// credited as their licence asks:
//
//	gitleaks — https://github.com/gitleaks/gitleaks
//	MIT License
//
//	Copyright (c) 2019 Zachary Rice
//
//	Permission is hereby granted, free of charge, to any person obtaining a
//	copy of this software and associated documentation files (the
//	"Software"), to deal in the Software without restriction, including
//	without limitation the rights to use, copy, modify, merge, publish,
//	distribute, sublicense, and/or sell copies of the Software, and to
//	permit persons to whom the Software is furnished to do so, subject to
//	the following conditions:
//
//	The above copyright notice and this permission notice shall be included
//	in all copies or substantial portions of the Software.
//
//	THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
//	OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//	MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
//	IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
//	CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
//	TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
//	SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
//
// TruffleHog's detectors are AGPL and none of their source was read for
// this; a format known only from TruffleHog is not here.

// breadthRules is every rule from the rules_vendors_*.go tables.
func breadthRules() []Rule {
	out := prefixedVendorRules()
	out = append(out, keyedVendorRules()...)
	return append(out, contextCredentialRules()...)
}

// breadthLabels is filled from the tables at package initialisation, so a
// row's label lives beside its pattern.
//
// Merged into classLabels rather than consulted separately so that Label,
// Labels and the console's copy of the table all see one map. A class
// named twice must be named the same way both times; the test for that is
// TestABreadthClassHasOneName.
func init() {
	for class, name := range breadthLabels() {
		if _, exists := classLabels[class]; !exists {
			classLabels[class] = name
		}
	}
}

func breadthLabels() map[Class]string {
	out := map[Class]string{}
	for _, r := range prefixedVendorTable {
		if r.Label != "" {
			out[r.Class] = r.Label
		}
	}
	for _, r := range keyedVendorTable {
		if r.Label != "" {
			out[r.Class] = r.Label
		}
	}
	for class, name := range contextCredentialLabels {
		out[class] = name
	}
	return out
}

// mustCompile is regexp.MustCompile with the rule's ID in the panic, so a
// bad row is named rather than found by bisecting a table.
func mustCompile(id, pattern string) *regexp.Regexp {
	re, err := regexp.Compile(pattern)
	if err != nil {
		panic("detect: rule " + id + ": " + err.Error())
	}
	return re
}

// ---- validators -------------------------------------------------------
//
// Every one is a named function: the ruleset digest names a validator by
// its symbol, and a closure has no stable one.

// notADocumentedKey is notAPlaceholderKey plus the word every vendor's
// documentation uses to fill a key-shaped example.
//
// notAPlaceholderKey compares delimited segments, so glpat-EXAMPLEEXAMPLE…
// — one segment, not the word — passed it and was reported as a GitLab
// token. A random body contains "example" by chance about as often as it
// spells any other seven letters, which is never.
func notADocumentedKey(v string) bool {
	if strings.Contains(strings.ToLower(v), "example") {
		return false
	}
	return notAPlaceholderKey(v)
}

// mixedKey is notADocumentedKey for a format whose alphabet is wide enough
// that a real value always mixes letters and digits. A value of letters
// alone is a word, an identifier or a name; one of digits alone is a
// number.
func mixedKey(v string) bool {
	if !notADocumentedKey(v) {
		return false
	}
	letter, digit := false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letter = true
		}
	}
	return letter && digit
}

// mixedCaseKey is mixedKey for an alphabet of both cases: a random value
// of forty base62 characters holds a capital, a small letter and a digit
// essentially always, and an identifier or a hash does not.
func mixedCaseKey(v string) bool {
	if !mixedKey(v) {
		return false
	}
	return strings.ToLower(v) != v && strings.ToUpper(v) != v
}

// base64OfJWT reports whether a base64 string decodes to a JWT: three
// dot-separated parts, the first two opening with the encoding of a JSON
// object. A string that only happens to begin ZXlK decodes to something
// else.
func base64OfJWT(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
		if err != nil {
			return false
		}
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	return len(parts) == 3 && strings.HasPrefix(parts[0], "eyJ") &&
		strings.HasPrefix(parts[1], "eyJ") && len(parts[2]) >= 10
}

// twitterBearer checks an app-only bearer token after its run of A's,
// which is part of the format and would fail every other validator here.
func twitterBearer(v string) bool {
	tail := strings.TrimLeft(v, "A")
	return len(tail) >= 30 && plausibleKeyedSecret(tail)
}

// placeholderWords are the fillers a person types where a secret will go.
// Compared as substrings of the lowercased value, so each must be long
// enough not to turn up in random text: four characters of a 36-letter
// alphabet appear by chance in about one value in fifty thousand.
var placeholderWords = []string{
	"example", "xxxx", "your", "placeholder", "changeme", "change_me",
	"change-me", "redacted", "dummy", "sample", "replace", "insert",
	"secret_here", "key_here", "token_here", "****", "....",
}

func hasPlaceholderWord(v string) bool {
	lower := strings.ToLower(v)
	for _, w := range placeholderWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// longRun reports a run of n or more identical characters. A random value
// of the lengths here repeats a character eight times running with
// probability far below one in a billion; a hand-typed filler always does.
func longRun(v string, n int) bool {
	run, last := 0, -1
	for i := 0; i < len(v); i++ {
		if int(v[i]) == last {
			run++
			if run >= n {
				return true
			}
			continue
		}
		last, run = int(v[i]), 1
	}
	return false
}

// plausibleKeyedSecret checks a value that a keyword rule found beside a
// vendor's name.
//
// The name already says what it is, so this only has to refuse what a
// person writes where a secret will go: a placeholder, a run of one
// character, a word. A random value of these alphabets mixes letters and
// digits; a value without both is a name or a number.
//
// The run limit is twelve, not notAPlaceholderKey's eight, because one
// vendor's real format has ten: a Dropbox long-lived token carries
// AAAAAAAAAA in the middle of it by construction.
func plausibleKeyedSecret(v string) bool {
	if hasPlaceholderWord(v) || longRun(v, 12) {
		return false
	}
	// notAPlaceholderKey's segment test — sk-local-test-0123456789 has the
	// segments "local" and "test" — applies here too; its run test is the
	// one relaxed above, so its verdict counts only where there is no run.
	if !longRun(v, 8) && !notAPlaceholderKey(v) {
		return false
	}
	letter, digit := false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letter = true
		}
	}
	return letter && digit
}
