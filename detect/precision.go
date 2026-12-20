package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// The checks in this file were written against one measurement: the
// detection benchmark (bench/detect) on 15 December 2026 found false alarms
// that the default policy acts on — blocked as a secret, or substituted as
// personal data. Each one was a request refused or a value altered on its
// way to a model, and none of them was what the receipt said it was.

// documentedExamples are values a vendor prints in its own documentation,
// identical for every reader on earth. Exact strings and a short list: a
// pattern here ("anything ending EXAMPLE") is a hole somebody can shape a
// real key to fit, and a missed key is a leak.
//
// The AWS values are from the IAM user guide's "Managing access keys"
// pages and the CLI configuration guide; the Stripe value is the test-mode
// secret key Stripe printed in its API reference for years. Split so that
// no scanner reading this source mistakes the source for a leak.
var documentedExamples = map[string]bool{
	"AKIA" + "IOSFODNN7" + "EXAMPLE":                          true,
	"AKIA" + "I44QH8DHB" + "EXAMPLE":                          true,
	"wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY": true,
	"je7MtGbClwBF" + "/2Zp9Utk/" + "h3yCo8nvb" + "EXAMPLEKEY": true,
	"sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc":              true,
}

// IsPlaceholder reports whether a credential-shaped value says it is not
// one: a documented example, a template, an instruction to the reader, or
// a value made of one character repeated.
//
// One definition for every surface. The CLI had a filter of its own and
// the gateway had none for most rules, so a Stripe live prefix followed by
// twenty-four x's in a README was clean in `lyntway scan` and blocked at
// the API — written out here in words, because GitHub's push protection
// reads the literal as a live key and refuses the public mirror — and the
// extension, which runs this package compiled to WebAssembly, agreed with
// the API. Now the ruleset applies it to every secret finding, so all
// three read the same line the same way.
//
// The asymmetry runs against recall, deliberately: a missed key is a leak,
// so every marker is one a random key body cannot plausibly contain —
// TestIsPlaceholder draws a hundred thousand random values of the real
// shapes and requires none of them to be refused. Short words are matched
// only as whole segments, because "fake" turns up inside random base62 far
// more often than "placeholder" does.
func IsPlaceholder(v string) bool {
	// A PEM block is judged by its own rule, which requires the structure
	// of a real key. Its body is long runs of base64 in which "AAAAAAAA" is
	// ordinary — every OpenSSH key carries it.
	if strings.HasPrefix(v, "-----BEGIN") {
		return false
	}
	if documentedExamples[v] {
		return true
	}
	lower := strings.ToLower(v)
	switch lower {
	case "password", "passwd", "secret", "token", "apikey", "api_key",
		"changeme", "hunter2", "mypassword":
		return true
	}
	for _, marker := range []string{
		// Not in any key alphabet: an elision, a template or a variable.
		"<", ">", "...", "…", "${", "{{", "}}",
		// Words long enough that a random body does not spell them.
		"example", "placeholder", "redacted", "changeme", "replaceme",
		"replace_me", "replace-me", "dummy",
		"yourkey", "your_key", "your-key", "yourapikey", "your_api", "your-api",
		"yoursecret", "your_secret", "your-secret", "yourtoken", "your_token",
		"your-token", "insert_key", "insert-key", "insertkey",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	for _, segment := range strings.FieldsFunc(lower, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		switch segment {
		case "your", "xxxx", "xxxxx", "fake", "sample":
			return true
		}
	}
	// Eight of one character running is filler — but only when the filler
	// is the body. A random key does not repeat a character eight times
	// (see notAPlaceholderKey), yet some formats do by construction: a
	// Dropbox long-lived token carries ten A's after its first eleven
	// characters, and a Twitter bearer token opens with twenty-two. Refusing
	// every run of eight dropped both, every time, once vendor rules for
	// them existed. So the runs are set aside and what is left is counted:
	// hf_xxxxxxxx… and sk_live_xxxx… leave a prefix, a real token leaves
	// forty-odd random characters.
	runes := []rune(v)
	filler, outside := false, 0
	for i := 0; i < len(runes); {
		j := i
		for j < len(runes) && runes[j] == runes[i] {
			j++
		}
		if j-i >= 8 {
			filler = true
		} else {
			outside += j - i
		}
		i = j
	}
	return filler && outside < placeholderRemainder
}

// placeholderRemainder is how many characters may stand outside the
// filler for a value still to read as a placeholder. A vendor prefix and
// a short word fit; the random part of any real token does not.
const placeholderRemainder = 20

// notPublishableJWT refuses a JWT that its issuer publishes for browsers.
//
// Supabase's anon key is a JWT signed with the project secret whose claims
// are {"iss":"supabase","role":"anon"}. Supabase prints it in the
// dashboard under "public", puts it in every quick-start's client code,
// and protects data with row-level security rather than with its secrecy.
// It was blocked as secret.jwt on every sample the benchmark planted —
// the publishable-key mistake supabase_test.go already names for
// sb_publishable_, in its older form.
//
// The check reads the claims, so the service_role key, which is the same
// shape with "role":"service_role", is still found; and it requires the
// issuer too, because "role":"anon" from anybody else is a session token
// whose meaning we do not know.
//
// Firebase has no publishable JWT to recognise: its public web key is an
// AIza… API key, and its JWTs are user ID tokens, which are sessions.
func notPublishableJWT(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return true
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return true
	}
	var claims struct {
		Iss  string `json:"iss"`
		Role string `json:"role"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return true
	}
	return !(claims.Iss == "supabase" && claims.Role == "anon")
}

// notAMachineIdentity refuses an address that belongs to software.
//
// A GCP service account's client_email sits in every service-account JSON
// a developer pastes, and was substituted as pii.email: the credential
// file came back naming an account that does not exist. A notification
// sender (noreply@github.com) is in every pasted git log. Neither is
// somebody's inbox, and a receipt that counts them as personal data says
// more than happened.
//
// A code host's per-user commit address (12345+jane@users.noreply.github.com)
// is deliberately NOT here. It looks automated and is not: each one names
// exactly one person's account, which makes it a pseudonymous identifier
// and personal data, and it is still reported as pii.email.
//
// By domain and by exact local part, never by "looks automated": a rule
// guessing at that would start refusing people. A person called
// noreplyjane is still a person.
func notAMachineIdentity(addr string) bool {
	if !notAHostServiceAccount(addr) {
		return false
	}
	lower := strings.ToLower(addr)
	local, domain, ok := strings.Cut(lower, "@")
	if !ok {
		return true
	}
	if domain == "gserviceaccount.com" || strings.HasSuffix(domain, ".gserviceaccount.com") {
		return false
	}
	switch local {
	case "noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "do_not_reply",
		"mailer-daemon":
		return false
	}
	if domain == "github.com" && local == "notifications" {
		return false
	}
	return true
}

// ibanLength is the length of an IBAN for each country that issues one:
// the SWIFT IBAN registry, plus the francophone African and other
// countries whose banks print IBANs outside it.
//
// The mod-97 check is two digits of checksum. Any run of letters and
// digits passes it for one pair of check digits in ninety-seven, so random
// keys produced "IBANs" — an Azure Search admin key beginning with two
// letters that are no country, a GitLab token beginning GR whose length no
// Greek IBAN has. The country and its fixed length are the structure that
// is not chance.
var ibanLength = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
	"BG": 22, "BH": 22, "BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22,
	"CY": 28, "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20,
	"EG": 29, "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27, "GB": 22,
	"GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HN": 28, "HR": 21,
	"HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30,
	"KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20,
	"LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20,
	"MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23,
	"PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22,
	"RU": 33, "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24,
	"SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26,
	"UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
	// Outside the registry, printed by banks all the same.
	"AO": 25, "BF": 28, "BJ": 28, "CF": 27, "CG": 27, "CI": 28, "CM": 27,
	"CV": 25, "DZ": 26, "GA": 27, "GQ": 27, "GW": 25, "IR": 26, "KM": 27,
	"MA": 28, "MG": 27, "ML": 28, "MZ": 25, "NE": 28, "SN": 28, "TD": 27,
	"TG": 28,
}

// validIBAN reports whether s is an IBAN: a country that issues them, that
// country's length, one letter case throughout, and the ISO 13616 mod-97
// check.
//
// One case in the account part when it is written without separators,
// because an unbroken IBAN is printed in capitals or typed in lower case —
// never "GR1348941ZYiNETJq1…", which is a random token. Grouped in fours it
// is somebody typing, and "Gb82 West 1234…" is allowed its capitals.
func validIBAN(s string) bool {
	compact := strings.NewReplacer(" ", "", "-", "").Replace(s)
	if len(compact) < 4 {
		return false
	}
	if n, ok := ibanLength[strings.ToUpper(compact[:2])]; !ok || n != len(compact) {
		return false
	}
	if bban := compact[4:]; compact == s && strings.ToUpper(bban) != bban && strings.ToLower(bban) != bban {
		return false
	}
	return validMod97(s)
}

// partOfLongerToken reports whether a card number, IBAN or national
// identifier found at content[start:end] is a piece of a longer token.
//
// The patterns already stop at a letter or digit on either side. What they
// did not see is a token joined by punctuation: a Twitter access token is
// a numeric id, a hyphen and forty characters; a Facebook app token is an
// id, a pipe and a secret; a Google OAuth client ID is a twelve-digit
// project number, a hyphen and thirty-two characters. Each id passes Luhn
// or Verhoeff by chance often enough to matter, and each was substituted
// as a card or an Aadhaar number — which corrupts the credential it sat in.
//
// "Joined" means sixteen or more letters and digits across one joining
// character: a token, not a label ("AMEX-", "SSN:") and not a
// pipe-delimited record, whose fields are short ("4111…|12|2028|123" is
// still a card).
//
// Two things keep this from costing the findings that are not chance.
//
// A number written in its printed groups ("4111-1111-1111-1111") is
// written as what it is, so it is still reported wherever it sits. Only
// an unbroken run of digits — the form an id takes — is refused.
//
// And for digit-only identifiers the joining characters of base64 ("+"
// and "/") do not count. Sixteen digits in a row turn up in random base64
// about once in 10^13 characters, so a card found there was put there,
// and the engine records it without substituting inside encoded data
// (govern's reply tests hold both halves of that). An IBAN is letters and
// digits, which random base64 produces constantly, and one in ninety-seven
// of those runs passes mod-97 — so for an IBAN they count.
func partOfLongerToken(class Class, content []byte, start, end int) bool {
	category := Category(class)
	switch category {
	case "card", "ssn", "aadhaar", "id":
		for _, b := range content[start:end] {
			if b == ' ' || b == '-' || b == '.' {
				return false
			}
		}
	case "iban":
	default:
		return false
	}
	const joined = 16
	isJoin := func(b byte) bool {
		switch b {
		case '-', '_', '|', '.':
			return true
		case '/', '+':
			return category == "iban"
		}
		return false
	}
	// A token's own alphabet: base64url carries "-" and "_", and a Facebook
	// app secret is often broken by one ten characters in. A record's field
	// separator ("|", ",", a space) ends the run.
	isWord := func(b byte) bool {
		return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b == '-' || b == '_'
	}
	if end+1 < len(content) && isJoin(content[end]) {
		n := 0
		for i := end + 1; i < len(content) && isWord(content[i]); i++ {
			n++
		}
		if n >= joined {
			return true
		}
	}
	if start >= 2 && isJoin(content[start-1]) {
		n := 0
		for i := start - 2; i >= 0 && isWord(content[i]); i-- {
			n++
		}
		if n >= joined {
			return true
		}
	}
	return false
}

// nhsNearMiss reports whether a phone number is a mistyped NHS number: the
// text just called it one, and its mod-11 check digit fails.
//
// An NHS number is written 3-3-4, which is the North American grouping, so
// one with a bad check digit was reported as a US phone number and
// substituted — a receipt naming a phone number nobody wrote. A valid one
// is left alone here: it is an NHS number, and until a rule of its own
// claims it (a cued, checksummed rule outranks the phone rule), reporting it
// as a phone number keeps it substituted rather than letting it through.
func nhsNearMiss(class Class, content []byte, start, end int) bool {
	if class != ClassPhone {
		return false
	}
	from := start - 32
	if from < 0 {
		from = 0
	}
	if !bytes.Contains(bytes.ToLower(content[from:start]), []byte("nhs")) {
		return false
	}
	var d []int
	for _, b := range content[start:end] {
		if b >= '0' && b <= '9' {
			d = append(d, int(b-'0'))
		}
	}
	if len(d) != 10 {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += d[i] * (10 - i)
	}
	check := 11 - sum%11
	if check == 11 {
		check = 0
	}
	return check == 10 || check != d[9]
}
