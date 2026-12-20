package detect

import (
	"encoding/base64"
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

// The false alarms the detection benchmark (bench/detect) found that the
// default policy acts on: each one was blocked or substituted, so each was
// a request that broke or a value that came back altered. Every value here
// is built at test time — a key-shaped literal in a public repository is a
// finding for every other scanner that reads it.

// fixtureRand is deterministic so a failure names the same value twice.
func fixtureRand() *rand.Rand { return rand.New(rand.NewSource(20261215)) }

func fxRand(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

const (
	fxAlnum      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	fxUpperDigit = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	fxLowerDigit = "abcdefghijklmnopqrstuvwxyz0123456789"
	fxBase64url  = fxAlnum + "-_"
)

// fxLuhn appends the digit that makes body pass Luhn.
func fxLuhn(body string) string {
	for d := 0; d <= 9; d++ {
		if c := body + strconv.Itoa(d); validLuhn(c) {
			return c
		}
	}
	panic("unreachable")
}

// fxIBAN builds a mod-97-valid IBAN for any two letters and body.
func fxIBAN(country, bban string) string {
	for cc := 2; cc <= 98; cc++ {
		v := country + fxTwoDigits(cc) + bban
		if validMod97(v) {
			return v
		}
	}
	panic("no check digits for " + country)
}

func fxTwoDigits(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func fxJWT(r *rand.Rand, payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(payload)) + "." + fxRand(r, fxBase64url, 43)
}

func fxClassesIn(rs *Ruleset, text string) []Class {
	var out []Class
	for _, sp := range rs.Scan([]byte(text)) {
		out = append(out, sp.Class)
	}
	return out
}

func fxCheck(t *testing.T, rs *Ruleset, text string, want Class) {
	t.Helper()
	got := fxClassesIn(rs, text)
	if want == "" {
		if len(got) != 0 {
			t.Errorf("found %v in %q, wanted nothing", got, text)
		}
		return
	}
	for _, c := range got {
		if c == want {
			return
		}
	}
	t.Errorf("wanted %s in %q, found %v", want, text, got)
}

// Supabase's anon key is a JWT that Supabase prints in its dashboard for
// the browser. It was blocked as secret.jwt on every sample, which is the
// publishable-key mistake supabase_test.go already names for sb_publishable_.
func TestPublishableJWTIsNotASecret(t *testing.T) {
	rs, r := Default(), fixtureRand()
	ref := fxRand(r, "abcdefghijklmnopqrstuvwxyz", 20)
	for _, c := range []struct {
		name, text string
		want       Class
	}{
		{"supabase anon key", "NEXT_PUBLIC_SUPABASE_ANON_KEY=" + fxJWT(r, `{"iss":"supabase","ref":"`+ref+`","role":"anon","iat":1700000000,"exp":2000000000}`), ""},
		{"supabase anon key, older claim order", `const supabaseKey = "` + fxJWT(r, `{"role":"anon","iss":"supabase","iat":1700000000}`) + `"`, ""},
		{"supabase service_role key is still a secret", "SUPABASE_SERVICE_ROLE_KEY=" + fxJWT(r, `{"iss":"supabase","ref":"`+ref+`","role":"service_role","iat":1700000000}`), ClassJWT},
		{"an anon role from anyone else is still a session token", "token " + fxJWT(r, `{"iss":"https://auth.example.com","role":"anon","sub":"42"}`), ClassJWT},
		{"a user's session token", "Authorization: Bearer " + fxJWT(r, `{"sub":"1234567890","name":"Jane","iat":1516239022}`), ClassJWT},
	} {
		t.Run(c.name, func(t *testing.T) { fxCheck(t, rs, c.text, c.want) })
	}
}

// A vendor's documented example value is printed in that vendor's own
// documentation and identical for everyone on earth. AWS's example access
// key was blocked as secret.aws_access_key.
func TestDocumentedExampleValuesAreNotFindings(t *testing.T) {
	rs, r := Default(), fixtureRand()
	for _, c := range []struct {
		name, text string
		want       Class
	}{
		{"aws example access key id", "aws_access_key_id = " + "AKIA" + "IOSFODNN7" + "EXAMPLE", ""},
		{"aws second example access key id", "AWS_ACCESS_KEY_ID=" + "AKIA" + "I44QH8DHB" + "EXAMPLE", ""},
		{"aws example secret key", "aws_secret_access_key = " + "wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY", ""},
		{"stripe's documented test key", "Stripe.api_key = '" + "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc" + "'", ""},
		{"a random aws key id is still a key", "aws_access_key_id = AKIA" + fxRand(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16), ClassAWSAccessKey},
		{"a random stripe key is still a key", "sk_" + "live_" + fxRand(r, fxAlnum, 24), ClassStripeKey},
	} {
		t.Run(c.name, func(t *testing.T) { fxCheck(t, rs, c.text, c.want) })
	}
}

// A value that says it is a placeholder is not a credential, wherever it
// is read. The CLI filtered these and the gateway blocked them, so the same
// README line was clean on a laptop and refused at the API.
func TestPlaceholderShapedCredentialsAreNotFindings(t *testing.T) {
	rs := Default()
	for _, c := range []struct {
		name, text string
	}{
		{"x-filled stripe key", "STRIPE_SECRET_KEY=" + "sk_" + "live_" + strings.Repeat("x", 24)},
		{"capital-X stripe key", "sk_" + "test_" + strings.Repeat("X", 30)},
		{"zero-filled restricted key", "rk_" + "live_" + strings.Repeat("0", 24)},
		{"repeated github token", "gh" + "p_" + strings.Repeat("a", 36)},
		{"stripe key that says what it is", "sk_" + "live_" + "YOURSECRETKEYHERE0123456789"},
		{"anthropic key that says what it is", "sk-" + "ant-" + "api03-YOUR-KEY-HERE-" + strings.Repeat("0", 4) + "abcd1234"},
	} {
		t.Run(c.name, func(t *testing.T) { fxCheck(t, rs, c.text, "") })
	}
}

func TestIsPlaceholder(t *testing.T) {
	r := fixtureRand()
	for _, v := range []string{
		"your-api-key-here", "YOUR_API_KEY", "<your-key>", "sk-...", "${OPENAI_API_KEY}",
		"{{ api_key }}", "changeme", "replace-me", "sk_live_" + strings.Repeat("x", 24),
		"example-token-123", "REDACTED", "dummy_secret_value", "password",
		"AKIA" + "IOSFODNN7" + "EXAMPLE", "abc…xyz",
		// Filler that is the body, behind a prefix or a short word.
		"hf_" + strings.Repeat("x", 30), "ghp_" + strings.Repeat("0", 36),
		"AKIA" + strings.Repeat("X", 16), "my-token-" + strings.Repeat("a", 24),
	} {
		if !IsPlaceholder(v) {
			t.Errorf("IsPlaceholder(%q) = false, want true", v)
		}
	}
	// Random values, many of them, so a marker that collides with real key
	// bodies shows up here rather than as a missed key in production.
	for i := 0; i < 20000; i++ {
		for _, v := range []string{
			"sk_" + "live_" + fxRand(r, fxAlnum, 24),
			"sk-" + "proj-" + fxRand(r, fxBase64url, 48),
			"AKIA" + fxRand(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
			fxRand(r, fxAlnum+"/+", 40),
			"lynt_sk_" + fxRand(r, "abcdefghijklmnopqrstuvwxyz234567", 32),
			// Formats with a run of one character by construction. Every run
			// of eight was once refused, and both of these went unreported.
			fxRand(r, "abcdefghijklmnopqrstuvwxyz0123456789", 11) + strings.Repeat("A", 10) + fxRand(r, fxBase64url, 43),
			strings.Repeat("A", 22) + fxRand(r, fxAlnum, 90),
		} {
			if IsPlaceholder(v) {
				t.Fatalf("IsPlaceholder(%q) = true for a random value", v)
			}
		}
	}
}

// Machine identities are not people. A GCP service account's client_email
// was tokenised as pii.email twenty times in one benchmark run, which
// rewrites the service-account JSON it sits in into one that names an
// account that does not exist.
func TestMachineIdentitiesAreNotPersonalEmail(t *testing.T) {
	rs := Default()
	for _, c := range []struct {
		name, text string
		want       Class
	}{
		{"gcp service account", `{"type":"service_account","client_email":"deploy@acme-prod.iam.gserviceaccount.com"}`, ""},
		{"gcp default compute account", "123456789012-compute@developer.gserviceaccount.com", ""},
		{"app engine default account", "acme-prod@appspot.gserviceaccount.com", ""},
		{"github noreply", "From: noreply@github.com", ""},
		{"github notifications", "notifications@github.com", ""},
		// Per-user, so it identifies one person: personal data, still found.
		{"a github user's noreply address is still a person", "Author: Jane <12345678+janedoe@users.noreply.github.com>", ClassEmail},
		{"no-reply anywhere", "sent by no-reply@accounts.google.com", ""},
		{"donotreply anywhere", "DoNotReply@billing.example.com", ""},
		{"a host:port after a split url", `"XzXM@mysql.internal:3306/app"`, ""},
		{"a person is still a person", "contact jane.doe@acme.com today", ClassEmail},
		{"a person whose name starts noreply is still a person", "noreplyjane@acme.com", ClassEmail},
		{"a person at a gmail address", "jane.doe@gmail.com", ClassEmail},
		{"a person followed by a colon", "write to jane@acme.com: she knows", ClassEmail},
	} {
		t.Run(c.name, func(t *testing.T) { fxCheck(t, rs, c.text, c.want) })
	}
}

// An NHS number that fails its own check digit was reported as a US phone
// number, because 3-3-4 is the NANP grouping; and a Google OAuth client
// ID's twelve-digit project number was reported as an Aadhaar number.
func TestNearMissIdentifiersAreNotOtherClasses(t *testing.T) {
	rs, r := Default(), fixtureRand()

	// A twelve-digit project number that passes Verhoeff, so only the
	// context can refuse it.
	body := "9" + fxRand(r, "0123456789", 10)
	d, _ := VerhoeffCheckDigit(body)
	project := body + strconv.Itoa(d)
	clientID := project + "-" + fxRand(r, fxLowerDigit, 32) + ".apps.googleusercontent.com"

	aadhaarBody := "2" + fxRand(r, "0123456789", 10)
	ad, _ := VerhoeffCheckDigit(aadhaarBody)
	aadhaar := aadhaarBody + strconv.Itoa(ad)

	// A valid NHS number is still personal data and must still be found,
	// whichever rule claims it: the guard refuses only the near miss.
	valid := ""
	for valid == "" {
		body := "4" + fxRand(r, "0123456789", 2) + "5" + fxRand(r, "0123456789", 5)
		sum := 0
		for i := 0; i < 9; i++ {
			sum += int(body[i]-'0') * (10 - i)
		}
		if check := (11 - sum%11) % 11; check < 10 {
			valid = body + strconv.Itoa(check)
		}
	}
	labelled := "NHS number: " + valid[:3] + " " + valid[3:6] + " " + valid[6:]
	if spans := rs.Scan([]byte(labelled)); len(spans) == 0 || !HasClassPrefix(spans[0].Class, "pii") {
		t.Errorf("a valid NHS number went unreported in %q: %v", labelled, spans)
	}

	for _, c := range []struct {
		name, text string
		want       Class
	}{
		{"nhs number with a bad check digit", "their NHS number is 963 666 5738, and they want the account closed.", ""},
		{"nhs no. label", "NHS No: 963-666-5738", ""},
		{"nhs number column", `{"customer_id": 2060, "nhs_number": "481 532 9746"}`, ""},
		{"google oauth client id", `const googleClientId = "` + clientID + `"`, ""},
		{"a us phone number is still a phone number", "call me on 512-555-0148 tomorrow", ClassPhone},
		{"an aadhaar number is still one", "Aadhaar: " + aadhaar[:4] + " " + aadhaar[4:8] + " " + aadhaar[8:], ClassINAadhaar},
	} {
		t.Run(c.name, func(t *testing.T) { fxCheck(t, rs, c.text, c.want) })
	}
}

// A run of digits inside a longer token is part of that token. Twitter
// access tokens and Facebook app tokens begin with a numeric id that
// passes Luhn one time in ten; random keys contain stretches that pass
// mod-97 for some two letters often enough to show up in a benchmark.
func TestDigitsInsideALongerTokenAreNotCardsOrIBANs(t *testing.T) {
	rs, r := Default(), fixtureRand()

	twitterID := fxLuhn("4" + fxRand(r, "0123456789", 14))
	facebookID := fxLuhn("1" + fxRand(r, "0123456789", 13))
	gbIBAN := fxIBAN("GB", "WEST"+fxRand(r, "0123456789", 14))
	unknownCountry := fxIBAN("JZ", fxRand(r, fxUpperDigit, 28))
	wrongLength := fxIBAN("GR", fxRand(r, "0123456789", 7)+fxRand(r, fxAlnum, 18))
	card := fxLuhn("4" + fxRand(r, "0123456789", 14))

	for _, c := range []struct {
		name, text string
		want       Class
	}{
		{"twitter access token", "TWITTER_ACCESS_TOKEN=" + twitterID + "-" + fxRand(r, fxAlnum, 40), "secret.twitter_token"},
		{"facebook app token", "here is my Facebook app access token: " + facebookID + "|" + fxRand(r, fxAlnum, 10) + "-" + fxRand(r, fxAlnum, 21), "secret.facebook_token"},
		{"iban-valid run inside base64", "ops_" + fxRand(r, fxAlnum, 24) + "/" + gbIBAN + "+" + fxRand(r, fxAlnum, 24), ""},
		{"two letters that are no country", "admin key " + unknownCountry + " and it fails", ""},
		{"a country with the wrong length", `api_key="` + wrongLength + `"`, "secret.generic_api_key"},
		{"a mixed-case run is not an iban", fxIBAN("GB", "WeSt"+fxRand(r, "0123456789", 14)), ""},
		{"a card is still a card", "card " + card + " exp 12/28", ClassCreditCard},
		{"a pipe-delimited card dump is still a card", card + "|12|2028|123", ClassCreditCard},
		{"a hyphen-grouped card is still a card", "card " + card[:4] + "-" + card[4:8] + "-" + card[8:12] + "-" + card[12:], ClassCreditCard},
		{"a spaced iban is still an iban", "IBAN " + gbIBAN[:4] + " " + gbIBAN[4:8] + " " + gbIBAN[8:12] + " " + gbIBAN[12:16] + " " + gbIBAN[16:20] + " " + gbIBAN[20:], ClassIBAN},
		{"an unspaced iban is still an iban", "pay to " + gbIBAN, ClassIBAN},
		{"a lowercase iban is still an iban", "pay to " + strings.ToLower(gbIBAN), ClassIBAN},
	} {
		t.Run(c.name, func(t *testing.T) {
			fxCheck(t, rs, c.text, c.want)
			// A token is reported as the token it is; what must never
			// happen is the digits inside it also reading as a card or
			// an account number.
			if c.want == ClassCreditCard || c.want == ClassIBAN {
				return
			}
			for _, got := range fxClassesIn(rs, c.text) {
				if got == ClassCreditCard || got == ClassIBAN {
					t.Errorf("found %s inside a longer token in %q", got, c.text)
				}
			}
		})
	}
}
