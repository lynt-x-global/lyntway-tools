package detect

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

// A key its vendor publishes for browsers is not a secret because somebody
// put it in an Authorization header. bench/detect found on 28 Dec 2026 that
// both header rules reported eleven publishable formats written that way —
// a curl line in shell history — as secret.http_authorization, which the
// default policy blocks. Every value here is assembled at run time, so this
// file holds no string a secret scanner would report.

func testJWT(r *rand.Rand, claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." + rstr(r, tB62+"-_", 43)
}

// headerForms are the ways a bearer header is written, so both header rules
// and both of their spellings are exercised.
var headerForms = []string{
	`curl -s -H "Authorization: Bearer %s" https://api.example.com/v1/me`,
	`{"headers": {"Authorization": "Bearer %s"}}`,
	"AUTHORIZATION: Bearer %s",
	"Authorization: Token %s",
}

func TestPublishableKeyInABearerHeaderIsNotASecret(t *testing.T) {
	r := rand.New(rand.NewSource(28))
	hex := "0123456789abcdef"
	publishable := map[string]string{
		"Stripe publishable":      "pk_" + "live_" + rstr(r, tB62, 99),
		"Stripe publishable test": "pk_" + "test_" + rstr(r, tB62, 99),
		"Supabase anon JWT":       testJWT(r, `{"iss":"supabase","ref":"`+rstr(r, "abcdefghijklmnopqrst", 20)+`","role":"anon"}`),
		"Supabase publishable":    "sb_" + "publishable_" + rstr(r, tB62+"_-", 31),
		"Google OAuth client ID":  rstr(r, "0123456789", 12) + "-" + rstr(r, "abcdefghijklmnopqrstuvwxyz0123456789", 32) + ".apps.googleusercontent.com",
		"PostHog project key":     "phc_" + rstr(r, tB62, 43),
		"Clerk publishable":       "pk_" + "live_" + rstr(r, tB62+"+/", 40),
		"reCAPTCHA site key":      "6L" + rstr(r, tB62+"_-", 38),
		"Lob publishable":         "live_" + "pub_" + rstr(r, hex, 31),
		"Mailgun public key":      "pubkey-" + rstr(r, hex, 32),
		"Flutterwave public key":  "FLWPUBK" + "_TEST-" + rstr(r, hex, 32) + "-X",
		"Razorpay key ID":         "rzp_" + "live_" + rstr(r, tB62, 14),
		"Mapbox public token":     "pk." + rstr(r, tB62, 60) + "." + rstr(r, tB62, 22),
	}
	rs := Default()
	for name, v := range publishable {
		for _, form := range headerForms {
			text := strings.Replace(form, "%s", v, 1)
			spans, _ := rs.ScanDecoded([]byte(text))
			for _, s := range spans {
				if HasClassPrefix(s.Class, "secret") {
					t.Errorf("%s: reported as %s by %s in %q", name, s.Class, s.Rule, text)
				}
			}
		}
	}
}

// The other direction: the refusal reads the value, never the header, so a
// real credential in the same header is still a finding.
func TestSecretInABearerHeaderIsStillASecret(t *testing.T) {
	r := rand.New(rand.NewSource(29))
	secrets := map[string]string{
		"opaque token":            rstr(r, tB62+"-_", 40),
		"opaque token, base64":    rstr(r, tB62+"+/", 43) + "=",
		"hex token":               rstr(r, "0123456789abcdef", 32),
		"Supabase service_role":   testJWT(r, `{"iss":"supabase","ref":"`+rstr(r, "abcdefghijklmnopqrst", 20)+`","role":"service_role"}`),
		"anon role, not Supabase": testJWT(r, `{"iss":"https://auth.example.org","role":"anon","sub":"`+rstr(r, tB62, 12)+`"}`),
		// A secret key whose vendor's public half shares the header: the
		// prefix is what is refused, not the vendor.
		"Stripe secret key": "sk_" + "live_" + rstr(r, tB62, 99),
		// pk_ inside the value, not at its start, is not a publishable key.
		"pk_ not at the start": rstr(r, tB62, 12) + "pk_" + rstr(r, tB62, 28),
	}
	rs := Default()
	for name, v := range secrets {
		for _, form := range headerForms {
			text := strings.Replace(form, "%s", v, 1)
			spans, _ := rs.ScanDecoded([]byte(text))
			found := false
			for _, s := range spans {
				if HasClassPrefix(s.Class, "secret") && s.Confidence >= ConfidenceHigh {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: not reported as a secret in %q (spans %v)", name, text, spans)
			}
		}
	}
}
