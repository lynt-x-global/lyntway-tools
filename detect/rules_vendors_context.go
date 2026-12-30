package detect

import (
	"encoding/base64"
	"math"
	"regexp"
	"strings"
)

// Credentials found by where they sit rather than whose they are.
//
// Each of these is a place a secret is written whatever the vendor: an
// Authorization header, curl's --user, a Kubernetes Secret's data block, a
// NuGet feed's ClearTextPassword, a password or an API key assigned to a
// variable. The vendor is not named because it cannot be known from the
// line, and the class says so.
//
// # Two confidences, on purpose
//
// Where the place is unambiguous — a header, a curl flag, a Kubernetes
// Secret — the rule is High and the default policy blocks, as it does for
// a vendor key: the line says in its own syntax that this is a credential.
//
// Where the place is only a variable's name — api_key = "…", password: …
// — the rule is Moderate, which the default policy records and does not
// act on. A name is a weaker witness than a header: test fixtures assign
// realistic strings to variables called password, and a block or a
// substitution there would break somebody's work over a value that may be
// nothing. The finding is still made and still on the receipt.
var contextCredentialLabels = map[Class]string{
	classHTTPAuthorization: "Credential in an HTTP Authorization header",
	classPassword:          "Password",
	classGenericAPIKey:     "API key or secret (vendor not named)",
	classSymmetricKey:      "Encryption or signing key",
	classKubernetesSecret:  "Kubernetes Secret value",
	classFreemiusKey:       "Freemius secret key",
}

const (
	classHTTPAuthorization Class = "secret.http_authorization"
	classPassword          Class = "secret.password"
	classGenericAPIKey     Class = "secret.generic_api_key"
	classSymmetricKey      Class = "secret.symmetric_key"
	classKubernetesSecret  Class = "secret.kubernetes_secret"
	classFreemiusKey       Class = "secret.freemius_key"
)

// assignSep is what stands between a name and its value in every config
// language and in code: an optional closing quote, then =, :, := or =>,
// then an optional opening quote. Never a newline.
const assignSep = "[\"'`\\]]?[ \\t]*(?::=|=>|[:=])[ \\t]*[\"'`]?"

func contextCredentialRules() []Rule {
	rules := []Rule{
		{
			// curl -u user:password on one command line. The password is
			// the span; the user is context.
			ID:    "curl-user-password",
			Class: classPassword,
			Pattern: mustCompile("curl-user-password",
				`curl[ \t](?:[^\n]*?[ \t])?(?:-u|--user)(?:[ \t]+|=)?["']?[^\s:"'$]{1,64}:(?P<target>[^\s"']{4,128})`),
			Confidence: ConfidenceHigh,
			Validate:   realURLPassword,
			Prefilter:  []string{"curl"},
			Priority:   85,
		},
		{
			// NuGet keeps a feed's password in nuget.config in clear text
			// under exactly this key.
			ID:    "nuget-cleartext-password",
			Class: classPassword,
			Pattern: mustCompile("nuget-cleartext-password",
				`<add[ \t]+key=["']ClearTextPassword["'][ \t]+value=["'](?P<target>[^"'\s]{4,128})["']`),
			Confidence: ConfidenceHigh,
			Validate:   realURLPassword,
			Prefilter:  []string{"ClearTextPassword"},
			Priority:   85,
		},
		{
			// A GitLab session cookie is a logged-in browser session.
			ID:         "gitlab-session-cookie",
			Class:      "secret.gitlab_token",
			Pattern:    mustCompile("gitlab-session-cookie", `_gitlab_session=(?P<target>[0-9a-z]{32})(?:[^0-9a-z]|$)`),
			Confidence: ConfidenceHigh,
			Validate:   mixedKey,
			Prefilter:  []string{"_gitlab_session="},
			Priority:   90,
		},
		{
			// Freemius's WordPress SDK is configured with a PHP array, and
			// its secret key has the same sk_ as Stripe's without the
			// live_/test_ — so it is found by the array key, not the value.
			ID:    "freemius-secret-key",
			Class: classFreemiusKey,
			Pattern: mustCompile("freemius-secret-key",
				`["']secret_key["'][ \t]*=>[ \t]*["'](?P<target>sk_[^\s"']{29})["']`),
			Confidence: ConfidenceExact,
			Validate:   notADocumentedKey,
			Prefilter:  []string{"secret_key"},
			Priority:   100,
		},
		{
			// A Kubernetes Secret's data block holds base64 of the real
			// values, so anybody with the manifest holds the secrets.
			//
			// The first value only. RE2 has no way to keep matching inside a
			// block it has already passed, and reporting the block whole
			// would put the key names into the span, so a substitution would
			// rewrite the manifest into something that no longer applies.
			// The receipt says a Secret was carried, which is what a
			// reviewer needs; the count understates a multi-key Secret.
			ID:    "kubernetes-secret-data",
			Class: classKubernetesSecret,
			Pattern: mustCompile("kubernetes-secret-data",
				`kind:[ \t]*["']?Secret["']?[ \t]*\r?\n(?:[^\n]*\n){0,30}?[ \t]*data:[ \t]*\r?\n(?:[ \t]+[A-Za-z0-9_.\-]+:[^\n]*\n){0,30}?[ \t]+[A-Za-z0-9_.\-]+:[ \t]*["']?(?P<target>[A-Za-z0-9+/]{8,}={0,2})["']?[ \t]*(?:\r?\n|$)`),
			Confidence: ConfidenceHigh,
			Validate:   kubernetesSecretValue,
			Prefilter:  []string{"Secret"},
			Priority:   85,
		},
		{
			// A private key inside a JSON string inside another JSON string
			// — a service-account file pasted into a config value — has its
			// line breaks written as a backslash, an escaped backslash and
			// an n. The private-key rule reads one level of escaping.
			ID:    "private-key-double-escaped",
			Class: ClassPrivateKey,
			Pattern: mustCompile("private-key-double-escaped",
				`-----BEGIN `+pkKind+`-----(?:\\\\n[A-Za-z0-9+/=]{1,80})+\\\\n-----END `+pkKind+`-----`),
			Confidence: ConfidenceExact,
			Prefilter:  []string{"PRIVATE KEY"},
			Priority:   110,
		},
		{
			// A PKCS#12 bundle, base64, under a name that says so. It holds
			// a private key and its certificate, so it is reported as the
			// key. On the value alone it is any DER structure — a
			// certificate opens MII too — so the name is required.
			ID:    "pkcs12-bundle",
			Class: ClassPrivateKey,
			Pattern: mustCompile("pkcs12-bundle",
				`(?i:pfx|p12|pkcs[_\-.]?12)[A-Za-z0-9_.\-]{0,30}`+assignSep+`(?P<target>MII[A-Za-z0-9+/]{200,}={0,2})(?:[^A-Za-z0-9+/=]|$)`),
			Confidence:    ConfidenceHigh,
			PrefilterFold: []string{"pfx", "p12", "pkcs"},
			Priority:      95,
		},
	}
	rules = append(rules, authorizationRules()...)
	rules = append(rules, symmetricKeyRules()...)
	rules = append(rules, genericKeyRules()...)
	return append(rules, passwordRules()...)
}

// publishablePrefixes open values that are public by design: Stripe and
// Clerk publishable keys, Mapbox public tokens, PostHog project keys,
// Supabase publishable keys, Razorpay key ids, Lob and Mailgun public keys,
// Flutterwave public keys, reCAPTCHA site keys. A header or a variable
// holding one is not holding a secret.
var publishablePrefixes = []string{
	"pk_", "pk.", "phc_", "sb_publishable_", "rzp_", "live_pub_", "test_pub_",
	"pubkey-", "FLWPUBK", "6L",
}

func isPublishable(v string) bool {
	for _, p := range publishablePrefixes {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return strings.HasSuffix(v, ".apps.googleusercontent.com")
}

// publicByDesign is isPublishable plus the one publishable value that has
// no prefix to recognise: Supabase's anon JWT, which the jwt rule already
// refuses by its claims.
//
// Every rule that reads an Authorization header asks this, not
// isPublishable alone. On 28 Dec 2026 bench/detect found that a publishable
// key written as "Authorization: Bearer pk_live_…" — a curl line in shell
// history, the commonest way one is pasted — was reported as
// secret.http_authorization and blocked, for eleven of the vendors every
// other rule here already treats as public. Two rules read that header, and
// only one of them had been taught the prefixes; the anon JWT slipped past
// both, because the jwt rule refused it and the header rules then claimed
// it under their own class. A value its vendor prints in page JavaScript
// does not become a secret by being put in a header.
func publicByDesign(v string) bool {
	return isPublishable(v) || (strings.Count(v, ".") == 2 && strings.HasPrefix(v, "eyJ") && !notPublishableJWT(v))
}

// plausibleBearer refuses what a header carries when it is not carrying a
// credential: a publishable key, a placeholder, a word.
func plausibleBearer(v string) bool {
	if publicByDesign(v) || namesItself(v) || wordyValue(v) {
		return false
	}
	return plausibleKeyedSecret(v)
}

// plausibleOpaqueBearer is the second header rule's check: the same
// refusal of a value public by design, then the Microsoft rules' bar for
// a random value, which accepts some opaque tokens plausibleBearer does
// not.
func plausibleOpaqueBearer(v string) bool {
	return !publicByDesign(v) && plausibleSecretValue(v)
}

// basicCredential decodes an Authorization: Basic value and wants
// user:password with a password that is not a placeholder.
func basicCredential(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return false
	}
	_, pw, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	// RFC 7617's own example, Aladdin:open sesame, is in every HTTP
	// library's tests.
	if strings.Contains(strings.ToLower(string(raw)), "aladdin") || namesItself(pw) {
		return false
	}
	for _, r := range pw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return realURLPassword(pw)
}

// kubernetesSecretValue wants valid base64 that decodes to something other
// than a placeholder.
func kubernetesSecretValue(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(raw) < 4 {
		return false
	}
	return !hasPlaceholderWord(string(raw)) && realURLPassword(string(raw))
}

// plausibleGenericSecret is the bar for a value found only by its
// variable's name, which is lower evidence than a vendor's: twenty
// characters at least, letters and digits both, and either both cases or
// twenty-four characters — a random lowercase-and-digit key is that long,
// a hand-typed test value rarely is.
func plausibleGenericSecret(v string) bool {
	// notAPlaceholderKey is here for the line that made it: CLAUDE.md
	// documents a development key as sk-local-test-0123456789 under the
	// name LYNTWAY_API_KEYS, which this rule would otherwise report.
	if len(v) < 20 || isPublishable(v) || hasPlaceholderWord(v) || !notAPlaceholderKey(v) ||
		namesItself(v) || wordyValue(v) || hasVendorPrefix(v) || isUUID(v) || isHexDigest(v) ||
		strings.Contains(v, awsDocumentedSecretStem) || shannonBits(v) < 3.0 {
		return false
	}
	var lower, upper, digit bool
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	if !digit || !(lower || upper) {
		return false
	}
	return (lower && upper) || len(v) >= 24
}

// plausiblePassword is the bar for a password found by its variable's
// name. realURLPassword already refuses the common placeholders and
// template references; this adds what a config line holds that a URL's
// userinfo cannot — a path, a code expression, a boolean — and wants a
// digit or a symbol beside the letters, which a word or an identifier
// does not have.
func plausiblePassword(v string) bool {
	if !realURLPassword(v) || hasPlaceholderWord(v) || longRun(v, 6) || !notAPlaceholderKey(v) ||
		namesItself(v) || wordyValue(v) || codeReference.MatchString(v) || isHexDigest(v) {
		return false
	}
	lower := strings.ToLower(v)
	if strings.Contains(v, "://") || strings.Contains(v, "/") || strings.HasSuffix(v, ":") ||
		strings.HasPrefix(v, "-") || strings.HasPrefix(v, "*") || strings.HasPrefix(v, "+") {
		return false
	}
	for _, p := range []string{"process.", "os.", "env.", "config.", "settings.", "self.", "this.", "vault:", "secret:", "ref+"} {
		if strings.HasPrefix(lower, p) {
			return false
		}
	}
	switch lower {
	case "true", "false", "null", "none", "nil", "undefined", "required", "optional":
		return false
	}
	letter, other := false, false
	for _, r := range v {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			letter = true
		default:
			other = true
		}
	}
	return letter && other
}

// The generic API-key and password rules are split by the literal each
// match opens with, and every pattern starts with that literal.
//
// That is a performance decision with a measurement behind it. Go's
// regexp skips straight to the next occurrence of a pattern's literal
// prefix, and runs its automaton at every byte otherwise. Written as one
// case-insensitive rule — "a qualifier, then key, token or secret" — the
// generic rule cost as much as the rest of the ruleset together on source
// code, because every letter of the input started a dozen threads. Split
// into rules that each begin with "_TOKEN" or "api", it costs a substring
// search until a name is actually there.
//
// The price is the qualifier check before a bare key: KEY alone is a
// cache key or a primary key, so only api, secret and access may precede
// it, each a rule of its own.

// assignmentTail is what follows a credential's name in the generic rules:
// up to eight more name characters (API_KEY_PROD, CLIENT_SECRET_B64), the
// separator, and a value of token characters that ends where a token does
// — a dot followed by a letter continues a hostname or an expression.
const assignmentTail = "(?:(?P<reject>(?i:" + keyNameReject + ")[A-Za-z0-9_]{0,8})|[A-Za-z0-9_]{0,8})" + assignSep +
	`(?P<target>[A-Za-z0-9_\-+/=]{20,512})(?:[^A-Za-z0-9_\-+/=.]|\.(?:[^A-Za-z0-9]|$)|$)`

// genericKeyLeads are the generic rule's opening literals, each followed by
// the case-insensitive rest of the name.
var genericKeyLeads = []struct{ lead, rest string }{
	{"api", `(?i:[_\-.]?(?:key|token|secret))`},
	{"API", `(?i:[_\-.]?(?:key|token|secret))`},
	{"Api", `(?i:[_\-.]?(?:key|token|secret))`},
	{"secret", `(?i:[_\-.]?key)`},
	{"SECRET", `(?i:[_\-.]?key)`},
	{"access", `(?i:[_\-.]?key)`},
	{"ACCESS", `(?i:[_\-.]?key)`},
	// A name ending in a credential word: CLIENT_SECRET, access_token,
	// clientSecret, authToken.
	{"_secret", ``}, {"_SECRET", ``}, {"-secret", ``}, {"Secret", ``},
	{"_token", ``}, {"_TOKEN", ``}, {"-token", ``}, {"Token", ``},
}

// genericKeyRules are API keys, tokens and client secrets assigned to a
// name that says so, with no vendor this ruleset can name. Moderate: see
// the note at the top of this file. They also read the form the keyword
// rules cannot — a literal passed as an argument, Client(api_key="…") —
// which is how SDK examples are written and copied.
func genericKeyRules() []Rule {
	out := make([]Rule, 0, len(genericKeyLeads))
	for _, l := range genericKeyLeads {
		id := "generic-api-key-" + strings.Trim(strings.ToLower(l.lead), "_-")
		switch {
		case l.lead[0] == '-':
			id += "-suffix-dash"
		case l.lead[0] == '_' || l.lead == "Secret" || l.lead == "Token":
			id += "-suffix-" + leadCase(l.lead)
		default:
			id += "-" + leadCase(l.lead)
		}
		out = append(out, Rule{
			ID:         id,
			Class:      classGenericAPIKey,
			Pattern:    mustCompile(id, regexp.QuoteMeta(l.lead)+l.rest+`s?`+assignmentTail),
			Confidence: ConfidenceModerate,
			Validate:   plausibleGenericSecret,
			Prefilter:  []string{l.lead},
			Priority:   50,
		})
	}
	return out
}

// leadCase names a lead's spelling for its rule ID.
func leadCase(lead string) string {
	switch {
	case strings.ToUpper(lead) == lead:
		return "upper"
	case strings.ToLower(lead) == lead:
		return "lower"
	}
	return "title"
}

// passwordLeads open the password rules: the body of the word, so that
// "password" and "Password" share one lead, and a separator before a bare
// PASS (DB_PASS) for the short form.
var passwordLeads = []struct{ id, lead, rest string }{
	{"password-assignment-lower", "ass", `(?:wor[dt]|wd|phrase)`},
	{"password-assignment-upper", "ASS", `(?:WOR[DT]|WD|PHRASE)`},
	{"password-assignment-short-lower", "_pass", ``},
	{"password-assignment-short-upper", "_PASS", ``},
}

// passwordReject is what a password variable's name continues with when it
// is about a password rather than holding one: PASSWORD_FILE,
// password_hash, passwordless, passport.
const passwordReject = `(?:(?P<reject>(?i:[_\-. ]?(?:file|path|env|hash|hashed|length|len|policy|reset|field|prompt|min|max|required|expiry|expires|regex|rule|rules|label|hint|confirm|confirmation|strength|manager|less|through|port|word_?file)))|(?:[_\-.][A-Za-z0-9]{1,8})?)`

// passwordRules are a password assigned to a name that says so —
// PASSWORD=, db_password:, administrator_login_password = "…" in
// Terraform. Moderate, for the reason the generic API key rules are.
func passwordRules() []Rule {
	out := make([]Rule, 0, len(passwordLeads))
	for _, l := range passwordLeads {
		out = append(out, Rule{
			ID:    l.id,
			Class: classPassword,
			Pattern: mustCompile(l.id, regexp.QuoteMeta(l.lead)+l.rest+passwordReject+assignSep+
				"(?P<target>[^\\s\"'`;,<>(){}\\[\\]$\\\\]{8,128})(?:[\"'`;,\\s<)\\]}]|$)"),
			Confidence: ConfidenceModerate,
			Validate:   plausiblePassword,
			Prefilter:  []string{l.lead},
			Priority:   50,
		})
	}
	return out
}

// authorizationRules read an Authorization header: Bearer or Token as curl
// -H writes it, as an HTTP request file writes it and as a JSON headers map
// writes it; and Basic, which is base64 of user:password and is decoded
// before it is reported, so a header that decodes to anything else — or to
// a placeholder password — is not.
//
// Two leads each, "uthorization" and "UTHORIZATION", so the pattern opens
// with its literal (see genericKeyRules). A JWT bearer is also a JWT, and
// the jwt rule outranks these, so the class names the more specific thing.
func authorizationRules() []Rule {
	var out []Rule
	for _, lead := range []string{"uthorization", "UTHORIZATION"} {
		suffix := "lower"
		if lead == "UTHORIZATION" {
			suffix = "upper"
		}
		out = append(out,
			Rule{
				ID:    "http-authorization-bearer-" + suffix,
				Class: classHTTPAuthorization,
				Pattern: mustCompile("http-authorization-bearer", lead+
					`["']?[ \t]*[:=][ \t]*["']?(?i:bearer|token)[ \t]+(?P<target>[A-Za-z0-9._~+/\-]{20,}={0,2})(?:[^A-Za-z0-9._~+/=\-]|$)`),
				Confidence: ConfidenceHigh,
				Validate:   plausibleBearer,
				Prefilter:  []string{lead},
				Priority:   85,
			},
			Rule{
				ID:    "http-authorization-basic-" + suffix,
				Class: classHTTPAuthorization,
				Pattern: mustCompile("http-authorization-basic", lead+
					`["']?[ \t]*[:=][ \t]*["']?(?i:basic)[ \t]+(?P<target>[A-Za-z0-9+/]{8,}={0,2})(?:[^A-Za-z0-9+/=]|$)`),
				Confidence: ConfidenceHigh,
				Validate:   basicCredential,
				Prefilter:  []string{lead},
				Priority:   85,
			})
	}
	return out
}

// symmetricLeads open the symmetric-key rules: the body of the word, so
// "encryption" and "Encryption" share a lead, then the rest of it.
var symmetricLeads = []struct{ id, lead, rest string }{
	{"encrypt-lower", "ncrypt", `(?i:ion)?`},
	{"encrypt-upper", "NCRYPT", `(?i:ion)?`},
	{"signing-lower", "igning", ``},
	{"signing-upper", "IGNING", ``},
	{"hmac-lower", "hmac", ``},
	{"hmac-upper", "HMAC", ``},
	{"hmac-title", "Hmac", ``},
	{"master-lower", "aster", ``},
	{"master-upper", "ASTER", ``},
}

// symmetricKeyRules are an encryption or signing key assigned as base64 or
// hex of 128 or 256 bits.
func symmetricKeyRules() []Rule {
	out := make([]Rule, 0, len(symmetricLeads))
	for _, l := range symmetricLeads {
		id := "symmetric-key-" + l.id
		out = append(out, Rule{
			ID:    id,
			Class: classSymmetricKey,
			Pattern: mustCompile(id, l.lead+l.rest+`(?i:[_\-. ]?(?:key|secret))[A-Za-z0-9_]{0,8}`+assignSep+
				`(?P<target>[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{42}==|[A-Za-z0-9+/]{22}==|[A-Za-z0-9_\-]{43}|[a-fA-F0-9]{64}|[a-fA-F0-9]{32})(?:[^A-Za-z0-9+/=_\-]|$)`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleKeyedSecret,
			Prefilter:  []string{l.lead},
			Priority:   70,
		})
	}
	return out
}

// namesItself reports a value that says what it is: a real credential is
// random and does not contain the word "secret", and a test fixture —
// "s3-secret-DO-NOT-LEAK", "not-the-password", "atSECRETvalueNEVERSHOWN" —
// nearly always does.
func namesItself(v string) bool {
	lower := strings.ToLower(v)
	for _, w := range []string{"secret", "password", "passwd", "token", "apikey", "api_key", "api-key", "pass-", "-pass", "_pass", "leak", "never", "fake"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// wordyValue reports a value made of words: three or more segments split
// on - _ . or space, two thirds of them letters only. That is a label, a
// key-derivation context ("lyntway-archive-destination-v1") or a test
// passphrase ("a-long-enough-password"); a random token with a dash in it
// has few segments, and a sixteen-character random segment is letters
// only about one time in thirty.
//
// It costs the real passphrase written as words, correct-horse-battery-
// staple, under a generic name. A vendor's own rule still reads its key in
// that position; this only stops a name-only rule from calling every
// hyphenated label in a codebase a credential.
func wordyValue(v string) bool {
	segs := strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '_' || r == '.' || r == ' ' || r == ':' })
	if len(segs) < 3 {
		return false
	}
	words := 0
	for _, seg := range segs {
		letters := true
		for _, r := range seg {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				letters = false
				break
			}
		}
		if letters {
			words++
		}
	}
	return words*3 >= len(segs)*2
}

// vendorPrefixes open credentials that have a rule of their own. A value
// carrying one of them that reached a generic rule is one its vendor's rule
// refused — too short, a placeholder, a malformed fixture such as
// sk-proj-openai0000ABCD — and the generic rule must not report what the
// specific one, which knows the format, decided against.
var vendorPrefixes = []string{
	"sk-", "sk_", "rk_", "AIza", "ghp_", "gho_", "ghs_", "ghr_", "ghu_", "github_pat_", "xox",
	"glpat-", "AKIA", "ASIA", "npm_", "hf_", "gsk_", "xai-", "dop_v1_", "shpat_", "SG.", "lynt_sk_",
	"eyJ", "sb_secret_", "re_", "r8_", "figd_", "dckr_pat_", "pscale_", "sntry", "glsa_", "glc_",
}

func hasVendorPrefix(v string) bool {
	for _, p := range vendorPrefixes {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

// isUUID reports a bare UUID. Beside a generic name it is an identifier —
// a tenant, a role definition, an idempotency key — as often as it is a
// credential; the vendors that issue UUID tokens (Heroku, Postmark, Snyk)
// are read by their own rules.
func isUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !isHex(c) {
			return false
		}
	}
	return true
}

// isHexDigest reports hex of forty characters or more: a SHA-1, a SHA-256,
// a Git commit, a checksum, a test vector. Thirty-two stays reportable,
// since that is the shape of a great many real API keys; the vendors whose
// keys are longer hex are read by their own rules.
func isHexDigest(v string) bool {
	if len(v) < 40 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !isHex(v[i]) {
			return false
		}
	}
	return true
}

// codeReference is a dotted identifier — cfg.Password, settings.DB_PASS —
// which is code reading a password, not a password.
var codeReference = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+(?:\(\))?$`)

// awsDocumentedSecretStem opens the secret access key AWS prints in its
// documentation, which SDK test suites vary the tail of ("…EXAMPLEKEY",
// "…DIFFERENTKEY"). Assembled so this file does not contain it whole.
var awsDocumentedSecretStem = "wJalrXUtnFEMI" + "/K7MDENG"

// shannonBits is the value's entropy per character. Random base62 of
// twenty characters or more carries over four bits; a counting test vector
// such as 0102030405060708090a… carries under three, because half of it is
// the digit 0. Used only by the name-only rule, where the value is the
// only evidence there is.
func shannonBits(v string) float64 {
	var counts [256]int
	for i := 0; i < len(v); i++ {
		counts[v[i]]++
	}
	var bits float64
	n := float64(len(v))
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			bits -= p * math.Log2(p)
		}
	}
	return bits
}
