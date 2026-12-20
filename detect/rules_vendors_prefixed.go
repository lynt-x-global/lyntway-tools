package detect

// Credentials whose value identifies itself: a prefix or a structure the
// issuer allocated. See rules_vendors.go for where this table came from
// and the licence its format knowledge carries.
//
// # What goes in Pattern
//
// The credential itself and nothing around it. The builder puts a boundary
// in front — the character before must not continue a token — and a tail
// after, so a value of the right shape inside a longer one is not reported
// as if it stood alone. Pattern must therefore say where the credential
// ends: an exact length, or an alphabet the tail's characters are not in.
//
// # Exact or High
//
// Exact where the prefix is the issuer's alone and long enough that prose
// does not produce it (glpat-, hvs., dapi plus thirty-two hex). High where
// the prefix is short or the shape is a convention rather than an
// allocation (SK plus thirty-two hex, a Telegram bot token) — both block
// under the default policy, and the difference is what a reader is told
// about how sure the match is.
//
// # Moved to the keyword table
//
// A Discord bot token, a Facebook app token (app id|app secret) and a
// Mailchimp key are recognisable on shape, but their shapes open with no
// literal — a capital, a run of digits, a run of hex — so a rule for them
// runs over every byte of every request. X's app-only bearer token opens
// with twenty-one A's, which is also how base64 of any run of zero bytes
// opens — a Go standard library scan found fifty-four in embedded
// binaries. Twilio's SK and Octopus's API-
// open with literals too short to prefilter on: SK is in every TASK and
// DISK, API- in every "API-first". They are found beside their
// vendor's name instead, in rules_vendors_keyword.go, which costs a
// substring search on text that never names the vendor.
//
// # Deliberately not here
//
//   - New Relic's NRJS- browser key and Contentful's delivery token. Both
//     are meant to ship in page JavaScript, and the rule this package keeps
//     about publishable halves (see the Stripe and Supabase rules) is that
//     a value public by design is not reported.
//   - Azure and Microsoft formats, which have their own rules.
type prefixedVendor struct {
	ID      string
	Class   Class
	Label   string
	Pattern string
	// Prefilter lists literals at least one of which every match contains.
	// Empty means the rule always runs, which is right only where no
	// literal is implied.
	Prefilter []string
	// Boundary replaces the default leading context, for a format whose
	// value can legitimately follow a character the default refuses, or
	// is noBoundary for one distinctive enough to need none.
	//
	// The default costs speed as well as buying precision. Go's regexp
	// jumps between occurrences of a pattern's literal prefix, and a
	// boundary in front means there is no literal prefix: the automaton
	// runs over every byte of any text the prefilter lets through.
	Boundary   string
	Confidence Confidence
	Validate   func(string) bool
	// Priority defaults to 100, the vendor-rule level.
	Priority int
}

const (
	prefixBoundary = `(?:^|[^A-Za-z0-9_\-.])`
	noBoundary     = "none"
	prefixTail     = `(?:[^A-Za-z0-9_\-]|$)`
	hexUUID        = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`
)

var prefixedVendorTable = []prefixedVendor{
	// 1Password: the account secret key printed on the Emergency Kit, and
	// a service account token, which is ops_ and a base64 JSON object.
	{ID: "onepassword-secret-key", Class: "secret.onepassword_key", Label: "1Password secret key or token",
		Pattern:   `A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}`,
		Prefilter: []string{"A3-"}, Confidence: ConfidenceHigh, Validate: mixedKey},
	{ID: "onepassword-service-account-token", Class: "secret.onepassword_key",
		Pattern: `ops_eyJ[A-Za-z0-9+/]{100,}={0,3}`, Prefilter: []string{"ops_eyJ"}, Confidence: ConfidenceExact},

	{ID: "adobe-client-secret", Class: "secret.adobe_client_secret", Label: "Adobe client secret",
		Pattern: `p8e-[A-Za-z0-9]{32}`, Prefilter: []string{"p8e-"}, Confidence: ConfidenceHigh, Validate: mixedKey},

	// Adyen keys open AQE, but so does a line of any base64 DER: AQEFAAOC
	// is the RSA algorithm identifier in every certificate and public key.
	// A Go standard library scan found eleven of those. So on the value
	// alone only the full issued form is read — base64, then a dash and a
	// second base64 part — which DER never has; a key without that tail is
	// found beside Adyen's name, in the keyword table.
	{ID: "adyen-api-key", Class: "secret.adyen_key", Label: "Adyen API key",
		Pattern:  `AQE[A-Za-z0-9+/]{40,}={0,2}-[A-Za-z0-9+/]{30,}={0,2}(?:-[A-Za-z0-9+/=._~\-]{6,})?`,
		Boundary: `(?:^|[^A-Za-z0-9+/_\-.])`, Prefilter: []string{"AQE"}, Confidence: ConfidenceHigh, Validate: mixedKey},

	// age's secret key is a private key in every sense that matters: it
	// decrypts whatever was encrypted to it, SOPS files included.
	{ID: "age-secret-key", Class: ClassPrivateKey,
		Pattern:   `AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}`,
		Prefilter: []string{"AGE-SECRET-KEY-1"}, Confidence: ConfidenceExact},

	// No leading boundary: "pat" is in "path" and "pattern", so the
	// prefilter passes on most source code, and a pattern that opens with
	// its literal is searched for rather than scanned. The structure after
	// it — fourteen characters, a dot, sixty-four hex — is what makes it
	// a token, and nothing else spells that.
	{ID: "airtable-pat", Class: "secret.airtable_token", Label: "Airtable token",
		Pattern: `pat[A-Za-z0-9]{14}\.[a-f0-9]{64}`, Prefilter: []string{"pat"}, Boundary: noBoundary, Confidence: ConfidenceExact},

	// An access key id, like AWS's AKIA, is half a pair; it is reported
	// for the reason the AWS one is — it names the account and the other
	// half is usually a line away.
	{ID: "alibaba-access-key-id", Class: "secret.alibaba_key", Label: "Alibaba Cloud access key",
		Pattern: `LTAI[A-Za-z0-9]{20}`, Prefilter: []string{"LTAI"}, Confidence: ConfidenceHigh, Validate: mixedKey},

	{ID: "artifactory-api-key", Class: "secret.jfrog_token", Label: "JFrog Artifactory token",
		Pattern: `AKCp[A-Za-z0-9]{69}`, Prefilter: []string{"AKCp"}, Confidence: ConfidenceExact},
	// cmVmd is "ref" in base64: a reference token is base64 of reftkn:…
	{ID: "artifactory-reference-token", Class: "secret.jfrog_token",
		Pattern: `cmVmd[A-Za-z0-9]{59}`, Prefilter: []string{"cmVmd"}, Confidence: ConfidenceHigh, Validate: mixedKey},

	{ID: "authress-service-key", Class: "secret.authress_key", Label: "Authress service key",
		Pattern:   `(?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30}\.[A-Za-z0-9]{4,6}\.acc[_\-][A-Za-z0-9\-]{10,32}\.[A-Za-z0-9+/_=\-]{30,120}`,
		Prefilter: []string{".acc_", ".acc-"}, Confidence: ConfidenceExact},

	// Bedrock's long-lived key is ABSK and base64. The short-lived one is
	// a presigned URL, base64-encoded, so it always opens with the
	// encoding of "bedrock.amazonaws.com".
	{ID: "aws-bedrock-api-key", Class: "secret.aws_bedrock_key", Label: "Amazon Bedrock API key",
		Pattern: `ABSK[A-Za-z0-9+/]{100,300}={0,2}`, Prefilter: []string{"ABSK"}, Confidence: ConfidenceExact},
	{ID: "aws-bedrock-short-lived-key", Class: "secret.aws_bedrock_key",
		Pattern:   `bedrock-api-key-` + `YmVkcm9jay5h` + `bWF6b25hd3MuY29t[A-Za-z0-9+/]{20,}={0,2}`,
		Prefilter: []string{"bedrock-api-key-"}, Confidence: ConfidenceExact},

	{ID: "clickhouse-cloud-key", Class: "secret.clickhouse_key", Label: "ClickHouse Cloud key",
		Pattern: `4b1d[A-Za-z0-9]{38}`, Prefilter: []string{"4b1d"}, Confidence: ConfidenceHigh, Validate: mixedCaseKey},

	{ID: "clojars-token", Class: "secret.clojars_token", Label: "Clojars deploy token",
		Pattern: `CLOJARS_[a-z0-9]{60}`, Prefilter: []string{"CLOJARS_"}, Confidence: ConfidenceExact},

	{ID: "cloudflare-origin-ca-key", Class: "secret.cloudflare_token", Label: "Cloudflare API token or key",
		Pattern: `v1\.0-[a-f0-9]{24}-[a-f0-9]{146}`, Prefilter: []string{"v1.0-"}, Confidence: ConfidenceExact},

	{ID: "databricks-token", Class: "secret.databricks_token", Label: "Databricks token",
		Pattern: `dapi[a-f0-9]{32}(?:-\d)?`, Prefilter: []string{"dapi"}, Confidence: ConfidenceExact, Validate: mixedKey},

	{ID: "defined-networking-key", Class: "secret.defined_networking_key", Label: "Defined Networking API key",
		Pattern: `dnkey-[a-z0-9=_\-]{26}-[a-z0-9=_\-]{52}`, Prefilter: []string{"dnkey-"}, Confidence: ConfidenceExact},

	{ID: "duffel-token", Class: "secret.duffel_token", Label: "Duffel access token",
		Pattern: `duffel_(?:test|live)_[A-Za-z0-9_\-=]{43}`, Prefilter: []string{"duffel_"}, Confidence: ConfidenceExact},

	{ID: "dynatrace-token", Class: "secret.dynatrace_token", Label: "Dynatrace token",
		Pattern: `dt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64}`, Prefilter: []string{"dt0c01."}, Confidence: ConfidenceExact},

	// EZTK is the test-mode key. It is reported for the reason sk_test_
	// is: it reads and writes the account's test data.
	{ID: "easypost-key", Class: "secret.easypost_key", Label: "EasyPost API key",
		Pattern: `EZ[AT]K[A-Za-z0-9]{54}`, Prefilter: []string{"EZAK", "EZTK"}, Confidence: ConfidenceExact},

	// sk_ and forty-eight hex. Stripe's and Paystack's sk_ keys carry
	// live_ or test_ next, which is not hex, so the three cannot collide.
	// No leading boundary, for airtable-pat's reason: "sk_" is in "task_"
	// and "disk_", and forty-eight hex after it is not.
	{ID: "elevenlabs-key", Class: "secret.elevenlabs_key", Label: "ElevenLabs key",
		Pattern: `sk_[a-f0-9]{48}`, Prefilter: []string{"sk_"}, Boundary: noBoundary, Confidence: ConfidenceHigh, Validate: mixedKey},

	{ID: "facebook-page-token", Class: "secret.facebook_token", Label: "Facebook (Meta) app token or secret",
		Pattern: `EAA[MC][A-Za-z0-9]{100,}`, Prefilter: []string{"EAAM", "EAAC"}, Confidence: ConfidenceExact},

	// FLWSECK only. FLWPUBK is the public key, printed into checkout pages.
	{ID: "flutterwave-secret-key", Class: "secret.flutterwave_key", Label: "Flutterwave secret key",
		Pattern: `FLWSECK(?:_TEST)?(?:-[a-h0-9]{32}-X|[a-h0-9]{12})`, Prefilter: []string{"FLWSECK"}, Confidence: ConfidenceExact},

	{ID: "flyio-token", Class: "secret.flyio_token", Label: "Fly.io token",
		Pattern:   `(?:fo1_[A-Za-z0-9_\-]{43}|fm1[ar]_[A-Za-z0-9+/]{100,}={0,3}|fm2_[A-Za-z0-9+/]{100,}={0,3})`,
		Prefilter: []string{"fo1_", "fm1a_", "fm1r_", "fm2_"}, Confidence: ConfidenceExact},

	{ID: "frameio-token", Class: "secret.frameio_token", Label: "Frame.io token",
		Pattern: `fio-u-[A-Za-z0-9_\-=]{64}`, Prefilter: []string{"fio-u-"}, Confidence: ConfidenceExact},

	{ID: "github-fine-grained-pat", Class: ClassGitHubToken,
		Pattern: `github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}`, Prefilter: []string{"github_pat_"}, Confidence: ConfidenceExact},

	// GitLab's token prefixes, all of them its own. The routable forms add
	// a dot and a short routing part, which is taken when present so the
	// span is the whole token.
	{ID: "gitlab-token", Class: "secret.gitlab_token", Label: "GitLab token",
		Pattern:    `(?:glpat-|gldt-|glffct-|glft-|glimt-|glagent-|gloas-|glptt-|glrt-|glsoat-|glcbt-|GR1348941)[A-Za-z0-9_\-]{20,}(?:\.[0-9a-z]{2}[0-9a-z]{7})?`,
		Prefilter:  []string{"glpat-", "gldt-", "glffct-", "glft-", "glimt-", "glagent-", "gloas-", "glptt-", "glrt-", "glsoat-", "glcbt-", "GR1348941"},
		Confidence: ConfidenceExact, Validate: notADocumentedKey},

	// Google OAuth. The client secret is GOCSPX-; an access token ya29.;
	// a refresh token 1//0. The client id, …apps.googleusercontent.com,
	// is public by design and is not here.
	{ID: "google-oauth-client-secret", Class: "secret.google_oauth_client_secret", Label: "Google OAuth client secret",
		Pattern: `GOCSPX-[A-Za-z0-9_\-]{28}`, Prefilter: []string{"GOCSPX-"}, Confidence: ConfidenceExact},
	{ID: "google-oauth-access-token", Class: "secret.google_oauth_token", Label: "Google OAuth token",
		Pattern: `ya29\.[A-Za-z0-9_\-]{30,}`, Prefilter: []string{"ya29."}, Confidence: ConfidenceExact},
	{ID: "google-oauth-refresh-token", Class: "secret.google_oauth_token",
		Pattern: `1//0[A-Za-z0-9_\-]{40,}`, Boundary: `(?:^|[^A-Za-z0-9_\-./:])`, Prefilter: []string{"1//0"},
		Confidence: ConfidenceHigh, Validate: mixedKey},

	// The legacy Grafana API key is base64 of {"k":…}, and so always opens
	// with the encoding of {"k":".
	{ID: "grafana-api-key", Class: ClassGrafanaToken,
		Pattern: `eyJrIjoi[A-Za-z0-9+/]{60,400}={0,2}`, Prefilter: []string{"eyJrIjoi"}, Confidence: ConfidenceExact},

	{ID: "harness-key", Class: "secret.harness_key", Label: "Harness API key",
		Pattern:   `(?:pat|sat)\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20}`,
		Prefilter: []string{"pat.", "sat."}, Confidence: ConfidenceExact},

	{ID: "terraform-cloud-token", Class: "secret.terraform_token", Label: "Terraform Cloud token",
		Pattern: `[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=\-]{60,70}`, Prefilter: []string{".atlasv1."}, Confidence: ConfidenceExact},

	{ID: "heroku-key", Class: "secret.heroku_key", Label: "Heroku API key",
		Pattern: `HRKU-AA[A-Za-z0-9_\-]{58}`, Prefilter: []string{"HRKU-AA"}, Confidence: ConfidenceExact},

	{ID: "huggingface-org-token", Class: ClassHuggingFaceKey,
		Pattern: `api_org_[A-Za-z]{34}`, Prefilter: []string{"api_org_"}, Confidence: ConfidenceExact, Validate: notADocumentedKey},

	{ID: "infracost-key", Class: "secret.infracost_key", Label: "Infracost API key",
		Pattern: `ico-[A-Za-z0-9]{32}`, Prefilter: []string{"ico-"}, Confidence: ConfidenceExact, Validate: mixedKey},

	{ID: "intra42-secret", Class: "secret.intra42_secret", Label: "42 Intra client secret",
		Pattern: `s-s4t2(?:ud|af)-[a-f0-9]{64}`, Prefilter: []string{"s-s4t2"}, Confidence: ConfidenceExact},

	// A base64-encoded JWT: "eyJ" encodes to ZXlK. Decoded and checked,
	// because a base64 string that happens to open ZXlK is not a token.
	{ID: "jwt-base64", Class: ClassJWT,
		Pattern: `ZXlK[A-Za-z0-9+/]{40,}={0,2}`, Prefilter: []string{"ZXlK"}, Confidence: ConfidenceHigh, Validate: base64OfJWT,
		Priority: 90},

	{ID: "langsmith-key", Class: "secret.langsmith_key", Label: "LangSmith key",
		Pattern: `lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}`, Prefilter: []string{"lsv2_"}, Confidence: ConfidenceExact},

	{ID: "maxmind-license-key", Class: "secret.maxmind_key", Label: "MaxMind licence key",
		Pattern: `[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk`, Prefilter: []string{"_mmk"}, Confidence: ConfidenceExact},

	{ID: "newrelic-insert-key", Class: ClassNewRelicKey,
		Pattern: `NRII-[A-Za-z0-9_\-]{32}`, Prefilter: []string{"NRII-"}, Confidence: ConfidenceExact, Validate: notADocumentedKey},

	{ID: "netlify-token", Class: "secret.netlify_token", Label: "Netlify token",
		Pattern: `nfp_[A-Za-z0-9]{36}`, Prefilter: []string{"nfp_"}, Confidence: ConfidenceExact, Validate: notADocumentedKey},

	{ID: "notion-token", Class: "secret.notion_token", Label: "Notion integration token",
		Pattern: `ntn_[0-9]{11}[A-Za-z0-9]{35}`, Prefilter: []string{"ntn_"}, Confidence: ConfidenceExact},

	{ID: "openshift-token", Class: "secret.openshift_token", Label: "OpenShift token",
		Pattern: `sha256~[A-Za-z0-9_\-]{43}`, Prefilter: []string{"sha256~"}, Confidence: ConfidenceExact},

	{ID: "braintree-token", Class: "secret.braintree_token", Label: "Braintree access token",
		Pattern:   `access_token\$(?:production|sandbox)\$[0-9a-z]{16}\$[0-9a-f]{32}`,
		Prefilter: []string{"access_token$"}, Confidence: ConfidenceExact},

	{ID: "perplexity-key", Class: "secret.perplexity_key", Label: "Perplexity key",
		Pattern: `pplx-[A-Za-z0-9]{48}`, Prefilter: []string{"pplx-"}, Confidence: ConfidenceExact, Validate: notADocumentedKey},

	{ID: "pinecone-key", Class: "secret.pinecone_key", Label: "Pinecone key",
		Pattern: `pcsk_[A-Za-z0-9]{5}_[A-Za-z0-9]{50,}`, Prefilter: []string{"pcsk_"}, Confidence: ConfidenceExact},

	// access-production- and a UUID. The environment word is the prefix;
	// a Plaid client id has none and is not here.
	{ID: "plaid-access-token", Class: "secret.plaid_key", Label: "Plaid access token or secret",
		Pattern:   `access-(?:sandbox|development|production)-` + hexUUID,
		Prefilter: []string{"access-sandbox-", "access-development-", "access-production-"}, Confidence: ConfidenceExact},

	{ID: "planetscale-oauth-token", Class: ClassPlanetScaleKey,
		Pattern: `pscale_oauth_[A-Za-z0-9_\-.]{28,}`, Prefilter: []string{"pscale_oauth_"}, Confidence: ConfidenceExact},

	{ID: "postman-key", Class: "secret.postman_key", Label: "Postman API key",
		Pattern: `PMAK-[a-f0-9]{24}-[a-f0-9]{34}`, Prefilter: []string{"PMAK-"}, Confidence: ConfidenceExact},

	{ID: "prefect-key", Class: "secret.prefect_key", Label: "Prefect API key",
		Pattern: `pnu_[A-Za-z0-9]{36}`, Prefilter: []string{"pnu_"}, Confidence: ConfidenceExact, Validate: notADocumentedKey},

	{ID: "pulumi-token", Class: "secret.pulumi_token", Label: "Pulumi access token",
		Pattern: `pul-[a-f0-9]{40}`, Prefilter: []string{"pul-"}, Confidence: ConfidenceExact},

	// pypi- and a macaroon, which always opens with the same encoded
	// location: pypi.org.
	{ID: "pypi-token", Class: "secret.pypi_token", Label: "PyPI upload token",
		Pattern: `pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}`, Prefilter: []string{"pypi-AgEIcHlwaS5vcmc"}, Confidence: ConfidenceExact},

	{ID: "readme-key", Class: "secret.readme_key", Label: "ReadMe API key",
		Pattern: `rdme_[a-z0-9]{70}`, Prefilter: []string{"rdme_"}, Confidence: ConfidenceExact},

	{ID: "rubygems-key", Class: "secret.rubygems_key", Label: "RubyGems API key",
		Pattern: `rubygems_[a-f0-9]{48}`, Prefilter: []string{"rubygems_"}, Confidence: ConfidenceExact},

	{ID: "scalingo-token", Class: "secret.scalingo_token", Label: "Scalingo API token",
		Pattern: `tk-us-[A-Za-z0-9_\-]{48}`, Prefilter: []string{"tk-us-"}, Confidence: ConfidenceExact},

	{ID: "brevo-key", Class: "secret.brevo_key", Label: "Brevo (Sendinblue) API key",
		Pattern: `x(?:keysib|smtpsib)-[a-f0-9]{64}-[A-Za-z0-9]{16}`, Prefilter: []string{"xkeysib-", "xsmtpsib-"}, Confidence: ConfidenceExact},

	{ID: "settlemint-token", Class: "secret.settlemint_token", Label: "SettleMint access token",
		Pattern: `sm_(?:aat|pat|sat)_[A-Za-z0-9]{16}`, Prefilter: []string{"sm_aat_", "sm_pat_", "sm_sat_"}, Confidence: ConfidenceExact, Validate: notADocumentedKey},

	{ID: "shippo-key", Class: "secret.shippo_key", Label: "Shippo API key",
		Pattern: `shippo_(?:live|test)_[a-f0-9]{40}`, Prefilter: []string{"shippo_"}, Confidence: ConfidenceExact},

	// Slack's app-level token and the configuration tokens. The existing
	// slack rule reads xox[baprs]- and so missed both.
	{ID: "slack-app-token", Class: ClassSlackToken,
		Pattern: `xapp-\d-[A-Z0-9]{9,}-\d{10,}-[a-f0-9]{32,}`, Prefilter: []string{"xapp-"}, Confidence: ConfidenceExact},
	{ID: "slack-config-token", Class: ClassSlackToken,
		Pattern: `xoxe(?:\.xox[bp])?-\d-[A-Za-z0-9]{100,}`, Prefilter: []string{"xoxe"}, Confidence: ConfidenceExact},

	{ID: "sonarqube-token", Class: "secret.sonar_token", Label: "SonarQube token",
		Pattern: `sq[upa]_[a-f0-9]{40}`, Prefilter: []string{"squ_", "sqp_", "sqa_"}, Confidence: ConfidenceExact},

	{ID: "sourcegraph-token", Class: "secret.sourcegraph_token", Label: "Sourcegraph access token",
		Pattern: `sgp_(?:[a-f0-9]{16}_|local_)?[a-f0-9]{40}`, Prefilter: []string{"sgp_"}, Confidence: ConfidenceExact},

	{ID: "square-access-token", Class: ClassSquareToken,
		Pattern: `EAAA[A-Za-z0-9_\-]{60}`, Prefilter: []string{"EAAA"}, Confidence: ConfidenceExact, Validate: mixedKey},

	// Digits, a colon, AA and the rest. The colon-AA join is what makes
	// this a bot token and not a timestamp.
	{ID: "telegram-bot-token", Class: "secret.telegram_token", Label: "Telegram bot token",
		Pattern: `\d{5,16}:AA[A-Za-z0-9_\-]{32,33}`, Prefilter: []string{":AA"}, Confidence: ConfidenceHigh, Validate: plausibleKeyedSecret},

	{ID: "together-key", Class: "secret.together_key", Label: "Together AI key",
		Pattern: `tgp_v1_[A-Za-z0-9_\-]{43}`, Prefilter: []string{"tgp_v1_"}, Confidence: ConfidenceExact},

	{ID: "typeform-token", Class: "secret.typeform_token", Label: "Typeform token",
		Pattern: `tfp_[A-Za-z0-9_\-.=]{59}`, Prefilter: []string{"tfp_"}, Confidence: ConfidenceExact, Validate: notADocumentedKey},

	{ID: "vault-token", Class: "secret.vault_token", Label: "HashiCorp Vault token",
		Pattern: `hv[sb]\.[A-Za-z0-9_\-]{90,300}`, Prefilter: []string{"hvs.", "hvb."}, Confidence: ConfidenceExact},

	{ID: "yandex-iam-token", Class: "secret.yandex_key", Label: "Yandex Cloud key or token",
		Pattern: `t1\.[A-Za-z0-9_\-]+={0,2}\.[A-Za-z0-9_\-]{86}={0,2}`, Prefilter: []string{"t1."}, Confidence: ConfidenceHigh, Validate: mixedKey},

	{ID: "dropbox-short-lived-token", Class: "secret.dropbox_token", Label: "Dropbox token or secret",
		Pattern: `sl\.[A-Za-z0-9_\-]{130,}`, Prefilter: []string{"sl."}, Confidence: ConfidenceHigh, Validate: mixedKey},

	// Django writes django-insecure- in front of the key startproject
	// generates. Insecure is the framework's word for "do not deploy
	// this", and it is deployed constantly.
	{ID: "django-insecure-secret-key", Class: "secret.django_secret_key", Label: "Django SECRET_KEY",
		Pattern: `django-insecure-[A-Za-z0-9!@#$%^&*(\-_=+)]{40,}`, Prefilter: []string{"django-insecure-"},
		Confidence: ConfidenceHigh, Validate: notADocumentedKey},
}

// prefixedVendorRules turns the table into rules.
func prefixedVendorRules() []Rule {
	out := make([]Rule, 0, len(prefixedVendorTable))
	for _, v := range prefixedVendorTable {
		boundary := prefixBoundary
		switch v.Boundary {
		case "":
		case noBoundary:
			boundary = ""
		default:
			boundary = v.Boundary
		}
		priority := v.Priority
		if priority == 0 {
			priority = 100
		}
		out = append(out, Rule{
			ID:         v.ID,
			Class:      v.Class,
			Pattern:    mustCompile(v.ID, boundary+`(?P<target>`+v.Pattern+`)`+prefixTail),
			Confidence: v.Confidence,
			Validate:   v.Validate,
			Prefilter:  append([]string(nil), v.Prefilter...),
			Priority:   priority,
		})
	}
	return out
}
