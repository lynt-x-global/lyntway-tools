package detect

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
)

// Every positive here is minted at test time from the issuer's published
// shape — a prefix, an alphabet, a length — by expand(). No literal in this
// file has the shape of a credential: prefixes are split ("gl"+"pat-") and
// bodies are templates, so the repository's own secret scan has nothing to
// read and nothing to allowlist. fixtures_test.go gives the reason.

// sampleStream is a deterministic byte stream: SHA-256 in counter mode
// over a seed. Deterministic so a failure reproduces; not math/rand, which
// the static-analysis gate refuses even where no secrecy is wanted.
type sampleStream struct {
	seed string
	n    uint64
	buf  []byte
}

func (s *sampleStream) byte() byte {
	if len(s.buf) == 0 {
		var ctr [8]byte
		binary.BigEndian.PutUint64(ctr[:], s.n)
		s.n++
		sum := sha256.Sum256(append([]byte(s.seed), ctr[:]...))
		s.buf = sum[:]
	}
	b := s.buf[0]
	s.buf = s.buf[1:]
	return b
}

var sampleAlphabets = map[string]string{
	"d":    "0123456789",
	"a":    "abcdefghijklmnopqrstuvwxyz0123456789",
	"A":    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
	"an":   "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
	"h":    "0123456789abcdef",
	"H":    "0123456789ABCDEF",
	"w":    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
	"b64":  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
	"L":    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"bech": "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
	"ah":   "abcdefgh0123456789",
}

// expand fills a template: {cs:n} draws n characters from alphabet cs and
// {uuid} is a v4 UUID. A drawn value always mixes letters and digits where
// its alphabet has both, because a value without them is what the
// validators refuse on purpose, and a sample that tripped one would be a
// test of the generator.
func expand(seed, tpl string) string {
	s := &sampleStream{seed: seed}
	var out strings.Builder
	for i := 0; i < len(tpl); i++ {
		if tpl[i] != '{' {
			out.WriteByte(tpl[i])
			continue
		}
		j := strings.IndexByte(tpl[i:], '}')
		tok := tpl[i+1 : i+j]
		i += j
		if tok == "uuid" {
			out.WriteString(draw(s, sampleAlphabets["h"], 8) + "-" + draw(s, sampleAlphabets["h"], 4) + "-4" +
				draw(s, sampleAlphabets["h"], 3) + "-a" + draw(s, sampleAlphabets["h"], 3) + "-" + draw(s, sampleAlphabets["h"], 12))
			continue
		}
		name, count, _ := strings.Cut(tok, ":")
		n, err := strconv.Atoi(count)
		cs, ok := sampleAlphabets[name]
		if err != nil || !ok {
			panic("bad template " + tpl)
		}
		out.WriteString(draw(s, cs, n))
	}
	return out.String()
}

func draw(s *sampleStream, cs string, n int) string {
	for {
		b := make([]byte, n)
		for i := range b {
			b[i] = cs[int(s.byte())%len(cs)]
		}
		v := string(b)
		hasLetter := strings.IndexFunc(v, func(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }) >= 0
		hasDigit := strings.IndexFunc(v, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0
		alphaHasDigit := strings.ContainsAny(cs, "0123456789")
		alphaHasLetter := strings.ContainsAny(cs, "abcdefghABCDEFGH")
		if (hasLetter || !alphaHasLetter) && (hasDigit || !alphaHasDigit || n < 4) && !longRun(v, 6) {
			return v
		}
	}
}

// prefixedSamples is one generated value per self-identifying format.
var prefixedSamples = []struct {
	class Class
	tpl   string
}{
	{"secret.onepassword_key", "A" + "3-{A:6}-{A:11}-{A:5}-{A:5}-{A:5}"},
	{"secret.onepassword_key", "ops" + "_eyJ{b64:200}"},
	{"secret.adobe_client_secret", "p8" + "e-{an:32}"},
	{"secret.adyen_key", "AQ" + "E{an:10}{b64:50}==-{b64:43}="},
	{ClassPrivateKey, "AGE-SECRET-" + "KEY-1{bech:58}"},
	{"secret.airtable_token", "pa" + "t{an:14}.{h:64}"},
	{"secret.alibaba_key", "LT" + "AI{an:20}"},
	{"secret.jfrog_token", "AK" + "Cp{an:69}"},
	{"secret.jfrog_token", "cmV" + "md{an:59}"},
	{"secret.authress_key", "sc" + "_{a:16}.{a:5}.acc_{a:20}.{w:60}"},
	{"secret.aws_bedrock_key", "AB" + "SK{b64:132}"},
	{"secret.aws_bedrock_key", "bedrock-api-" + "key-YmVkcm9jay5hbWF6b25hd3MuY29t{b64:80}"},
	{"secret.clickhouse_key", "4b" + "1d{an:38}"},
	{"secret.clojars_token", "CLOJ" + "ARS_{a:60}"},
	{"secret.cloudflare_token", "v1" + ".0-{h:24}-{h:146}"},
	{"secret.databricks_token", "da" + "pi{h:32}"},
	{"secret.defined_networking_key", "dn" + "key-{a:26}-{a:52}"},
	{"secret.duffel_token", "duffel" + "_live_{w:43}"},
	{"secret.dynatrace_token", "dt0" + "c01.{A:24}.{A:64}"},
	{"secret.easypost_key", "EZ" + "AK{an:54}"},
	{"secret.elevenlabs_key", "sk" + "_{h:48}"},
	{"secret.facebook_token", "EA" + "AC{an:160}"},
	{"secret.flutterwave_key", "FLW" + "SECK_TEST-{ah:32}-X"},
	{"secret.flyio_token", "fo" + "1_{w:43}"},
	{"secret.frameio_token", "fio" + "-u-{w:64}"},
	{ClassGitHubToken, "github" + "_pat_11{A:20}_{an:59}"},
	{"secret.gitlab_token", "gl" + "pat-{w:20}"},
	{"secret.gitlab_token", "gl" + "pat-{w:36}.01{a:7}"},
	{"secret.gitlab_token", "gl" + "rt-t1_{w:36}.01{a:7}"},
	{"secret.gitlab_token", "gl" + "dt-{w:20}"},
	{"secret.gitlab_token", "gl" + "cbt-{an:2}_{w:20}"},
	{"secret.gitlab_token", "GR13" + "48941{w:20}"},
	{"secret.gitlab_token", "gl" + "agent-{w:50}"},
	{"secret.google_oauth_client_secret", "GOC" + "SPX-{w:28}"},
	{"secret.google_oauth_token", "ya" + "29.a0{w:150}"},
	{"secret.google_oauth_token", "1/" + "/0{w:99}"},
	{"secret.harness_key", "pa" + "t.{w:22}.{an:24}.{an:20}"},
	{"secret.terraform_token", "{a:14}.atl" + "asv1.{w:67}"},
	{"secret.heroku_key", "HR" + "KU-AA{w:58}"},
	{ClassHuggingFaceKey, "api" + "_org_{L:34}"},
	{"secret.infracost_key", "ic" + "o-{an:32}"},
	{"secret.intra42_secret", "s-s4" + "t2ud-{h:64}"},
	{"secret.langsmith_key", "lsv" + "2_pt_{h:32}_{h:10}"},
	{"secret.maxmind_key", "{an:6}_{an:29}_m" + "mk"},
	{ClassNewRelicKey, "NR" + "II-{w:32}"},
	{"secret.netlify_token", "nf" + "p_{an:36}"},
	{"secret.notion_token", "nt" + "n_{d:11}{an:35}"},
	{"secret.openshift_token", "sha" + "256~{w:43}"},
	{"secret.braintree_token", "access_token$" + "production${a:16}${h:32}"},
	{"secret.perplexity_key", "pp" + "lx-{an:48}"},
	{"secret.pinecone_key", "pc" + "sk_{an:5}_{an:63}"},
	{"secret.plaid_key", "access-" + "production-{uuid}"},
	{ClassPlanetScaleKey, "pscale" + "_oauth_{w:43}"},
	{"secret.postman_key", "PM" + "AK-{h:24}-{h:34}"},
	{"secret.prefect_key", "pn" + "u_{an:36}"},
	{"secret.pulumi_token", "pu" + "l-{h:40}"},
	{"secret.pypi_token", "pypi-" + "AgEIcHlwaS5vcmc{w:140}"},
	{"secret.readme_key", "rd" + "me_{a:70}"},
	{"secret.rubygems_key", "rubygems" + "_{h:48}"},
	{"secret.scalingo_token", "tk" + "-us-{w:48}"},
	{"secret.brevo_key", "xkey" + "sib-{h:64}-{an:16}"},
	{"secret.settlemint_token", "sm" + "_pat_{an:16}"},
	{"secret.shippo_key", "shippo" + "_live_{h:40}"},
	{ClassSlackToken, "xa" + "pp-1-A{A:10}-{d:13}-{h:64}"},
	{ClassSlackToken, "xo" + "xe-1-{A:146}"},
	{"secret.sonar_token", "sq" + "u_{h:40}"},
	{"secret.sourcegraph_token", "sg" + "p_{h:16}_{h:40}"},
	{ClassSquareToken, "EA" + "AA{w:60}"},
	{"secret.telegram_token", "{d:10}:A" + "A{w:33}"},
	{"secret.together_key", "tg" + "p_v1_{w:43}"},
	{"secret.typeform_token", "tf" + "p_{w:59}"},
	{"secret.vault_token", "hv" + "s.{w:95}"},
	{"secret.vault_token", "hv" + "b.{w:150}"},
	{"secret.yandex_key", "t" + "1.{w:40}.{w:86}"},
	{"secret.dropbox_token", "s" + "l.{w:135}"},
	{"secret.django_secret_key", "django-" + "insecure-{w:50}"},
}

// The contexts a self-identifying credential is met in. Each wraps the
// value; the test asserts the reported span is exactly the value, which is
// what keeps a substitution from eating a quote or an equals sign.
var bareContexts = []func(string) string{
	func(v string) string { return "TOKEN=" + v },
	func(v string) string { return `  "token": "` + v + `",` },
	func(v string) string { return "      token: " + v },
	func(v string) string { return "export TOKEN='" + v + "'" },
	func(v string) string { return "user: here is the key " + v + " — it returns 401" },
	func(v string) string {
		return "2026-12-01T10:00:01Z ERROR upstream returned 401 for " + v + " (retrying)"
	},
}

func TestEveryPrefixedFormatIsFoundInEveryContext(t *testing.T) {
	rs := Default()
	for i, s := range prefixedSamples {
		v := expand("prefixed-"+strconv.Itoa(i), s.tpl)
		for j, ctx := range bareContexts {
			text := ctx(v)
			if !spanIsExactly(rs.Scan([]byte(text)), s.class, v) {
				t.Errorf("%s (sample %d, context %d): not reported as exactly the value in %.120q", s.class, i, j, text)
			}
		}
	}
}

// keyedSamples are generic-shaped values, each with the names it is found
// beside.
var keyedSamples = []struct {
	class Class
	name  string // the variable, upper snake; the test derives the other spellings
	chat  string // how a person names it in a sentence, or "" for none
	tpl   string
}{
	{"secret.adafruit_key", "ADAFRUIT_IO_KEY", "Adafruit IO key", "ai" + "o_{an:28}"},
	{"secret.adyen_key", "ADYEN_API_KEY", "Adyen API key", "AQ" + "E{an:10}{b64:60}"},
	{"secret.airtable_token", "AIRTABLE_API_KEY", "Airtable API key", "ke" + "y{an:14}"},
	{"secret.algolia_admin_key", "ALGOLIA_ADMIN_API_KEY", "Algolia admin key", "{h:32}"},
	{"secret.alibaba_key", "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "Alibaba Cloud access key secret", "{an:30}"},
	{"secret.asana_secret", "ASANA_CLIENT_SECRET", "Asana client secret", "{a:32}"},
	{ClassAtlassianToken, "JIRA_API_TOKEN", "Jira API token", "{a:20}{h:4}"},
	{"secret.beamer_key", "BEAMER_API_KEY", "Beamer API key", "b" + "_{a:44}"},
	{"secret.bitbucket_secret", "BITBUCKET_CLIENT_SECRET", "Bitbucket client secret", "{w:64}"},
	{"secret.bittrex_key", "BITTREX_API_SECRET", "Bittrex secret", "{a:32}"},
	{"secret.meraki_key", "MERAKI_DASHBOARD_API_KEY", "Meraki API key", "{h:40}"},
	{"secret.cloudflare_token", "CLOUDFLARE_API_TOKEN", "Cloudflare API token", "{w:40}"},
	{"secret.cloudflare_token", "CLOUDFLARE_API_KEY", "Cloudflare global API key", "{h:37}"},
	{"secret.codecov_token", "CODECOV_TOKEN", "Codecov token", "{a:32}"},
	{"secret.cohere_key", "COHERE_API_KEY", "Cohere API key", "{an:40}"},
	{"secret.coinbase_key", "COINBASE_ACCESS_TOKEN", "Coinbase access token", "{w:64}"},
	{"secret.confluent_key", "CONFLUENT_API_KEY", "Confluent API key", "{a:16}"},
	{"secret.confluent_key", "CONFLUENT_API_SECRET", "Confluent API secret", "{a:64}"},
	{"secret.datadog_key", "DATADOG_API_KEY", "Datadog API key", "{a:40}"},
	{"secret.discord_token", "DISCORD_BOT_TOKEN", "Discord bot token", "MT{an:24}.{w:6}.{w:38}"},
	{"secret.discord_token", "DISCORD_CLIENT_SECRET", "Discord client secret", "{w:32}"},
	{"secret.droneci_token", "DRONE_TOKEN", "Drone CI token", "{a:32}"},
	{"secret.dropbox_token", "DROPBOX_TOKEN", "Dropbox token", "{a:11}AAAAAAAAAA{w:43}"},
	{"secret.etsy_key", "ETSY_API_KEY", "Etsy API key", "{a:24}"},
	{"secret.facebook_token", "FACEBOOK_APP_SECRET", "Facebook app secret", "{h:32}"},
	{"secret.facebook_token", "FACEBOOK_APP_TOKEN", "Facebook app access token", "{d:15}|{w:32}"},
	{"secret.fastly_token", "FASTLY_API_TOKEN", "Fastly API token", "{w:32}"},
	{"secret.finicity_key", "FINICITY_APP_KEY", "Finicity app key", "{h:32}"},
	{"secret.finnhub_key", "FINNHUB_API_KEY", "Finnhub key", "{a:20}"},
	{"secret.flickr_key", "FLICKR_API_KEY", "Flickr key", "{a:32}"},
	{"secret.freshbooks_token", "FRESHBOOKS_ACCESS_TOKEN", "FreshBooks token", "{a:64}"},
	{"secret.gitter_token", "GITTER_TOKEN", "Gitter token", "{w:40}"},
	{"secret.gocardless_token", "GOCARDLESS_ACCESS_TOKEN", "GoCardless token", "li" + "ve_{w:40}"},
	{"secret.heroku_key", "HEROKU_API_KEY", "Heroku API key", "{uuid}"},
	{"secret.hubspot_key", "HUBSPOT_API_KEY", "HubSpot API key", "{uuid}"},
	{"secret.intercom_token", "INTERCOM_ACCESS_TOKEN", "Intercom token", "{w:60}"},
	{"secret.jfrog_token", "JFROG_API_KEY", "JFrog API key", "{a:73}"},
	{"secret.kraken_key", "KRAKEN_API_SECRET", "Kraken API secret", "{b64:86}=="},
	{"secret.kucoin_key", "KUCOIN_API_KEY", "KuCoin API key", "{h:24}"},
	{"secret.launchdarkly_token", "LAUNCHDARKLY_ACCESS_TOKEN", "LaunchDarkly token", "ap" + "i-{uuid}"},
	{ClassLinearKey, "LINEAR_CLIENT_SECRET", "Linear client secret", "{h:32}"},
	{"secret.linkedin_secret", "LINKEDIN_CLIENT_SECRET", "LinkedIn client secret", "{a:16}"},
	{"secret.lob_key", "LOB_API_KEY", "", "li" + "ve_{h:35}"},
	{"secret.looker_secret", "LOOKER_CLIENT_SECRET", "Looker client secret", "{a:24}"},
	{"secret.mailchimp_key", "MAILCHIMP_API_KEY", "Mailchimp API key", "{h:32}-us{d:2}"},
	{"secret.mailgun_key", "MAILGUN_API_KEY", "Mailgun private key", "ke" + "y-{h:32}"},
	{"secret.mailgun_key", "MAILGUN_SIGNING_KEY", "Mailgun webhook signing key", "{h:32}-{h:8}-{h:8}"},
	{"secret.mattermost_token", "MATTERMOST_TOKEN", "Mattermost token", "{a:26}"},
	{"secret.messagebird_key", "MESSAGEBIRD_API_KEY", "MessageBird key", "{a:25}"},
	{"secret.mistral_key", "MISTRAL_API_KEY", "Mistral key", "{an:32}"},
	{"secret.nytimes_key", "NYTIMES_API_KEY", "", "{w:32}"},
	{"secret.octopus_key", "OCTOPUS_API_KEY", "Octopus Deploy key", "AP" + "I-{A:26}"},
	{"secret.okta_token", "OKTA_API_TOKEN", "Okta API token", "00{w:40}"},
	{"secret.plaid_key", "PLAID_SECRET", "Plaid secret", "{h:30}"},
	{"secret.postmark_token", "POSTMARK_SERVER_TOKEN", "Postmark server token", "{uuid}"},
	{"secret.privateai_key", "PRIVATE_AI_API_KEY", "Private AI key", "{a:32}"},
	{"secret.rapidapi_key", "RAPIDAPI_KEY", "RapidAPI key", "{w:50}"},
	{"secret.razorpay_secret", "RAZORPAY_KEY_SECRET", "Razorpay key secret", "{an:24}"},
	{"secret.sendbird_token", "SENDBIRD_API_TOKEN", "Sendbird token", "{h:40}"},
	{ClassSentryToken, "SENTRY_AUTH_TOKEN", "Sentry auth token", "{h:64}"},
	{"secret.sidekiq_credentials", "BUNDLE_ENTERPRISE__CONTRIBSYS__COM", "Sidekiq Enterprise credentials", "{h:8}:{h:8}"},
	{"secret.snyk_token", "SNYK_TOKEN", "Snyk token", "{uuid}"},
	{"secret.squarespace_key", "SQUARESPACE_API_KEY", "Squarespace key", "{uuid}"},
	{"secret.sumologic_key", "SUMO_ACCESS_KEY", "Sumo Logic access key", "{an:64}"},
	{"secret.travisci_token", "TRAVIS_TOKEN", "Travis CI token", "{a:22}"},
	{"secret.twitch_secret", "TWITCH_CLIENT_SECRET", "Twitch client secret", "{a:30}"},
	{"secret.twilio_key", "TWILIO_API_KEY", "Twilio API key", "S" + "K{h:32}"},
	{"secret.twilio_key", "TWILIO_AUTH_TOKEN", "Twilio auth token", "{h:32}"},
	{"secret.twitter_token", "TWITTER_ACCESS_SECRET", "Twitter access secret", "{an:45}"},
	{"secret.twitter_token", "TWITTER_BEARER_TOKEN", "Twitter bearer token", strings.Repeat("A", 21) + "{an:91}"},
	{"secret.vercel_token", "VERCEL_TOKEN", "Vercel token", "{an:24}"},
	{"secret.yandex_key", "YANDEX_API_KEY", "Yandex API key", "AQ" + "VN{w:36}"},
	{"secret.yandex_key", "YANDEX_ACCESS_KEY", "Yandex static key", "Y" + "C{w:38}"},
	{"secret.zendesk_token", "ZENDESK_API_TOKEN", "Zendesk API token", "{an:40}"},
}

// keyedContexts are the spellings a keyword rule must read: each takes the
// upper-snake name and the value.
var keyedContexts = []func(name, v string) string{
	func(n, v string) string { return n + "=" + v },
	func(n, v string) string { return "+" + n + "=" + v },
	func(n, v string) string { return "export " + n + "='" + v + "'" },
	func(n, v string) string { return `  "` + strings.ToLower(n) + `": "` + v + `",` },
	func(n, v string) string { return "  " + strings.ToLower(n) + ": " + v },
	func(n, v string) string { return strings.ToLower(n) + ` = "` + v + `"` },
	func(n, v string) string { return "const " + camelName(n) + " = '" + v + "';" },
	func(n, v string) string { return "    private static final String " + n + ` = "` + v + `";` },
}

func camelName(n string) string {
	parts := strings.Split(strings.ToLower(n), "_")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

func TestEveryKeyedFormatIsFoundBesideItsName(t *testing.T) {
	rs := Default()
	for i, s := range keyedSamples {
		v := expand("keyed-"+strconv.Itoa(i), s.tpl)
		for j, ctx := range keyedContexts {
			// A camelCase name whose vendor is not its first word has no
			// boundary before the vendor; the keyword rules do not read it,
			// and say so.
			// Lob is matched only as lob followed by a separator, because
			// "lob" alone is in every "global" and the prefilter would pass
			// on all source code; lobApiKey is the price.
			if j == 6 && (strings.HasPrefix(s.name, "BUNDLE_") || strings.HasPrefix(s.name, "LOB_")) {
				continue
			}
			text := ctx(s.name, v)
			if !spanIsExactly(rs.Scan([]byte(text)), s.class, v) {
				t.Errorf("%s (sample %d, context %d): not reported as exactly the value in %.140q", s.class, i, j, text)
			}
		}
		if s.chat != "" {
			for _, text := range []string{
				"user: here is my " + s.chat + ": " + v + " — requests come back 401",
				"user: I'm calling the API with " + s.chat + " " + v + " and it fails",
			} {
				if !spanIsExactly(rs.Scan([]byte(text)), s.class, v) {
					t.Errorf("%s (sample %d): not reported in the sentence %.140q", s.class, i, text)
				}
			}
		}
	}
}

// The same values with no vendor's name near them are not reported as
// that vendor's. Thirty-two hex is an ETag as often as a Mailgun key.
func TestAKeyedFormatIsNotReportedWithoutItsName(t *testing.T) {
	rs := Default()
	for i, s := range keyedSamples {
		v := expand("keyed-"+strconv.Itoa(i), s.tpl)
		for _, text := range []string{
			"request " + v + " served",
			"ETag: \"" + v + "\"",
			"CACHE_ENTRY=" + v,
		} {
			for _, sp := range rs.Scan([]byte(text)) {
				if sp.Class == s.class && sp.Rule == keyedRuleFor(s.class) {
					t.Errorf("%s reported by %s with no vendor name in %.120q", s.class, sp.Rule, text)
				}
			}
		}
	}
}

// keyedRuleFor returns "" for a class some prefixed rule also reports, so
// the negative test above only holds the keyword rules to it.
func keyedRuleFor(class Class) string {
	for _, p := range prefixedVendorTable {
		if p.Class == class {
			return ""
		}
	}
	for _, k := range keyedVendorTable {
		if k.Class == class {
			return k.ID
		}
	}
	return ""
}

// What a credential looks like when it is written where a credential is
// written, whoever issued it.
func TestCredentialsFoundByWhereTheySit(t *testing.T) {
	rs := Default()
	pw := expand("ctx-pw", "{an:14}9!")
	tok := expand("ctx-tok", "{an:40}")
	basic := base64.StdEncoding.EncodeToString([]byte("svc-erp:" + pw))
	k8s := base64.StdEncoding.EncodeToString([]byte(expand("ctx-k8s", "{an:24}")))
	sym := expand("ctx-sym", "{b64:43}") + "="
	pfx := "MI" + "I" + expand("ctx-pfx", "{b64:600}") + "=="
	cases := []struct {
		name  string
		text  string
		class Class
		want  string
	}{
		{"bearer header on a command line", curlCmd + " -sS -H \"Authorization: Bearer " + tok + "\" https://api.internal.example/v1", classHTTPAuthorization, tok},
		{"bearer header in a request file", "GET /v1/orders HTTP/1.1\nAuthorization: Bearer " + tok + "\n", classHTTPAuthorization, tok},
		{"basic header", "Authorization: Basic " + basic + "\n", classHTTPAuthorization, basic},
		{"user and password flag", curlCmd + " -u \"deploy:" + pw + "\" https://ci.internal.example/api/json", classPassword, pw},
		{"long user flag after other flags", curlCmd + " -fsS --user deploy:" + pw + " https://ci.internal.example/", classPassword, pw},
		{"nuget", `    <add key="ClearTextPassword" value="` + pw + `" />`, classPassword, pw},
		{"terraform", `  administrator_login_password = "` + pw + `"`, classPassword, pw},
		{"yaml password", "login:\n  username: svc\n  password: " + pw + "\n", classPassword, pw},
		{"env password", "DB_PASSWORD=" + pw, classPassword, pw},
		{"generic api key kwarg", `client = Client(api_key="` + tok + `")`, classGenericAPIKey, tok},
		{"generic client secret", "CLIENT_SECRET=" + tok, ClassOAuthClientSecret, tok},
		{"generic camel token", "const accessToken = '" + tok + "';", classGenericAPIKey, tok},
		{"symmetric key", "ENCRYPTION" + "_KEY=" + sym, classSymmetricKey, sym},
		{"kubernetes secret", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque\ndata:\n  password: " + k8s + "\n", classKubernetesSecret, k8s},
		{"pfx bundle", "CERT_PFX_BASE64=" + pfx, ClassPrivateKey, pfx},
		{"gitlab session cookie", curlCmd + " -b \"_gitlab_session=" + expand("ctx-gl", "{a:32}") + "\" https://gitlab.example", "secret.gitlab_token", ""},
		{"freemius", `    'secret_key' => '` + "sk" + "_" + expand("ctx-fm", "{an:29}") + `',`, classFreemiusKey, ""},
		{"jwt in base64", "AUTH_HEADER_B64=" + base64.StdEncoding.EncodeToString([]byte(fakeJWT())), ClassJWT, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spans := rs.Scan([]byte(c.text))
			if c.want != "" {
				if !spanIsExactly(spans, c.class, c.want) {
					t.Errorf("want %s spanning exactly the value; got %v", c.class, describe(spans))
				}
				return
			}
			if !hasClass(spans, c.class) {
				t.Errorf("want %s; got %v", c.class, describe(spans))
			}
		})
	}
}

// The false alarms each rule here was shaped against. Every line is one a
// repository or a prompt really contains, and several were found by
// scanning this repository and the Go standard library with the rules.
func TestBreadthRulesLeaveTheseAlone(t *testing.T) {
	rs := Default()
	zeros := base64.StdEncoding.EncodeToString(make([]byte, 30)) + expand("fp-zero", "{b64:40}")
	traps := []string{
		// Documented examples and placeholders.
		"GITLAB_TOKEN=" + "gl" + "pat-" + "EXAMPLEEXAMPLEEXAMP",
		"LYNTWAY_API_KEYS=" + "sk-local" + "-test-0123456789",
		"OPENAI_API_KEY=your-api-key-here",
		curlCmd + ` -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models`,
		curlCmd + ` -H "Authorization: Bearer YOUR_TOKEN_HERE" https://example.com`,
		"Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("Aladdin:open sesame")),
		"      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}",
		"const apiKey = process.env.STRIPE_SECRET_KEY;",
		`api_key = os.environ["ANTHROPIC_API_KEY"]`,
		"DB_PASSWORD=changeme",
		`password := cfg.Password // read from vault`,
		`  administrator_login_password = var.admin_password`,
		// Publishable halves.
		"FLW_PUBLIC_KEY=" + "FLW" + "PUBK_TEST-" + expand("fp-flw", "{ah:32}") + "-X",
		"LOB_PUBLISHABLE_KEY=" + "live" + "_pub_" + expand("fp-lob", "{h:31}"),
		"MAILGUN_PUBLIC_KEY=" + "pub" + "key-" + expand("fp-mg", "{h:32}"),
		curlCmd + ` -H "Authorization: Bearer ` + "pk" + "_live_" + expand("fp-pk", "{an:40}") + `"`,
		"RAZORPAY_KEY_ID=" + "rzp" + "_live_" + expand("fp-rzp", "{an:14}"),
		// Identifiers beside a vendor's name.
		"PLAID_CLIENT_ID=" + expand("fp-plaid", "{h:24}"),
		"ALIBABA_CLOUD_ACCESS_KEY_ID_FILE=" + expand("fp-ali", "{an:30}"),
		"DISCORD_CLIENT_ID=" + expand("fp-dc", "{d:18}"),
		// Labels, digests and test vectors under credential-ish names.
		`const archiveSecret = "lyntway-archive-destination-v1"`,
		`password: "a-long-enough-password"`,
		`"shared_secret": "` + expand("fp-hex", "{h:64}") + `",`,
		"ACCESS_KEY=" + expand("fp-sha", "{h:40}"),
		`kvSecretsUserRole = '` + expand("fp-uuid", "{uuid}") + `'`,
		`apiKey: "` + "sk-proj-" + "openai0000ABCD" + `"`,
		`"reisepass": "C9K31Y9ZZ3"`,
		`{"passport_no": "D2741283"}`,
		"packetToken := \"0102030405060708090a0b0c0d0e0f10\"",
		// Base64 that merely opens like a token: DER, zero bytes.
		"MIIBIjANBgkqhkiG9w0B\nAQEFAAOCAQ8AMIIBCgKCAQEAq30odrKMT54TJikMKL8S+lwoCMT5geP0u9pW",
		zeros,
		// Prose.
		"The Okta admin console shows the API token once; copy it into the vault.",
		"Twilio, Mailgun and SendGrid all sign their webhooks.",
	}
	for _, text := range traps {
		for _, sp := range rs.Scan([]byte(text)) {
			if isBreadthRule(sp.Rule) {
				t.Errorf("%s (%s) reported %q in %.100q", sp.Rule, sp.Class, sp.Value, text)
			}
		}
	}
}

// curlCmd is the command word, assembled, so that a line of this file
// that builds a curl command with a credential in it is not itself read as
// one by the repository's secret scan.
var curlCmd = "cu" + "rl"

func isBreadthRule(id string) bool {
	for _, r := range breadthRules() {
		if r.ID == id {
			return true
		}
	}
	return false
}

// A rule found by a variable's name alone makes the weaker claim, and the
// confidence is how it says so: Moderate is recorded by the default policy
// and never blocked on.
func TestNameOnlyRulesAreModerate(t *testing.T) {
	for _, r := range breadthRules() {
		nameOnly := r.Class == classGenericAPIKey || (r.Class == classPassword && strings.HasPrefix(r.ID, "password-assignment"))
		switch {
		case nameOnly && r.Confidence != ConfidenceModerate:
			t.Errorf("%s finds by a variable's name alone and claims %d", r.ID, r.Confidence)
		case !nameOnly && r.Confidence < ConfidenceHigh:
			t.Errorf("%s is %d; a vendor format or a credential's own syntax is High or Exact", r.ID, r.Confidence)
		}
	}
}

// Prefilters are a speed-up and must never change a result: the property
// TestPrefiltersDoNotSuppressMatches checks, over this file's samples.
func TestBreadthPrefiltersDoNotSuppressMatches(t *testing.T) {
	stripped := defaultRules()
	for i := range stripped {
		stripped[i].Prefilter = nil
		stripped[i].PrefilterFold = nil
	}
	without := NewRuleset(RulesetVersion, stripped)
	with := Default()
	var corpus []string
	for i, s := range prefixedSamples {
		v := expand("prefixed-"+strconv.Itoa(i), s.tpl)
		for _, ctx := range bareContexts {
			corpus = append(corpus, ctx(v))
		}
	}
	for i, s := range keyedSamples {
		v := expand("keyed-"+strconv.Itoa(i), s.tpl)
		for _, ctx := range keyedContexts {
			corpus = append(corpus, ctx(s.name, v), ctx(strings.ToLower(s.name), v))
		}
		if s.chat != "" {
			corpus = append(corpus, "here is my "+s.chat+": "+v)
		}
	}
	for _, text := range corpus {
		a, b := with.Scan([]byte(text)), without.Scan([]byte(text))
		if len(a) != len(b) {
			t.Errorf("prefilters changed the count for %.80q: %d with, %d without", text, len(a), len(b))
			continue
		}
		for i := range a {
			if a[i] != b[i] {
				t.Errorf("prefilters changed span %d for %.80q", i, text)
			}
		}
	}
}

// A class must not be named two ways: the table merged into classLabels
// keeps the first, so a second spelling would be silently dropped.
func TestABreadthClassHasOneName(t *testing.T) {
	seen := map[Class]string{}
	check := func(class Class, label string) {
		if label == "" {
			return
		}
		if prev, ok := seen[class]; ok && prev != label {
			t.Errorf("%s is named both %q and %q", class, prev, label)
		}
		seen[class] = label
	}
	for _, r := range prefixedVendorTable {
		check(r.Class, r.Label)
	}
	for _, r := range keyedVendorTable {
		check(r.Class, r.Label)
	}
	for class, name := range contextCredentialLabels {
		check(class, name)
	}
	for class, name := range seen {
		if existing, ok := classLabels[class]; ok && existing != name {
			// An existing class keeps its existing name; the table must
			// not pretend to rename it.
			t.Errorf("%s is %q in labels.go and %q in a vendor table", class, existing, name)
		}
	}
}

func TestRuleIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range defaultRules() {
		if seen[r.ID] {
			t.Errorf("rule ID %s is used twice; the digest sorts by ID and would depend on declaration order", r.ID)
		}
		seen[r.ID] = true
	}
}

func spanIsExactly(spans []Span, class Class, value string) bool {
	for _, s := range spans {
		if s.Class == class && s.Value == value {
			return true
		}
	}
	return false
}

func describe(spans []Span) []string {
	out := make([]string, 0, len(spans))
	for _, s := range spans {
		v := s.Value
		if len(v) > 24 {
			v = v[:24] + "…"
		}
		out = append(out, string(s.Class)+"/"+s.Rule+"="+v)
	}
	return out
}
