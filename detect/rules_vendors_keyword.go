package detect

import "strings"

// Credentials whose format is generic, found by the vendor's name beside
// them. See rules_vendors.go for the licence the format knowledge carries.
//
// Thirty-two hex characters are a Mailgun signing key, an MD5 and an ETag
// alike, so for these vendors the value is never reported on its shape:
// the line has to say whose it is first. That is how such a credential is
// written down — CONFLUENT_API_SECRET=…, "confluent_api_secret": "…",
// const confluentApiSecret = '…', "here is my Confluent API secret: …" —
// and every one of those forms is one pattern:
//
//	vendor name · a few name characters · the secret word · a separator · the value
//
// What is deliberately not caught: a value with no name near it, and a
// name that comes after the value (`Client(api_key="…")  # Confluent`).
// The generic api_key rule in rules_vendors_context.go reads the second
// one, without the vendor.
//
// # Why High and not Moderate
//
// A vendor's name, a secret word and a value of that vendor's exact length
// and alphabet together are as specific as a prefix, and the validator
// refuses placeholders. The aws-secret-key rule makes the same argument and
// carries the same confidence.
type keyedVendor struct {
	ID    string
	Class Class
	Label string
	// Names are the vendor's names, matched case-insensitively. Inside a
	// name, "~" is an optional separator (launch~darkly reads LaunchDarkly,
	// LAUNCH_DARKLY and "launch darkly") and "+" a required one, never a
	// space (dd+ reads DD_ and dd. but not the dd in "add").
	//
	// The prefilter literals are generated from the same names, so they
	// cannot drift from the pattern. That matters for cost more than it
	// looks: a two-letter vendor name as a prefilter passes on nearly every
	// file of source code, and each pass is a full regex scan.
	Names []string
	// Secret is the case-insensitive word that says the value is a
	// credential. Empty means keySecretWord.
	Secret string
	// Value is the credential's shape, case-sensitive.
	Value string
	// Validate defaults to plausibleKeyedSecret.
	Validate func(string) bool
}

// keySecretWord is what a credential variable is called. "id" is not on
// it, and a name that continues with _ID is refused below, so a client id
// or an access key id beside a vendor's name is not taken for its secret.
const keySecretWord = `(?:api[_\-. ]?)?(?:key|token|secret|pat|password|credential)s?`

// keyNameReject is what a name ends in when it is about a credential
// rather than holding one: KEY_ID, TOKEN_URL, SECRET_NAME, SECRET_PATH —
// and KEY_ID_FILE, which is why the rules let name characters follow it.
const keyNameReject = `[_\-. ]?(?:id|ids|name|path|file|url|uri|ref|type|header|field|env|var|prefix|hash|length|expiry|expires)`

var keyedVendorTable = []keyedVendor{
	// aio_ is Adafruit's, but four characters is short enough to start an
	// ordinary identifier, so the name is required as well.
	{ID: "adafruit-io-key", Class: "secret.adafruit_key", Label: "Adafruit IO key", Names: []string{"adafruit", "aio+"},
		Value: `aio_[A-Za-z0-9]{28}`},
	{ID: "adyen-api-key-named", Class: "secret.adyen_key", Names: []string{"adyen"},
		Value: `AQE[A-Za-z0-9]{3,}[A-Za-z0-9+/]{50,}={0,2}`},
	{ID: "airtable-api-key", Class: "secret.airtable_token", Names: []string{"airtable"},
		Value: `key[A-Za-z0-9]{14}`},
	// Admin only: the search-only key is shipped to browsers by design.
	{ID: "algolia-admin-key", Class: "secret.algolia_admin_key", Label: "Algolia admin key",
		Names: []string{"algolia"}, Secret: `admin[_\-. ]?(?:api[_\-. ]?)?key`, Value: `[a-f0-9]{32}`},
	{ID: "alibaba-secret-key", Class: "secret.alibaba_key", Names: []string{"alibaba", "aliyun"},
		Secret: `(?:access[_\-. ]?)?(?:key[_\-. ]?)?secret`, Value: `[A-Za-z0-9]{30}`},
	{ID: "asana-client-secret", Class: "secret.asana_secret", Label: "Asana client secret",
		Names: []string{"asana"}, Secret: `(?:client[_\-. ]?)?secret`, Value: `[A-Za-z0-9]{32}`},
	{ID: "atlassian-api-token-legacy", Class: ClassAtlassianToken, Names: []string{"jira", "atlassian", "confluence"},
		Secret: `(?:api[_\-. ]?)?token`, Value: `[A-Za-z0-9]{24}`},
	{ID: "beamer-key", Class: "secret.beamer_key", Label: "Beamer API key", Names: []string{"beamer"},
		Value: `b_[A-Za-z0-9=_\-]{44}`},
	{ID: "bitbucket-client-secret", Class: "secret.bitbucket_secret", Label: "Bitbucket client secret",
		Names: []string{"bitbucket"}, Secret: `(?:client[_\-. ]?)?secret`, Value: `[A-Za-z0-9_\-]{64}`},
	{ID: "bittrex-key", Class: "secret.bittrex_key", Label: "Bittrex API key", Names: []string{"bittrex"},
		Value: `[A-Za-z0-9]{32}`},
	{ID: "cisco-meraki-key", Class: "secret.meraki_key", Label: "Cisco Meraki API key", Names: []string{"meraki"},
		Value: `[a-f0-9]{40}`},
	{ID: "cloudflare-key", Class: "secret.cloudflare_token", Names: []string{"cloudflare", "cf+"},
		Value: `[A-Za-z0-9_\-]{40}|[a-f0-9]{37}`},
	{ID: "codecov-token", Class: "secret.codecov_token", Label: "Codecov token", Names: []string{"codecov"},
		Value: hexUUID + `|[A-Za-z0-9]{32}`},
	{ID: "cohere-key", Class: "secret.cohere_key", Label: "Cohere API key", Names: []string{"cohere"},
		Value: `[A-Za-z0-9]{40}`},
	{ID: "coinbase-key", Class: "secret.coinbase_key", Label: "Coinbase token", Names: []string{"coinbase"},
		Value: `[A-Za-z0-9_\-]{64}`},
	// The key is sixteen characters and the secret sixty-four. The longer
	// alternative is tried first, so a secret is never cut to a key.
	{ID: "confluent-key", Class: "secret.confluent_key", Label: "Confluent API key", Names: []string{"confluent"},
		Value: `[A-Za-z0-9]{64}|[A-Za-z0-9]{16}`},
	{ID: "datadog-key", Class: "secret.datadog_key", Label: "Datadog key", Names: []string{"datadog", "dd+"},
		Secret: `(?:api|app(?:lication)?)[_\-. ]?key|(?:access[_\-. ]?)?token`, Value: `[a-z0-9]{40}|[a-f0-9]{32}`},
	// A bot token is three dot-separated parts, the first the base64 of
	// the bot's numeric id.
	{ID: "discord-secret", Class: "secret.discord_token", Label: "Discord bot token or secret", Names: []string{"discord"},
		Value: `[MNO][A-Za-z0-9]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}|[a-f0-9]{64}|[A-Za-z0-9_\-]{32}`},
	{ID: "droneci-token", Class: "secret.droneci_token", Label: "Drone CI token", Names: []string{"drone"},
		Value: `[A-Za-z0-9]{32}`},
	// The long-lived form carries ten A's by construction; see
	// plausibleKeyedSecret.
	{ID: "dropbox-secret", Class: "secret.dropbox_token", Names: []string{"dropbox"},
		Value: `[a-z0-9]{11}AAAAAAAAAA[A-Za-z0-9_\-]{43}|[A-Za-z0-9]{15}`},
	{ID: "etsy-key", Class: "secret.etsy_key", Label: "Etsy API key", Names: []string{"etsy"},
		Value: `[A-Za-z0-9]{24}`},
	// The app secret, or an app access token: the app id and the app
	// secret joined by a pipe, which is how the Graph API documents
	// building one.
	{ID: "facebook-secret", Class: "secret.facebook_token", Names: []string{"facebook", "fb+"},
		Value: `\d{15,16}(?:\||%7C)[A-Za-z0-9_\-]{27,40}|[a-f0-9]{32}`},
	{ID: "fastly-token", Class: "secret.fastly_token", Label: "Fastly API token", Names: []string{"fastly"},
		Value: `[A-Za-z0-9_\-]{32}`},
	{ID: "finicity-key", Class: "secret.finicity_key", Label: "Finicity key", Names: []string{"finicity"},
		Value: `[a-f0-9]{32}|[A-Za-z0-9]{20}`},
	{ID: "finnhub-key", Class: "secret.finnhub_key", Label: "Finnhub key", Names: []string{"finnhub"},
		Value: `[A-Za-z0-9]{20}`},
	{ID: "flickr-key", Class: "secret.flickr_key", Label: "Flickr key", Names: []string{"flickr"},
		Value: `[A-Za-z0-9]{32}`},
	{ID: "freshbooks-token", Class: "secret.freshbooks_token", Label: "FreshBooks token", Names: []string{"freshbooks"},
		Value: `[A-Za-z0-9]{64}`},
	{ID: "gitter-token", Class: "secret.gitter_token", Label: "Gitter token", Names: []string{"gitter"},
		Value: `[A-Za-z0-9_\-]{40}`},
	{ID: "gocardless-token", Class: "secret.gocardless_token", Label: "GoCardless token", Names: []string{"gocardless"},
		Value: `live_[A-Za-z0-9_\-=]{40}`},
	{ID: "heroku-key-legacy", Class: "secret.heroku_key", Names: []string{"heroku"}, Value: hexUUID},
	{ID: "hubspot-key", Class: "secret.hubspot_key", Label: "HubSpot API key", Names: []string{"hubspot"}, Value: hexUUID},
	{ID: "intercom-token", Class: "secret.intercom_token", Label: "Intercom token", Names: []string{"intercom"},
		Value: `[A-Za-z0-9_\-=]{60}`},
	{ID: "jfrog-key", Class: "secret.jfrog_token", Names: []string{"jfrog", "artifactory"},
		Value: `[A-Za-z0-9]{73}|[A-Za-z0-9]{64}`},
	{ID: "kraken-key", Class: "secret.kraken_key", Label: "Kraken API secret", Names: []string{"kraken"},
		Value: `[A-Za-z0-9+/]{80,90}={0,2}`},
	{ID: "kucoin-key", Class: "secret.kucoin_key", Label: "KuCoin API key", Names: []string{"kucoin"},
		Value: hexUUID + `|[a-f0-9]{24}`},
	{ID: "launchdarkly-token", Class: "secret.launchdarkly_token", Label: "LaunchDarkly token",
		Names: []string{"launch~darkly"}, Value: `(?:api|sdk)-` + hexUUID},
	{ID: "linear-client-secret", Class: ClassLinearKey, Names: []string{"linear"},
		Secret: `(?:client[_\-. ]?)?secret`, Value: `[a-f0-9]{32}`},
	{ID: "linkedin-client-secret", Class: "secret.linkedin_secret", Label: "LinkedIn client secret",
		Names: []string{"linked~in"}, Secret: `(?:client[_\-. ]?)?secret`, Value: `[A-Za-z0-9]{16}`},
	// live_ and thirty-five hex. The publishable key is live_pub_, which
	// this cannot match: pub is not hex.
	{ID: "lob-key", Class: "secret.lob_key", Label: "Lob API key", Names: []string{"lob+"},
		Value: `(?:live|test)_[a-f0-9]{35}`},
	{ID: "looker-client-secret", Class: "secret.looker_secret", Label: "Looker client secret",
		Names: []string{"looker"}, Secret: `(?:client[_\-. ]?)?secret`, Value: `[A-Za-z0-9]{24}`},
	// The private key is key-; the public validation key is pubkey-, and
	// a value has to start at the separator, so it cannot match.
	{ID: "mailgun-key", Class: "secret.mailgun_key", Label: "Mailgun key", Names: []string{"mailgun"},
		Value: `key-[a-f0-9]{32}|[a-h0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}`},
	// Thirty-two hex, a dash, and the datacentre: us6, us21.
	{ID: "mailchimp-key", Class: "secret.mailchimp_key", Label: "Mailchimp API key", Names: []string{"mailchimp"},
		Value: `[0-9a-f]{32}-us\d{1,2}`},
	{ID: "mattermost-token", Class: "secret.mattermost_token", Label: "Mattermost token", Names: []string{"mattermost"},
		Value: `[A-Za-z0-9]{26}`},
	{ID: "messagebird-key", Class: "secret.messagebird_key", Label: "MessageBird key", Names: []string{"message~bird"},
		Value: `[A-Za-z0-9]{25}`},
	{ID: "mistral-key", Class: "secret.mistral_key", Label: "Mistral key", Names: []string{"mistral"},
		Value: `[A-Za-z0-9]{32}`},
	{ID: "nytimes-key", Class: "secret.nytimes_key", Label: "New York Times API key", Names: []string{"ny~times", "nyt+"},
		Value: `[A-Za-z0-9_\-]{32}`},
	// API- and twenty-six capitals and digits.
	{ID: "octopus-deploy-key", Class: "secret.octopus_key", Label: "Octopus Deploy API key", Names: []string{"octopus"},
		Value: `API-[A-Z0-9]{26}`},
	{ID: "okta-token", Class: "secret.okta_token", Label: "Okta API token", Names: []string{"okta"},
		Value: `00[A-Za-z0-9_\-]{40}`},
	{ID: "plaid-secret", Class: "secret.plaid_key", Names: []string{"plaid"}, Secret: `secret`, Value: `[a-f0-9]{30}`},
	{ID: "postmark-token", Class: "secret.postmark_token", Label: "Postmark server token", Names: []string{"postmark"},
		Value: hexUUID},
	{ID: "privateai-key", Class: "secret.privateai_key", Label: "Private AI key", Names: []string{"private~ai"},
		Value: `[A-Za-z0-9]{32}`},
	{ID: "rapidapi-key", Class: "secret.rapidapi_key", Label: "RapidAPI key", Names: []string{"rapid~api"},
		Value: `[A-Za-z0-9_\-]{50}`},
	// Secret only: the key id is rzp_live_…, printed into checkout pages.
	{ID: "razorpay-secret", Class: "secret.razorpay_secret", Label: "Razorpay key secret", Names: []string{"razorpay"},
		Secret: `(?:key[_\-. ]?)?secret`, Value: `[A-Za-z0-9]{24}`},
	{ID: "sendbird-token", Class: "secret.sendbird_token", Label: "Sendbird token", Names: []string{"sendbird"},
		Value: `[a-f0-9]{40}`},
	{ID: "sentry-token-legacy", Class: ClassSentryToken, Names: []string{"sentry"},
		Secret: `(?:auth[_\-. ]?|access[_\-. ]?)?token`, Value: `[a-f0-9]{64}`},
	// Bundler reads the credential from BUNDLE_ENTERPRISE__CONTRIBSYS__COM,
	// a variable named after the host, so the "secret word" is the host's
	// last label.
	{ID: "sidekiq-credentials", Class: "secret.sidekiq_credentials", Label: "Sidekiq Enterprise credentials",
		Names:  []string{"contribsys", "sidekiq"},
		Secret: `com|credentials?|secret|key|token|password`, Value: `[a-f0-9]{8}:[a-f0-9]{8}`},
	{ID: "snyk-token", Class: "secret.snyk_token", Label: "Snyk token", Names: []string{"snyk"}, Value: hexUUID},
	{ID: "squarespace-key", Class: "secret.squarespace_key", Label: "Squarespace API key", Names: []string{"squarespace"},
		Value: hexUUID},
	{ID: "sumologic-key", Class: "secret.sumologic_key", Label: "Sumo Logic access key", Names: []string{"sumo"},
		Value: `[A-Za-z0-9]{64}`},
	{ID: "travisci-token", Class: "secret.travisci_token", Label: "Travis CI token", Names: []string{"travis"},
		Value: `[A-Za-z0-9]{22}`},
	{ID: "twitch-secret", Class: "secret.twitch_secret", Label: "Twitch client secret", Names: []string{"twitch"},
		Value: `[A-Za-z0-9]{30}`},
	// SK and thirty-two hex is a Twilio API key SID — half of a key pair,
	// reported for the reason an AWS access key id is — and the auth token
	// beside it has no prefix at all.
	{ID: "twilio-api-key", Class: "secret.twilio_key", Label: "Twilio API key or auth token", Names: []string{"twilio"},
		Value: `SK[0-9a-fA-F]{32}`},
	{ID: "twilio-auth-token", Class: "secret.twilio_key", Names: []string{"twilio"},
		Secret: `auth[_\-. ]?token|(?:api[_\-. ]?)?secret`, Value: `[a-f0-9]{32}`},
	// "x" alone is too short to be a vendor name, so X is matched only
	// when it is followed by the word that makes it one.
	{ID: "twitter-secret", Class: "secret.twitter_token", Names: []string{"twitter", "x+api", "x+access", "x+consumer", "x+bearer"},
		Value: `[0-9]{15,25}-[A-Za-z0-9]{20,40}|[A-Za-z0-9]{50}|[A-Za-z0-9]{45}|[A-Za-z0-9]{25}`},
	// The app-only bearer token opens with twenty-one or more A's — the
	// encoding of leading zero bytes — so it has its own validator: the
	// default refuses a long run of one character.
	{ID: "twitter-bearer-token", Class: "secret.twitter_token", Label: "X (Twitter) token or secret",
		Names: []string{"twitter", "x+bearer", "x+api", "x+access"}, Value: `A{21,}[A-Za-z0-9%]{30,}`, Validate: twitterBearer},
	{ID: "vercel-token", Class: "secret.vercel_token", Label: "Vercel token", Names: []string{"vercel"},
		Value: `[A-Za-z0-9]{24}`},
	{ID: "yandex-key", Class: "secret.yandex_key", Names: []string{"yandex", "yc+"},
		Value: `YC[A-Za-z0-9_\-]{38}|AQVN[A-Za-z0-9_\-]{35,38}`},
	{ID: "zendesk-token", Class: "secret.zendesk_token", Label: "Zendesk API token", Names: []string{"zendesk"},
		Value: `[A-Za-z0-9]{40}`},
}

// keyedVendorRules turns the table into rules.
//
// The separator is one to twelve characters of punctuation, quotes and
// spaces — never a newline, because a name on one line and a value on the
// next are as likely to be unrelated as not. A parenthesis after the
// secret word is stepped over, as in "Heroku API key (legacy): …".
//
// The value must end where a token would: followed by nothing of the
// token's own alphabet. Without that, a 64-character value would be read
// as the 32-character one a rule wanted, and reported.
func keyedVendorRules() []Rule {
	out := make([]Rule, 0, len(keyedVendorTable))
	for _, k := range keyedVendorTable {
		secret := k.Secret
		if secret == "" {
			secret = keySecretWord
		}
		vendor, fold := expandNames(k.Names)
		validate := k.Validate
		if validate == nil {
			validate = plausibleKeyedSecret
		}
		pattern := `(?:^|[^A-Za-z0-9])(?i:` + vendor + `)[A-Za-z0-9_.\- ]{0,24}?(?i:` + secret + `)` +
			`(?:(?P<reject>(?i:` + keyNameReject + `)[A-Za-z0-9_]{0,12})|[A-Za-z0-9_]{0,16})` +
			`(?:[ \t]*\([^)\n]{1,24}\))?(?:[ \t]+(?i:is))?` +
			"[ \\t:=>\"'`,(\\[\\]]{1,12}" +
			`(?P<target>` + k.Value + `)(?:[^A-Za-z0-9_\-+/=]|$)`
		out = append(out, Rule{
			ID:            k.ID,
			Class:         k.Class,
			Pattern:       mustCompile(k.ID, pattern),
			Confidence:    ConfidenceHigh,
			Validate:      validate,
			PrefilterFold: fold,
			Priority:      90,
		})
	}
	return out
}

// expandNames turns the table's names into one regexp alternation and the
// prefilter literals it implies: every spelling of every separator, so
// that each way the pattern can match contains at least one literal.
func expandNames(names []string) (string, []string) {
	alts := make([]string, 0, len(names))
	var fold []string
	for _, n := range names {
		var re strings.Builder
		spellings := []string{""}
		for _, r := range strings.ToLower(n) {
			var seps []string
			switch r {
			case '~':
				re.WriteString(`[_\-. ]?`)
				seps = []string{"", "_", "-", ".", " "}
			case '+':
				re.WriteString(`[_\-.]`)
				seps = []string{"_", "-", "."}
			default:
				re.WriteRune(r)
				seps = []string{string(r)}
			}
			next := make([]string, 0, len(spellings)*len(seps))
			for _, s := range spellings {
				for _, sep := range seps {
					next = append(next, s+sep)
				}
			}
			spellings = next
		}
		alts = append(alts, re.String())
		fold = append(fold, spellings...)
	}
	return strings.Join(alts, "|"), fold
}
