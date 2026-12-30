package detect

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Microsoft and Azure credentials.
//
// Microsoft Purview ships 52 credential types and, on 15 Dec 2026, this
// ruleset covered 13 of them. Thirty-five of the others were Azure or
// Microsoft-platform secrets — the keys an Azure shop pastes into an
// assistant more than any other, because the assistant is usually being
// asked to fix the connection string they live in. This file is that gap.
//
// # Where the formats come from
//
// Microsoft publishes its own detection patterns, MIT-licensed, in
// github.com/microsoft/security-utilities (GeneratedRegexPatterns/*.json).
// Every "identifiable key" rule below is one of those patterns, translated
// to RE2 and given a target group, so the format is the issuer's statement
// of what it mints rather than our guess at it. Since 2022 Microsoft has
// issued most keys with a fixed four-character signature at a fixed offset
// — +ASt for Storage, ACDb for Cosmos DB, AzFu for Functions — and the
// 84-character Common Annotated Security Key format carries JQQJ99 at
// offset 52 and a provider tag after it. A random base64 string carries a
// given four characters at a given offset about once in sixteen million;
// that, with the exact length and the exact padding, is why those rules are
// Exact.
//
// The keys also carry a Marvin32 checksum. It is not verified here: the
// seeds are published, but a validator that disagreed with Microsoft's on
// one key type would silently lose every key of that type, and the
// signature already settles the question the checksum would.
//
// # The older keys have no signature
//
// A storage key minted in 2019 is 88 characters of base64 and nothing
// else; a Cognitive Services key is 32 hex digits, which is also what an
// MD5 looks like. Those are found by context — the field name a config
// file gives them, or the Azure host they are sent to — and never by
// shape. Each such rule is ConfidenceHigh rather than Exact, and its value
// still has to look random: the validators below refuse placeholders,
// hashes of one case and the documentation's examples.
//
// # What is deliberately not here
//
//   - Entra refresh tokens and MSAL token caches. The format is opaque and
//     undocumented; a rule for it would be a guess.
//   - Azure DevOps app secrets. Same 52-character base32 shape as a legacy
//     PAT and nothing in it says which; a legacy PAT is found by its field
//     name, and an app secret written under that name would be mislabelled.
//   - Power BI and Exchange tokens. They are Entra-issued JWTs, already
//     found by the jwt rule, or Entra client secrets, found below.
//   - Any 32-hex, 44- or 88-character base64 string with no context at
//     all. Purview's own "low confidence" tier does that; here a false
//     positive is a block, so it is not done.

// Classes for Microsoft and Azure credentials. One per place a credential
// is revoked, because naming that place is the job of a finding.
const (
	ClassAzureAIServicesKey      Class = "secret.azure_cognitive_services_key"
	ClassAzureAPIMKey            Class = "secret.azure_apim_key"
	ClassAzureAppConfigKey       Class = "secret.azure_app_configuration_key"
	ClassAzureAppServicePassword Class = "secret.azure_app_service_password"
	ClassAzureBatchKey           Class = "secret.azure_batch_key"
	ClassAzureBotSecret          Class = "secret.azure_bot_secret"
	ClassAzureCommServicesKey    Class = "secret.azure_communication_services_key"
	ClassAzureContainerRegistry  Class = "secret.azure_container_registry_key"
	ClassAzureCosmosDBKey        Class = "secret.azure_cosmosdb_key"
	ClassAzureDevOpsPAT          Class = "secret.azure_devops_pat"
	ClassAzureEntraClientSecret  Class = "secret.azure_entra_client_secret"
	ClassAzureEventGridKey       Class = "secret.azure_event_grid_key"
	ClassAzureEventHubKey        Class = "secret.azure_event_hub_key"
	ClassAzureFunctionKey        Class = "secret.azure_function_key"
	ClassAzureIoTKey             Class = "secret.azure_iot_key"
	ClassAzureKey                Class = "secret.azure_key"
	ClassAzureManagementCert     Class = "secret.azure_management_certificate"
	ClassAzureMapsKey            Class = "secret.azure_maps_key"
	ClassAzureMessagingKey       Class = "secret.azure_messaging_key"
	ClassAzureMLKey              Class = "secret.azure_ml_key"
	ClassAzureOpenAIKey          Class = "secret.azure_openai_key"
	ClassAzureRedisKey           Class = "secret.azure_redis_key"
	ClassAzureRelayKey           Class = "secret.azure_relay_key"
	ClassAzureSASToken           Class = "secret.azure_sas_token"
	ClassAzureSearchKey          Class = "secret.azure_search_key"
	ClassAzureServiceBusKey      Class = "secret.azure_service_bus_key"
	ClassAzureSharedAccessKey    Class = "secret.azure_shared_access_key"
	ClassAzureSignalRKey         Class = "secret.azure_signalr_key"
	ClassAzureStorageKey         Class = "secret.azure_storage_key"
	ClassAspNetMachineKey        Class = "secret.aspnet_machine_key"
	ClassBingMapsKey             Class = "secret.bing_maps_key"
	ClassConnStrPassword         Class = "secret.connection_string_password"
	// The general-password rules report under the context rules' class:
	// one password is one kind of finding, whichever rule found it.
	ClassGeneralPassword         = classPassword
	ClassNuGetKey          Class = "secret.nuget_api_key"
	ClassOAuthClientSecret Class = "secret.oauth_client_secret"
	ClassSymmetricKey            = classSymmetricKey
)

// microsoftLabels are merged into classLabels at init, so that this file's
// classes are named in this file and the shared table is not edited by
// every wave of rules at once. TestEveryRuleClassHasAName still covers
// them: it reads Label, which reads the merged table.
var microsoftLabels = map[Class]string{
	ClassAspNetMachineKey:        "ASP.NET machine key",
	ClassAzureAIServicesKey:      "Azure AI services (Cognitive Services) key",
	ClassAzureAPIMKey:            "Azure API Management key",
	ClassAzureAppConfigKey:       "Azure App Configuration secret",
	ClassAzureAppServicePassword: "Azure App Service deployment password",
	ClassAzureBatchKey:           "Azure Batch account key",
	ClassAzureBotSecret:          "Azure Bot Framework Direct Line secret",
	ClassAzureCommServicesKey:    "Azure Communication Services key",
	ClassAzureContainerRegistry:  "Azure Container Registry password",
	ClassAzureCosmosDBKey:        "Azure Cosmos DB key",
	ClassAzureDevOpsPAT:          "Azure DevOps personal access token",
	ClassAzureEntraClientSecret:  "Microsoft Entra client secret",
	ClassAzureEventGridKey:       "Azure Event Grid key",
	ClassAzureEventHubKey:        "Azure Event Hubs key",
	ClassAzureFunctionKey:        "Azure Functions key",
	ClassAzureIoTKey:             "Azure IoT Hub key",
	ClassAzureKey:                "Azure key (service not identified)",
	ClassAzureManagementCert:     "Azure management certificate",
	ClassAzureMapsKey:            "Azure Maps key",
	ClassAzureMessagingKey:       "Azure Service Bus, Event Hubs or Relay key",
	ClassAzureMLKey:              "Azure Machine Learning key",
	ClassAzureOpenAIKey:          "Azure OpenAI key",
	ClassAzureRedisKey:           "Azure Cache for Redis key",
	ClassAzureRelayKey:           "Azure Relay key",
	ClassAzureSASToken:           "Azure shared access signature (SAS)",
	ClassAzureSearchKey:          "Azure AI Search key",
	ClassAzureServiceBusKey:      "Azure Service Bus key",
	ClassAzureSharedAccessKey:    "Azure shared access key",
	ClassAzureSignalRKey:         "Azure SignalR or Web PubSub key",
	ClassAzureStorageKey:         "Azure Storage account key",
	ClassBingMapsKey:             "Bing Maps key",
	ClassConnStrPassword:         "Password in a database connection string",
	ClassNuGetKey:                "NuGet API key",
	ClassOAuthClientSecret:       "OAuth client secret",
}

func init() {
	for c, name := range microsoftLabels {
		classLabels[c] = name
	}
}

// Alphabets and separators the rules share.
const (
	msB62 = `A-Za-z0-9`
	msB64 = `A-Za-z0-9+/`

	// msAssign is what sits between a field name and its value in every
	// form a credential is written down in: KEY=value, "key": "value",
	// key: value, $env:KEY = "value", Key = "value"; in C#, key => value,
	// key := value, an XML attribute, an HTTP header. A closing quote or
	// bracket may end the field name first.
	msAssign = `["'\]]?[ \t]*(?::=|=>|[:=])[ \t]*["'\x60]?`

	// msWindow is how far a host or client name may sit from the value it
	// vouches for. Bounded, because an unbounded window would let a host
	// in one paragraph vouch for a string in the next, and because a
	// stream is held while a match could still complete.
	msWindow = `[\s\S]{0,300}?`

	// msAssignOrSay adds the sentence form — "I'm calling it with the
	// Azure Storage account key KEY" — to msAssign: the name, a space,
	// the value. That is how a key arrives in a chat message, which is
	// where an assistant sees one, and every Azure key rule missed it
	// (bench/detect, chat context, 28 Dec 2026). It is used only where the
	// value's own shape is strong enough to stand without punctuation
	// saying where it starts: 88 or 44 characters of base64 with their
	// padding, or a fixed-length alphanumeric key that the validator wants
	// to hold digits as well as letters. A word after the name — "the
	// Azure Storage account key rotation" — is never one of those.
	msAssignOrSay = `(?:` + msAssign + `|[ \t]+)`

	// sasAmp separates a SAS URL's parameters, as written or JSON-escaped.
	sasAmp = `(?:&|\\u0026)`
)

// msIdentifiable describes one of Microsoft's signature-bearing formats.
type msIdentifiable struct {
	id, class string
	// body is the pattern of the key itself, with the signature in it.
	body string
	// before and after are the alphabets the characters on either side
	// must not be drawn from, so the key is not the middle of a longer
	// string. They differ where Microsoft's do: "=" may precede a key —
	// it is how a key is assigned — but may not follow one that has
	// already ended.
	before, after string
	// sig is the literal every key carries, used as the prefilter.
	sig string
}

// casKey is the 84-character Common Annotated Security Key with a given
// eight-character provider tag; the two padding characters and "==" that
// some issuers append are allowed.
func casKey(tag string) string {
	return `[` + msB62 + `]{52}JQQJ99[` + msB62 + `][A-L][` + msB62 + `]{12}` + tag + `[` + msB62 + `]{4}(?:[` + msB62 + `]{2}==)?`
}

// base64Key88 and base64Key44 are the two lengths of signature-bearing
// base64 key: 64 random bytes and 32.
func base64Key88(sig string) string {
	return `[` + msB64 + `]{76}` + regexp.QuoteMeta(sig) + `[` + msB64 + `]{5}[AQgw]==`
}

func base64Key44(sig string) string {
	return `[` + msB64 + `]{33}` + regexp.QuoteMeta(sig) + `[A-P][` + msB64 + `]{5}=`
}

const (
	msEdge64      = msB64 + `_\-`
	msEdge64After = msB64 + `_=\-`
	msEdge62      = msB62
)

var msIdentifiableKeys = []msIdentifiable{
	{"azure-storage-identifiable-key", string(ClassAzureStorageKey), base64Key88("+ASt"), msEdge64, msEdge64After, "+ASt"},
	{"azure-cosmosdb-identifiable-key", string(ClassAzureCosmosDBKey), base64Key88("ACDb"), msEdge64, msEdge64After, "ACDb"},
	{"azure-batch-identifiable-key", string(ClassAzureBatchKey), base64Key88("+ABa"), msEdge64, msEdge64After, "+ABa"},
	{"azure-ml-identifiable-key", string(ClassAzureMLKey), base64Key88("+AMC"), msEdge64, msEdge64After, "+AMC"},
	{"azure-apim-identifiable-key", string(ClassAzureAPIMKey), base64Key88("APIM"), msEdge64, msEdge64After, "APIM"},
	{"azure-service-bus-identifiable-key", string(ClassAzureServiceBusKey), base64Key44("+ASb"), msEdge64, msEdge64After, "+ASb"},
	{"azure-event-hub-identifiable-key", string(ClassAzureEventHubKey), base64Key44("+AEh"), msEdge64, msEdge64After, "+AEh"},
	{"azure-relay-identifiable-key", string(ClassAzureRelayKey), base64Key44("+ARm"), msEdge64, msEdge64After, "+ARm"},
	{"azure-iot-identifiable-key", string(ClassAzureIoTKey), base64Key44("AIoT"), msEdge64, msEdge64After, "AIoT"},
	{"azure-redis-identifiable-key", string(ClassAzureRedisKey), base64Key44("AzCa"), msEdge64, msEdge64After, "AzCa"},
	{"azure-event-grid-identifiable-key", string(ClassAzureEventGridKey), base64Key44("AZEG"), msEdge64, msEdge64After, "AZEG"},
	{"azure-search-identifiable-key", string(ClassAzureSearchKey), `[` + msB62 + `]{42}AzSe[A-D][` + msB62 + `]{5}`, msEdge64, msEdge64After, "AzSe"},
	{"azure-container-registry-identifiable-key", string(ClassAzureContainerRegistry), `[` + msB64 + `]{42}\+ACR[A-D][` + msB64 + `]{5}`, msEdge64, msEdge64After, "+ACR"},
	{"azure-function-identifiable-key", string(ClassAzureFunctionKey), `[` + msB62 + `_\-]{44}AzFu[` + msB62 + `_\-]{5}[AQgw]==`, msB62 + `_\-`, msB62 + `_\-`, "AzFu"},

	// The Common Annotated Security Key, by provider tag. Azure OpenAI is
	// ACOG with sub-tag B; the rest of ACOG is the Cognitive Services
	// family, which is revoked in the same resource blade.
	{"azure-openai-identifiable-key", string(ClassAzureOpenAIKey), casKey(`AAABACOG`), msEdge62, msEdge62, "JQQJ99"},
	{"azure-ai-services-identifiable-key", string(ClassAzureAIServicesKey), casKey(`AAA[A-Za-z]ACOG`), msEdge62, msEdge62, "JQQJ99"},
	{"azure-devops-identifiable-pat", string(ClassAzureDevOpsPAT), casKey(`AAAAAZDO`), msEdge62, msEdge62, "JQQJ99"},
	{"azure-app-configuration-identifiable-key", string(ClassAzureAppConfigKey), casKey(`AAAAAZAC`), msEdge62, msEdge62, "JQQJ99"},
	{"azure-event-grid-cask-key", string(ClassAzureEventGridKey), casKey(`AAAAAZEG`), msEdge62, msEdge62, "JQQJ99"},
	{"azure-maps-identifiable-key", string(ClassAzureMapsKey), casKey(`AAAAAZMP`), msEdge62, msEdge62, "JQQJ99"},
	{"azure-communication-services-identifiable-key", string(ClassAzureCommServicesKey), casKey(`AAAAAZCS`), msEdge62, msEdge62, "JQQJ99"},
	// Every other CASK: Mixed Reality, Fluid Relay, SQL and whatever is
	// issued next. Below the named ones, so a key whose provider is known
	// is named; above nothing, so a key whose provider is not is still a
	// key. Microsoft's own "unclassified" pattern, with the version
	// characters D and H it allows.
	{"azure-unclassified-identifiable-key", string(ClassAzureKey),
		`[` + msB62 + `]{52}JQQJ9[9DH][` + msB62 + `][A-L][` + msB62 + `]{16}[A-Za-z][` + msB62 + `]{7}(?:[` + msB62 + `]{2}==)?`, msEdge62, msEdge62, "JQQJ9"},
}

func msIdentifiableRules() []Rule {
	out := make([]Rule, 0, len(msIdentifiableKeys))
	for _, k := range msIdentifiableKeys {
		// 101, one above the vendor rules, because the older
		// azure-connection-string rule also matches a signed storage key
		// written as AccountKey=… and, being longer, would win a tie — so a
		// key whose signature names its service was reported under the
		// generic class. Below that, a CASK is ranked by how much its tag
		// says: Azure OpenAI's tag is a member of the AI services family,
		// which is a member of the unclassified pattern.
		prio := 101
		switch k.class {
		case string(ClassAzureAIServicesKey):
			prio = 100
		case string(ClassAzureKey):
			prio = 99
		}
		out = append(out, Rule{
			ID:         k.id,
			Class:      Class(k.class),
			Pattern:    regexp.MustCompile(`(?:^|[^` + k.before + `])(?P<target>` + k.body + `)(?:[^` + k.after + `]|$)`),
			Confidence: ConfidenceExact,
			Prefilter:  []string{k.sig},
			Priority:   prio,
		})
	}
	return out
}

// kw scopes case-insensitivity to a field name, so the value's alphabet
// keeps its case. A (?i) over the whole pattern made [a-f0-9] match A-F
// too, which is harmless, and made [A-Z] match lower case, which is not.
func kw(alternatives string) string { return `(?i:` + alternatives + `)` }

// sep is the run of separators allowed inside a field name:
// AZURE_OPENAI_API_KEY, azure-openai-api-key, azureOpenAIApiKey.
const sep = `[_.\- ]?`

// joined lists every way a field name built from head, sep and tail can be
// spelled, for a PrefilterFold.
//
// The first prefilters here were single words — "key", "face", "hub",
// "account" — and each is in ordinary code far more often than in a
// credential: "face" is in every "interface", "hub" in every "github",
// "bing" in every "binding". A rule whose prefilter passes runs its
// pattern over the whole text, and these patterns open with a
// case-insensitive alternation the regexp engine cannot skip ahead on, so
// on a 400 KB OpenAPI document the new rules cost as much again as the
// whole of the old ruleset. Two words and the separator between them, the
// way the pattern requires them, are rare enough to keep them asleep.
//
// Every literal this returns is implied by sep: it is the head, one of the
// four separators or none, and the tail.
func joined(heads, tails []string) []string {
	var out []string
	for _, h := range heads {
		for _, s := range []string{"", "_", ".", "-", " "} {
			for _, t := range tails {
				out = append(out, h+s+t)
			}
		}
	}
	return out
}

// suffixed lists each word followed by each character that may follow it.
func suffixed(words, next []string) []string {
	var out []string
	for _, w := range words {
		for _, n := range next {
			out = append(out, w+n)
		}
	}
	return out
}

// passwordField is a field whose name ends in a word for password, and
// what separates it from its value — including the sentence form, "the
// password is …", which is how one arrives in a chat message.
//
// A bare space is not a separator on its own. It was, and
// "pg_dump --no-password --lock-wait-timeout=60000" reported the next flag
// as a password.
const passwordField = `(?:^|[^A-Za-z0-9])` + `(?i:[A-Za-z0-9_.\-]{0,40}?(?:password|passwd|passwort|passphrase))` +
	`(?:["'\]]?[ \t]*(?::=|=>|[:=])[ \t]*|[ \t]+(?:is|was)[ \t]+)`

// Values, each followed by a reject group so that the first n characters
// of a longer string are not reported as a key of length n.
const (
	hex32      = `(?P<target>[0-9a-fA-F]{32})(?P<reject>[0-9A-Za-z_\-])?`
	b62x32     = `(?P<target>[A-Za-z0-9]{32})(?P<reject>[0-9A-Za-z_\-])?`
	b64x44     = `(?P<target>[A-Za-z0-9+/]{43}=)(?P<reject>[A-Za-z0-9+/=])?`
	b64x88     = `(?P<target>[A-Za-z0-9+/]{86}==)(?P<reject>[A-Za-z0-9+/=])?`
	b64xEither = `(?P<target>[A-Za-z0-9+/]{86}==|[A-Za-z0-9+/]{43}=)(?P<reject>[A-Za-z0-9+/=])?`
)

func microsoftRules() []Rule {
	rules := msIdentifiableRules()
	rules = append(rules, []Rule{
		// --- Microsoft Entra ---------------------------------------------
		{
			// The current client secret format: three characters, a
			// version digit, the literal Q~, and 31 to 34 more. Microsoft's
			// pattern allows 7 and 8 as the version; any digit is allowed
			// here so the next version is not missed, and Q~ after exactly
			// four characters is the signature either way.
			ID:         "azure-entra-client-secret",
			Class:      ClassAzureEntraClientSecret,
			Pattern:    regexp.MustCompile(`(?:^|[^A-Za-z0-9_~.\-+/])(?P<target>[A-Za-z0-9_~.\-]{3}[0-9]Q~[A-Za-z0-9_~.\-]{31,34})(?:[^A-Za-z0-9_~.\-+/]|$)`),
			Confidence: ConfidenceExact,
			Validate:   notAPlaceholderKey,
			Prefilter:  []string{"Q~"},
			Priority:   100,
		},
		{
			// A secret from before the Q~ format, found by the names Azure
			// tooling gives it: the azure-identity environment variable,
			// Terraform's ARM_CLIENT_SECRET, the Bot Framework's
			// MicrosoftAppPassword. A generic client_secret is the OAuth
			// rule's; this is the one whose name says Microsoft. A bot's
			// app secret is its Entra app registration's client secret, so
			// "Azure Bot Framework secret" is the same finding.
			ID:    "azure-entra-client-secret-by-name",
			Class: ClassAzureEntraClientSecret,
			Pattern: regexp.MustCompile(kw(`(?:azure|arm|aad|entra|msal)`+sep+`client`+sep+`secret|MicrosoftAppPassword|azure`+sep+`bot`+sep+`(?:framework`+sep+`|service`+sep+`)?(?:app`+sep+`)?(?:secret|password)`) +
				msAssign + `(?P<target>[A-Za-z0-9_~.\-+/=@:?*!#\[\]]{24,64})(?P<reject>[A-Za-z0-9_~.\-+/=@:?*!#\[\]])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleLegacyEntraSecret,
			PrefilterFold: append(append([]string{"MicrosoftAppPassword"}, joined([]string{"client"}, []string{"secret"})...), joined([]string{"azure"}, []string{"bot"})...),
			Priority:      97,
		},

		// --- Azure OpenAI and AI services --------------------------------
		//
		// A legacy key is 32 hex digits, which is also an MD5, a GUID
		// without its hyphens and a request id. So these are found only
		// where the field name or the endpoint says what the value is.
		{
			// OPENAI_API_KEY holding 32 hex digits is Azure's: OpenAI's own
			// keys begin sk- and are found by the openai-key rule.
			ID:            "azure-openai-key-by-name",
			Class:         ClassAzureOpenAIKey,
			Pattern:       regexp.MustCompile(kw(`(?:azure`+sep+`)?openai`+sep+`(?:api`+sep+`)?key`) + msAssign + hex32),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleHexKey,
			PrefilterFold: []string{"openai"},
			Priority:      97,
		},
		{
			// The endpoint or client first, then the key: a curl against
			// *.openai.azure.com with an api-key header, an AzureOpenAI(...)
			// constructor, a LangChain AzureChatOpenAI.
			ID:    "azure-openai-key-after-endpoint",
			Class: ClassAzureOpenAIKey,
			Pattern: regexp.MustCompile(kw(`openai\.azure\.com|AzureOpenAI|AzureChatOpenAI|azure_endpoint|AZURE_OPENAI`) +
				msWindow + kw(`api`+sep+`key`) + msAssign + hex32),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleHexKey,
			PrefilterFold: []string{"openai.azure.com", "AzureOpenAI", "AzureChatOpenAI", "azure_endpoint", "AZURE_OPENAI"},
			Priority:      97,
		},
		{
			// The key first, then the endpoint: api_key="…",
			// azure_endpoint="https://….openai.azure.com".
			ID:    "azure-openai-key-before-endpoint",
			Class: ClassAzureOpenAIKey,
			Pattern: regexp.MustCompile(kw(`api`+sep+`key`) + msAssign + hex32 +
				msWindow + kw(`openai\.azure\.com|azure_endpoint`)),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleHexKey,
			PrefilterFold: []string{"openai.azure.com", "azure_endpoint"},
			Priority:      97,
		},
		{
			// The variable names Microsoft's own quickstarts use —
			// SPEECH_KEY, LANGUAGE_KEY, VISION_KEY — and the service names
			// in front of KEY. The value is still 32 hex digits, so a
			// translation table keyed on "language_key" holds nothing this
			// matches.
			ID:    "azure-ai-services-key-by-name",
			Class: ClassAzureAIServicesKey,
			Pattern: regexp.MustCompile(kw(`(?:azure`+sep+`)?(?:cognitive`+sep+`services?|ai`+sep+`services|speech|translator|language|computer`+sep+`vision|vision|form`+sep+`recognizer|document`+sep+`intelligence|content`+sep+`safety|face)`+sep+`(?:api`+sep+`|subscription`+sep+`|resource`+sep+`)?key`) +
				msAssign + hex32),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleHexKey,
			PrefilterFold: joined([]string{"service", "services", "speech", "translator", "language", "vision", "recognizer", "intelligence", "safety", "face"}, []string{"api", "subscription", "resource", "key"}),
			Priority:      96,
		},
		{
			// Ocp-Apim-Subscription-Key is how every Cognitive Services
			// REST call authenticates, and how every API Management call
			// does too. With a Cognitive Services host in front of it, it
			// is an AI services key; without one, the rule below calls it
			// an API Management key.
			ID:    "azure-ai-services-key-in-header",
			Class: ClassAzureAIServicesKey,
			Pattern: regexp.MustCompile(kw(`cognitiveservices\.azure\.com|api\.cognitive\.microsoft\.com|cognitive\.microsofttranslator\.com|speech\.microsoft\.com`) +
				msWindow + kw(`Ocp-Apim-Subscription-Key`) + msAssign + hex32),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleHexKey,
			PrefilterFold: []string{"Ocp-Apim-Subscription-Key"},
			Priority:      97,
		},
		{
			ID:            "azure-apim-subscription-key-in-header",
			Class:         ClassAzureAPIMKey,
			Pattern:       regexp.MustCompile(kw(`Ocp-Apim-Subscription-Key`) + msAssign + hex32),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleHexKey,
			PrefilterFold: []string{"Ocp-Apim-Subscription-Key"},
			Priority:      95,
		},
		{
			// AzureKeyCredential("…") is how every Azure SDK takes a key.
			// With 32 hex digits in it, it is an AI services key: OpenAI,
			// Language, Vision, Translator. Search keys are a different
			// alphabet and have their own rule.
			ID:         "azure-ai-services-key-in-credential",
			Class:      ClassAzureAIServicesKey,
			Pattern:    regexp.MustCompile(`AzureKeyCredential\(\s*["']` + hex32),
			Confidence: ConfidenceHigh,
			Validate:   plausibleHexKey,
			Prefilter:  []string{"AzureKeyCredential("},
			Priority:   95,
		},

		// --- Azure AI Search ---------------------------------------------
		{
			// "azure" is required in the name. A bare SEARCH_API_KEY is as
			// often Algolia's search-only key, which is public by design —
			// the Stripe pk_ mistake again if it were reported.
			ID:    "azure-search-key-by-name",
			Class: ClassAzureSearchKey,
			Pattern: regexp.MustCompile(kw(`azure`+sep+`(?:ai`+sep+`|cognitive`+sep+`)?search`+sep+`(?:service`+sep+`)?(?:admin`+sep+`|query`+sep+`|api`+sep+`)?key`) +
				msAssignOrSay + b62x32),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleAlnumKey,
			PrefilterFold: joined([]string{"azure"}, []string{"search", "ai", "cognitive"}),
			Priority:      96,
		},
		{
			ID:            "azure-search-key-after-endpoint",
			Class:         ClassAzureSearchKey,
			Pattern:       regexp.MustCompile(kw(`\.search\.windows\.net`) + msWindow + kw(`api`+sep+`key`) + msAssign + b62x32),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleAlnumKey,
			PrefilterFold: []string{".search.windows.net"},
			Priority:      96,
		},

		// --- Azure Storage ------------------------------------------------
		{
			// 64 random bytes of base64 under a storage field name. The
			// AccountKey= form inside a connection string is the existing
			// azure-connection-string rule's, which outranks this one.
			ID:    "azure-storage-key-by-name",
			Class: ClassAzureStorageKey,
			Pattern: regexp.MustCompile(kw(`(?:azure`+sep+`)?(?:storage|blob)`+sep+`(?:account`+sep+`)?(?:access`+sep+`|primary`+sep+`|secondary`+sep+`)?key|account`+sep+`key`) +
				msAssignOrSay + b64x88),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: append(joined([]string{"storage", "blob"}, []string{"account", "access", "primary", "secondary", "key"}), joined([]string{"account"}, []string{"key"})...),
			Priority:      96,
		},
		{
			// az storage … --account-key KEY: a space, not an equals sign.
			ID:         "azure-storage-key-on-command-line",
			Class:      ClassAzureStorageKey,
			Pattern:    regexp.MustCompile(`--account-key[ \t]+["']?` + b64x88),
			Confidence: ConfidenceHigh,
			Validate:   plausibleBase64Key,
			Prefilter:  []string{"--account-key"},
			Priority:   96,
		},
		{
			// A SAS: the signature on a storage, Service Bus or Logic Apps
			// URL. sv= is the signed version every SAS carries, and is what
			// keeps this off an ordinary query parameter called sig. The
			// signature is the credential: without it the rest of the URL
			// grants nothing, and with it the URL is a key.
			//
			// This also covers the Teams Workflows and Power Automate
			// webhook — logic.azure.com/…/invoke?…&sv=1.0&sig=… — which the
			// teams-webhook rule deliberately left alone because the host is
			// shared with every other Logic App. The signature is what makes
			// one of those URLs a credential, so that is what is matched.
			ID:    "azure-sas-signature",
			Class: ClassAzureSASToken,
			//
			// "&" may also be written &, which is how Go's JSON encoder
			// and every ARM export write it and how a Java string literal
			// may: a Logic App URL in a JSON config was missed for it.
			Pattern: regexp.MustCompile(`(?:^|[?&;=\s"']|\\u0026)sv=[0-9.\-]{3,10}` + sasAmp + `(?:[^\s"'<>#]{0,600}?` + sasAmp + `)?sig=` +
				`(?P<target>[A-Za-z0-9%+/_\-]{40,140}(?:=|%3[dD]){0,2})`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleSASSignature,
			Prefilter:  []string{"sig="},
			Priority:   96,
		},
		{
			// The same parameters in the other order.
			ID:    "azure-sas-signature-before-version",
			Class: ClassAzureSASToken,
			Pattern: regexp.MustCompile(`(?:^|[?&;=\s"']|\\u0026)sig=(?P<target>[A-Za-z0-9%+/_\-]{40,140}(?:=|%3[dD]){0,2})` +
				sasAmp + `(?:[^\s"'<>#]{0,600}?` + sasAmp + `)?sv=[0-9.\-]{3,10}(?:[&"'\s\\]|$)`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleSASSignature,
			Prefilter:  []string{"sig="},
			Priority:   96,
		},
		{
			// A Service Bus, Event Hubs or IoT Hub token, which has no sv=
			// and is introduced by its scheme name instead.
			ID:         "azure-shared-access-signature-token",
			Class:      ClassAzureSASToken,
			Pattern:    regexp.MustCompile(`SharedAccessSignature[ \t]+[^\s"']{0,400}?\bsig=(?P<target>[A-Za-z0-9%+/_\-]{40,140}(?:=|%3[dD]){0,2})`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleSASSignature,
			Prefilter:  []string{"SharedAccessSignature"},
			Priority:   96,
		},

		// --- Cosmos DB, Batch, Machine Learning --------------------------
		{
			ID:    "azure-cosmosdb-key-by-name",
			Class: ClassAzureCosmosDBKey,
			Pattern: regexp.MustCompile(kw(`(?:azure`+sep+`)?cosmos(?:`+sep+`db)?`+sep+`(?:account`+sep+`)?(?:primary`+sep+`|secondary`+sep+`|master`+sep+`|auth`+sep+`|access`+sep+`)?key|documentdb`+sep+`(?:auth`+sep+`|master`+sep+`)?key|PrimaryMasterKey`) +
				msAssignOrSay + b64x88),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{"cosmos", "documentdb", "PrimaryMasterKey"},
			Priority:      96,
		},
		{
			// new CosmosClient("https://….documents.azure.com:443/", "KEY")
			// and the Python and Node equivalents.
			ID:            "azure-cosmosdb-key-after-endpoint",
			Class:         ClassAzureCosmosDBKey,
			Pattern:       regexp.MustCompile(kw(`\.documents\.azure\.com`) + msWindow + `[^A-Za-z0-9+/=]` + b64x88),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{".documents.azure.com"},
			Priority:      95,
		},
		{
			ID:    "azure-batch-key-by-name",
			Class: ClassAzureBatchKey,
			Pattern: regexp.MustCompile(kw(`(?:azure`+sep+`)?batch`+sep+`(?:account`+sep+`)?(?:primary`+sep+`|secondary`+sep+`|shared`+sep+`(?:access`+sep+`)?)?key`) +
				msAssignOrSay + b64x88),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: joined([]string{"batch"}, []string{"account", "primary", "secondary", "shared", "key"}),
			Priority:      96,
		},
		{
			ID:            "azure-batch-key-after-endpoint",
			Class:         ClassAzureBatchKey,
			Pattern:       regexp.MustCompile(kw(`\.batch\.azure\.com`) + msWindow + `[^A-Za-z0-9+/=]` + b64x88),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{".batch.azure.com"},
			Priority:      95,
		},
		{
			ID:            "azure-ml-key-after-endpoint",
			Class:         ClassAzureMLKey,
			Pattern:       regexp.MustCompile(kw(`services\.azureml\.net|\.inference\.ml\.azure\.com`) + msWindow + `[^A-Za-z0-9+/=]` + b64x88),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{"services.azureml.net", ".inference.ml.azure.com"},
			Priority:      95,
		},
		{
			// AZUREML_ENDPOINT_KEY, azure_ml_api_key: an online endpoint's or
			// a classic web service's key under a name that says Azure ML.
			// "azure" is required — ML_API_KEY is any vendor's — and the
			// value is 64 random bytes of base64, which is what both mint.
			ID:    "azure-ml-key-by-name",
			Class: ClassAzureMLKey,
			Pattern: regexp.MustCompile(kw(`azure`+sep+`(?:ml|machine`+sep+`learning)`+sep+`(?:online`+sep+`)?(?:endpoint`+sep+`|web`+sep+`service`+sep+`|service`+sep+`|scoring`+sep+`|inference`+sep+`|workspace`+sep+`)?(?:api`+sep+`|primary`+sep+`|secondary`+sep+`|auth`+sep+`)?key`) +
				msAssignOrSay + b64x88),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: joined([]string{"azure"}, []string{"ml", "machine"}),
			Priority:      96,
		},

		// --- Messaging: Service Bus, Event Hubs, Relay, IoT, Event Grid --
		{
			// Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=…;
			// SharedAccessKey=…. Event Hubs and Relay namespaces live on
			// the same host with the same string, and nothing in it says
			// which, so the class says all three rather than guessing one.
			ID:         "azure-messaging-connection-string",
			Class:      ClassAzureMessagingKey,
			Pattern:    regexp.MustCompile(kw(`Endpoint`) + `=sb://[^;"'\s]{1,200};[^"'\s]{0,300}?` + kw(`SharedAccessKey`) + `=` + b64x44),
			Confidence: ConfidenceHigh,
			Validate:   plausibleBase64Key,
			Prefilter:  []string{"=sb://"},
			Priority:   97,
		},
		{
			ID:    "azure-messaging-key-by-name",
			Class: ClassAzureMessagingKey,
			Pattern: regexp.MustCompile(kw(`(?:azure`+sep+`)?(?:service`+sep+`bus|event`+sep+`hubs?)`+sep+`(?:shared`+sep+`access`+sep+`|primary`+sep+`|access`+sep+`)?key`) +
				msAssign + b64x44),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: joined([]string{"bus", "hub", "hubs"}, []string{"shared", "primary", "access", "key"}),
			Priority:      96,
		},
		{
			ID:    "azure-iot-connection-string",
			Class: ClassAzureIoTKey,
			Pattern: regexp.MustCompile(kw(`HostName`) + `=[A-Za-z0-9.\-]{1,200}\.azure-devices(?:-provisioning)?\.net;[^"'\s]{0,300}?` +
				kw(`SharedAccessKey`) + `=` + b64x44),
			Confidence: ConfidenceHigh,
			Validate:   plausibleBase64Key,
			Prefilter:  []string{".azure-devices"},
			Priority:   97,
		},
		{
			// SharedAccessKey= in any other semicolon-separated string: an
			// IoT Edge or a custom host name. Named only as what it is.
			ID:            "azure-shared-access-key",
			Class:         ClassAzureSharedAccessKey,
			Pattern:       regexp.MustCompile(`(?:^|[;"'\s])` + kw(`SharedAccessKey`) + `=` + b64x44),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{"SharedAccessKey="},
			Priority:      94,
		},
		{
			// aeg-sas-key is the Event Grid publishing header.
			ID:    "azure-event-grid-key",
			Class: ClassAzureEventGridKey,
			Pattern: regexp.MustCompile(kw(`aeg-sas-key|(?:azure`+sep+`)?event`+sep+`grid`+sep+`(?:topic`+sep+`|domain`+sep+`)?(?:access`+sep+`)?key`) +
				msAssign + b64x44),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{"aeg-sas-key", "eventgrid", "event_grid", "event-grid", "event.grid", "event grid"},
			Priority:      96,
		},
		{
			// Endpoint=https://x.service.signalr.net;AccessKey=…;Version=1.0;
			// Web PubSub uses the same string on its own host.
			ID:    "azure-signalr-connection-string",
			Class: ClassAzureSignalRKey,
			Pattern: regexp.MustCompile(kw(`Endpoint`) + `=https?://[A-Za-z0-9.\-]{1,200}\.(?:service\.signalr\.net|webpubsub\.azure\.com)[^;"'\s]{0,100};[^"'\s]{0,200}?` +
				kw(`AccessKey`) + `=` + b64x44),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{"AccessKey="},
			Priority:      97,
		},
		{
			// The access key on its own, out of its connection string:
			// AZURE_SIGNALR_ACCESS_KEY, azureSignalrAccessKey. Only the
			// generic rule read it before, and that one needs a name it
			// recognises in the variable's own spelling, so the camelCase
			// constant in Go or JavaScript was not found at all.
			ID:    "azure-signalr-key-by-name",
			Class: ClassAzureSignalRKey,
			Pattern: regexp.MustCompile(kw(`(?:azure`+sep+`)?(?:signalr|web`+sep+`pubsub)`+sep+`(?:service`+sep+`)?(?:access`+sep+`|primary`+sep+`|secondary`+sep+`)?key`) +
				msAssignOrSay + b64x44),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: append([]string{"signalr"}, joined([]string{"web"}, []string{"pubsub"})...),
			Priority:      96,
		},
		{
			// A webhook token or shared access key under a name that says
			// Azure: AZURE_WEBHOOK_TOKEN, azure_shared_access_key. Without
			// "azure" in it a webhook token is anybody's, and the generic
			// rule's to report at its own confidence.
			ID:    "azure-webhook-token-by-name",
			Class: ClassAzureSharedAccessKey,
			Pattern: regexp.MustCompile(kw(`azure`+sep+`(?:web`+sep+`hook|shared`+sep+`access)`+sep+`(?:token|key|secret)`) +
				msAssignOrSay + b64x44),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: joined([]string{"azure"}, []string{"web", "shared"}),
			Priority:      95,
		},
		{
			ID:    "azure-communication-services-connection-string",
			Class: ClassAzureCommServicesKey,
			Pattern: regexp.MustCompile(kw(`endpoint`) + `=https://[A-Za-z0-9.\-]{1,200}\.communication\.azure\.com/?;[^"'\s]{0,100}?` +
				kw(`accesskey`) + `=` + b64xEither),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{"accesskey="},
			Priority:      97,
		},
		{
			// Endpoint=https://x.azconfig.io;Id=…;Secret=…. The secret is
			// base64 in the older form and a CASK in the newer, which the
			// identifiable rule also reports.
			ID:    "azure-app-configuration-connection-string",
			Class: ClassAzureAppConfigKey,
			Pattern: regexp.MustCompile(kw(`Endpoint`) + `=https://[A-Za-z0-9.\-]{1,200}\.azconfig\.io/?;[^"'\s]{0,200}?` +
				kw(`Secret`) + `=(?P<target>[A-Za-z0-9+/]{40,88}={0,2})(?P<reject>[A-Za-z0-9+/=])?`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleBase64Key,
			Prefilter:  []string{".azconfig.io"},
			Priority:   97,
		},

		// --- Redis ---------------------------------------------------------
		{
			// The StackExchange.Redis form every Azure sample uses:
			// name.redis.cache.windows.net:6380,password=…,ssl=True.
			ID:    "azure-redis-connection-string",
			Class: ClassAzureRedisKey,
			Pattern: regexp.MustCompile(kw(`\.redis\.cache\.windows\.net|\.redis\.azure\.net|\.redis\.cache\.chinacloudapi\.cn`) +
				`(?::[0-9]{2,5})?,[^"'\s]{0,200}?` + kw(`password`) + `=(?P<target>[^,"'\s]{20,128})`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleSecretValue,
			PrefilterFold: []string{".redis."},
			Priority:      97,
		},
		{
			// rediss://:KEY@name.redis.cache.windows.net:6380 is a URL
			// password, and url-password reports it as one; on an Azure
			// Redis host it is more usefully the Redis key.
			ID:    "azure-redis-url",
			Class: ClassAzureRedisKey,
			Pattern: regexp.MustCompile(`rediss?://[^\s/:@]*:(?P<target>[^\s/:@]{20,128})@[A-Za-z0-9.\-]{1,200}` +
				kw(`\.redis\.cache\.windows\.net|\.redis\.azure\.net`)),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleSecretValue,
			PrefilterFold: []string{".redis."},
			Priority:      97,
		},

		// --- Functions, App Service, Container Registry ------------------
		{
			// https://app.azurewebsites.net/api/fn?code=KEY. The /api/
			// path is the Functions route; an OAuth callback on the same
			// host carries an authorisation code at /.auth/ and is not
			// matched.
			ID:    "azure-function-key-in-url",
			Class: ClassAzureFunctionKey,
			Pattern: regexp.MustCompile(`https://[A-Za-z0-9.\-]{1,200}\.azurewebsites\.net/api/[^\s"'?#]{0,200}\?(?:[^\s"'#]{0,300}&)?code=` +
				`(?P<target>[A-Za-z0-9_\-/+%=]{40,120})`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleSASSignature,
			Prefilter:  []string{".azurewebsites.net/api/"},
			Priority:   97,
		},
		{
			ID:    "azure-function-key-by-name",
			Class: ClassAzureFunctionKey,
			Pattern: regexp.MustCompile(kw(`x-functions-key|azure`+sep+`functions?`+sep+`(?:app`+sep+`)?(?:master`+sep+`|host`+sep+`|default`+sep+`)?key|functions?`+sep+`(?:app`+sep+`)?(?:master|host)`+sep+`key`) +
				msAssignOrSay + `(?P<target>[A-Za-z0-9_\-/+=]{40,120})(?P<reject>[A-Za-z0-9_\-/+=])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleSecretValue,
			PrefilterFold: append(append([]string{"x-functions-key"}, joined([]string{"azure"}, []string{"function"})...), joined([]string{"master", "host"}, []string{"key"})...),
			Priority:      96,
		},
		{
			// userPWD in a .PublishSettings file, the XML the portal hands
			// out and GitHub Actions stores as AZURE_WEBAPP_PUBLISH_PROFILE.
			ID:         "azure-publish-settings-password",
			Class:      ClassAzureAppServicePassword,
			Pattern:    regexp.MustCompile(`\buserPWD="(?P<target>[A-Za-z0-9]{40,80})"`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleAlnumKey,
			Prefilter:  []string{"userPWD="},
			Priority:   97,
		},
		{
			// https://$app:PASSWORD@app.scm.azurewebsites.net, the Kudu
			// deployment URL. url-password would report it too; this names
			// what it unlocks.
			ID:         "azure-app-service-deployment-url",
			Class:      ClassAzureAppServicePassword,
			Pattern:    regexp.MustCompile(`https://\$?[^\s/:@]{1,100}:(?P<target>[^\s/:@]{20,128})@[A-Za-z0-9.\-]{1,200}\.scm\.azurewebsites\.net`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleSecretValue,
			Prefilter:  []string{".scm.azurewebsites.net"},
			Priority:   97,
		},
		{
			// docker login name.azurecr.io -u user -p PASSWORD, and
			// az acr login's --password. A Docker Hub login is not matched:
			// the host has to be Azure's.
			ID:    "azure-container-registry-login",
			Class: ClassAzureContainerRegistry,
			Pattern: regexp.MustCompile(`[A-Za-z0-9\-]{1,100}\.azurecr\.io[^\n]{0,200}?[ \t](?:-p|--password)[ \t=]+["']?` +
				`(?P<target>[A-Za-z0-9+/=]{32,88})(?P<reject>[A-Za-z0-9+/=])?`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleBase64Key,
			Prefilter:  []string{".azurecr.io"},
			Priority:   97,
		},
		{
			ID:    "azure-container-registry-password-by-name",
			Class: ClassAzureContainerRegistry,
			Pattern: regexp.MustCompile(kw(`acr`+sep+`(?:admin`+sep+`)?(?:password|key)|(?:azure`+sep+`)?container`+sep+`registry`+sep+`(?:password|key)`) +
				msAssignOrSay + `(?P<target>[A-Za-z0-9+/=]{32,88})(?P<reject>[A-Za-z0-9+/=])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: []string{"acr_", "acr-", "acr.", "acr ", "acradmin", "acrpassword", "acrkey", "registry"},
			Priority:      96,
		},

		// --- DevOps, Databricks, NuGet -----------------------------------
		{
			// A legacy PAT is 52 lower-case characters, which is also what
			// plenty of generated ids look like. So the name or the host
			// must say Azure DevOps.
			//
			// Under the name, the value is read as Purview and TruffleHog
			// read it — 52 lower-case letters and digits — and not only as
			// the base32 Microsoft's own pattern spells. The name already
			// carries the precision, and a token pasted under
			// AZURE_DEVOPS_PAT that held an 8 was missed for being
			// unexpected rather than for being anything else (14 of 15 in
			// bench/detect, 28 Dec 2026). The 84-character format is read
			// here too; see plausibleNamedDevOpsPAT for what it must hold.
			ID:    "azure-devops-pat-by-name",
			Class: ClassAzureDevOpsPAT,
			Pattern: regexp.MustCompile(kw(`(?:azure`+sep+`)?devops`+sep+`(?:ext`+sep+`)?(?:pat|token|personal`+sep+`access`+sep+`token)|azdo`+sep+`(?:personal`+sep+`access`+sep+`token|pat|token)|ado`+sep+`(?:pat|token)|vsts`+sep+`(?:pat|token)|system`+sep+`accesstoken`) +
				msAssign + `(?P<target>[A-Za-z0-9]{84}|[a-z0-9]{52})(?P<reject>[A-Za-z0-9])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleNamedDevOpsPAT,
			PrefilterFold: []string{"devops", "azdo", "adopat", "adotoken", "ado_", "ado-", "ado.", "ado ", "vsts", "accesstoken"},
			Priority:      97,
		},
		{
			// https://user:PAT@dev.azure.com/org and the bare
			// https://PAT@dev.azure.com/org form git accepts.
			ID:    "azure-devops-pat-in-url",
			Class: ClassAzureDevOpsPAT,
			Pattern: regexp.MustCompile(`https://(?:[^\s/:@]{0,100}:)?(?P<target>[a-z2-7]{52}|[A-Za-z0-9]{84})@` +
				`(?:dev\.azure\.com|[A-Za-z0-9\-]{1,100}\.visualstudio\.com)`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleBase32PAT,
			Prefilter:  []string{"dev.azure.com", ".visualstudio.com"},
			Priority:   97,
		},
		{
			// A PAT in the 84-character format, on its own: AZDO at offset
			// 76 is the tag Azure DevOps puts in every one. The
			// identifiable rule above also wants JQQJ99 at offset 52 and
			// reports at Exact; this asks for the tag alone, so it is High,
			// and it is what finds a PAT pasted into a sentence with no
			// name in front of it. A random string of that length carries
			// those four characters at that offset about once in fifteen
			// million, and a run of exactly 84 letters and digits is rare
			// outside a key to begin with.
			ID:         "azure-devops-pat-tagged",
			Class:      ClassAzureDevOpsPAT,
			Pattern:    regexp.MustCompile(`(?:^|[^` + msB62 + `])(?P<target>[` + msB62 + `]{76}AZDO[` + msB62 + `]{4})(?:[^` + msB62 + `]|$)`),
			Confidence: ConfidenceHigh,
			Validate:   notAPlaceholderKey,
			Prefilter:  []string{"AZDO"},
			Priority:   98,
		},
		{
			ID:         "nuget-api-key",
			Class:      ClassNuGetKey,
			Pattern:    regexp.MustCompile(`(?:^|[^a-zA-Z0-9])(?P<target>oy2[a-z2-7]{43})(?:[^a-zA-Z0-9]|$)`),
			Confidence: ConfidenceExact,
			Validate:   notAPlaceholderKey,
			Prefilter:  []string{"oy2"},
			Priority:   100,
		},

		// --- Maps, Bing, Bot Framework -----------------------------------
		{
			ID:    "azure-maps-key",
			Class: ClassAzureMapsKey,
			Pattern: regexp.MustCompile(`(?:` + kw(`atlas\.microsoft\.com`) + `[^\s"']{0,300}?[?&]subscription-key=|` +
				kw(`azure`+sep+`maps`+sep+`(?:subscription`+sep+`|primary`+sep+`|shared`+sep+`)?key`) + msAssign + `)` +
				`(?P<target>[A-Za-z0-9_\-]{43})(?P<reject>[A-Za-z0-9_\-])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleAlnumKey,
			PrefilterFold: append([]string{"atlas.microsoft.com"}, joined([]string{"maps"}, []string{"subscription", "primary", "shared", "key"})...),
			Priority:      96,
		},
		{
			// Bing Maps keys are 64 characters. "credentials" is what the
			// Maps control calls the option, so it counts only with the
			// control named in front of it.
			ID:    "bing-maps-key",
			Class: ClassBingMapsKey,
			Pattern: regexp.MustCompile(`(?:` + kw(`bing`+sep+`maps?`+sep+`(?:api`+sep+`)?key`) + msAssign +
				`|` + kw(`Microsoft\.Maps`) + `[\s\S]{0,200}?` + kw(`credentials`) + msAssign +
				`|` + kw(`dev\.virtualearth\.net`) + `[^\s"']{0,300}?[?&]key=)` +
				`(?P<target>[A-Za-z0-9_\-]{64})(?P<reject>[A-Za-z0-9_\-])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleAlnumKey,
			PrefilterFold: append([]string{"Microsoft.Maps", "dev.virtualearth.net"}, joined([]string{"bing"}, []string{"map"})...),
			Priority:      96,
		},
		{
			// A Direct Line secret: a short id, a dot, and the secret. Only
			// where Direct Line is named, because "eleven characters, a
			// dot, forty-three more" is otherwise a file name.
			ID:    "azure-bot-direct-line-secret",
			Class: ClassAzureBotSecret,
			Pattern: regexp.MustCompile(`(?:` + kw(`direct`+sep+`line`+sep+`(?:secret|key|token)`) + msAssign +
				`|` + kw(`Authorization`) + `["']?[ \t]*[:=][ \t]*["']?BotConnector[ \t]+` +
				`|` + kw(`webchat\.botframework\.com/embed/`) + `[^\s"'?]{1,100}\?(?:[^\s"']{0,200}&)?s=)` +
				`(?P<target>[A-Za-z0-9_\-]{8,16}\.[A-Za-z0-9_\-]{30,60})(?P<reject>[A-Za-z0-9_\-.])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleSecretValue,
			PrefilterFold: []string{"directline", "direct_line", "direct-line", "direct.line", "direct line", "BotConnector", "webchat.botframework.com"},
			Priority:      96,
		},

		// --- Certificates and machine keys --------------------------------
		{
			// The management certificate in an old .publishsettings file: a
			// PKCS#12 bundle with its private key, base64 in an attribute.
			ID:         "azure-management-certificate",
			Class:      ClassAzureManagementCert,
			Pattern:    regexp.MustCompile(`ManagementCertificate="(?P<target>MII[A-Za-z0-9+/]{100,}={0,2})"`),
			Confidence: ConfidenceHigh,
			Prefilter:  []string{"ManagementCertificate="},
			Priority:   106,
		},
		{
			// A PKCS#12 bundle in base64 with no PEM armour around it — the
			// form a .pfx takes in a Key Vault export, an app setting or a
			// pipeline variable. The prefix is the DER header and version
			// that every PKCS#12 file opens with, as Microsoft's own pattern
			// spells it. It holds a private key, so it is reported as one.
			ID:         "pkcs12-bundle-base64",
			Class:      ClassPrivateKey,
			Pattern:    regexp.MustCompile(`(?:^|[^A-Za-z0-9+/])(?P<target>MI[I-L][A-Za-z0-9+/]{2}[AQgw]IBAzCC[A-Za-z0-9+/]{100,}={0,2})`),
			Confidence: ConfidenceHigh,
			Prefilter:  []string{"IBAzCC"},
			Priority:   105,
		},
		{
			// <machineKey validationKey="…" decryptionKey="…"/>. The two
			// attribute names exist nowhere else, and AutoGenerate is not
			// hex, so the configuration that asks the server to generate
			// its own keys is not matched.
			ID:            "aspnet-machine-key",
			Class:         ClassAspNetMachineKey,
			Pattern:       regexp.MustCompile(kw(`\b(?:validationKey|decryptionKey)`) + `[ \t]*=[ \t]*["'](?P<target>[0-9A-Fa-f]{32,256})["']`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleHexKey,
			PrefilterFold: []string{"validationKey", "decryptionKey"},
			Priority:      96,
		},

		// --- Connection strings, passwords, headers ----------------------
		{
			// Server=…;User ID=…;Password=…; — SQL Server, Azure SQL and
			// every ADO.NET-shaped string for MySQL and PostgreSQL. A server
			// or user key must come first in the same string, so a
			// sentence saying "Password=" is not a connection string.
			//
			// Both keys must open a segment — start the string or follow a
			// semicolon or a space. Without that, minified JavaScript
			// (…username=a(this,P,A).call(this);break;case 4:i(this,y).password=…)
			// was a connection string, found in Next.js's own bundle.
			ID:    "connection-string-password",
			Class: ClassConnStrPassword,
			Pattern: regexp.MustCompile(`(?:^|[;\s"'])` + kw(`(?:server|data source|host|address|addr|network address|user id|userid|uid|user|username)`) +
				`[ \t]*=[ \t]*[^;\r\n"']{1,200};(?:[^\r\n"']{0,400}?[;\s])?[ \t]*` + kw(`(?:password|pwd)`) + `[ \t]*=[ \t]*(?P<target>[^;\r\n"'\s]{1,128})`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleLiteralPassword,
			PrefilterFold: suffixed([]string{"password", "pwd"}, []string{"=", " ", "\t"}),
			Priority:      90,
		},
		{
			// "Basic" and the base64 of user:password, decoded and checked:
			// the context rule for the same header refuses a password with
			// a percent sign, which generated passwords carry. Same class,
			// so one header is never two kinds of finding.
			//
			// "Basic" and the base64 of user:password. The validator
			// decodes it and requires the colon and a real password, so a
			// header written in documentation as Basic dXNlcjpwYXNzd29yZA==
			// — user:password — is not a finding.
			ID:    "http-basic-authorization",
			Class: classHTTPAuthorization,
			Pattern: regexp.MustCompile(kw(`authorization`) + `["']?[ \t]*[:=][ \t]*["']?` + kw(`basic`) + `[ \t]+` +
				`(?P<target>[A-Za-z0-9+/]{8,}={0,2})(?P<reject>[A-Za-z0-9+/=])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBasicCredentials,
			PrefilterFold: []string{"authorization"},
			Priority:      88,
		},
		{
			// curl -u user:password, with the literal-password check, which
			// accepts the % the context rule of the same class refuses.
			ID:         "curl-user-password-literal",
			Class:      classPassword,
			Pattern:    regexp.MustCompile(`\bcurl\b[^\n]{0,200}?[ \t](?:-u|--user)[ \t]+["']?[^\s:"']{1,100}:(?P<target>[^\s"']{4,128})`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleLiteralPassword,
			Prefilter:  []string{"curl"},
			Priority:   88,
		},
		{
			// An opaque bearer token. A JWT is the jwt rule's and a vendor
			// token the vendor's, both of which outrank this; what is left is
			// a token nobody else names, which is still a credential when it
			// sits in an Authorization header. Reported under the context
			// rule's class, whose own check refuses some opaque tokens this
			// one accepts.
			ID:    "http-bearer-token",
			Class: classHTTPAuthorization,
			Pattern: regexp.MustCompile(kw(`authorization`) + `["']?[ \t]*[:=][ \t]*["']?` + kw(`bearer`) + `[ \t]+` +
				`(?P<target>[A-Za-z0-9_\-.~+/]{20,}={0,2})(?P<reject>[^\s"'\x60,;)\]}\\])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleOpaqueBearer,
			PrefilterFold: []string{"bearer ", "bearer\t"},
			Priority:      85,
		},
		{
			// client_secret wherever OAuth puts it: a form body, a JSON
			// config, an environment variable. Entra's own names are the
			// rule above; this is everyone else's.
			ID:    "oauth-client-secret",
			Class: ClassOAuthClientSecret,
			Pattern: regexp.MustCompile(kw(`client`+sep+`secret`) + msAssign +
				`(?P<target>[A-Za-z0-9_~.\-+/=]{20,128})(?P<reject>[^\s"'\x60,;&)\]}<\\])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleSecretValue,
			PrefilterFold: joined([]string{"client"}, []string{"secret"}),
			Priority:      86,
		},
		{
			// encryption_key, signing_key, hmac_secret, SymmetricKey: a
			// field naming a key, holding exactly 32 or 64 random bytes in
			// base64. Purview's "General symmetric key".
			ID:    "symmetric-key-by-name",
			Class: ClassSymmetricKey,
			Pattern: regexp.MustCompile(kw(`symmetric`+sep+`key|(?:encryption|signing|hmac|aes|cipher|master|data`+sep+`protection)`+sep+`(?:secret`+sep+`)?(?:key|secret)`) +
				msAssign + b64xEither),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleBase64Key,
			PrefilterFold: append(joined([]string{"symmetric"}, []string{"key"}), joined([]string{"encryption", "signing", "hmac", "aes", "cipher", "master", "protection"}, []string{"secret", "key"})...),
			Priority:      86,
		},
		{
			// Purview's "General password": a password assigned in code or
			// configuration. This is the one rule here with no format to
			// lean on, so all of its precision is in the validator — see
			// plausibleGeneralPassword for what it refuses, which is most of what a
			// field called password holds in a real repository.
			//
			// The field must end in the word: password_hash, password_policy
			// and passwordLength are not matched, and neither is pwd, which
			// is also the shell's working directory in every environment
			// dump.
			//
			// Two rules, quoted and bare, because what ends the value
			// differs: inside quotes only the quote does, so "a#b,c" is one
			// password; bare, a comma or semicolon ends it, as it would end
			// the value for whatever parses the file.
			ID:            "general-password-quoted",
			Class:         ClassGeneralPassword,
			Pattern:       regexp.MustCompile(passwordField + `["'\x60](?P<target>[^"'\x60\s]{8,128})["'\x60]`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleGeneralPassword,
			PrefilterFold: suffixed([]string{"password", "passwd", "passwort", "passphrase"}, []string{"\"", "'", "]", " ", "\t", ":", "="}),
			Priority:      70,
		},
		{
			ID:            "general-password-bare",
			Class:         ClassGeneralPassword,
			Pattern:       regexp.MustCompile(passwordField + `(?P<target>[^\s"'\x60,;]{8,128})(?P<reject>[^\s"'\x60,;])?`),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleGeneralPassword,
			PrefilterFold: suffixed([]string{"password", "passwd", "passwort", "passphrase"}, []string{"\"", "'", "]", " ", "\t", ":", "="}),
			Priority:      70,
		},
		{
			// ConvertTo-SecureString "literal" -AsPlainText: PowerShell's
			// way of writing a password into a script. The flag says what
			// the string is, so the plain URL-password check is enough.
			ID:            "powershell-plaintext-password",
			Class:         ClassGeneralPassword,
			Pattern:       regexp.MustCompile(kw(`ConvertTo-SecureString`) + `[ \t]+(?:-String[ \t]+)?["'](?P<target>[^"'\r\n]{4,128})["'][ \t]+` + kw(`-AsPlainText`)),
			Confidence:    ConfidenceHigh,
			Validate:      plausibleLiteralPassword,
			PrefilterFold: []string{"ConvertTo-SecureString"},
			Priority:      90,
		},
		{
			// az login -u user -p PASSWORD and sqlcmd -P PASSWORD: a
			// sign-in written into a command line, which Purview calls
			// "Microsoft Entra user credentials" and "SQL Server login".
			ID:         "cli-password-argument",
			Class:      ClassGeneralPassword,
			Pattern:    regexp.MustCompile(`\b(?:az[ \t]+login|sqlcmd|Connect-AzAccount)\b[^\n]{0,200}?[ \t](?:-p|-P|--password)[ \t]+["']?(?P<target>[^\s"']{4,128})`),
			Confidence: ConfidenceHigh,
			Validate:   plausibleLiteralPassword,
			Prefilter:  []string{"login", "sqlcmd", "Connect-AzAccount"},
			Priority:   90,
		},

		// --- GitHub fine-grained tokens ------------------------------------
	}...)
	return rules
}

// --- Validators -------------------------------------------------------------
//
// Every rule above that matches on context lets the context vouch for the
// value's meaning and leaves the value to vouch for its randomness. These
// are that second half: a key is random, and a placeholder, a hash of one
// case, a run of one character or a documented example is not.

// hasRun reports whether s holds n consecutive copies of one character.
func hasRun(s string, n int) bool {
	run, last := 0, rune(-1)
	for _, r := range s {
		if r == last {
			run++
			if run >= n {
				return true
			}
			continue
		}
		last, run = r, 1
	}
	return false
}

// placeholderMarkers are the words people write instead of a secret.
// Matched as substrings, so the list holds only words a random value does
// not contain by accident at the lengths these rules accept.
var placeholderMarkers = []string{
	"example", "sample", "placeholder", "redacted", "changeme", "change_me",
	"change-me", "dummy", "notreal", "not_real", "not-real", "your",
	"xxxx", "****",
	"....", "insert", "replace", "fixme", "todo", "fake", "<", ">",
}

func hasPlaceholderMarker(v string) bool {
	lower := strings.ToLower(v)
	for _, m := range placeholderMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// plausibleHexKey accepts hex that could be a random key: both letters
// and digits, no long run, not a sequence somebody typed.
func plausibleHexKey(v string) bool {
	if hasRun(v, 6) {
		return false
	}
	lower := strings.ToLower(v)
	for _, seq := range []string{"0123456789", "abcdef0123", "123456789a", "deadbeef", "cafebabe"} {
		if strings.Contains(lower, seq) {
			return false
		}
	}
	var digit, letter bool
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			letter = true
		default:
			return false
		}
	}
	return digit && letter
}

// plausibleAlnumKey accepts an alphanumeric key: letters and digits both,
// no long run, no placeholder word.
func plausibleAlnumKey(v string) bool {
	if hasRun(v, 6) || hasPlaceholderMarker(v) {
		return false
	}
	var digit, letter bool
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letter = true
		}
	}
	return digit && letter
}

// plausibleBase64Key accepts base64 of random bytes. Thirty-two random
// bytes encode to a string holding upper case, lower case and digits with
// probability above 0.999; anything missing one is a hash, an id, a
// redaction or somebody's example.
func plausibleBase64Key(v string) bool {
	trimmed := strings.TrimRight(v, "=")
	if len(trimmed) < 32 || hasRun(trimmed, 6) || hasPlaceholderMarker(trimmed) {
		return false
	}
	if strings.Contains(v, "EXAMPLE") {
		return false
	}
	var lower, upper, digit bool
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return lower && upper && digit
}

// plausibleBase32PAT accepts a legacy Azure DevOps PAT — lower-case base32
// holding both letters and the digits 2–7 — or an 84-character CASK.
func plausibleBase32PAT(v string) bool {
	if len(v) == 84 {
		return strings.Contains(v, "JQQJ9")
	}
	if hasRun(v, 6) {
		return false
	}
	var digit, letter bool
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '2' && c <= '7':
			digit = true
		case c >= 'a' && c <= 'z':
			letter = true
		default:
			return false
		}
	}
	return digit && letter
}

// plausibleNamedDevOpsPAT is the bar for a PAT under an Azure DevOps name:
// an 84-character one carries its AZDO tag or its CASK signature, and a
// 52-character one is lower-case letters and digits, both present, with no
// long run — the shape of 32 random bytes, in whichever alphabet the name
// vouches for.
func plausibleNamedDevOpsPAT(v string) bool {
	if len(v) == 84 {
		return v[76:80] == "AZDO" || v[52:57] == "JQQJ9"
	}
	if hasRun(v, 6) || hasPlaceholderMarker(v) {
		return false
	}
	var digit, letter bool
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'z':
			letter = true
		default:
			return false
		}
	}
	return digit && letter
}

// plausibleSASSignature accepts an HMAC-SHA256 in base64, percent-encoded
// or not: what a SAS sig= and a Functions code= carry.
func plausibleSASSignature(v string) bool {
	decoded := strings.NewReplacer("%2B", "+", "%2b", "+", "%2F", "/", "%2f", "/", "%3D", "=", "%3d", "=").Replace(v)
	if strings.Contains(decoded, "%") {
		return false
	}
	return plausibleSecretValue(decoded)
}

// codeExpression reports whether a value is a reference to something else
// rather than a literal: a variable, a template, a member access, a call.
func codeExpression(v string) bool {
	if strings.ContainsAny(v, "${}()<>[]") || isEnvVarReference(v) {
		return true
	}
	if strings.HasPrefix(v, "@") || strings.HasPrefix(v, ":") || strings.HasPrefix(v, "!") {
		return true
	}
	// process.env.DB_PASS, settings.CLIENT_SECRET, os.environ — a dotted
	// path of identifiers is code, not a value.
	isIdent := func(s string) bool {
		if s == "" {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
				return false
			}
		}
		return true
	}
	//
	// But a Direct Line secret is also two runs of letters and digits
	// joined by a dot, so "every part is an identifier" is not enough. A
	// path somebody wrote has a part that reads as a word — settings, env,
	// DATABASE_PASSWORD — or has no digits at all, as Config.DbPassword
	// does; a random value has digits throughout and no part of one case.
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	worded, digits := false, false
	for _, p := range parts {
		if !isIdent(p) {
			return false
		}
		if strings.ToLower(p) == p || strings.ToUpper(p) == p {
			if strings.IndexFunc(p, func(r rune) bool { return r >= '0' && r <= '9' }) < 0 {
				worded = true
			}
		}
		if strings.IndexFunc(p, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0 {
			digits = true
		}
	}
	return worded || !digits
}

// charClasses counts which of lower case, upper case, digits and symbols v
// draws on.
func charClasses(v string) int {
	var lower, upper, digit, symbol bool
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit, symbol} {
		if b {
			n++
		}
	}
	return n
}

// plausibleSecretValue accepts an opaque secret: long enough, drawn from
// at least two kinds of character, not a reference and not a placeholder.
func plausibleSecretValue(v string) bool {
	if len(v) < 16 || codeExpression(v) || hasPlaceholderMarker(v) || hasRun(v, 6) {
		return false
	}
	if !notAPlaceholderKey(v) {
		return false
	}
	// An identifier — CLIENT_SECRET_VALUE, someLongVariableName — is
	// letters and underscores; a secret is not.
	letters := true
	for _, r := range v {
		if !(r == '_' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			letters = false
			break
		}
	}
	if letters {
		return false
	}
	return charClasses(v) >= 2
}

// plausibleLegacyEntraSecret accepts a client secret from before the Q~
// format. Those were 32 to 44 characters drawn from letters, digits and a
// handful of symbols that include the brackets — so the code-expression
// test that refuses brackets elsewhere would refuse real secrets here, and
// only the forms that cannot be a secret are refused instead.
func plausibleLegacyEntraSecret(v string) bool {
	if len(v) < 24 || strings.ContainsAny(v, "${}()<>") || isEnvVarReference(v) {
		return false
	}
	if hasPlaceholderMarker(v) || hasRun(v, 6) {
		return false
	}
	return charClasses(v) >= 3
}

// plausibleLiteralPassword is for a password whose position already says
// it is one — after Password= in a connection string, after -AsPlainText,
// after curl -u user: — so it is not asked to be strong, only to be a
// value rather than a stand-in. The placeholder words refuse the
// documentation, including SQL Server's own yourStrong(!)Password.
//
// realURLPassword is not reused, though it was at first: it reads a bare
// percent sign as a template, which is right inside a URL — where a real
// percent must be encoded — and wrong everywhere else. A connection string
// or a command-line argument holds the character literally, and the
// generated passwords in the tests that carried one were all missed.
//
// Two kinds of character at least, and no call: ConvertTo-SecureString
// "literal" in a comment is a word, and a(this,P,A).call(this) is code.
func plausibleLiteralPassword(pw string) bool {
	if len(pw) < 4 || charClasses(pw) < 2 {
		return false
	}
	if strings.Contains(pw, "(") && strings.Contains(pw, ")") {
		return false
	}
	if strings.ContainsAny(pw, "${}<>") || isEnvVarReference(pw) || hasPlaceholderMarker(pw) {
		return false
	}
	// A variable spliced into the line by the code that writes it —
	// `...SecureString "` + v + `" -AsPlainText...` in a Go raw string —
	// so what stands between the quotes is the host language's
	// concatenation, not a password.
	if stringSplice.MatchString(pw) {
		return false
	}
	lower := strings.ToLower(pw)
	for _, exact := range []string{
		"password", "passwd", "pass", "secret", "changeme", "test", "admin", "root",
		"postgres", "mysql", "mongo", "redis", "guest", "letmein", "hunter2",
	} {
		if lower == exact {
			return false
		}
	}
	for _, ex := range []string{"password", "passw0rd", "p@ssw0rd"} {
		if strings.Contains(lower, ex) {
			return false
		}
	}
	return true
}

// stringSplice is a quote or an escape beside a + and an identifier: the
// shape of "…" + name + "…" in Go, JavaScript, C#, Java and Python.
var stringSplice = regexp.MustCompile("[`\\\"'][ \t]*\\+[ \t]*[A-Za-z_]|[A-Za-z_0-9)\\]][ \t]*\\+[ \t]*[`\\\"']")

// plausibleBasicCredentials decodes an HTTP Basic credential and accepts it
// only when it is user:password with a password worth the name.
func plausibleBasicCredentials(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
		if err != nil {
			return false
		}
	}
	s := string(raw)
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return false
		}
	}
	_, pw, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	return plausibleLiteralPassword(pw)
}

// passwordExamples are the passwords that appear in documentation,
// tutorials and test fixtures far more often than in anything real.
var passwordExamples = []string{
	"password", "passw0rd", "p@ssw0rd", "p@ssword", "pa55word", "passwort",
	"secret", "letmein", "qwerty", "123456", "abc123", "admin", "test",
	"default", "insecure", "welcome", "hunter2", "mypass", "s3cr3t",
}

// plausibleGeneralPassword is the general-password rule's whole precision.
//
// What a field called password holds in a real repository is mostly not a
// password: an environment lookup, a template, a form field name, a type
// annotation, a hash, a tutorial's example. Each of those is refused here,
// and what is left must look like something a person or a generator chose
// to be hard to guess: eight characters at least, no whitespace, and three
// of the four kinds of character. That costs recall on weak real passwords
// — "summer2024" is not reported — and that cost is accepted, because a
// false positive here blocks a request and a weak password is the one the
// model tier and the url-password rule still have a chance at.
func plausibleGeneralPassword(v string) bool {
	if len(v) < 8 || len(v) > 128 {
		return false
	}
	if codeExpression(v) || hasPlaceholderMarker(v) || hasRun(v, 5) {
		return false
	}
	lower := strings.ToLower(v)
	for _, ex := range passwordExamples {
		if strings.Contains(lower, ex) {
			return false
		}
	}
	// A value ending in a separator is the start of something the
	// pattern cut short — "x," in a list, "y;" in a statement.
	if strings.ContainsAny(v[len(v)-1:], ",;:=") {
		return false
	}
	// Type annotations and keywords: password: str, password = None.
	switch lower {
	case "string", "str", "none", "null", "undefined", "required", "optional", "boolean", "secretstr":
		return false
	}
	return charClasses(v) >= 3
}
