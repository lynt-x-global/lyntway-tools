package detect

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// Tests for the Microsoft and Azure rules in rules_microsoft.go.
//
// Every positive value here is generated at run time from its format, never
// written out: a key-shaped literal in a test file is a key-shaped literal
// in git history, and a secret scanner cannot tell a fixture from a leak.
// The generators follow the formats Microsoft publishes, so a test passing
// says the rule finds what Microsoft issues — and, because the values are
// fresh each seed, says it about many keys rather than one.

const (
	tB62   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	tB64   = tB62 + "+/"
	tHex   = "0123456789abcdef"
	tB32   = "abcdefghijklmnopqrstuvwxyz234567"
	tEntra = tB62 + "_~.-"
)

func rstr(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

// randomUntil draws from gen until accept holds. The acceptance tests are
// properties a random key has with probability near one — both letters and
// digits, no long run — so this almost never loops, and when it does it is
// discarding the one-in-a-million draw a real issuer would also never
// produce as a key worth testing.
func randomUntil(gen func() string, accept func(string) bool) string {
	for {
		if v := gen(); accept(v) {
			return v
		}
	}
}

func genKey88(r *rand.Rand, sig string) string {
	return randomUntil(func() string {
		return rstr(r, tB64, 76) + sig + rstr(r, tB64, 5) + rstr(r, "AQgw", 1) + "=="
	}, func(v string) bool { return !hasRun(v, 6) })
}

func genKey44(r *rand.Rand, sig string) string {
	return randomUntil(func() string {
		return rstr(r, tB64, 33) + sig + rstr(r, "ABCDEFGHIJKLMNOP", 1) + rstr(r, tB64, 5) + "="
	}, func(v string) bool { return !hasRun(v, 6) })
}

func genCASK(r *rand.Rand, tag string) string {
	return rstr(r, tB62, 52) + "JQQJ" + "99" + rstr(r, tB62, 1) + rstr(r, "ABCDEFGHIJKL", 1) + rstr(r, tB62, 12) + tag + rstr(r, tB62, 4)
}

func genHex32(r *rand.Rand) string {
	return randomUntil(func() string { return rstr(r, tHex, 32) }, plausibleHexKey)
}

func genAlnum(r *rand.Rand, n int) string {
	return randomUntil(func() string { return rstr(r, tB62, n) }, plausibleAlnumKey)
}

func genB64(r *rand.Rand, n int, pad string) string {
	return randomUntil(func() string { return rstr(r, tB64, n) + pad }, plausibleBase64Key)
}

func genEntraSecret(r *rand.Rand) string {
	return randomUntil(func() string {
		return rstr(r, tEntra, 3) + rstr(r, "78", 1) + "Q" + "~" + rstr(r, tEntra, 34)
	}, notAPlaceholderKey)
}

func genSASSig(r *rand.Rand) string {
	raw := make([]byte, 32)
	r.Read(raw)
	return url.QueryEscape(base64.StdEncoding.EncodeToString(raw))
}

func genBase32PAT(r *rand.Rand) string {
	return randomUntil(func() string { return rstr(r, tB32, 52) }, plausibleBase32PAT)
}

// genPassword builds a strong literal password: three kinds of character
// at least, from letters that cannot spell a placeholder word.
func genPassword(r *rand.Rand) string {
	return randomUntil(func() string {
		parts := []byte(rstr(r, "BCDFGHJKLMNPQRSTVWXZ", 3) + rstr(r, "bcdfghjkmnpqrstvwxz", 4) + rstr(r, "23456789", 3) + rstr(r, "!#%^&*-+", 2))
		r.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
		return string(parts)
	}, plausibleGeneralPassword)
}

func genOpaqueToken(r *rand.Rand, n int) string {
	return randomUntil(func() string { return rstr(r, tB62+"-_", n) }, plausibleSecretValue)
}

type msCase struct {
	name  string
	class Class
	// value generates the secret; text places it in a context.
	value func(r *rand.Rand) string
	text  func(v string) string
}

func msCases() []msCase {
	k88 := func(sig string) func(*rand.Rand) string { return func(r *rand.Rand) string { return genKey88(r, sig) } }
	k44 := func(sig string) func(*rand.Rand) string { return func(r *rand.Rand) string { return genKey44(r, sig) } }
	cask := func(tag string) func(*rand.Rand) string { return func(r *rand.Rand) string { return genCASK(r, tag) } }
	hex32 := genHex32
	b64x88 := func(r *rand.Rand) string { return genB64(r, 86, "==") }
	b64x44 := func(r *rand.Rand) string { return genB64(r, 43, "=") }
	f := func(format string) func(string) string {
		return func(v string) string { return fmt.Sprintf(format, v) }
	}

	return []msCase{
		// Identifiable keys, in the contexts they are pasted from.
		{"storage identifiable in .env", ClassAzureStorageKey, k88("+ASt"), f("AZURE_STORAGE_KEY=%s\n")},
		{"storage identifiable in a connection string", ClassAzureStorageKey, k88("+ASt"),
			f("DefaultEndpointsProtocol=https;AccountName=contosodata;AccountKey=%s;EndpointSuffix=core.windows.net")},
		{"storage identifiable in prose", ClassAzureStorageKey, k88("+ASt"), f("can you check why %s is rejected by the blob API?")},
		{"cosmos identifiable in JSON", ClassAzureCosmosDBKey, k88("ACDb"), f(`{"CosmosDb": {"Key": "%s"}}`)},
		{"batch identifiable in YAML", ClassAzureBatchKey, k88("+ABa"), f("batch:\n  key: %s\n")},
		{"ml identifiable in C#", ClassAzureMLKey, k88("+AMC"), f(`const string apiKey = "%s";`)},
		{"apim identifiable in PowerShell", ClassAzureAPIMKey, k88("APIM"), f(`$headers = @{ "Ocp-Apim-Subscription-Key" = "%s" }`)},
		{"service bus identifiable", ClassAzureServiceBusKey, k44("+ASb"), f("key: %s\n")},
		{"event hub identifiable", ClassAzureEventHubKey, k44("+AEh"), f(`"primaryKey": "%s"`)},
		{"relay identifiable", ClassAzureRelayKey, k44("+ARm"), f("RELAY_KEY='%s'")},
		{"iot identifiable", ClassAzureIoTKey, k44("AIoT"), f("device key %s")},
		{"redis identifiable", ClassAzureRedisKey, k44("AzCa"), f("REDIS_PRIMARY=%s")},
		{"event grid identifiable", ClassAzureEventGridKey, k44("AZEG"), f("aeg-sas-key: %s")},
		{"search identifiable", ClassAzureSearchKey,
			func(r *rand.Rand) string { return rstr(r, tB62, 42) + "AzSe" + rstr(r, "ABCD", 1) + rstr(r, tB62, 5) },
			f("api-key=%s")},
		{"acr identifiable", ClassAzureContainerRegistry,
			func(r *rand.Rand) string { return rstr(r, tB64, 42) + "+ACR" + rstr(r, "ABCD", 1) + rstr(r, tB64, 5) },
			f("docker login reg.example -p %s")},
		{"function identifiable in a URL", ClassAzureFunctionKey,
			func(r *rand.Rand) string {
				return rstr(r, tB62+"_-", 44) + "AzFu" + rstr(r, tB62+"_-", 5) + rstr(r, "AQgw", 1) + "=="
			},
			f("x-functions-key: %s")},
		{"openai CASK in .env", ClassAzureOpenAIKey, cask("AAABACOG"), f("AZURE_OPENAI_API_KEY=%s\n")},
		{"openai CASK in prose", ClassAzureOpenAIKey, cask("AAABACOG"), f("my key is %s and it stopped working")},
		{"speech CASK", ClassAzureAIServicesKey, cask("AAAYACOG"), f("SPEECH_KEY=%s")},
		{"translator CASK in JSON", ClassAzureAIServicesKey, cask("AAAbACOG"), f(`{"key": "%s"}`)},
		{"devops CASK PAT", ClassAzureDevOpsPAT, cask("AAAAAZDO"), f("AZURE_DEVOPS_EXT_PAT=%s")},
		{"app configuration CASK", ClassAzureAppConfigKey, cask("AAAAAZAC"), f("secret %s")},
		{"maps CASK", ClassAzureMapsKey, cask("AAAAAZMP"), f("key=%s")},
		{"communication services CASK", ClassAzureCommServicesKey, cask("AAAAAZCS"), f("acs %s")},
		{"unclassified CASK", ClassAzureKey, cask("AAAAAZMR"), f("mixed reality: %s")},

		// Microsoft Entra.
		{"entra secret in .env", ClassAzureEntraClientSecret, genEntraSecret, f("AZURE_CLIENT_SECRET=%s\n")},
		{"entra secret in appsettings.json", ClassAzureEntraClientSecret, genEntraSecret,
			f(`{"AzureAd": {"TenantId": "contoso.onmicrosoft.com", "ClientSecret": "%s"}}`)},
		{"entra secret in PowerShell", ClassAzureEntraClientSecret, genEntraSecret,
			f(`$secret = ConvertTo-SecureString -String '%s' -AsPlainText -Force`)},
		{"entra secret in a prompt", ClassAzureEntraClientSecret, genEntraSecret, f("why does login fail with client secret %s?")},
		{"legacy entra secret by name", ClassAzureEntraClientSecret,
			func(r *rand.Rand) string {
				return randomUntil(func() string { return rstr(r, tB62+"@[]?-.", 32) }, plausibleLegacyEntraSecret)
			},
			f("ARM_CLIENT_SECRET=%s")},

		// Azure OpenAI and AI services, legacy hex keys found by context.
		{"openai hex in .env", ClassAzureOpenAIKey, hex32, f("AZURE_OPENAI_API_KEY=%s\nAZURE_OPENAI_ENDPOINT=https://contoso.openai.azure.com/\n")},
		{"openai hex in curl", ClassAzureOpenAIKey, hex32,
			f(`curl https://contoso.openai.azure.com/openai/deployments/gpt/chat/completions?api-version=2024-06-01 -H "api-key: %s"`)},
		{"openai hex in Python constructor", ClassAzureOpenAIKey, hex32,
			f("client = AzureOpenAI(\n    azure_endpoint=\"https://contoso.openai.azure.com\",\n    api_key=\"%s\",\n)")},
		{"openai hex key before endpoint", ClassAzureOpenAIKey, hex32,
			f("llm = AzureChatOpenAI(api_key='%s', azure_endpoint='https://contoso.openai.azure.com')")},
		{"openai hex in YAML", ClassAzureOpenAIKey, hex32, f("azure_openai:\n  azure_openai_key: %s\n")},
		{"speech hex in .env", ClassAzureAIServicesKey, hex32, f("SPEECH_KEY=%s\nSPEECH_REGION=westeurope\n")},
		{"cognitive hex in header", ClassAzureAIServicesKey, hex32,
			f("POST https://westeurope.api.cognitive.microsoft.com/sts/v1.0/issueToken\nOcp-Apim-Subscription-Key: %s")},
		{"cognitive hex in C# credential", ClassAzureAIServicesKey, hex32,
			f(`var client = new TextAnalyticsClient(endpoint, new AzureKeyCredential("%s"));`)},
		{"apim hex in header", ClassAzureAPIMKey, hex32, f(`curl -H "Ocp-Apim-Subscription-Key: %s" https://contoso.azure-api.net/orders`)},

		// Search.
		{"search legacy by name", ClassAzureSearchKey, func(r *rand.Rand) string { return strings.ToUpper(genAlnum(r, 32)) },
			f("AZURE_SEARCH_ADMIN_KEY=%s")},
		{"search legacy after endpoint", ClassAzureSearchKey, func(r *rand.Rand) string { return genAlnum(r, 32) },
			f("GET https://contoso.search.windows.net/indexes?api-version=2024-07-01\napi-key: %s")},

		// Storage, Cosmos, Batch, ML by context.
		{"storage legacy by name", ClassAzureStorageKey, b64x88, f("AZURE_STORAGE_ACCOUNT_KEY=\"%s\"")},
		{"storage legacy on the command line", ClassAzureStorageKey, b64x88,
			f("az storage blob upload --account-name contosodata --account-key %s --file a.txt")},
		{"storage SAS URL", ClassAzureSASToken, genSASSig,
			f("https://contosodata.blob.core.windows.net/reports/q3.pdf?sv=2022-11-02&ss=b&srt=o&sp=r&se=2026-12-31T00:00:00Z&st=2026-12-01T00:00:00Z&spr=https&sig=%s")},
		{"SAS in a connection string", ClassAzureSASToken, genSASSig,
			f("BlobEndpoint=https://contosodata.blob.core.windows.net/;SharedAccessSignature=sv=2022-11-02&ss=b&srt=sco&sp=rl&se=2026-12-31&sig=%s")},
		{"SAS with sig before sv", ClassAzureSASToken, genSASSig,
			f("?sp=r&st=2026-12-01&se=2026-12-31&sig=%s&spr=https&sv=2022-11-02&sr=b")},
		{"teams workflows webhook", ClassAzureSASToken,
			func(r *rand.Rand) string { return genOpaqueToken(r, 43) },
			f("https://prod-12.westeurope.logic.azure.com:443/workflows/0a1b2c3d/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%%2Ftriggers%%2Fmanual%%2Frun&sv=1.0&sig=%s")},
		{"service bus SAS token", ClassAzureSASToken, genSASSig,
			f("Authorization: SharedAccessSignature sr=contoso.servicebus.windows.net&sig=%s&se=1767225600&skn=RootManageSharedAccessKey")},
		{"cosmos legacy by name", ClassAzureCosmosDBKey, b64x88, f("COSMOS_KEY=%s")},
		{"cosmos legacy after endpoint", ClassAzureCosmosDBKey, b64x88,
			f(`var client = new CosmosClient("https://contoso.documents.azure.com:443/", "%s");`)},
		{"batch legacy by name", ClassAzureBatchKey, b64x88, f("AZURE_BATCH_KEY=%s")},
		{"batch legacy after endpoint", ClassAzureBatchKey, b64x88,
			f("account_url = 'https://contoso.westeurope.batch.azure.com'\ncreds = SharedKeyCredentials('contoso', '%s')")},
		{"ml legacy after endpoint", ClassAzureMLKey, b64x88,
			f("url = 'https://ussouthcentral.services.azureml.net/workspaces/x/score'\nheaders = {'Authorization': 'Bearer %s'}")},

		// Messaging, IoT, Event Grid, SignalR, Communication, App Configuration.
		{"service bus connection string", ClassAzureMessagingKey, b64x44,
			f("Endpoint=sb://contoso.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=%s")},
		{"event hub connection string in JSON", ClassAzureMessagingKey, b64x44,
			f(`{"EventHubConnection": "Endpoint=sb://contoso.servicebus.windows.net/;SharedAccessKeyName=send;SharedAccessKey=%s;EntityPath=orders"}`)},
		{"service bus key by name", ClassAzureMessagingKey, b64x44, f("SERVICEBUS_SHARED_ACCESS_KEY=%s")},
		{"iot hub connection string", ClassAzureIoTKey, b64x44,
			f("HostName=contoso.azure-devices.net;DeviceId=sensor-12;SharedAccessKey=%s")},
		{"shared access key elsewhere", ClassAzureSharedAccessKey, b64x44,
			f("HostName=edge.contoso.local;DeviceId=gw;SharedAccessKey=%s")},
		{"event grid header", ClassAzureEventGridKey, b64x44, f(`curl -X POST -H "aeg-sas-key: %s" https://topic.westeurope-1.eventgrid.azure.net/api/events`)},
		{"signalr connection string", ClassAzureSignalRKey, b64x44,
			f("Azure__SignalR__ConnectionString=Endpoint=https://contoso.service.signalr.net;AccessKey=%s;Version=1.0;")},
		{"communication services connection string", ClassAzureCommServicesKey, b64x88,
			f("endpoint=https://contoso.communication.azure.com/;accesskey=%s")},
		{"app configuration connection string", ClassAzureAppConfigKey, b64x44,
			f("Endpoint=https://contoso.azconfig.io;Id=AbCd-l1-s0:Xy7z;Secret=%s")},

		// Redis.
		{"redis StackExchange string", ClassAzureRedisKey, b64x44,
			f(`"Redis": "contoso.redis.cache.windows.net:6380,password=%s,ssl=True,abortConnect=False"`)},
		{"redis URL", ClassAzureRedisKey, func(r *rand.Rand) string { return genOpaqueToken(r, 32) },
			f("REDIS_URL=rediss://:%s@contoso.redis.cache.windows.net:6380/0")},

		// Functions, App Service, Container Registry.
		{"function key in URL", ClassAzureFunctionKey, func(r *rand.Rand) string { return url.QueryEscape(genB64(r, 54, "==")) },
			f("https://contoso-fn.azurewebsites.net/api/HttpTrigger1?code=%s")},
		{"function key by name", ClassAzureFunctionKey, func(r *rand.Rand) string { return genB64(r, 54, "==") },
			f("AZURE_FUNCTION_KEY=%s")},
		{"publish settings password", ClassAzureAppServicePassword, func(r *rand.Rand) string { return genAlnum(r, 60) },
			f(`<publishProfile profileName="contoso - Web Deploy" publishMethod="MSDeploy" userName="$contoso" userPWD="%s" />`)},
		{"kudu deployment URL", ClassAzureAppServicePassword, func(r *rand.Rand) string { return genAlnum(r, 60) },
			f("git remote add azure https://$contoso:%s@contoso.scm.azurewebsites.net/contoso.git")},
		{"acr docker login", ClassAzureContainerRegistry, func(r *rand.Rand) string { return genB64(r, 32, "") },
			f("docker login contoso.azurecr.io -u contoso -p %s")},
		{"acr password by name", ClassAzureContainerRegistry, func(r *rand.Rand) string { return genB64(r, 32, "") },
			f("ACR_PASSWORD=%s")},

		// DevOps, Databricks, NuGet, GitHub.
		{"devops legacy PAT by name", ClassAzureDevOpsPAT, genBase32PAT, f("AZURE_DEVOPS_PAT=%s")},
		{"devops legacy PAT in a clone URL", ClassAzureDevOpsPAT, genBase32PAT,
			f("git clone https://build:%s@dev.azure.com/contoso/app/_git/app")},
		{"databricks token", "secret.databricks_token", func(r *rand.Rand) string { return "dap" + "i" + genHex32(r) },
			f("DATABRICKS_TOKEN=%s")},
		{"databricks token in a prompt", "secret.databricks_token", func(r *rand.Rand) string { return "dap" + "i" + genHex32(r) + "-2" },
			f("the token %s returns 403 on /api/2.0/clusters/list")},
		{"nuget key", ClassNuGetKey, func(r *rand.Rand) string {
			return randomUntil(func() string { return "oy" + "2" + rstr(r, tB32, 43) }, notAPlaceholderKey)
		}, f("dotnet nuget push pkg.nupkg --api-key %s --source https://api.nuget.org/v3/index.json")},
		{"github fine-grained PAT", ClassGitHubToken, func(r *rand.Rand) string {
			return "github" + "_pat_" + rstr(r, tB62, 22) + "_" + rstr(r, tB62, 59)
		}, f("GITHUB_TOKEN=%s")},

		// Maps, Bing, Bot Framework.
		{"azure maps in URL", ClassAzureMapsKey, func(r *rand.Rand) string {
			return randomUntil(func() string { return rstr(r, tB62+"_-", 43) }, plausibleAlnumKey)
		},
			f("https://atlas.microsoft.com/search/address/json?api-version=1.0&query=Dubai&subscription-key=%s")},
		{"azure maps by name", ClassAzureMapsKey, func(r *rand.Rand) string {
			return randomUntil(func() string { return rstr(r, tB62+"_-", 43) }, plausibleAlnumKey)
		},
			f("AZURE_MAPS_SUBSCRIPTION_KEY=%s")},
		{"bing maps by name", ClassBingMapsKey, func(r *rand.Rand) string {
			return randomUntil(func() string { return rstr(r, tB62+"_-", 64) }, plausibleAlnumKey)
		},
			f(`"BingMapsKey": "%s"`)},
		{"bing maps control", ClassBingMapsKey, func(r *rand.Rand) string {
			return randomUntil(func() string { return rstr(r, tB62+"_-", 64) }, plausibleAlnumKey)
		},
			f("var map = new Microsoft.Maps.Map('#map', { credentials: '%s' });")},
		{"direct line secret", ClassAzureBotSecret, func(r *rand.Rand) string { return genAlnum(r, 11) + "." + genOpaqueToken(r, 43) },
			f("DirectLineSecret=%s")},
		{"direct line header", ClassAzureBotSecret, func(r *rand.Rand) string { return genAlnum(r, 11) + "." + genOpaqueToken(r, 43) },
			f("Authorization: BotConnector %s")},

		// Certificates, machine keys.
		{"machine key", ClassAspNetMachineKey, func(r *rand.Rand) string {
			return strings.ToUpper(randomUntil(func() string { return rstr(r, tHex, 128) }, plausibleHexKey))
		}, f(`<machineKey validationKey="%s" decryptionKey="ABCDEF" validation="HMACSHA256" />`)},
		{"pkcs12 bundle", ClassPrivateKey, func(r *rand.Rand) string {
			return "MI" + "I" + rstr(r, tB64, 2) + "A" + "IBAzCC" + rstr(r, tB64, 600) + "=="
		}, f("CERT_PFX_BASE64=%s")},
		{"management certificate", ClassAzureManagementCert, func(r *rand.Rand) string { return "MI" + "I" + rstr(r, tB64, 400) + "==" },
			f(`<Subscription Id="x" Name="prod" ManagementCertificate="%s" />`)},

		// Passwords, connection strings, headers.
		{"sql server connection string", ClassConnStrPassword, genPassword,
			f(`"DefaultConnection": "Server=tcp:contoso.database.windows.net,1433;Initial Catalog=app;User ID=appuser;Password=%s;Encrypt=True;"`)},
		{"sql connection string user first", ClassConnStrPassword, genPassword,
			f("User Id=sa;Password=%s;Server=localhost;Database=app")},
		{"mysql ADO string", ClassConnStrPassword, genPassword, f("Server=contoso.mysql.database.azure.com;Uid=admin1;Pwd=%s;")},
		{"password in .env", ClassGeneralPassword, genPassword, f("DB_PASSWORD=%s\n")},
		{"password in JSON", ClassGeneralPassword, genPassword, f(`{"username": "svc", "password": "%s"}`)},
		{"password in YAML", ClassGeneralPassword, genPassword, f("spring:\n  datasource:\n    password: %s\n")},
		{"password in C#", ClassGeneralPassword, genPassword, f(`var adminPassword = "%s";`)},
		{"password in Python", ClassGeneralPassword, genPassword, f(`conn = connect(host="db", user="app", password="%s")`)},
		{"password in a prompt", ClassGeneralPassword, genPassword, f("the admin password is %s, can you log in and check?")},
		{"password on the command line", ClassGeneralPassword, genPassword, f("az login -u ops@contoso.onmicrosoft.com -p %s")},
		{"sqlcmd password", ClassGeneralPassword, genPassword, f("sqlcmd -S contoso.database.windows.net -U sa -P %s -Q 'select 1'")},
		{"powershell plain text", ClassGeneralPassword, genPassword, f(`$pw = ConvertTo-SecureString "%s" -AsPlainText -Force`)},
		{"basic auth header", "secret.http_authorization",
			func(r *rand.Rand) string {
				return base64.StdEncoding.EncodeToString([]byte("svc-reports:" + genPassword(r)))
			},
			f("Authorization: Basic %s")},
		{"curl -u", "secret.password", genPassword, f("curl -u svc-reports:%s https://api.contoso.com/v1/report")},
		{"bearer opaque token", "secret.http_authorization", func(r *rand.Rand) string { return genOpaqueToken(r, 40) },
			f(`requests.get(url, headers={"Authorization": "Bearer %s"})`)},
		{"oauth client secret in a form", ClassOAuthClientSecret, func(r *rand.Rand) string { return genOpaqueToken(r, 35) },
			f("grant_type=client_credentials&client_id=abc&client_secret=%s&scope=read")},
		{"oauth client secret in JSON", ClassOAuthClientSecret, func(r *rand.Rand) string { return genOpaqueToken(r, 40) },
			f(`{"web": {"client_id": "x.apps", "client_secret": "%s"}}`)},
		{"symmetric key by name", ClassSymmetricKey, b64x44, f("ENCRYPTION_KEY=%s")},
		{"signing key in appsettings", ClassSymmetricKey, b64x88, f(`"SigningKey": "%s"`)},
	}
}

// Every case, over several generated values, must be found with exactly
// the generated value as its span and the class the case names. The span
// check matters as much as the class: a span one byte wide of the value is
// a substitution that eats a quote and breaks the file.
func TestMicrosoftCredentialsAreFound(t *testing.T) {
	rs := Default()
	for _, tc := range msCases() {
		t.Run(tc.name, func(t *testing.T) {
			r := rand.New(rand.NewSource(int64(len(tc.name)) * 7919))
			for i := 0; i < 8; i++ {
				v := tc.value(r)
				text := tc.text(v)
				var got []string
				found := false
				for _, s := range rs.Scan([]byte(text)) {
					got = append(got, fmt.Sprintf("%s=%q", s.Class, s.Value))
					if s.Class == tc.class && s.Value == v {
						found = true
					}
				}
				if !found {
					t.Fatalf("not found as %s in %q\nfound: %v", tc.class, text, got)
				}
			}
		})
	}
}

// Every new class has a test case. A class with a rule and no test is a
// class nobody has watched fire.
func TestEveryMicrosoftClassIsExercised(t *testing.T) {
	covered := map[Class]bool{}
	for _, tc := range msCases() {
		covered[tc.class] = true
	}
	for c := range microsoftLabels {
		if !covered[c] {
			t.Errorf("%s has no positive case", c)
		}
	}
}

// microsoftRuleIDs are the rules added in rules_microsoft.go, so the
// negative tests can ask about them and not about rules older than them.
func microsoftRuleIDs() map[string]bool {
	ids := map[string]bool{}
	for _, r := range microsoftRules() {
		ids[r.ID] = true
	}
	return ids
}

// The negatives: what sits beside these credentials in real files, and
// what the documentation writes in their place. None of it may produce a
// finding from the new rules.
func msNegatives(r *rand.Rand) []string {
	guid := func() string {
		h := rstr(r, tHex, 32)
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}
	b64 := func(n int) string { return rstr(r, tB64, n) }
	userPassword := base64.StdEncoding.EncodeToString([]byte("user:" + "password"))
	return []string{
		// Identifiers that are the same shape as a legacy key.
		"x-ms-request-id: " + guid(),
		"x-ms-client-request-id: " + strings.ReplaceAll(guid(), "-", ""),
		`"etag": "0x8DB` + strings.ToUpper(rstr(r, tHex, 12)) + `"`,
		"checksum: " + rstr(r, tHex, 32),
		"md5sum " + rstr(r, tHex, 32) + "  release.tar.gz",
		"commit " + rstr(r, tHex, 40),
		"sha256:" + rstr(r, tHex, 64),
		`"integrity": "sha512-` + b64(86) + `=="`,
		"AZURE_TENANT_ID=" + guid() + "\nAZURE_CLIENT_ID=" + guid(),
		"subscriptionId: " + guid(),
		"/subscriptions/" + guid() + "/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/contosodata",
		"traceparent: 00-" + rstr(r, tHex, 32) + "-" + rstr(r, tHex, 16) + "-01",
		"SEARCH_API_KEY=" + rstr(r, tHex, 32) + "  # Algolia search-only key",
		"ALGOLIA_SEARCH_KEY=" + rstr(r, tHex, 32),
		"cache key " + rstr(r, tHex, 32) + " evicted",
		"data:image/png;base64," + b64(300),
		"language_key: en-US",
		"openai_api_key_hash=" + rstr(r, tHex, 32),
		"AZURE_OPENAI_ENDPOINT=https://contoso.openai.azure.com/\nAZURE_OPENAI_DEPLOYMENT=gpt-4o\nbuild_id=" + rstr(r, tHex, 32),

		// Documentation placeholders.
		"AZURE_OPENAI_API_KEY=<your-key>",
		"AZURE_OPENAI_API_KEY=${{ secrets.AZURE_OPENAI_API_KEY }}",
		`api_key=os.environ["AZURE_OPENAI_API_KEY"]`,
		`api_key=os.getenv("AZURE_OPENAI_API_KEY"), azure_endpoint="https://contoso.openai.azure.com"`,
		`"api-key": "{api-key}"`,
		"Ocp-Apim-Subscription-Key: YOUR_SUBSCRIPTION_KEY",
		"Ocp-Apim-Subscription-Key: {subscription key}",
		"AZURE_CLIENT_SECRET=your-client-secret",
		"AZURE_CLIENT_SECRET=$(az keyvault secret show --name sp --query value -o tsv)",
		`"ClientSecret": "[Enter the client secret here]"`,
		"AZURE_STORAGE_KEY=<storage-account-key>",
		"Endpoint=sb://<namespace>.servicebus.windows.net/;SharedAccessKeyName=<key-name>;SharedAccessKey=<key>",
		"HostName=<hub>.azure-devices.net;DeviceId=<device>;SharedAccessKey=<key>",
		"https://contosodata.blob.core.windows.net/reports/q3.pdf",
		"https://contosodata.blob.core.windows.net/reports?sv=2022-11-02&restype=container",
		"?sv=2022-11-02&ss=b&sig=<signature>",
		"?sv=2022-11-02&sig=REDACTED",
		"https://contoso-fn.azurewebsites.net/api/HttpTrigger1?code=<function-key>",
		"https://contoso.azurewebsites.net/.auth/login/aad/callback?code=" + b64(60),
		"docker login contoso.azurecr.io -u contoso -p $ACR_PASSWORD",
		"docker login contoso.azurecr.io -u contoso --password-stdin",
		`<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />`,
		"Server=tcp:contoso.database.windows.net,1433;User ID=sa;Password={your_password};",
		"Server=localhost;Database=app;Trusted_Connection=True;",
		"Server=.;User Id=sa;Password=;",
		"Server=db;User Id=sa;Password=%DB_PASSWORD%;",
		"MSSQL_SA_PASSWORD=yourStrong(!)Password",
		"Server=localhost,1433;User Id=sa;Password=yourStrong(!)Password;",
		"Authorization: Bearer $TOKEN",
		"Authorization: Bearer <token>",
		"Authorization: Bearer YOUR_ACCESS_TOKEN",
		`"Authorization": f"Bearer {token}"`,
		"Authorization: Basic ${CREDS}",
		"Authorization: Basic " + userPassword,
		"client_secret=settings.CLIENT_SECRET",
		`client_secret: "your-client-secret"`,
		`client_secret=os.getenv("CLIENT_SECRET")`,
		`"clientSecret": "<client-secret>"`,
		"DirectLineSecret=<direct-line-secret>",
		"curl -u user:$PASSWORD https://api.contoso.com",

		// Code that talks about passwords without holding one.
		`password = request.form["password"]`,
		"password: str",
		"password: Optional[str] = None",
		"password = None",
		`"password": {"type": "string", "minLength": 12}`,
		`<input type="password" name="password" autocomplete="current-password">`,
		"password: ${DB_PASSWORD}",
		`password: "{{ .Values.db.password }}"`,
		"PASSWORD=$(cat /run/secrets/db)",
		"password=process.env.DB_PASSWORD",
		"password: settings.DATABASE_PASSWORD",
		"password_hash = bcrypt.hashpw(pw, bcrypt.gensalt())",
		"if password == confirm_password:",
		"password: !Ref DbPassword",
		"$cred = ConvertTo-SecureString $pw -AsPlainText -Force",
		"password: changeme123!",
		`password: "P@ssw0rd!"`,
		"PASSWORD=Password123!",
		`password: "********"`,
		"password: Test1234!",
		"The password must be at least 12 characters and contain a number.",
		"Reset your password at https://account.contoso.com/reset",
		"password=hunter22",
		"passwordLength: 16",
		"PWD=/home/runner/work/app1",
		"password: '{{resolve:secretsmanager:prod/db:SecretString:password}}'",
		"export DB_PASSWORD=\"$(vault kv get -field=password secret/db)\"",
		"`password` varchar(255) NOT NULL,",
		"WHERE user_name = ? AND password = ?",
		"Password: ••••••••",
		"lorem ipsum dapibus dolor sit amet, dapibus nec",

		// Found by scanning 186 MB of real code — this repository, a
		// Next.js node_modules and a Go module cache — with these rules.
		`pg_dump --format=custom --no-password --lock-wait-timeout=60000 --snapshot="$snap"`,
		"// a security token from the authority, via Username/Password Authentication.\n// NOTE: this flow",
		"case 3:i(this,y).username=a(this,P,A).call(this);break;case 4:i(this,y).password=a(this,P,A).call(this);break;",
		`// ConvertTo-SecureString "literal" -AsPlainText: PowerShell's way`,

		// Code that writes the PowerShell line, splicing a variable into
		// it: the quotes belong to the line being written, and between
		// them stands the host language's own splice. Found in this
		// repository's own benchmark generator.
		"s := `(ConvertTo-SecureString \"` + v + `\" -AsPlainText -Force)`",
	}
}

func TestMicrosoftRulesStayQuietOnOrdinaryText(t *testing.T) {
	rs := Default()
	ours := microsoftRuleIDs()
	for seed := int64(1); seed <= 5; seed++ {
		r := rand.New(rand.NewSource(seed))
		for _, neg := range msNegatives(r) {
			for _, s := range rs.Scan([]byte(neg)) {
				if ours[s.Rule] {
					t.Errorf("rule %s reported %s=%q in %q", s.Rule, s.Class, s.Value, neg)
				}
			}
		}
	}
}

// Prefilters must never change a result. The shared test checks this on
// the shared corpus; this checks it on every Microsoft positive and
// negative, which is where the new prefilters could be wrong.
func TestMicrosoftPrefiltersDoNotSuppressMatches(t *testing.T) {
	with := Default()
	stripped := defaultRules()
	for i := range stripped {
		stripped[i].Prefilter = nil
		stripped[i].PrefilterFold = nil
	}
	without := NewRuleset(RulesetVersion, stripped)

	r := rand.New(rand.NewSource(42))
	var corpus []string
	for _, tc := range msCases() {
		corpus = append(corpus, tc.text(tc.value(r)))
	}
	corpus = append(corpus, msNegatives(r)...)
	for _, sample := range corpus {
		a, b := with.Scan([]byte(sample)), without.Scan([]byte(sample))
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Errorf("prefilters changed the result for %.80q:\n with:    %v\n without: %v", sample, a, b)
		}
	}
}

// Near misses: one character short, one too long, the signature one place
// off. A rule that matches these is matching a shape, not a format.
func TestMicrosoftNearMissesAreRefused(t *testing.T) {
	rs := Default()
	ours := microsoftRuleIDs()
	r := rand.New(rand.NewSource(7))
	good88 := genKey88(r, "+ASt")
	good44 := genKey44(r, "+ASb")
	cask := genCASK(r, "AAABACOG")
	entra := genEntraSecret(r)
	cases := []string{
		"key " + good88[1:] + " end",                        // 87 characters
		"key " + rstr(r, tB64, 1) + good88 + " end",         // 89 characters
		"key " + good88[:75] + "x" + good88[75:86] + " end", // signature shifted
		"key " + good44[:33] + "+ASc" + good44[37:] + " end",
		"key " + cask[:52] + "JQQJ98" + cask[58:] + " end",
		"key " + cask + "Z end",                           // runs on
		"secret " + entra[:3] + "Q~" + entra[6:] + " end", // no version digit
		"AZURE_OPENAI_API_KEY=" + genHex32(r) + "a",       // 33 hex
		"AZURE_OPENAI_API_KEY=" + genHex32(r)[:31],        // 31 hex
		"AZURE_STORAGE_KEY=" + genB64(r, 86, "="),         // one pad short
		"dap" + "i" + genHex32(r)[:31],
		"oy" + "2" + rstr(r, tB32, 42),
	}
	for _, c := range cases {
		for _, s := range rs.Scan([]byte(c)) {
			if ours[s.Rule] {
				t.Errorf("near miss %.70q reported by %s as %s=%q", c, s.Rule, s.Class, s.Value)
			}
		}
	}
}

// Measured, not asserted: precision and recall of the new rules over a
// generated corpus of every positive context and every negative, printed
// so a change that costs either shows up in the test log. The floor is
// perfection on this corpus, because every document in it was written to
// be decided one way.
func TestMicrosoftBenchmark(t *testing.T) {
	rs := Default()
	ours := microsoftRuleIDs()
	type tally struct{ tp, fn, fp int }
	scores := map[Class]*tally{}
	get := func(c Class) *tally {
		if scores[c] == nil {
			scores[c] = &tally{}
		}
		return scores[c]
	}
	r := rand.New(rand.NewSource(2026_12_15))
	docs := 0
	for round := 0; round < 25; round++ {
		for _, tc := range msCases() {
			v := tc.value(r)
			text := tc.text(v)
			docs++
			hit := false
			for _, s := range rs.Scan([]byte(text)) {
				switch {
				case s.Class == tc.class && s.Value == v:
					hit = true
				case ours[s.Rule] && !strings.Contains(v, s.Value):
					get(s.Class).fp++
				}
			}
			if hit {
				get(tc.class).tp++
			} else {
				get(tc.class).fn++
			}
		}
		for _, neg := range msNegatives(r) {
			docs++
			for _, s := range rs.Scan([]byte(neg)) {
				if ours[s.Rule] {
					get(s.Class).fp++
				}
			}
		}
	}
	var classes []string
	for c := range scores {
		classes = append(classes, string(c))
	}
	sort.Strings(classes)
	var report strings.Builder
	fmt.Fprintf(&report, "%d documents\n| Class | Found | Missed | False alarms |\n|---|---:|---:|---:|\n", docs)
	for _, c := range classes {
		s := scores[Class(c)]
		fmt.Fprintf(&report, "| `%s` | %d | %d | %d |\n", c, s.tp, s.fn, s.fp)
		if s.fn > 0 || s.fp > 0 {
			t.Errorf("%s: %d missed, %d false alarms", c, s.fn, s.fp)
		}
	}
	t.Log(report.String())
}
