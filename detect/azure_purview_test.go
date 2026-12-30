package detect

import (
	"math/rand"
	"strings"
	"testing"
)

// The Azure formats from Microsoft Purview's list that bench/detect found
// missed on 28 Dec 2026: mostly unprefixed keys found only by the name
// beside them, written the ways that name was not being read — camelCase
// in Go and JavaScript, and the sentence a key arrives in when somebody
// pastes it into a chat. Values are generated at run time (see
// microsoft_test.go for why).

func TestAzureKeysFoundByNameInEveryForm(t *testing.T) {
	r := rand.New(rand.NewSource(1228))
	lowerAlnum := "abcdefghijklmnopqrstuvwxyz0123456789"
	cases := []struct {
		name  string
		class Class
		value func() string
		lines []string
	}{
		{"legacy DevOps PAT, any digit", ClassAzureDevOpsPAT,
			func() string {
				return randomUntil(func() string { return rstr(r, lowerAlnum, 52) }, func(v string) bool {
					return strings.ContainsAny(v, "0189") && plausibleNamedDevOpsPAT(v)
				})
			},
			[]string{"AZURE_DEVOPS_PAT=%s", `const azureDevopsPat = "%s"`, "here is my Azure DevOps personal access token: %s — it fails"}},
		{"DevOps PAT, 84 characters with its tag", ClassAzureDevOpsPAT,
			func() string { return rstr(r, tB62, 76) + "AZDO" + rstr(r, tB62, 4) },
			[]string{"AZURE_DEVOPS_EXT_PAT=%s", "I'm calling the API with my new PAT %s and it fails"}},
		{"Azure ML endpoint key", ClassAzureMLKey,
			func() string { return genB64(r, 86, "==") },
			[]string{"AZUREML_ENDPOINT_KEY=%s", `const azuremlEndpointKey = '%s';`, "I'm calling it with the Azure Machine Learning endpoint key %s and it fails"}},
		{"SignalR access key", ClassAzureSignalRKey,
			func() string { return genB64(r, 43, "=") },
			[]string{"AZURE_SIGNALR_ACCESS_KEY=%s", `const azureSignalrAccessKey = "%s"`, "here is my Azure SignalR access key: %s"}},
		{"webhook token", ClassAzureSharedAccessKey,
			func() string { return genB64(r, 43, "=") },
			[]string{"AZURE_WEBHOOK_TOKEN=%s", `azure_shared_access_key: "%s"`}},
		{"Bot Framework secret", ClassAzureEntraClientSecret,
			func() string { return genAlnum(r, 55) },
			[]string{"here is my Azure Bot Framework secret: %s", "AZURE_BOT_APP_SECRET=%s"}},
		{"Search admin key, in a sentence", ClassAzureSearchKey,
			func() string { return genAlnum(r, 32) },
			[]string{"I'm calling the API with Azure AI Search admin key %s and it fails"}},
		{"Storage key, in a sentence", ClassAzureStorageKey,
			func() string { return genB64(r, 86, "==") },
			[]string{"I'm calling the API with Azure Storage account key %s and it fails"}},
		{"Batch key, shared access", ClassAzureBatchKey,
			func() string { return genB64(r, 86, "==") },
			[]string{"I'm calling the API with Azure Batch shared access key %s and it fails", "AZURE_BATCH_SHARED_ACCESS_KEY=%s"}},
		{"Container Registry password, in a sentence", ClassAzureContainerRegistry,
			func() string { return genB64(r, 52, "") },
			[]string{"I'm calling the API with Azure Container Registry password %s and it fails"}},
		{"Functions key, in a sentence", ClassAzureFunctionKey,
			func() string { return genB64(r, 54, "==") },
			[]string{"I'm calling the API with Azure Functions key %s and it fails"}},
	}
	rs := Default()
	for _, c := range cases {
		for _, line := range c.lines {
			v := c.value()
			text := strings.Replace(line, "%s", v, 1)
			found := false
			for _, s := range rs.Scan([]byte(text)) {
				if s.Class == c.class && s.Value == v {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: not found as %s in %q", c.name, c.class, text)
			}
		}
	}
}

// A Logic App or storage SAS in a JSON file written by Go's encoder or an
// ARM export has its ampersands as &.
func TestSASSignatureWithEscapedAmpersands(t *testing.T) {
	r := rand.New(rand.NewSource(1229))
	sig := genB64(r, 43, "")
	for _, url := range []string{
		"https://prod-12.westeurope.logic.azure.com:443/workflows/" + rstr(r, tHex, 32) + "/triggers/manual/paths/invoke?api-version=2016-10-01\\u0026sp=%2Ftriggers%2Fmanual%2Frun\\u0026sv=1.0\\u0026sig=" + sig,
		"https://acme.blob.core.windows.net/c/f?sig=" + sig + "\\u0026se=2027-01-01\\u0026sv=2022-11-02",
	} {
		text := `{"logic_app_url": "` + url + `"}`
		found := false
		for _, s := range Default().Scan([]byte(text)) {
			if s.Class == ClassAzureSASToken && s.Value == sig {
				found = true
			}
		}
		if !found {
			t.Errorf("SAS signature not found in %q", text)
		}
	}
}

// What the new forms must not read: a name followed by words, a value that
// cannot be what the name says, and the tag in the wrong place.
func TestAzureNameRulesStayQuiet(t *testing.T) {
	r := rand.New(rand.NewSource(1230))
	b64 := genB64(r, 86, "==")
	quiet := []string{
		"The Azure Storage account key rotation is due on Friday, see the runbook.",
		"Ask for the Azure AI Search admin key from the platform team before 2027.",
		"Azure Functions key management is described in docs/functions-keys-and-rotation.md",
		// Letters only: 32 random bytes always carry digits.
		"AZURE_DEVOPS_PAT=" + rstr(r, "abcdefghijklmnopqrstuvwxyz", 52),
		// ML_API_KEY is any vendor's.
		"ML_API_KEY=" + b64,
		// AZDO one place off.
		"build " + rstr(r, tB62, 75) + "AZDO" + rstr(r, tB62, 5) + " done",
		// A placeholder in the SignalR slot.
		"AZURE_SIGNALR_ACCESS_KEY=" + strings.Repeat("x", 43) + "=",
	}
	rs := Default()
	for _, text := range quiet {
		for _, s := range rs.Scan([]byte(text)) {
			if strings.HasPrefix(string(s.Class), "secret.azure") {
				t.Errorf("reported %s by %s in %q", s.Class, s.Rule, text)
			}
		}
	}
}
