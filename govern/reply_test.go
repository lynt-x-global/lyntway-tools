package govern

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// A reply read whole, governed string by string. The gateway's tests hold
// the two paths to the same account of a reply; these hold the walk
// itself to what it must not do to a document.

func replyScope(t *testing.T) *tokenize.Scope {
	t.Helper()
	key := make([]byte, tokenize.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	scope, err := tokenize.NewScope(key, tokenize.NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func decisions(findings []receipt.Finding) map[string]receipt.Decision {
	out := map[string]receipt.Decision{}
	for _, f := range findings {
		out[f.Class] = strongest(out[f.Class], f.Decision)
	}
	return out
}

const theirAddress = "omar@contoso-clinic.example"

// The caller's value is put back, the model's is substituted, in the
// answer and one level down inside a tool call's arguments — and both
// documents still parse, with a value that has a quote, a backslash and a
// line break in it.
func TestGovernReplyRestoresTheCallersValuesAndSubstitutesTheModels(t *testing.T) {
	const awkward = "Flat 2, \"Rose\" Lane\nUnit C\\4, Chennai"
	e, _ := storedEngine(t, nil)
	scope := replyScope(t)
	escaped, _ := json.Marshal(awkward)
	token, err := scope.Tokenize(detect.Class("pii.address"), string(escaped[1:len(escaped)-1]))
	if err != nil {
		t.Fatal(err)
	}
	arguments, _ := json.Marshal(map[string]any{"address": token, "cc": theirAddress, "floor": 2})
	body, _ := json.Marshal(map[string]any{
		"id": "chatcmpl-1", "created": 1765000000,
		"choices": []any{map[string]any{"message": map[string]any{
			"content":    "Shipping to " + token + ". Copied " + theirAddress + ".",
			"tool_calls": []any{map[string]any{"function": map[string]any{"name": "ship", "arguments": string(arguments)}}},
		}}},
	})

	got, err := e.GovernReply(scope, body)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		ID      string `json:"id"`
		Created int64  `json:"created"`
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					Function struct{ Name, Arguments string } `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(got.Content, &reply); err != nil {
		t.Fatalf("the governed reply is not JSON: %v\n%s", err, got.Content)
	}
	if reply.ID != "chatcmpl-1" || reply.Created != 1765000000 || reply.Choices[0].Message.ToolCalls[0].Function.Name != "ship" {
		t.Errorf("something nobody wrote was altered: %s", got.Content)
	}
	content := reply.Choices[0].Message.Content
	if !strings.HasPrefix(content, "Shipping to "+awkward+". Copied ") || strings.Contains(content, theirAddress) {
		t.Errorf("content = %q", content)
	}
	var args struct {
		Address, CC string
		Floor       int
	}
	if err := json.Unmarshal([]byte(reply.Choices[0].Message.ToolCalls[0].Function.Arguments), &args); err != nil {
		t.Fatalf("the arguments are not JSON: %v\n%s", err, reply.Choices[0].Message.ToolCalls[0].Function.Arguments)
	}
	if args.Address != awkward || args.Floor != 2 || args.CC == theirAddress || !strings.Contains(args.CC, "tokenized.invalid") {
		t.Errorf("the tool would read %+v", args)
	}
	if d := decisions(got.Findings); d["pii.email"] != receipt.DecisionTokenize {
		t.Errorf("findings = %+v; the model's address was substituted and nothing says so", got.Findings)
	}
}

// A key is the name of a field. A key that reads like a value is left as
// it is: rewriting it leaves valid JSON that is no longer the message it
// was.
func TestGovernReplyLeavesObjectKeysAlone(t *testing.T) {
	e, _ := storedEngine(t, nil)
	body := []byte(`{"` + theirAddress + `" : {"note":"written to ` + theirAddress + `"}}`)
	got, err := e.GovernReply(replyScope(t), body)
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]map[string]string
	if err := json.Unmarshal(got.Content, &reply); err != nil {
		t.Fatal(err)
	}
	inner, kept := reply[theirAddress]
	if !kept {
		t.Fatalf("the key was rewritten: %s", got.Content)
	}
	if strings.Contains(inner["note"], theirAddress) {
		t.Errorf("the value under it was not governed: %s", got.Content)
	}
}

// A reply with nothing to restore and nothing to substitute comes back in
// the provider's own bytes: its spacing, its escapes, its number forms.
func TestGovernReplyLeavesACleanReplyByteForByte(t *testing.T) {
	e, _ := storedEngine(t, nil)
	body := []byte("{ \"text\" : \"caf\\u00e9 \\/ tab\\there\",\n  \"n\": 1.50e3, \"inner\": \"{\\\"a\\\": [1, 2]}\" }")
	got, err := e.GovernReply(replyScope(t), body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Content) != string(body) {
		t.Errorf("a clean reply was rewritten:\n got %s\nwant %s", got.Content, body)
	}
	if len(got.Findings) != 0 {
		t.Errorf("findings = %+v", got.Findings)
	}
}

// Something the policy refuses to release is not substituted around: the
// caller is told, and refuses the whole reply as it always has.
func TestGovernReplyRefusesAReplyCarryingACredential(t *testing.T) {
	e, _ := storedEngine(t, nil)
	body := []byte(`{"content":"use AK` + `IA5J7QWMNBZX2LKPRD now"}`)
	if _, err := e.GovernReply(replyScope(t), body); !errors.Is(err, ErrStreamUnsafe) {
		t.Errorf("err = %v, want ErrStreamUnsafe", err)
	}
}

// A reply that is not a JSON document has nothing substituted in it. A
// model route also returns audio, images and bodies still compressed, and
// bytes that happen to match a rule must not be replaced inside a file.
func TestGovernReplyLeavesAReplyThatIsNotJSONToItsCaller(t *testing.T) {
	e, _ := storedEngine(t, nil)
	for _, body := range []string{
		"plain text to " + theirAddress + " here",
		"ID3\x04\x00\x00 " + theirAddress + " \xff\xfb\x90\x00 4111 1111 1111 1111",
		"",
	} {
		got, err := e.GovernReply(replyScope(t), []byte(body))
		if !errors.Is(err, ErrReplyNotJSON) || got != nil {
			t.Errorf("err = %v, reply = %+v for a body that is not JSON: %q", err, got, body)
		}
	}
}

// One string longer than a stream is allowed to hold is still governed
// when the reply was read whole: the bound exists for content that keeps
// a connection waiting, and nothing is waiting.
func TestGovernReplyIsNotBoundByWhatAStreamMayHold(t *testing.T) {
	t.Parallel()
	e, _ := storedEngine(t, nil)
	long := strings.Repeat("ordinary words here. ", (MaxStreamBuffer/21)+100)
	body, _ := json.Marshal(map[string]string{"content": long + theirAddress})
	got, err := e.GovernReply(replyScope(t), body)
	if err != nil {
		t.Fatalf("a long string was refused: %v", err)
	}
	if strings.Contains(string(got.Content), theirAddress) || len(got.Content) < len(long) {
		t.Errorf("the long string was not governed whole: %d bytes back", len(got.Content))
	}
}

// An image or a recording inside a JSON reply is a file written out as
// text. A megabyte of it holds, by chance, runs that match a rule for a
// short identifier; replacing one corrupts the file. So it is recorded
// and returned as it came, while the same value in a sentence beside it
// is substituted.
func TestGovernReplyDoesNotSubstituteInsideEncodedData(t *testing.T) {
	const card = "4111111111111111"
	e, _ := storedEngine(t, nil)
	// The base64 alphabet, with a card number's digits sitting in it
	// between two of its own punctuation marks.
	blob := strings.Repeat("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ", 8) + "+" + card + "/" +
		strings.Repeat("AAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII", 8)
	// As MIME writes it: a line break every 76 characters, which is more
	// than one character in fifty.
	wrapped := ""
	for i := 0; i < len(blob); i += 76 {
		wrapped += blob[i:min(i+76, len(blob))] + "\r\n"
	}
	for _, c := range []struct{ name, data string }{
		{"bare base64", blob},
		{"a data URL", "data:image/png;base64," + blob},
		{"wrapped at 76 columns", wrapped},
	} {
		t.Run(c.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"data": []any{map[string]any{
				"b64_json": c.data, "revised_prompt": "A receipt showing card " + card + " in full.",
			}}})
			got, err := e.GovernReply(replyScope(t), body)
			if err != nil {
				t.Fatal(err)
			}
			var reply struct {
				Data []struct {
					B64    string `json:"b64_json"`
					Prompt string `json:"revised_prompt"`
				} `json:"data"`
			}
			if err := json.Unmarshal(got.Content, &reply); err != nil {
				t.Fatal(err)
			}
			if reply.Data[0].B64 != c.data {
				t.Error("the encoded file was altered")
			}
			if strings.Contains(reply.Data[0].Prompt, card) {
				t.Errorf("the same value in a sentence was not substituted: %q", reply.Data[0].Prompt)
			}
			// Both were seen; one was acted on.
			count := 0
			for _, f := range got.Findings {
				if f.Class == "pci.card_number" {
					count += f.Count
				}
			}
			if count != 2 {
				t.Errorf("the card number was found %d times, want once in the file and once in the sentence: %+v", count, got.Findings)
			}
		})
	}

	// Long text with no spaces in it is still text. Prose in Chinese has
	// none, and must be governed as the prose it is.
	prose := strings.Repeat("请把收据发送到客户的邮箱并确认付款已经完成。", 20) + theirAddress + "。"
	body, _ := json.Marshal(map[string]string{"content": prose})
	got, err := e.GovernReply(replyScope(t), body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got.Content), theirAddress) {
		t.Error("an address in a long sentence with no spaces in it was not substituted")
	}
}

// A reply whose only substitute is a name. Restoring asked the text's
// shape whether there was anything to do, a name's substitute has none,
// and the reply came back from here untouched.
func TestRestoreReplyPutsBackASubstituteWithNoShape(t *testing.T) {
	scope := replyScope(t).ForExchange()
	token, err := scope.Tokenize(detect.ClassPersonName, "Jordan Sample")
	if err != nil {
		t.Fatal(err)
	}
	if tokenize.IsToken(token) {
		t.Fatalf("this test assumes a name's substitute has no shape: %q", token)
	}
	for _, body := range []string{
		`{"content":"Dear ` + token + `, thank you."}`,
		`plain text for ` + token + `.`,
	} {
		got, err := RestoreReply(scope, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if want := strings.ReplaceAll(body, token, "Jordan Sample"); string(got) != want {
			t.Errorf("restored %s\n    want %s", got, want)
		}
	}
}
