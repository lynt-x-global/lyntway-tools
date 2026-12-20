package govern

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// awkwardValue is an ordinary thing to have in a prompt and has all three
// characters that break a JSON string when written into one as they
// stand: a line break, a quote and a backslash.
const awkwardValue = "Flat 2, \"Rose\" Lane\nUnit C\\4, Chennai"

// storedForms are the two forms a value is stored in, depending on where
// the detector found it.
func storedForms(t *testing.T, scope *tokenize.Scope) map[string]string {
	t.Helper()
	// Found in a JSON request body, which is scanned as bytes: the value
	// as it is written inside a JSON string, escaped once.
	escaped, _ := json.Marshal(awkwardValue)
	inJSON, err := scope.Tokenize(detect.Class("pii.address"), string(escaped[1:len(escaped)-1]))
	if err != nil {
		t.Fatal(err)
	}
	// Found in a body that was not JSON: the value itself.
	raw, err := scope.Tokenize(detect.Class("pii.address_raw"), awkwardValue)
	if err != nil {
		t.Fatal(err)
	}
	if inJSON == raw {
		t.Fatal("the two forms were given one token, so the test cannot tell them apart")
	}
	return map[string]string{"captured from a JSON request": inJSON, "captured raw": raw}
}

// The bug. A reply read whole had each token overwritten with its stored
// value, byte for byte. A value with a quote, a backslash or a line break
// in it ended the JSON string it sat in, or put a control character in it,
// and the caller could not parse the reply. In a tool call's arguments —
// JSON inside a JSON string — it was wrong by a level even when it parsed.
func TestAValueWithAQuoteABackslashAndALineBreakIsRestoredIntoAReply(t *testing.T) {
	_, scope := streamEngine(t)
	for name, token := range storedForms(t, scope) {
		t.Run(name, func(t *testing.T) {
			arguments, _ := json.Marshal(map[string]any{"address": token, "floor": 2, "notes": []string{"ring twice", token}})
			reply, _ := json.Marshal(map[string]any{
				"id": "chatcmpl-1",
				"choices": []any{map[string]any{"index": 0, "finish_reason": "tool_calls", "message": map[string]any{
					"role": "assistant", "content": "Shipping to " + token + " today.",
					"tool_calls": []any{map[string]any{"id": "call_1", "type": "function",
						"function": map[string]any{"name": "ship", "arguments": string(arguments)}}},
				}}},
				// Anthropic's shape, where the input is an object rather
				// than a document in a string.
				"content": []any{map[string]any{"type": "tool_use", "name": "ship", "input": map[string]any{"address": token}}},
			})

			restored, err := RestoreReply(scope, reply)
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Choices []struct {
					Message struct {
						Content   string `json:"content"`
						ToolCalls []struct {
							Function struct {
								Arguments string `json:"arguments"`
							} `json:"function"`
						} `json:"tool_calls"`
					} `json:"message"`
				} `json:"choices"`
				Content []struct {
					Input map[string]string `json:"input"`
				} `json:"content"`
			}
			if err := json.Unmarshal(restored, &got); err != nil {
				t.Fatalf("the restored reply is not JSON: %v\n%s", err, restored)
			}
			if want := "Shipping to " + awkwardValue + " today."; got.Choices[0].Message.Content != want {
				t.Errorf("content = %q\n   want %q", got.Choices[0].Message.Content, want)
			}
			var args struct {
				Address string   `json:"address"`
				Floor   int      `json:"floor"`
				Notes   []string `json:"notes"`
			}
			if err := json.Unmarshal([]byte(got.Choices[0].Message.ToolCalls[0].Function.Arguments), &args); err != nil {
				t.Fatalf("the restored arguments are not JSON: %v\n%s", err, got.Choices[0].Message.ToolCalls[0].Function.Arguments)
			}
			if args.Address != awkwardValue || args.Floor != 2 || len(args.Notes) != 2 || args.Notes[1] != awkwardValue {
				t.Errorf("the tool would read %+v, want the address to be %q", args, awkwardValue)
			}
			if got.Content[0].Input["address"] != awkwardValue {
				t.Errorf("a tool input given as an object came back as %q", got.Content[0].Input["address"])
			}
			if strings.Contains(string(restored), token) {
				t.Errorf("a token was left in the reply:\n%s", restored)
			}
		})
	}
}

// A reply with no token in it is not this code's to change, by a byte.
// And in one that has a token, everything else keeps the spacing and the
// escapes the provider chose.
func TestRestoringChangesNothingItDoesNotHaveTo(t *testing.T) {
	_, scope := streamEngine(t)
	token, err := scope.Tokenize(detect.Class("pii.email"), "priya@acme.co.uk")
	if err != nil {
		t.Fatal(err)
	}

	// Odd but legal: spacing, an escaped slash, a \u escape, a number
	// with an exponent, a key in an order nobody would re-marshal to.
	untouched := []byte("{ \"z\" : \"caf\\u00e9 \\/ bar\",\n\t\"a\":[1e3, 2.50 ,null],  \"html\":\"<b>&amp;</b>\" }\n")
	got, err := RestoreReply(scope, untouched)
	if err != nil || !bytes.Equal(got, untouched) {
		t.Errorf("a reply with no token in it was changed:\n got %q\nwant %q (%v)", got, untouched, err)
	}

	withToken := []byte("{ \"z\" : \"caf\\u00e9 \\/ bar\",\n\t\"a\":[1e3, 2.50 ,null],  \"to\":\"" + token + "\" }\n")
	want := []byte("{ \"z\" : \"caf\\u00e9 \\/ bar\",\n\t\"a\":[1e3, 2.50 ,null],  \"to\":\"priya@acme.co.uk\" }\n")
	got, err = RestoreReply(scope, withToken)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("more than the token's own string was changed:\n got %q\nwant %q (%v)", got, want, err)
	}

	// Not JSON: restored byte for byte, as it always was.
	text := []byte("Write to " + token + " today.\n")
	got, err = RestoreReply(scope, text)
	if err != nil || string(got) != "Write to priya@acme.co.uk today.\n" {
		t.Errorf("a reply that is not JSON came back as %q (%v)", got, err)
	}
}

// The streamed path reads text after decoding it out of its event, and
// whoever encodes the event again escapes it. A value stored escaped went
// in as it stood and came out escaped twice: the caller was handed literal
// backslashes where the buffered path gave it a line break. Both paths now
// use one rule, so each form arrives as the same text.
func TestAStreamedValueArrivesAsTheSameTextABufferedOneDoes(t *testing.T) {
	engine, scope := streamEngine(t)
	for name, token := range storedForms(t, scope) {
		t.Run(name, func(t *testing.T) {
			for _, chunk := range []int{1, 7, 300} {
				// Prose, as a content lane sees it: decoded.
				got, _, err := streamAllWith(t, engine.NewRestoringStreamGovernor(scope, WithTextContext(TextPlain)), "Shipping to "+token+" today.", chunk)
				if err != nil {
					t.Fatal(err)
				}
				if want := "Shipping to " + awkwardValue + " today."; got != want {
					t.Errorf("chunk %d: prose = %q\n   want %q", chunk, got, want)
				}

				// A tool call's arguments, as an argument lane sees them.
				arguments, _ := json.Marshal(map[string]any{"address": token})
				got, _, err = streamAllWith(t, engine.NewRestoringStreamGovernor(scope, WithTextContext(TextJSON)), string(arguments), chunk)
				if err != nil {
					t.Fatal(err)
				}
				var args map[string]string
				if err := json.Unmarshal([]byte(got), &args); err != nil {
					t.Fatalf("chunk %d: the arguments are not JSON: %v\n%s", chunk, err, got)
				}
				if args["address"] != awkwardValue {
					t.Errorf("chunk %d: the tool would read %q, want %q", chunk, args["address"], awkwardValue)
				}
			}
		})
	}
}
