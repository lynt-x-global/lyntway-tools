package usage

import (
	"strings"
	"testing"
)

func TestTheCompiledPriceTableParsesAndCarriesItsDate(t *testing.T) {
	table := ListPrices()
	if table.AsOf == "" || table.Version == "" || len(table.Models) == 0 {
		t.Fatalf("table incomplete: %+v", table)
	}
	if !strings.Contains(table.EstimateBasis(), table.AsOf) {
		t.Fatalf("basis %q does not carry the as-of date", table.EstimateBasis())
	}
}

// A dated build takes its model's price only where the provider documents
// one price per model, or where the build is pinned.
func TestADatedBuildIsPricedOnlyWhereThatIsDocumented(t *testing.T) {
	table := ListPrices()
	for _, model := range []string{"gpt-4o", "GPT-4o", "claude-sonnet-4-5-20250929", "claude-sonnet-4-5@20250929", "models/gemini-4-neon"} {
		if _, ok := table.Lookup(model); !ok {
			t.Errorf("%s: not priced", model)
		}
	}
	// gpt-4o-2024-05-13 was priced at $5/$15, not gpt-4o's $2.50/$10. OpenAI
	// documents no inheritance, so an unpinned dated OpenAI build is
	// unknown rather than priced as its alias.
	for _, model := range []string{"gpt-4o-2024-05-13", "gpt-4o-2024-08-06", "gpt-4.1-2025-04-14",
		"gpt-4o-audio-preview", "gpt-4o-realtime", "claude-sonnet-4-5-custom", "", "gemini-3.8-flash", "my-azure-deployment"} {
		if p, ok := table.Lookup(model); ok {
			t.Errorf("%s: priced as %+v; it must stay unknown", model, p)
		}
	}
	// A pinned dated entry wins over its alias.
	pinned := ListPriceTable{Version: "v", AsOf: "d", Currency: "USD", Models: []ListPrice{
		{Model: "gpt-4o", Input: 2.5, Output: 10, DatedBuilds: true},
		{Model: "gpt-4o-2024-05-13", Input: 5, Output: 15},
	}}
	if p, _ := pinned.Lookup("gpt-4o-2024-05-13"); p.Input != 5 {
		t.Errorf("the pinned dated build was priced as %+v", p)
	}
	if p, _ := pinned.Lookup("gpt-4o-2024-08-06"); p.Input != 2.5 {
		t.Errorf("an unpinned build of a documented model was priced as %+v", p)
	}
}

func TestCostPricesEachKindOfTokenAndSaysWhatItCouldNot(t *testing.T) {
	half := 1.25
	// OpenAI-shaped: cached input is part of input, with a cached rate.
	r := Rate{In: 2.5, Out: 10, CachedIn: &half}
	amount, unpriced, full := r.Cost(Counts{Input: 1_000_000, CachedInput: 400_000, Output: 100_000})
	if RoundMoney(amount) != 3.0 || unpriced != 0 || full != 0 {
		t.Fatalf("0.6M fresh at 2.5 + 0.4M cached at 1.25 + 0.1M out at 10 = 3.0; got %v %d %d", amount, unpriced, full)
	}
	// No cached rate: the cached part at the full rate, and said.
	amount, _, full = Rate{In: 2.5, Out: 10}.Cost(Counts{Input: 1_000_000, CachedInput: 400_000})
	if RoundMoney(amount) != 2.5 || full != 400_000 {
		t.Fatalf("cached at full rate: %v %d", amount, full)
	}
	// Anthropic-shaped: cache read and write are in addition to input.
	table := ListPrices()
	p, _ := table.Lookup("claude-sonnet-4-5-20250929")
	amount, unpriced, _ = table.Rate(p).Cost(Counts{Input: 1_000_000, CacheRead: 1_000_000, CacheWrite: 1_000_000})
	if RoundMoney(amount) != 7.05 || unpriced != 0 {
		t.Fatalf("1M in at 3 + 1M read at 0.3 + 1M write at 3.75; got %v %d", amount, unpriced)
	}
	// A route price typed by the account knows nothing of cache reads.
	amount, unpriced, _ = Rate{In: 3, Out: 15}.Cost(Counts{Input: 1_000_000, CacheRead: 500, CacheWrite: 50})
	if RoundMoney(amount) != 3 || unpriced != 550 {
		t.Fatalf("unpriced cache tokens: %v %d", amount, unpriced)
	}
}

// Every row says where it was read and when, and a row written before rows
// carried a date still loads, at the table's date, which is what it
// claimed before.
func TestEveryRowCarriesItsSourceAndCheckedDate(t *testing.T) {
	table := ListPrices()
	for _, m := range table.Models {
		if !strings.HasPrefix(m.Source, "https://") || m.Checked == "" {
			t.Errorf("%s: source %q checked %q; every compiled-in row names its page and day", m.Model, m.Source, m.Checked)
		}
		if !strings.Contains(table.RowBasis(m), m.Checked) {
			t.Errorf("%s: basis does not carry its date: %q", m.Model, table.RowBasis(m))
		}
	}
	old, err := parseListPrices([]byte(`{"version":"v","as_of":"2026-12-13","currency":"USD","models":[{"provider":"openai","model":"a","input":1,"output":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := old.CheckedOn(old.Models[0]); got != "2026-12-13" {
		t.Errorf("an undated row reads as checked %q, want the table's date", got)
	}
}

func TestARowCheckedLaterThanItsTableOrFromAPlainAddressIsRefused(t *testing.T) {
	for _, raw := range []string{
		`{"version":"v","as_of":"2026-12-13","currency":"USD","models":[{"model":"a","input":1,"output":1,"checked":"2026-12-14"}]}`,
		`{"version":"v","as_of":"2026-12-13","currency":"USD","models":[{"model":"a","input":1,"output":1,"checked":"13 Dec"}]}`,
		`{"version":"v","as_of":"2026-12-13","currency":"USD","models":[{"model":"a","input":1,"output":1,"source":"http://example.com"}]}`,
		`{"version":"v","as_of":"2026-12-13","currency":"USD","models":[{"model":"a","input":1,"output":1,"cache_read":-1}]}`,
	} {
		if _, err := parseListPrices([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

// Anthropic reads some models from cache at 0.05 times input, not the 0.1
// its rule says; the row's own rate wins over the rule.
func TestARowsOwnCacheReadRateWinsOverItsProvidersRule(t *testing.T) {
	table := ListPrices()
	p, ok := table.Lookup("claude-opus-5-5")
	if !ok {
		t.Fatal("claude-opus-5-5 is not in the table")
	}
	if r := table.Rate(p); r.CacheRead == nil || *r.CacheRead != 0.20 || *r.CacheWrite != 5 {
		t.Fatalf("opus 5.5 cache rates: read %v write %v; want 0.20 and 5", r.CacheRead, r.CacheWrite)
	}
	p, _ = table.Lookup("claude-sonnet-4-5")
	if r := table.Rate(p); RoundMoney(*r.CacheRead) != 0.3 {
		t.Fatalf("a row with no rate of its own takes the rule: %v", *r.CacheRead)
	}
}

func TestATableWithADuplicateOrNegativePriceIsRefused(t *testing.T) {
	for _, raw := range []string{
		`{"version":"v","as_of":"d","currency":"USD","models":[{"model":"a","input":1,"output":1},{"model":"A","input":1,"output":1}]}`,
		`{"version":"v","as_of":"d","currency":"USD","models":[{"model":"a","input":-1,"output":1}]}`,
		`{"version":"v","as_of":"d","currency":"USD","models":[{"model":"a","input":1,"output":1,"cached_input":-2}]}`,
		`{"version":"v","currency":"USD","models":[]}`,
	} {
		if _, err := parseListPrices([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestCacheFiguresAreReadApartFromInput(t *testing.T) {
	u, ok := Parse([]byte(`{"usage":{"prompt_tokens":1000,"completion_tokens":10,"prompt_tokens_details":{"cached_tokens":600}}}`))
	if !ok || u.Input != 1000 || u.CachedInput != 600 || u.CacheRead != 0 {
		t.Fatalf("openai: %+v", u)
	}
	u, ok = Parse([]byte(`{"usage":{"input_tokens":20,"output_tokens":5,"cache_read_input_tokens":900,"cache_creation_input_tokens":300}}`))
	if !ok || u.Input != 20 || u.CacheRead != 900 || u.CacheWrite != 300 || u.CachedInput != 0 {
		t.Fatalf("anthropic: %+v", u)
	}
	u, ok = Parse([]byte(`{"type":"message_start","message":{"usage":{"input_tokens":3,"output_tokens":1,"cache_read_input_tokens":77}}}`))
	if !ok || u.CacheRead != 77 {
		t.Fatalf("anthropic stream: %+v", u)
	}
	u, ok = Parse([]byte(`{"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":5,"cachedContentTokenCount":40}}`))
	if !ok || u.CachedInput != 40 {
		t.Fatalf("gemini: %+v", u)
	}
	s := NewSniffer()
	_, _ = s.Write([]byte("data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":1,\"cache_creation_input_tokens\":50}}}\n\n" +
		"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":9}}\n\n"))
	if got, ok := s.Result(); !ok || got.CacheWrite != 50 || got.Output != 9 {
		t.Fatalf("stream lost the cache write: %+v", got)
	}
}
