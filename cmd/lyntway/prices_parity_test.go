package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/usage"
)

// The CLI and the console must price the same tokens at the same figure.
// They disagreed for a month: the console had a list price table and the
// CLI did not, so one session read as an estimate in one and "no price
// set" in the other, and neither was believed. Both read
// usage/testdata/price_parity.json and must reach every amount and label
// in it; httpapi's TestSpendAndTheCLIPriceTheSameTokensTheSame is the
// other half.

type parityCase struct {
	Model   string           `json:"model"`
	Counts  usage.TokenUsage `json:"counts"`
	Source  string           `json:"source"`
	Label   string           `json:"label"`
	Matched string           `json:"matched"`
	Amount  *float64         `json:"amount"`
}

type parityFixture struct {
	Currency    string                `json:"currency"`
	ModelPrices map[string]modelPrice `json:"model_prices"`
	Cases       []parityCase          `json:"cases"`
}

func readParity(t *testing.T) parityFixture {
	t.Helper()
	raw, err := os.ReadFile("../../usage/testdata/price_parity.json")
	if err != nil {
		t.Fatal(err)
	}
	var f parityFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestTheCLIPricesTheParityFixtureAsTheConsoleDoes(t *testing.T) {
	f := readParity(t)
	// Through the file, as a person's prices arrive, not a book built in
	// the test.
	raw, _ := json.Marshal(priceBook{Currency: f.Currency, Models: f.ModelPrices})
	writePrices(t, string(raw))
	pb, err := loadPriceBook()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		t.Run(c.Model, func(t *testing.T) {
			cost, _ := costOf(pb, map[string]usage.TokenUsage{c.Model: c.Counts})
			if c.Source == usage.SourceUnknown {
				if len(cost.Unpriced) != 1 || len(cost.Priced) != 0 {
					t.Fatalf("an unknown model was priced: %+v", cost)
				}
				return
			}
			if len(cost.Priced) != 1 {
				t.Fatalf("not priced: %+v", cost)
			}
			got := cost.Priced[0]
			if got.Label != c.Label || got.Amount != *c.Amount {
				t.Fatalf("priced %v under %q; the console prices it %v under %q", got.Amount, got.Label, *c.Amount, c.Label)
			}
			if c.Matched != "" && got.Matched != c.Matched {
				t.Fatalf("matched %q, want %q", got.Matched, c.Matched)
			}
		})
	}
}
