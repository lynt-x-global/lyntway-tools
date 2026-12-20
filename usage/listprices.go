package usage

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// The list price table: what providers publish, so a spend page can say
// something before anybody has typed a price.
//
// It sits beside the per-route price somebody enters (Price) and never
// over it. A typed price is what that account says it pays; a list price
// is what a provider's page said on the as-of date, and every estimate
// made from it carries that date, so nobody reads a list price as an
// invoice. Everything about the table is chosen so that it cannot invent
// a figure:
//
//   - A model is priced by an exact entry. A dated build ("gpt-4o-2024-05-13")
//     falls back to its undated entry only where that entry says the price
//     applies to its dated builds: Anthropic documents one price per model,
//     OpenAI does not, and OpenAI has priced snapshots of one model
//     differently. A dated build can always be pinned with its own entry.
//     There is never a prefix match: "gpt-4o" must not price "gpt-4o-audio".
//   - A model whose price depends on prompt length with no short-context
//     default, or changes on a known date inside the table's life, is left
//     out. Its tokens are shown with "price unknown".
//   - Cache tokens are priced only where a rate is known; otherwise they are
//     counted and said to be unpriced, or, for a cached part of input with
//     no cached rate, priced at the full input rate and said to be so.
//   - The file is JSON, edited by hand and versioned in git, so a price
//     change is a reviewed diff with a date on it.

//go:embed listprices.json
var listPricesJSON []byte

// ListPriceTable is the parsed listprices.json.
type ListPriceTable struct {
	Version    string               `json:"version"`
	AsOf       string               `json:"as_of"`
	Currency   string               `json:"currency"`
	Basis      string               `json:"basis"`
	Sources    []string             `json:"sources"`
	Excluded   string               `json:"excluded"`
	CacheRules map[string]CacheRule `json:"cache_rules"`
	Models     []ListPrice          `json:"models"`
}

// CacheRule is how a provider prices cache reads and writes, as multiples
// of its input price.
type CacheRule struct {
	ReadMultiplier  float64 `json:"read_multiplier"`
	WriteMultiplier float64 `json:"write_multiplier"`
	Note            string  `json:"note"`
}

// ListPrice is one model's published price per million tokens.
type ListPrice struct {
	Provider    string   `json:"provider"`
	Model       string   `json:"model"`
	Input       float64  `json:"input"`
	Output      float64  `json:"output"`
	CachedInput *float64 `json:"cached_input,omitempty"`
	// DatedBuilds says the provider documents this price as applying to
	// the model's dated builds too.
	DatedBuilds bool `json:"dated_builds,omitempty"`
	// ContextTiered says the provider charges more above a long-context
	// threshold; the short-context price is the one here.
	ContextTiered bool `json:"context_tiered,omitempty"`
}

var listPrices = mustListPrices(listPricesJSON)

func mustListPrices(raw []byte) ListPriceTable {
	t, err := parseListPrices(raw)
	if err != nil {
		// The table is compiled in; a broken one is a build defect, and a
		// test parses it, so this cannot reach production.
		panic(err)
	}
	return t
}

func parseListPrices(raw []byte) (ListPriceTable, error) {
	var t ListPriceTable
	if err := json.Unmarshal(raw, &t); err != nil {
		return t, fmt.Errorf("usage: listprices.json: %w", err)
	}
	if t.Version == "" || t.AsOf == "" || t.Currency == "" {
		return t, fmt.Errorf("usage: listprices.json needs a version, an as_of date and a currency")
	}
	seen := map[string]bool{}
	for _, m := range t.Models {
		key := strings.ToLower(m.Model)
		if key == "" || seen[key] {
			return t, fmt.Errorf("usage: listprices.json: model %q is empty or listed twice", m.Model)
		}
		seen[key] = true
		if err := ValidPrice(Price{PricePerMillionIn: m.Input, PricePerMillionOut: m.Output}); err != nil {
			return t, fmt.Errorf("usage: listprices.json: %s: %w", m.Model, err)
		}
		if m.CachedInput != nil {
			if err := ValidPrice(Price{PricePerMillionIn: *m.CachedInput}); err != nil {
				return t, fmt.Errorf("usage: listprices.json: %s cached input: %w", m.Model, err)
			}
		}
	}
	for p, r := range t.CacheRules {
		if r.ReadMultiplier < 0 || r.WriteMultiplier < 0 || r.ReadMultiplier > 10 || r.WriteMultiplier > 10 {
			return t, fmt.Errorf("usage: listprices.json: cache rule for %s is out of range", p)
		}
	}
	return t, nil
}

// ListPrices returns the compiled-in table.
func ListPrices() ListPriceTable { return listPrices }

// datedSuffix is how providers name a dated build of a model: OpenAI
// "-2024-08-06", Anthropic "-20250929", Vertex "@20250929".
var datedSuffix = regexp.MustCompile(`(-\d{4}-\d{2}-\d{2}|-\d{8}|@\d{8})$`)

func normalModel(model string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(model)), "models/")
}

// CanonicalModel is a model's name without a "models/" prefix (Gemini) and
// without a dating suffix.
func CanonicalModel(model string) string {
	return datedSuffix.ReplaceAllString(normalModel(model), "")
}

// Lookup finds a model's list price. False when the table does not name
// it, which the caller must show as unknown and never as zero.
func (t ListPriceTable) Lookup(model string) (ListPrice, bool) {
	exact := normalModel(model)
	if exact == "" {
		return ListPrice{}, false
	}
	for _, m := range t.Models {
		if strings.ToLower(m.Model) == exact {
			return m, true
		}
	}
	undated := CanonicalModel(model)
	if undated == exact {
		return ListPrice{}, false
	}
	for _, m := range t.Models {
		if strings.ToLower(m.Model) == undated && m.DatedBuilds {
			return m, true
		}
	}
	return ListPrice{}, false
}

// EstimateBasis is printed beside every estimate made from the table.
func (t ListPriceTable) EstimateBasis() string {
	return "estimate at the provider's list price as of " + t.AsOf + " (table " + t.Version + "); not a provider figure or an invoice"
}

// Rate is everything one line is priced with. Nil cache rates are unknown.
type Rate struct {
	In, Out    float64
	CachedIn   *float64
	CacheRead  *float64
	CacheWrite *float64
	// ContextTiered: the provider charges more above a long-context
	// threshold, and In/Out are the short-context prices.
	ContextTiered bool
}

// Rate returns the full rate for a listed model.
func (t ListPriceTable) Rate(p ListPrice) Rate {
	r := Rate{In: p.Input, Out: p.Output, CachedIn: p.CachedInput, ContextTiered: p.ContextTiered}
	if rule, ok := t.CacheRules[p.Provider]; ok {
		read, write := p.Input*rule.ReadMultiplier, p.Input*rule.WriteMultiplier
		r.CacheRead, r.CacheWrite = &read, &write
	}
	return r
}

// Counts are one line's provider-reported tokens.
type Counts struct {
	Input, Output, CachedInput, CacheRead, CacheWrite int64
}

// Cost prices counts at a rate. Unpriced is the tokens left out of Amount
// because no rate is known for them, so Amount is low by their cost.
// CachedAtFullRate is the cached input priced at the full input rate
// because no cached rate is known, so Amount is high by the difference.
func (r Rate) Cost(c Counts) (amount float64, unpriced, cachedAtFullRate int64) {
	cached := min(c.CachedInput, c.Input)
	fresh := c.Input - cached
	amount = float64(fresh)/1e6*r.In + float64(c.Output)/1e6*r.Out
	if r.CachedIn != nil {
		amount += float64(cached) / 1e6 * *r.CachedIn
	} else {
		amount += float64(cached) / 1e6 * r.In
		cachedAtFullRate = cached
	}
	if r.CacheRead != nil {
		amount += float64(c.CacheRead) / 1e6 * *r.CacheRead
	} else {
		unpriced += c.CacheRead
	}
	if r.CacheWrite != nil {
		amount += float64(c.CacheWrite) / 1e6 * *r.CacheWrite
	} else {
		unpriced += c.CacheWrite
	}
	return amount, unpriced, cachedAtFullRate
}

// Estimate prices a plain input/output figure at a list price.
func (p ListPrice) Estimate(input, output int64, t ListPriceTable) Estimate {
	in, out := p.Input, p.Output
	return Estimate{
		Amount:             RoundMoney(float64(input)/1e6*in + float64(output)/1e6*out),
		Currency:           t.Currency,
		Basis:              t.EstimateBasis(),
		PricePerMillionIn:  &in,
		PricePerMillionOut: &out,
	}
}
