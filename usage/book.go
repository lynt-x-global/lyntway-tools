package usage

import "strings"

// Which price one line of tokens is estimated at, decided in one place.
//
// The console priced a line at the account's route price, else the list
// price; the CLI priced it at the longest prefix in ~/.lyntway/prices.json
// and had no list price at all. So the same session read as $0.41 in the
// console and "no price set" in a terminal, and a route price on a route
// that carried two models priced the cheap one at the dear one's rate.
// Both now ask a Book, and the order is fixed:
//
//  1. a price typed for this model ("Your price");
//  2. a price typed for the route, covering every model on it ("Your
//     route price");
//  3. the provider's list price, with the day that row was checked;
//  4. unknown, counted and never priced at zero.
//
// A typed model price is matched by its exact name, or by the name with a
// dating suffix removed, so "claude-opus-4" typed once prices
// "claude-opus-4-20250514". Never by prefix: "gpt-4o" typed must not
// price "gpt-4o-mini", which is a different model at a sixteenth of the
// price. The matched name is returned so a page can say which price it
// used.

// Price sources, as they appear in the JSON a page reads and the CSV a
// spreadsheet takes. "account" is the route price's name from before model
// prices existed, kept so an export read by somebody's script keeps
// meaning what it meant.
const (
	SourceModel   = "model"
	SourceRoute   = "account"
	SourceList    = "list"
	SourceUnknown = "unknown"
)

// UnknownBasis is said of a line with no price.
const UnknownBasis = "price unknown: this model is not in the list price table and no price was entered for it or its route, so no cost is estimated for its tokens"

// Book is every price an estimate can be made at.
type Book struct {
	models map[string]Price
	routes map[string]Price
	Table  ListPriceTable
}

// NewBook builds a book from typed model prices, typed route prices and a
// list price table. A model price is keyed by Model, a route price by
// Upstream; both case-insensitively.
func NewBook(table ListPriceTable, models, routes []Price) Book {
	b := Book{models: map[string]Price{}, routes: map[string]Price{}, Table: table}
	for _, p := range models {
		if k := normalModel(p.Model); k != "" {
			b.models[k] = p
		}
	}
	for _, p := range routes {
		if k := strings.ToLower(strings.TrimSpace(p.Upstream)); k != "" {
			b.routes[k] = p
		}
	}
	return b
}

// Priced is how one line was priced, or that it was not.
type Priced struct {
	Source string
	// Label is the words a person reads beside the figure.
	Label string
	// Matched is the model name or route whose price was used.
	Matched  string
	Basis    string
	Currency string
	// Checked and SourceURL are set on a list price.
	Checked   string
	SourceURL string
	// SetAt is when a typed price was entered.
	SetAt string
	// Rate is nil when Source is unknown.
	Rate *Rate
	// Typed is the price somebody entered, on a model or route source.
	Typed *Price
	// List is the table row, on a list source.
	List *ListPrice
}

// ModelPrice finds a typed price for a model: exact, else undated.
func (b Book) ModelPrice(model string) (Price, string, bool) {
	exact := normalModel(model)
	if exact == "" {
		return Price{}, "", false
	}
	if p, ok := b.models[exact]; ok {
		return p, exact, true
	}
	if undated := CanonicalModel(model); undated != exact {
		if p, ok := b.models[undated]; ok {
			return p, undated, true
		}
	}
	return Price{}, "", false
}

// Price decides one line.
func (b Book) Price(upstream, model string) Priced {
	if p, key, ok := b.ModelPrice(model); ok {
		r := p.Rate()
		typed := p
		return Priced{Source: SourceModel, Label: "Your price", Matched: key, Currency: p.Currency, SetAt: p.SetAt,
			Basis: "estimate at the price you entered for " + key + " per million tokens; not a provider figure",
			Rate:  &r, Typed: &typed}
	}
	if p, ok := b.routes[strings.ToLower(strings.TrimSpace(upstream))]; ok {
		r := p.Rate()
		typed := p
		return Priced{Source: SourceRoute, Label: "Your route price", Matched: p.Upstream, Currency: p.Currency, SetAt: p.SetAt,
			Basis: EstimateBasis + "; it covers every model on the route " + p.Upstream,
			Rate:  &r, Typed: &typed}
	}
	if lp, ok := b.Table.Lookup(model); ok {
		r := b.Table.Rate(lp)
		row := lp
		checked := b.Table.CheckedOn(lp)
		return Priced{Source: SourceList, Label: "List price, checked " + checked, Matched: lp.Model,
			Currency: b.Table.Currency, Checked: checked, SourceURL: lp.Source, Basis: b.Table.RowBasis(lp),
			Rate: &r, List: &row}
	}
	return Priced{Source: SourceUnknown, Label: "Price unknown", Basis: UnknownBasis}
}

// Rate is a typed price as a rate. A typed cached-input price covers both
// ways providers report input served from their cache: OpenAI's cached
// prompt tokens and Anthropic's cache reads are the same thing billed under
// two names. Cache writes stay unpriced: nobody typed a rate for them, and
// pricing them at the input rate would be a guess.
func (p Price) Rate() Rate {
	r := Rate{In: p.PricePerMillionIn, Out: p.PricePerMillionOut}
	if p.PricePerMillionCachedIn != nil {
		c := *p.PricePerMillionCachedIn
		r.CachedIn, r.CacheRead = &c, &c
	}
	return r
}
