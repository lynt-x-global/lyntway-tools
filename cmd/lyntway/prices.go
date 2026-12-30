package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/lynt-x-global/lyntway-tools/usage"
)

// What a session cost, priced exactly as the console prices it.
//
// # Why the console's table, and the console's order
//
// This used to have no built-in table and to match ~/.lyntway/prices.json
// by longest prefix. The console used the compiled-in list price table and
// exact names. So the same session read as an estimate in the console and
// "no price set" here, and a book holding "gpt-4o" priced gpt-4o-mini at
// gpt-4o's rate, sixteen times too high. Both now ask usage.Book, in one
// order: a price in prices.json or --price for the model ("Your price"),
// then the provider's list price with the day it was checked, then
// unknown. The CLI has no routes, so the console's route price has no
// counterpart here.
//
// A key in prices.json is matched by the model's exact name, or by the
// name with its dating suffix removed, so "claude-opus-4" still prices
// "claude-opus-4-20250514". A key that relied on being a prefix of other
// names ("claude", "gpt-4o" for gpt-4o-mini) no longer matches them; that
// was the defect, not a convenience.
//
// Every figure is labelled with the price it was made at, and models with
// no price are named rather than quietly left out of the total — a total
// that silently dropped them would read as the whole bill.
//
// The token counts underneath are a separate matter and need no price at
// all. They are what the provider reported in its own response, which is
// useful on its own and is printed whether a price exists or not.

// priceBook is what the person said their models cost, per million tokens.
type priceBook struct {
	// Currency is a label echoed beside an estimate, nothing more.
	Currency string `json:"currency,omitempty"`

	// Models is keyed by a model name; see the matching rule above.
	Models map[string]modelPrice `json:"models"`
}

type modelPrice struct {
	In  float64 `json:"in"`
	Out float64 `json:"out"`
	// CachedIn is optional, as in the console: absent prices cached input
	// at the full input rate and says so; zero says it was free.
	CachedIn *float64 `json:"cached_in,omitempty"`
}

func pricesPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".lyntway", "prices.json"), nil
}

// loadPriceBook reads the file if there is one. Absent is the ordinary
// case and not an error: list prices and token counts stand on their own.
func loadPriceBook() (priceBook, error) {
	var pb priceBook
	path, err := pricesPath()
	if err != nil {
		return pb, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return pb, nil
	}
	if err != nil {
		return pb, fmt.Errorf("reading %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &pb); err != nil {
		// Refused rather than ignored. A price file that silently did not
		// load would price a session at list prices the person had said
		// they do not pay.
		return pb, fmt.Errorf("%s is not a price file: %w", path, err)
	}
	for name, p := range pb.Models {
		if err := usage.ValidPrice(p.price(name, pb.Currency)); err != nil {
			return priceBook{}, fmt.Errorf("%s: %s: %w", path, name, err)
		}
	}
	return pb, nil
}

func (p modelPrice) price(model, currency string) usage.Price {
	return usage.Price{Model: model, PricePerMillionIn: p.In, PricePerMillionOut: p.Out, PricePerMillionCachedIn: p.CachedIn, Currency: currency}
}

// applyPriceFlags folds --price MODEL=IN/OUT into the book, overriding the
// file for this run only. Nothing is written back: a price typed to answer
// one question should not quietly become the standing one.
func applyPriceFlags(pb priceBook, flags []string, currency string) (priceBook, error) {
	if currency != "" {
		pb.Currency = currency
	}
	for _, f := range flags {
		name, rates, ok := strings.Cut(f, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return pb, fmt.Errorf("--price %q is not MODEL=IN/OUT", f)
		}
		in, out, ok := strings.Cut(rates, "/")
		if !ok {
			return pb, fmt.Errorf("--price %q: the rates are IN/OUT per million tokens, like 15/75", f)
		}
		inV, err1 := strconv.ParseFloat(strings.TrimSpace(in), 64)
		outV, err2 := strconv.ParseFloat(strings.TrimSpace(out), 64)
		if err1 != nil || err2 != nil {
			return pb, fmt.Errorf("--price %q: the rates must be numbers per million tokens", f)
		}
		mp := modelPrice{In: inV, Out: outV}
		if err := usage.ValidPrice(mp.price(name, pb.Currency)); err != nil {
			return pb, fmt.Errorf("--price %s: %w", name, err)
		}
		if pb.Models == nil {
			pb.Models = map[string]modelPrice{}
		}
		pb.Models[name] = mp
	}
	return pb, nil
}

// book is the person's prices over the compiled-in list price table: the
// same book the console builds, with no route prices.
func (pb priceBook) book() usage.Book {
	models := make([]usage.Price, 0, len(pb.Models))
	for name, p := range pb.Models {
		models = append(models, p.price(name, pb.Currency))
	}
	return usage.NewBook(usage.ListPrices(), models, nil)
}

// pricedModel is one model's line of the estimate.
type pricedModel struct {
	Model    string
	Label    string
	Matched  string
	Currency string
	Amount   float64
}

// sessionCost is what a run's token figures come to, and what they do not.
type sessionCost struct {
	// Amounts is per currency label: a price typed in EUR and a list price
	// in USD cannot be added, and a total that did would be wrong in a way
	// nobody could see.
	Amounts map[string]float64

	// Priced and Unpriced name the models in each state. A total is only
	// readable beside the list of what it left out.
	Priced   []pricedModel
	Unpriced []string

	// UnpricedTokens are cache tokens on a priced model that had no rate,
	// CachedAtFullRate cached input priced at the full input rate: the
	// same two caveats the console prints.
	UnpricedTokens, CachedAtFullRate int64
	Tiered                           bool
}

func countsOf(u usage.TokenUsage) usage.Counts {
	return usage.Counts{Input: u.Input, Output: u.Output, CachedInput: u.CachedInput, CacheRead: u.CacheRead, CacheWrite: u.CacheWrite}
}

// costOf prices what was counted. The bool is false when no model in the
// session had a price.
func costOf(pb priceBook, tokens map[string]usage.TokenUsage) (sessionCost, bool) {
	book := pb.book()
	out := sessionCost{Amounts: map[string]float64{}}
	for model, u := range tokens {
		p := book.Price("", model)
		if p.Rate == nil {
			out.Unpriced = append(out.Unpriced, displayModel(model))
			continue
		}
		amount, unpriced, full := p.Rate.Cost(countsOf(u))
		out.Amounts[p.Currency] += amount
		out.UnpricedTokens += unpriced
		out.CachedAtFullRate += full
		out.Tiered = out.Tiered || p.Rate.ContextTiered
		out.Priced = append(out.Priced, pricedModel{Model: displayModel(model), Label: p.Label, Matched: p.Matched,
			Currency: p.Currency, Amount: usage.RoundMoney(amount)})
	}
	sort.Slice(out.Priced, func(i, j int) bool { return out.Priced[i].Model < out.Priced[j].Model })
	sort.Strings(out.Unpriced)
	for c, a := range out.Amounts {
		out.Amounts[c] = usage.RoundMoney(a)
	}
	return out, len(out.Priced) > 0
}

// displayModel names a reply whose provider named no model. "unknown" is
// said rather than left blank, so a line is never read as being about the
// model above it.
func displayModel(model string) string {
	if model == "" {
		return "model not named by the provider"
	}
	return model
}
