package usage

import (
	"fmt"
	"math"
)

// Prices somebody typed.
//
// Nobody here knows what a customer pays. Providers publish list prices
// that change without notice and negotiated rates differ, so a typed price
// always wins over the list price table (listprices.go), and every
// estimate says which of the two it was made at. The table exists so the
// spend page says something on day one; it carries its as-of date on
// every figure, because a stale table is the number a finance team copies
// into a spreadsheet and never checks.

// Price is what somebody said a million tokens cost them.
type Price struct {
	Upstream string `json:"upstream"`
	// Model is set on a price typed for one model rather than a route.
	// Absent on a route price, which covers every model on its route.
	Model              string  `json:"model,omitempty"`
	PricePerMillionIn  float64 `json:"price_per_million_in"`
	PricePerMillionOut float64 `json:"price_per_million_out"`

	// PricePerMillionCachedIn is what input served from a provider's
	// prompt cache costs, when somebody typed one. A pointer because absent
	// and zero say different things: absent prices cached input at the full
	// input rate and the spend page says so, zero says it was free.
	PricePerMillionCachedIn *float64 `json:"price_per_million_cached_input,omitempty"`

	// Currency is a label and nothing more — a few letters they chose,
	// echoed beside every estimate made at this price. Optional, because
	// an estimate is still an estimate without it.
	Currency string `json:"currency,omitempty"`

	SetAt string `json:"set_at,omitempty"`
}

// Estimate is a token figure multiplied by a price somebody typed.
type Estimate struct {
	Amount   float64 `json:"amount"`
	Currency string  `json:"currency,omitempty"`

	// Basis says where the price came from, on every estimate, because
	// this is the number most likely to be copied somewhere on its own.
	Basis string `json:"basis"`

	// The price is on a per-upstream estimate, which was made at one.
	// Absent on a period total, which is a sum over several prices and has
	// none of its own: written out as zeros it would read as "priced at
	// nothing". Pointers rather than omitempty so a price that really is
	// zero is still shown on its line.
	PricePerMillionIn  *float64 `json:"price_per_million_in,omitempty"`
	PricePerMillionOut *float64 `json:"price_per_million_out,omitempty"`

	// Unpriced names the upstreams that had tokens in the period and no
	// price, on the total only. A total that silently left them out would
	// read as the whole bill.
	Unpriced []string `json:"unpriced_upstreams,omitempty"`
}

// EstimateBasis is printed and serialised beside every estimate.
const EstimateBasis = "estimate at the price you entered per million tokens; not a provider figure"

// Estimate multiplies out a token figure at this price.
func (p Price) Estimate(input, output int64) Estimate {
	amount := float64(input)/1e6*p.PricePerMillionIn + float64(output)/1e6*p.PricePerMillionOut
	in, out := p.PricePerMillionIn, p.PricePerMillionOut
	return Estimate{
		Amount:             RoundMoney(amount),
		Currency:           p.Currency,
		Basis:              EstimateBasis,
		PricePerMillionIn:  &in,
		PricePerMillionOut: &out,
	}
}

// RoundMoney keeps an estimate to four places. A price per million
// multiplied by a handful of tokens produces digits no invoice carries.
func RoundMoney(v float64) float64 { return math.Round(v*1e4) / 1e4 }

// ValidPrice checks what somebody typed.
func ValidPrice(p Price) error {
	vals := []float64{p.PricePerMillionIn, p.PricePerMillionOut}
	if p.PricePerMillionCachedIn != nil {
		vals = append(vals, *p.PricePerMillionCachedIn)
	}
	for _, v := range vals {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("a price must be a number of zero or more")
		}
		if v > 1e6 {
			return fmt.Errorf("a price above 1,000,000 per million tokens is not one any provider charges; check the unit")
		}
	}
	if len(p.Currency) > 8 {
		return fmt.Errorf("the currency label must be at most 8 characters")
	}
	for _, r := range p.Currency {
		if r < 'A' || r > 'Z' {
			return fmt.Errorf("the currency label may contain only letters, like USD or EUR")
		}
	}
	return nil
}
