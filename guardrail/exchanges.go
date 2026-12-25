package guardrail

import (
	"sync"
	"time"

	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// Exchanges holds each LiteLLM request's token scope until its reply is
// checked.
//
// LiteLLM posts a request and its reply as two separate checks, so the
// scope that issued a request's substitutes has to outlive the first call
// for the second to put them back. Keyed by whatever the calling program
// says identifies the caller as well as the call id: the call id is
// LiteLLM's word, and a different caller naming the same id must not
// reach these values.
//
// Bounded twice, because nothing guarantees a reply check ever arrives —
// pre_call without post_call is the common configuration. An exchange is
// dropped after ExchangeTTL, and the oldest go first past ExchangeCap. Not
// dropped when its reply is checked: a streamed reply is checked again
// every few chunks, and each check needs it. A dropped exchange costs only
// the restoring of shapeless substitutes in a reply; nothing is
// substituted from one.
type Exchanges struct {
	mu   sync.Mutex
	held map[string]exchange

	// Now is the clock; nil is time.Now. Tests set it.
	Now func() time.Time
}

type exchange struct {
	scope   *tokenize.Scope
	expires time.Time
}

const (
	ExchangeTTL = 10 * time.Minute
	ExchangeCap = 20000
)

func (x *Exchanges) clock() time.Time {
	if x.Now != nil {
		return x.Now()
	}
	return time.Now()
}

// Keep holds scope under key until it expires.
func (x *Exchanges) Keep(key string, scope *tokenize.Scope) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.held == nil {
		x.held = map[string]exchange{}
	}
	now := x.clock()
	if len(x.held) >= ExchangeCap {
		var oldestKey string
		var oldest time.Time
		for k, e := range x.held {
			if e.expires.Before(now) {
				delete(x.held, k)
				continue
			}
			if oldestKey == "" || e.expires.Before(oldest) {
				oldestKey, oldest = k, e.expires
			}
		}
		if len(x.held) >= ExchangeCap && oldestKey != "" {
			delete(x.held, oldestKey)
		}
	}
	x.held[key] = exchange{scope: scope, expires: now.Add(ExchangeTTL)}
}

// Find returns the scope held under key, or nil if there is none or it
// has expired.
func (x *Exchanges) Find(key string) *tokenize.Scope {
	x.mu.Lock()
	defer x.mu.Unlock()
	e, ok := x.held[key]
	if !ok || e.expires.Before(x.clock()) {
		return nil
	}
	return e.scope
}
