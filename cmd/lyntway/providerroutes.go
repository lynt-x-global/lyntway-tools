package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// providerRoutes is what the server can route a stored key to, read before
// anything is moved.
//
// The first version asked "Move 3 provider keys to Lyntway?" and only then
// learned, key by key, that the server had no route for two of them — so
// the count in the question was a promise the answer broke, and what came
// back was the server's sentence for API callers, a JSON body to POST.
// Asking the server first makes the count true and lets the refusal be a
// sentence a person can act on.
//
// The server decides, not this. A key it can take is one whose name is a
// route this deployment configures (GET /v1/connect), a route this account
// added (GET /v1/upstreams), or a catalog entry it creates the route for
// on the spot (GET /v1/catalog). Certain is false when any of those could
// not be read — an older deployment, one with no store for routes, a
// network hiccup — and then nothing is held back here: the key is offered
// and the server's own answer stands, translated by unroutableAdvice.
type providerRoutes struct {
	names   map[string]bool
	certain bool
}

// canRoute reports whether a key for upstream would be refused for want
// of a route. Only a certain "no" holds a key back.
func (p providerRoutes) canRoute(upstream string) bool {
	return !p.certain || p.names[strings.ToLower(upstream)]
}

// own and ownListed are GET /v1/upstreams as migrateProject already read
// it, so the account's routes are not asked for twice.
func readProviderRoutes(c config, own []string, ownListed bool) providerRoutes {
	out := providerRoutes{names: map[string]bool{}, certain: ownListed}
	read := func(path string, into any) {
		status, raw, err := api(c, http.MethodGet, path, nil)
		if err != nil || status != http.StatusOK || json.Unmarshal(raw, into) != nil {
			out.certain = false
		}
	}

	var guide struct {
		Gateway []struct {
			Name string `json:"name"`
		} `json:"gateway"`
	}
	read("/v1/connect", &guide)
	for _, g := range guide.Gateway {
		out.names[strings.ToLower(g.Name)] = true
	}

	// Not listed means this deployment keeps no routes for accounts. It
	// then stores a key for any name and says nothing routes it yet, which
	// is not a refusal, so nothing can be said for certain in advance.
	for _, u := range own {
		out.names[strings.ToLower(u)] = true
	}

	var cat struct {
		Catalog []struct {
			Name string `json:"name"`
		} `json:"catalog"`
	}
	read("/v1/catalog", &cat)
	for _, e := range cat.Catalog {
		out.names[strings.ToLower(e.Name)] = true
	}
	return out
}

// unroutableAdvice says what to do about keys the server has no route for:
// where in the console to add one, and the request that does the same for
// somebody scripting it. One block for all of them, so three refusals do
// not repeat the same paragraph three times.
func unroutableAdvice(w io.Writer, c config, upstreams []string, again string) {
	if len(upstreams) == 0 {
		return
	}
	labels := make([]string, len(upstreams))
	for i, u := range upstreams {
		labels[i] = providerName(u)
	}
	n := len(upstreams)
	fmt.Fprintf(w, "\n   %s has no route yet for %s,\n   so %s not moved and %s unchanged.\n",
		strings.TrimRight(c.Origin, "/"), joinAnd(labels), plural(n, "that key was", "those keys were"),
		plural(n, "its line is", "their lines are"))
	fmt.Fprintf(w, "   To add %s: open %s/connect?tab=providers\n", plural(n, "it", "them"), strings.TrimRight(c.Origin, "/"))
	fmt.Fprintf(w, "   (Integrations → Providers), choose \"Add an API we do not list\" and give the\n"+
		"   provider's API address. Then run `%s` again.\n", again)
	fmt.Fprintf(w, "   From a script instead: POST /v1/upstreams with the provider's name and https address.\n")
}

// unknownUpstream reports whether the server refused a key because it has
// no route for that provider, which is the one refusal unroutableAdvice
// answers better than the server's sentence for API callers.
func unknownUpstream(raw []byte) bool {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	return json.Unmarshal(raw, &body) == nil && body.Error.Code == "unknown_upstream"
}

func joinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
