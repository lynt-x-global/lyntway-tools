package main

import (
	"fmt"
	"sort"
	"strings"
)

// regionOrigins is where each hosted region lives. Each is a separate
// deployment with its own accounts, keys and receipts, and an account
// exists in exactly one — so signing in to the wrong one is "no such
// account", not a slower path to the same data.
//
// Fixed here rather than fetched from /v1/regions: the CLI has to know
// where to ask before it can ask anything, and a sign-in that a network
// answer could redirect is a sign-in somebody else could redirect.
var regionOrigins = map[string]string{
	"eu": "https://lyntway.com",
	"us": "https://us.lyntway.com",
}

// originForRegion maps --region to an address. --url, when given, wins:
// a self-hosted deployment has no region id, and somebody who typed an
// address meant that address.
func originForRegion(region, url string, urlGiven bool) (string, error) {
	if urlGiven || strings.TrimSpace(region) == "" {
		return strings.TrimRight(strings.TrimSpace(url), "/"), nil
	}
	origin, ok := regionOrigins[strings.ToLower(strings.TrimSpace(region))]
	if !ok {
		return "", fmt.Errorf("no region called %q; the regions are %s", region, regionList())
	}
	return origin, nil
}

func regionList() string {
	ids := make([]string, 0, len(regionOrigins))
	for id := range regionOrigins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return strings.Join(ids, ", ")
}
