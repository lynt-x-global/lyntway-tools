package main

import "testing"

func TestRegionChoosesTheOriginAndURLWins(t *testing.T) {
	cases := []struct {
		region, url string
		urlGiven    bool
		want        string
	}{
		{"", defaultOrigin, false, "https://lyntway.com"},
		{"us", defaultOrigin, false, "https://us.lyntway.com"},
		{"US", defaultOrigin, false, "https://us.lyntway.com"},
		{"eu", defaultOrigin, false, "https://lyntway.com"},
		// Somebody who typed an address meant that address.
		{"us", "https://lyntway.internal.example/", true, "https://lyntway.internal.example"},
	}
	for _, c := range cases {
		got, err := originForRegion(c.region, c.url, c.urlGiven)
		if err != nil || got != c.want {
			t.Errorf("region %q url %q given %v: %q, %v; want %q", c.region, c.url, c.urlGiven, got, err, c.want)
		}
	}
	if _, err := originForRegion("ap", defaultOrigin, false); err == nil {
		t.Error("an unknown region was accepted; it would sign in to the default and say nothing")
	}
}

// The default must not move. Every install before regions signs in to
// https://lyntway.com, and so must every one after that names no region.
func TestTheDefaultRegionIsEurope(t *testing.T) {
	if defaultOrigin != regionOrigins["eu"] {
		t.Errorf("defaultOrigin %q is not the eu region %q", defaultOrigin, regionOrigins["eu"])
	}
	if !knownInstallFlag("--region") || !knownInstallFlag("--region=us") {
		t.Error("device install does not accept --region")
	}
}
