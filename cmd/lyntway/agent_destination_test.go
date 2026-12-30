package main

import (
	"context"
	"net/netip"
	"testing"
)

// The bare scan printed "Claude Code → 160.79.104.10": api.anthropic.com
// and claude.ai resolve to one address, so the resolver would not choose
// between them and the line fell back to the number. Whose address it is
// was known all along — this machine's resolver put two Anthropic names
// there — so the line now says so, keeps the address, and lists the names
// rather than picking one.
func TestASharedAddressIsNamedByItsVendorWhenEveryNameThereIsTheirs(t *testing.T) {
	shared := netip.MustParseAddr("160.79.104.10")
	mixed := netip.MustParseAddr("203.0.113.7")
	r := newHostResolver()
	r.lookupHost = func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "api.anthropic.com", "claude.ai":
			return []string{shared.String()}, nil
		case "api.openai.com", "api.mistral.ai":
			return []string{mixed.String()}, nil
		}
		return nil, nil
	}
	r.lookupAddr = func(context.Context, string) ([]string, error) { return nil, nil }
	r.refresh()

	a := newDestAggregator()
	a.add([]tcpConn{
		{PID: 1, Proc: "claude", Local: netip.MustParseAddrPort("10.0.0.2:50000"), Remote: netip.AddrPortFrom(shared, 443)},
		{PID: 2, Proc: "mystery", Local: netip.MustParseAddrPort("10.0.0.2:50001"), Remote: netip.AddrPortFrom(mixed, 443)},
	}, nil, "darwin", r)

	got := map[string]string{}
	for _, s := range sightingsFrom(a.rows(), r) {
		got[s.Host] = sightingDestination(s)
	}

	if want := "Anthropic at 160.79.104.10 (api.anthropic.com or claude.ai)"; got[shared.String()] != want {
		t.Errorf("shared Anthropic address shown as %q, want %q", got[shared.String()], want)
	}
	// Two vendors at one address: neither is named, because either could be
	// the one this connection is talking to.
	if want := "203.0.113.7 (api.mistral.ai or api.openai.com)"; got[mixed.String()] != want {
		t.Errorf("address shared across vendors shown as %q, want %q", got[mixed.String()], want)
	}
}

// A host the resolver placed alone is shown as itself, and a name not in
// the known list is never given an owner, whatever domain it sits under.
func TestADestinationIsNotGivenAnOwnerItWasNotFoundUnder(t *testing.T) {
	if got := sightingDestination(agentSighting{Host: "api.anthropic.com"}); got != "api.anthropic.com" {
		t.Errorf("a named host was rewritten: %q", got)
	}
	if v := aiVendor("files.anthropic.com"); v != "" {
		t.Errorf("a host outside the known list was attributed to %q", v)
	}
	if v := aiVendor("claude.ai"); v != "Anthropic" {
		t.Errorf("claude.ai attributed to %q", v)
	}
}
