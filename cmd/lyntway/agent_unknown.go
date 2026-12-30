package main

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

// What is reaching an AI service from this machine right now, including
// the things nobody has a name for.
//
// # Why this exists next to the inventory
//
// The inventory answers "which of the AI tools we know about are here",
// from a catalogue of twenty-four products. It is the right answer to the
// question a security team asks first and the wrong answer to the one that
// actually worries them: a script somebody wrote, a vendor's agent nobody
// announced, a binary with an innocent name — none of those is in any
// catalogue, and a list built only from a catalogue reports a clean
// machine.
//
// The connection table answers it instead. A process holding a socket to
// api.openai.com is reaching OpenAI whether or not we have heard of it,
// and appForProcess already says which of the two it is.
//
// # Why this is a snapshot and the device agent samples
//
// One look sees the connections that are open at that instant. The agent
// samples on an interval for exactly that reason, and over a day it sees
// far more. So the honest reading of an empty result here is "nothing was
// connected in the moment we looked", never "nothing connects" — which is
// why emptiness is reported with that sentence rather than as a clean
// bill.
//
// # Why there is a budget
//
// Attributing an address to a host means resolving the known AI hosts
// through this machine's own resolver. On a warm cache that is fast; on a
// cold one, behind a captive portal, or offline, forty-five lookups can
// take longer than the whole scan is allowed. So the look is bounded and a
// budget that runs out is reported as a look that did not finish. A scan
// that silently skipped this and printed nothing would read as a machine
// with no AI traffic on it, which is the failure this whole file exists to
// prevent.

// agentSighting is one thing reaching one AI destination.
type agentSighting struct {
	// App is the application the catalogue named, or the process's own
	// name when the catalogue did not.
	App string

	// Host is the destination, or "localhost:<port>" for a local model
	// server.
	Host string

	Connections int

	// Unrecognised says the catalogue has no entry for whatever is holding
	// this connection.
	Unrecognised bool

	// SharedBy, when Host is an address, is every known AI host that
	// resolved to it. Host stays the address — it is what is reported and
	// what is true — and this is what lets the line say whose it is.
	SharedBy []string
}

// agentDiscovery is the result of one look at the connection table.
type agentDiscovery struct {
	Sightings []agentSighting

	// Looked says the connection table was read and attributed. When
	// false, Why says what stopped it and the sightings are whatever was
	// gathered before that — never presented as the whole picture.
	Looked bool
	Why    string
}

// Unrecognised returns only the sightings the catalogue could not name.
func (d agentDiscovery) Unrecognised() []agentSighting {
	var out []agentSighting
	for _, s := range d.Sightings {
		if s.Unrecognised {
			out = append(out, s)
		}
	}
	return out
}

// discoverAgents takes one look at what is reaching an AI service.
//
// budget bounds the whole operation including name resolution. The
// aggregator and resolver are the device agent's own, so there is one
// implementation of "which application does this connection belong to"
// and the free scan and the enrolled agent cannot come to disagree about
// it — the mistake that shipped two browser extensions.
func discoverAgents(goos string, budget time.Duration) agentDiscovery {
	conns, err := sampleConnections(goos)
	if err != nil {
		return agentDiscovery{Why: "this machine's connection table could not be read: " + err.Error()}
	}
	if len(conns) == 0 {
		return agentDiscovery{Looked: true}
	}

	procs, _ := listProcesses(goos)
	byPID := make(map[int]procInfo, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}

	// Resolution is the only slow part, so it is the part under the
	// budget. done closes either way; a timeout leaves the resolver
	// holding whatever it managed, which is still correct for the
	// addresses it did resolve.
	r := newHostResolver()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.refresh()
	}()
	select {
	case <-done:
	case <-time.After(budget):
		return agentDiscovery{
			Why: "the AI service addresses could not be looked up inside " +
				budget.String() + ", so nothing here is attributed",
		}
	}

	a := newDestAggregator()
	a.add(conns, byPID, goos, r)

	return agentDiscovery{Looked: true, Sightings: sightingsFrom(a.rows(), r)}
}

// sightingsFrom turns the aggregator's rows into sightings, keeping for an
// address the names the resolver found there.
func sightingsFrom(rows []destination, r *hostResolver) []agentSighting {
	out := make([]agentSighting, 0, len(rows))
	for _, d := range rows {
		s := agentSighting{App: d.App, Host: d.Host, Connections: d.Connections, Unrecognised: d.Unrecognised}
		if ip, err := netip.ParseAddr(strings.Trim(d.Host, "[]")); err == nil {
			s.SharedBy = r.hostsAt(ip)
		}
		out = append(out, s)
	}
	return out
}

// writeAgentSightings prints what was reaching an AI service.
//
// The unrecognised ones lead, because they are the only part of this a
// person could not have told you themselves.
//
// Three outcomes and three different sentences, because they are three
// different facts: the look failed, the look found nothing open at that
// instant, or the look found things. The middle one is the dangerous one —
// printed as "no AI traffic" it would read as a clean machine, when all it
// means is that nothing was mid-request while we looked.
func writeAgentSightings(w io.Writer, d agentDiscovery) {
	if !d.Looked {
		fmt.Fprintf(w, "\nWhat is reaching an AI service\n"+
			"  Not established: %s\n", d.Why)
		return
	}
	if len(d.Sightings) == 0 {
		fmt.Fprint(w, "\nWhat is reaching an AI service\n"+
			"  Nothing was connected in the moment this looked. One look sees only\n"+
			"  what is open at that instant, so this is not the same as nothing\n"+
			"  ever connecting.\n")
		return
	}

	// One width for both lists, from what is in them: a destination that
	// names its vendor and the hosts at an address is longer than any
	// fixed column, and a fixed one pushed the count out of line.
	appW, destW := 28, 34
	for _, s := range d.Sightings {
		appW = max(appW, utf8.RuneCountInString(s.App))
		destW = max(destW, utf8.RuneCountInString(sightingDestination(s)))
	}
	line := func(s agentSighting) {
		fmt.Fprintf(w, "  %-*s → %-*s %d %s\n", appW, s.App, destW, sightingDestination(s),
			s.Connections, plural(s.Connections, "connection", "connections"))
	}

	if un := d.Unrecognised(); len(un) > 0 {
		fmt.Fprintf(w, "\nReaching an AI service, and not recognised (%d)\n", len(un))
		for _, s := range un {
			line(s)
		}
		fmt.Fprint(w, "\n  Nothing here says these are a problem. It says no list in this tool\n"+
			"  has a name for them, which is worth one look from somebody who knows\n"+
			"  what should be running.\n")
	}

	var named []agentSighting
	for _, s := range d.Sightings {
		if !s.Unrecognised {
			named = append(named, s)
		}
	}
	if len(named) > 0 {
		fmt.Fprintf(w, "\nReaching an AI service (%d)\n", len(named))
		for _, s := range named {
			line(s)
		}
	}
}

// sightingDestination is the destination as a person reads it.
//
// A bare address is what the line used to say — "Claude Code →
// 160.79.104.10" — because api.anthropic.com and claude.ai resolve to the
// same one and the connection table holds no hostname to choose between
// them. Which of the two cannot be known from here; whose it is can,
// because this machine's own resolver put both names there. So the vendor
// is named only when every name at the address is that vendor's, the
// names are listed, and the address stays, since it is the observation.
// Nothing here is a reverse lookup or a guess from an address range.
func sightingDestination(s agentSighting) string {
	if len(s.SharedBy) == 0 {
		return s.Host
	}
	names := strings.Join(s.SharedBy, " or ")
	vendor := ""
	for i, h := range s.SharedBy {
		v := aiVendor(h)
		if v == "" || (i > 0 && v != vendor) {
			vendor = ""
			break
		}
		vendor = v
	}
	if vendor == "" {
		return fmt.Sprintf("%s (%s)", s.Host, names)
	}
	return fmt.Sprintf("%s at %s (%s)", vendor, s.Host, names)
}

// aiVendorDomains names who operates each known AI host, by the domain it
// sits under. Kept to the hosts in aiHosts, so a name not listed there is
// never given an owner.
var aiVendorDomains = []struct{ domain, vendor string }{
	{"openai.com", "OpenAI"}, {"chatgpt.com", "OpenAI"},
	{"anthropic.com", "Anthropic"}, {"claude.ai", "Anthropic"},
	{"googleapis.com", "Google"}, {"gemini.google.com", "Google"}, {"aistudio.google.com", "Google"},
	{"x.ai", "xAI"}, {"grok.com", "xAI"},
	{"mistral.ai", "Mistral"},
	{"cohere.com", "Cohere"}, {"cohere.ai", "Cohere"},
	{"perplexity.ai", "Perplexity"},
	{"deepseek.com", "DeepSeek"},
	{"huggingface.co", "Hugging Face"},
	{"githubcopilot.com", "GitHub Copilot"}, {"copilot-proxy.githubusercontent.com", "GitHub Copilot"},
	{"cursor.sh", "Cursor"},
	{"codeium.com", "Windsurf"}, {"windsurf.com", "Windsurf"},
	{"lyntway.com", "Lyntway"},
}

func aiVendor(host string) string {
	if _, known := matchAIHostName(host); !known {
		return ""
	}
	for _, d := range aiVendorDomains {
		if host == d.domain || strings.HasSuffix(host, "."+d.domain) {
			return d.vendor
		}
	}
	return ""
}
