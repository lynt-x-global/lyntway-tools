package detect

import "testing"

// There was no IPv6 rule: 0 of 134 labelled addresses on Gretel's
// independent corpus (bench/pii). The things that look like one and are
// not — a clock, a MAC address, a C++ scope, a bare "::" — must stay
// unreported, because this rule decides by netip.ParseAddr, not by shape.
func TestIPv6AddressesAreFoundAndLookalikesAreNot(t *testing.T) {
	rs := Default()
	find := func(text string) []string {
		var out []string
		for _, sp := range rs.Scan([]byte(text)) {
			if sp.Class == ClassIPv4 {
				out = append(out, text[sp.Start:sp.End])
			}
		}
		return out
	}
	for text, want := range map[string]string{
		"client 2001:db8:85a3::8a2e:370:7334 connected": "2001:db8:85a3::8a2e:370:7334",
		"from 5c19:7bd9:66cb:7d46:ce6e:48e0:ba27:a1c3.": "5c19:7bd9:66cb:7d46:ce6e:48e0:ba27:a1c3",
		"peer fe80::1ff:fe23:4567:890a%eth0 up":         "fe80::1ff:fe23:4567:890a%eth0",
		"(2001:db8::1)":                                 "2001:db8::1",
	} {
		got := find(text)
		if len(got) != 1 || got[0] != want {
			t.Errorf("%q: found %q, want %q", text, got, want)
		}
	}
	for _, text := range []string{
		"meeting at 12:30:45 today",
		"mac aa:bb:cc:dd:ee:ff on eth0",
		"use std::string and a::b",
		"the :: operator",
		"see http://[2001:db8::1]:8080/path",
		"mapped ::ffff:192.0.2.1 too",
		"ratio 1:2:3",
	} {
		for _, got := range find(text) {
			if got != "192.0.2.1" { // the IPv4 rule may report the v4 part
				t.Errorf("%q: reported %q as an IPv6 address", text, got)
			}
		}
	}
}
