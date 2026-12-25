package detect

import "testing"

// An address with letters outside ASCII is reported whole. Matched from
// the accent onward, a substitution left "expé" in the clear beside a
// dummy. Found on Gretel's independent corpus (bench/pii).
func TestAnAddressWithAccentsIsReportedWhole(t *testing.T) {
	rs := Default()
	for _, c := range []struct{ text, want string }{
		{"mailto:expéditeur@transatlantique.fr) DESTINATAIRE", "expéditeur@transatlantique.fr"},
		{"Aan: josé.núñez@ejemplo.es,", "josé.núñez@ejemplo.es"},
		{"от: сальва@пример.com.", "сальва@пример.com"},
		{"plain jordan.sample@example.com here", "jordan.sample@example.com"},
	} {
		var got []string
		for _, sp := range rs.Scan([]byte(c.text)) {
			if sp.Class == ClassEmail {
				got = append(got, c.text[sp.Start:sp.End])
			}
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%q: reported %q, want %q", c.text, got, c.want)
		}
	}
	// What was refused before still is: the user part of a URL is not an
	// address anybody writes to.
	for _, c := range []string{
		"postgres://user:pw@db.example.com/app",
		"amqp://wörker@rabbit.example.com",
		"user@host.example.com:5432",
	} {
		for _, sp := range rs.Scan([]byte(c)) {
			if sp.Class == ClassEmail {
				t.Errorf("%q: reported %q as an address", c, c[sp.Start:sp.End])
			}
		}
	}
}
