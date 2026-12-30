package panel

import (
	"strings"
	"testing"
)

// The section is printed into both published reports, so the wording rules
// that hold for the site hold here: no comparative detection claim, no
// certification, nothing that reads as a promise of future work.
func TestTheMethodMakesNoClaimItCannotBack(t *testing.T) {
	md := strings.ToLower(Markdown("bench/detect"))
	for _, banned := range []string{"better than", "outperform", "beats", "certified", "coming soon", "best-in-class", "industry-leading"} {
		if strings.Contains(md, banned) {
			t.Errorf("method section says %q", banned)
		}
	}
	for _, must := range []string{"publishes its own numbers only", "reported separately", "not confirmed"} {
		if !strings.Contains(md, must) {
			t.Errorf("method section no longer says %q", must)
		}
	}
}
