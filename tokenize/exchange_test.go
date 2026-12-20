package tokenize

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/detect"
)

// The substitutes no pattern can find: a name, an address, a date of
// birth. A gateway reply came back with them still in it, so a caller was
// handed an invented person in place of their own customer. All of these
// names are made up.

const (
	theirName    = "Jordan Sample"
	theirAddress = "14 Marine Drive, Mumbai"
	theirCard    = "4111 1111 1111 1111"
)

func exchangeKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func substitute(t *testing.T, s *Scope, class detect.Class, value string) string {
	t.Helper()
	token, err := s.Tokenize(class, value)
	if err != nil {
		t.Fatal(err)
	}
	if token == value {
		t.Fatalf("%q was not substituted", value)
	}
	return token
}

// A name, an address and a card go out substituted and all three come
// back, through the scope the request was governed with.
func TestAnExchangePutsBackTheSubstitutesNoPatternCanFind(t *testing.T) {
	base, err := NewScope(exchangeKey(t), NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	exchange := base.ForExchange()
	name := substitute(t, exchange, detect.ClassPersonName, theirName)
	address := substitute(t, exchange, detect.ClassLocation, theirAddress)
	card := substitute(t, exchange, detect.ClassCreditCard, theirCard)
	if IsToken(name) || IsToken(address) {
		t.Fatalf("this test assumes a name and an address have no shape to find them by: %q, %q", name, address)
	}

	reply := "Invoice for " + name + " at " + address + ", card " + card + "."
	restored, marks, err := exchange.RestoreMarking([]byte(reply))
	if err != nil {
		t.Fatal(err)
	}
	if want := "Invoice for " + theirName + " at " + theirAddress + ", card " + theirCard + "."; string(restored) != want {
		t.Errorf("restored %q\n    want %q", restored, want)
	}
	// Each value is marked where it landed, so a detector reading the
	// restored text can tell it from one the far end introduced.
	if len(marks) != 3 {
		t.Fatalf("%d values marked as restored, want 3: %+v", len(marks), marks)
	}
	for i, want := range []string{theirName, theirAddress, theirCard} {
		if got := string(restored[marks[i].Start:marks[i].End]); got != want {
			t.Errorf("mark %d covers %q, want %q", i, got, want)
		}
	}
	if n := exchange.CountSubstitutes([]byte(reply)); n != 3 {
		t.Errorf("CountSubstitutes = %d, want 3", n)
	}
	if got, _ := exchange.Restore([]byte(reply)); string(got) != string(restored) {
		t.Errorf("Restore and RestoreMarking disagree: %q", got)
	}

	// The scope shared by every request restores by shape only, as it
	// always has: it holds nothing about any one exchange.
	shared, _ := base.Restore([]byte(reply))
	if !strings.Contains(string(shared), name) || strings.Contains(string(shared), card) {
		t.Errorf("the shared scope restored %q", shared)
	}
	// And the vault still resolves the substitute itself, for whoever
	// presents it later.
	if value, ok, _ := base.Detokenize(name); !ok || value != theirName {
		t.Errorf("the vault does not hold the name's substitute: %q %v", value, ok)
	}
}

// One exchange does not put back another's. A scope shared between
// requests would write one caller's customer into another caller's reply.
func TestOneExchangeDoesNotRestoreAnothers(t *testing.T) {
	base, _ := NewScope(exchangeKey(t), NewMemoryStore())
	first, second := base.ForExchange(), base.ForExchange()
	name := substitute(t, first, detect.ClassPersonName, theirName)

	if got, _ := second.Restore([]byte("Dear " + name + ",")); string(got) != "Dear "+name+"," {
		t.Errorf("an exchange that never issued it restored the name: %q", got)
	}
	if got, _ := first.Restore([]byte("Dear " + name + ",")); string(got) != "Dear "+theirName+"," {
		t.Errorf("the exchange that issued it did not: %q", got)
	}
}

// A model told about "Keltor Harane" goes on to write "Dear Keltor". That
// is the same person, and each word of a name is put back as the word it
// stood for — but only whole words, and only where the words line up.
func TestANameIsPutBackAWordAtATime(t *testing.T) {
	base, _ := NewScope(exchangeKey(t), NewMemoryStore())
	exchange := base.ForExchange()
	name := substitute(t, exchange, detect.ClassPersonName, theirName)
	words := strings.Fields(name)
	if len(words) != 2 {
		t.Fatalf("the substitute for a two-word name has %d words: %q", len(words), name)
	}

	got, _ := exchange.Restore([]byte("Dear " + words[0] + ", thank you. Regards to the " + words[1] + " family. — " + name))
	if want := "Dear Jordan, thank you. Regards to the Sample family. — " + theirName; string(got) != want {
		t.Errorf("restored %q\n    want %q", got, want)
	}

	// Letters inside a longer word are somebody's own word.
	inside := "The " + words[0] + "ian method, and un" + words[1] + "."
	if got, _ := exchange.Restore([]byte(inside)); string(got) != inside {
		t.Errorf("a substitute was put back inside a longer word: %q", got)
	}

	// Four words become a substitute of three, and there is no telling
	// which word went where: the whole is put back, a single word is not.
	long := substitute(t, exchange, detect.ClassPersonName, "Maria Elena Vasquez Ortega")
	one := strings.Fields(long)[0]
	if got, _ := exchange.Restore([]byte("To " + long + ".")); string(got) != "To Maria Elena Vasquez Ortega." {
		t.Errorf("the whole name was not put back: %q", got)
	}
	if words[0] != one {
		if got, _ := exchange.Restore([]byte("Dear " + one + ",")); string(got) != "Dear "+one+"," {
			t.Errorf("one word of a name whose words do not line up was guessed at: %q", got)
		}
	}
}

// Nothing is remembered on a one-way scope: there is nothing to put back,
// and remembering it would be keeping the value the account asked not to
// have kept.
func TestAOneWayExchangeRemembersNothing(t *testing.T) {
	base, _ := NewScope(exchangeKey(t), DiscardStore{})
	exchange := base.ForExchange()
	name := substitute(t, exchange, detect.ClassPersonName, theirName)
	if got, _ := exchange.Restore([]byte("Dear " + name + ",")); strings.Contains(string(got), "Jordan") {
		t.Errorf("a one-way scope put a value back: %q", got)
	}
	if n := exchange.CountSubstitutes([]byte(name)); n != 0 {
		t.Errorf("a one-way scope counts %d substitutes it could restore", n)
	}
}

// Substitutes reports where each one sits, for a caller that releases
// content in pieces and must not cut one in two.
func TestSubstitutesSaysWhereEachOneSits(t *testing.T) {
	base, _ := NewScope(exchangeKey(t), NewMemoryStore())
	exchange := base.ForExchange()
	name := substitute(t, exchange, detect.ClassPersonName, theirName)
	card := substitute(t, exchange, detect.ClassCreditCard, theirCard)
	content := "x " + card + " y " + name + " z"
	got := exchange.Substitutes([]byte(content))
	if len(got) != 2 || content[got[0][0]:got[0][1]] != card || content[got[1][0]:got[1][1]] != name {
		t.Errorf("Substitutes = %v in %q", got, content)
	}
}
