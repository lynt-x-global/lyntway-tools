package tokenize

import (
	"sort"
	"strings"
	"sync"

	"github.com/lynt-x-global/lyntway-tools/detect"
)

// Restoring the substitutes no pattern can find.
//
// # What was wrong
//
// Most substitutes come from a reserved range and can be picked out of a
// reply by their shape: an address at tokenized.invalid, a card in the
// 9999 test BIN. A name cannot. "Keqzor Haqvane" is two made-up words, and
// nothing about them says a scope issued them. Neither can an address or
// a date of birth. Those were restored by RestoreAll, which lists the
// store and replaces whatever it finds — and which only the device agent
// called. The gateway restored by shape alone. So on an account whose
// model tier finds names, a request went out with the name substituted
// and the reply came back with the substitute still in it: the caller was
// handed an invented person in place of their own customer, streamed and
// buffered alike, while the card and the address beside it were put back.
//
// # Why not list the store
//
// The reported cause was that the database vault cannot be listed. It
// cannot, and it should not be: a vault holds every substitute an account
// has ever been issued, and replacing every one of them wherever its
// letters occur in a reply is both unbounded work on every reply and
// wrong — a word the model wrote for its own reasons would be rewritten
// because some other request, months ago, drew the same syllables.
//
// # What is done
//
// A reply can only hold substitutes that went out in its own request. So
// the scope a request is governed with remembers the shapeless substitutes
// it issues, and restoring through that same scope puts those back, and
// only those. Nothing is listed and nothing depends on what the vault is.
// The vault is still written, as for every substitute, and a later call
// that presents the substitute itself still resolves it.
//
// A name is also put back a word at a time, where the substitute has as
// many words as the original: a model that was told about "Keqzor Haqvane"
// goes on to write "Dear Keqzor", and that is the same person.

// issuedSet is the shapeless substitutes one exchange issued.
type issuedSet struct {
	mu sync.Mutex
	// values maps a substitute, or one word of one, to what it stands for.
	values map[string]string
	// order is the substitutes longest first, so a whole name is put back
	// before the first word of it.
	order []string
	// ours is every shapeless substitute this exchange issued, and each
	// word of a name among them, whether or not it can be put back: a
	// one-way account keeps nothing to restore, and its substitutes are
	// still its substitutes.
	ours map[string]bool
}

// own records that a substitute is this exchange's.
func (set *issuedSet) own(class detect.Class, token string) {
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.ours == nil {
		set.ours = map[string]bool{}
	}
	set.ours[token] = true
	if class == detect.ClassPersonName {
		for _, word := range strings.Fields(token) {
			set.ours[word] = true
		}
	}
}

func (set *issuedSet) isOurs(text string) bool {
	if set == nil {
		return false
	}
	set.mu.Lock()
	defer set.mu.Unlock()
	return set.ours[text]
}

func (set *issuedSet) note(class detect.Class, token, value string) {
	set.mu.Lock()
	defer set.mu.Unlock()
	if set.values == nil {
		set.values = map[string]string{}
	}
	add := func(token, value string) {
		if token == "" || token == value {
			return
		}
		if _, known := set.values[token]; known {
			// The first meaning stands: the whole substitute was noted
			// before any word of another could claim the same letters.
			return
		}
		set.values[token] = value
		set.order = append(set.order, token)
	}
	add(token, value)
	if class == detect.ClassPersonName {
		// Word for word, only where the words line up. A name of four
		// words has a substitute of three, and guessing which word went
		// where would put the wrong one back.
		tokenWords, valueWords := strings.Fields(token), strings.Fields(value)
		if len(tokenWords) > 1 && len(tokenWords) == len(valueWords) {
			for i := range tokenWords {
				add(tokenWords[i], valueWords[i])
			}
		}
	}
	sort.SliceStable(set.order, func(i, j int) bool {
		if len(set.order[i]) != len(set.order[j]) {
			return len(set.order[i]) > len(set.order[j])
		}
		return set.order[i] < set.order[j]
	})
}

// found is one substitute located in content, and what to put in its
// place.
type found struct {
	start, end int
	value      string
}

// in finds every issued substitute in content that does not overlap one of
// the ranges already taken, longest first.
func (set *issuedSet) in(content []byte, taken []found) []found {
	if set == nil {
		return nil
	}
	set.mu.Lock()
	defer set.mu.Unlock()
	if len(set.order) == 0 {
		return nil
	}
	text := string(content)
	var out []found
	overlaps := func(start, end int) bool {
		for _, f := range taken {
			if start < f.end && f.start < end {
				return true
			}
		}
		for _, f := range out {
			if start < f.end && f.start < end {
				return true
			}
		}
		return false
	}
	for _, token := range set.order {
		for from := 0; from < len(text); {
			at := strings.Index(text[from:], token)
			if at < 0 {
				break
			}
			start, end := from+at, from+at+len(token)
			from = end
			// A whole word or run of words, not letters inside a longer
			// one: "Keqzor" is put back, "Keqzoria" is somebody's own word.
			if (start > 0 && wordByte(text[start-1])) || (end < len(text) && wordByte(text[end])) {
				continue
			}
			if overlaps(start, end) {
				continue
			}
			out = append(out, found{start: start, end: end, value: set.values[token]})
		}
	}
	return out
}

// wordByte reports whether b continues a word: a letter, a digit, or any
// byte of a character outside ASCII.
func wordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b >= 0x80
}

// ForExchange returns a scope for one request and its reply.
//
// It issues the same substitutes as s and writes them to the same store.
// What it adds is memory for the length of the exchange: the substitutes
// it issues that no pattern can find are restored by its own Restore and
// RestoreMarking, and by nothing else. Make one per request; a scope
// shared between requests would put one caller's name back into
// another's reply.
func (s *Scope) ForExchange() *Scope {
	if s == nil {
		return nil
	}
	return &Scope{key: s.key, store: s.store, issued: &issuedSet{}}
}

// substitutes finds every substitute in content this scope can put back:
// the ones whose shape gives them away and the store knows, and the
// shapeless ones this exchange issued. Sorted, and never overlapping.
func (s *Scope) substitutes(content []byte) ([]found, error) {
	var out []found
	for _, m := range tokenPattern.FindAllIndex(content, -1) {
		value, ok, err := s.store.Get(string(content[m[0]:m[1]]))
		if err != nil {
			return nil, err
		}
		if !ok {
			// Not a substitute this scope issued, so it is ordinary
			// content that happens to look like one.
			continue
		}
		out = append(out, found{start: m[0], end: m[1], value: value})
	}
	out = append(out, s.issued.in(content, out)...)
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out, nil
}

// Substitutes reports where the substitutes this scope can put back sit in
// content, as [start, end) pairs in order.
//
// For a caller that releases content in pieces and must not cut one in
// two: half a substitute is not one, and goes out unrestored.
func (s *Scope) Substitutes(content []byte) [][2]int {
	if s == nil {
		return nil
	}
	subs, err := s.substitutes(content)
	if err != nil {
		return nil
	}
	out := make([][2]int, 0, len(subs))
	for _, f := range subs {
		out = append(out, [2]int{f.start, f.end})
	}
	return out
}

// IsSubstitute reports whether text is, in its entirety, a substitute:
// one from a reserved range, which its shape gives away, or a shapeless
// one this exchange issued.
//
// A substitute is never a finding. It is this service's own placeholder,
// from a range no issuer uses or an invented word no name is spelled
// like, and a detector that reads it as a card number or a person is
// reading our own handwriting back. A scope that keeps no mappings cannot
// restore one, so its replies come back full of them — and each was
// counted: 98 findings were recorded for 28 actions, none of which was
// anybody's data.
func (s *Scope) IsSubstitute(text string) bool {
	if IsToken(text) {
		return true
	}
	return s != nil && s.issued.isOurs(text)
}

// CountSubstitutes reports how many substitute-shaped strings are in
// content, counting the shapeless ones this exchange issued as well as
// those CountTokens finds. Zero means Restore would change nothing.
func (s *Scope) CountSubstitutes(content []byte) int {
	n := CountTokens(content)
	if s != nil {
		n += len(s.issued.in(content, nil))
	}
	return n
}
