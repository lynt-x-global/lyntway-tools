package detect

import "testing"

// The last twelve digits of a spaced card number or IBAN are not an Aadhaar
// number, however often Verhoeff happens to pass on them. Found on Gretel's
// independent corpus (bench/pii): "1234 [5678 1234 5678]" and
// "ES91 0049 1022 [9421 1002 3456]" were reported as Aadhaar numbers.
func TestAnAadhaarShapeInsideALongerNumberIsNotAnAadhaarNumber(t *testing.T) {
	rs := Default()
	const value = "2345 6789 0124" // passes Verhoeff
	if !validVerhoeff(value) {
		t.Fatal("the fixture no longer passes Verhoeff; pick another")
	}
	has := func(content string) bool {
		for _, sp := range rs.Scan([]byte(content)) {
			if sp.Class == ClassINAadhaar {
				return true
			}
		}
		return false
	}
	for _, c := range []string{
		"Aadhaar: " + value,
		"my aadhaar is " + value + " thanks",
		value,
	} {
		if !has(c) {
			t.Errorf("an Aadhaar number on its own was missed: %q", c)
		}
	}
	for _, c := range []string{
		"card 1111 " + value,      // the tail of a spaced 16-digit number
		"IBAN ES91 0049 " + value, // the tail of a spaced IBAN
		"ref 77-" + value,         // after a hyphenated group
		"card " + value + " 9876", // a group after it, as before
	} {
		if has(c) {
			t.Errorf("an Aadhaar number was reported inside a longer number: %q", c)
		}
	}
}

// A twelve-digit timestamp in an EDI or SWIFT message is not an Aadhaar
// number, however often it passes Verhoeff.
func TestATimestampIsNotAnAadhaarNumber(t *testing.T) {
	rs := Default()
	const ts = "202101010000"
	if !validVerhoeff(ts) {
		t.Fatal("the fixture no longer passes Verhoeff; pick another timestamp that does")
	}
	for _, sp := range rs.Scan([]byte("DTM+137:" + ts + ":" + ts + " NAD+BY")) {
		if sp.Class == ClassINAadhaar {
			t.Errorf("a timestamp was reported as an Aadhaar number at byte %d", sp.Start)
		}
	}
	// Spaced, as an Aadhaar number is printed, it is still one.
	if !validAadhaar("2021 0101 0000") {
		t.Error("a spaced number that passes Verhoeff was refused for looking like a date")
	}
}
