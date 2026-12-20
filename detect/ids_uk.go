package detect

import "strings"

// Identifiers issued in the United Kingdom, beside the NINO in rules.go.
// See ids_global.go for the rules every one of these follows. A UK passport
// is nine digits, the same as a US one, so it is found by the generic
// passport rule and reported without a country.

const (
	ClassUKNHS            Class = "pii.uk_nhs"
	ClassUKUTR            Class = "pii.uk_utr"
	ClassUKDriversLicense Class = "pii.uk_drivers_license"
)

func registerUK() {
	registerIDClass(ClassUKNHS, "UK NHS number", "medical")
	registerIDClass(ClassUKUTR, "UK Unique Taxpayer Reference", "id")
	registerIDClass(ClassUKDriversLicense, "UK driving licence number", "id")
}

func ukIDRules() []Rule {
	return []Rule{
		// The NHS number: ten digits, the last a mod-11 check over weights
		// 10..2, with a check of ten never issued. Written 3-3-4 it is
		// exactly a North American phone number, which is why the name is
		// required and why the priority puts it above the phone rules: the
		// text calls it an NHS number, and the checksum agrees.
		cuedRule("uk-nhs-labelled", ClassUKNHS,
			cueSet{fold: []string{"nhs", "national health service", "health service number", "chi number"}},
			`\d{3}[ \-]?\d{3}[ \-]?\d{4}`, validNHS, ConfidenceExact, prioCuedChecked),

		// The Unique Taxpayer Reference: ten digits, the first a check over
		// the other nine. HMRC sometimes prints a K after it.
		cuedRule("uk-utr-labelled", ClassUKUTR,
			cueSet{fold: []string{"unique taxpayer reference", "unique tax reference", "taxpayer reference", "self assessment", "self-assessment", "utr"}},
			`\d{5} ?\d{5}K?`, validUTR, ConfidenceExact, prioCuedChecked),

		// The DVLA licence number: five characters of surname padded with
		// 9s, the birth date encoded with fifty added to the month for
		// women and the decade and year split around it, two initials, an
		// arbitrary digit and two check letters whose computation the DVLA
		// does not publish. The birth date and the padding are checked, and
		// that structure is distinctive enough to stand alone: Purview
		// fires on it without a keyword too.
		//
		// The prefilter is the month's first digit, which can only be 0, 1,
		// 5 or 6: every match holds one of them, and prose with no digits
		// at all — most prompts — skips a pattern that otherwise runs over
		// every byte.
		formRule("uk-drivers-license", ClassUKDriversLicense,
			`[A-Z][A-Z9]{4} ?\d[0156]\d[0-3]\d\d ?[A-Z][A-Z9]\d[A-Z]{2}`, validUKDL, ConfidenceHigh, prioFormChecked,
			"0", "1", "5", "6"),
	}
}

func validNHS(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 10 || allSame(d) {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += (10 - i) * int(d[i]-'0')
	}
	check := 11 - sum%11
	if check == 11 {
		check = 0
	}
	return check != 10 && check == int(d[9]-'0')
}

// validUTR is HMRC's check: weights 6,7,8,9,10,5,4,3,2 over the last nine
// digits, the remainder mod 11 indexing "21987654321".
func validUTR(s string) bool {
	d, ok := onlyDigits(strings.TrimSuffix(s, "K"))
	if !ok || len(d) != 10 || allSame(d) {
		return false
	}
	weights := [...]int{6, 7, 8, 9, 10, 5, 4, 3, 2}
	sum := 0
	for i, w := range weights {
		sum += w * int(d[1+i]-'0')
	}
	return "21987654321"[sum%11] == d[0]
}

func validUKDL(s string) bool {
	v := strings.ReplaceAll(s, " ", "")
	if len(v) != 16 {
		return false
	}
	// The surname is letters, then nothing but the 9s that pad it.
	if pad := strings.IndexByte(v[:5], '9'); pad >= 0 && strings.Trim(v[pad:5], "9") != "" {
		return false
	}
	month := num(v[6:8])
	if month > 50 {
		month -= 50
	}
	year := 1900 + num(v[5:6])*10 + num(v[10:11])
	return validDate(year, month, num(v[8:10])) || validDate(year+100, month, num(v[8:10]))
}
