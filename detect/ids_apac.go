package detect

import "strings"

// Identifiers issued in Asia and the Pacific. See ids_global.go for the
// rules every one of these follows.

const (
	ClassSGNRIC           Class = "pii.sg_nric"
	ClassAUTFN            Class = "pii.au_tfn"
	ClassAUMedicare       Class = "pii.au_medicare"
	ClassAUABN            Class = "pii.au_abn"
	ClassAUACN            Class = "pii.au_acn"
	ClassNZIRD            Class = "pii.nz_ird"
	ClassNZNHI            Class = "pii.nz_nhi"
	ClassJPMyNumber       Class = "pii.jp_my_number"
	ClassJPResidenceCard  Class = "pii.jp_residence_card"
	ClassJPDriversLicense Class = "pii.jp_drivers_license"
	ClassKRRRN            Class = "pii.kr_rrn"
	ClassHKID             Class = "pii.hk_hkid"
	ClassTWNationalID     Class = "pii.tw_national_id"
	ClassPHPhilSys        Class = "pii.ph_philsys"
	ClassPHUMID           Class = "pii.ph_umid"
	ClassIDNIK            Class = "pii.id_nik"
	ClassMYMyKad          Class = "pii.my_mykad"
	ClassTHNationalID     Class = "pii.th_national_id"
	ClassINGSTIN          Class = "pii.in_gstin"
	ClassINVoterID        Class = "pii.in_voter_id"
	ClassINDriversLicense Class = "pii.in_drivers_license"
)

func registerAPAC() {
	registerIDClass(ClassSGNRIC, "Singapore NRIC or FIN", "id")
	registerIDClass(ClassAUTFN, "Australian Tax File Number", "id")
	registerIDClass(ClassAUMedicare, "Australian Medicare card number", "medical")
	registerIDClass(ClassAUABN, "Australian Business Number", "id")
	registerIDClass(ClassAUACN, "Australian Company Number", "id")
	registerIDClass(ClassNZIRD, "New Zealand IRD number", "id")
	registerIDClass(ClassNZNHI, "New Zealand National Health Index number", "medical")
	registerIDClass(ClassJPMyNumber, "Japanese My Number", "id")
	registerIDClass(ClassJPResidenceCard, "Japanese residence card number", "id")
	registerIDClass(ClassJPDriversLicense, "Japanese driver's licence number", "id")
	registerIDClass(ClassKRRRN, "South Korean resident registration number", "id")
	registerIDClass(ClassHKID, "Hong Kong identity card number", "id")
	registerIDClass(ClassTWNationalID, "Taiwanese national identification number", "id")
	registerIDClass(ClassPHPhilSys, "Philippine national ID number (PhilSys)", "id")
	registerIDClass(ClassPHUMID, "Philippine UMID number", "id")
	registerIDClass(ClassIDNIK, "Indonesian national identity number (NIK)", "id")
	registerIDClass(ClassMYMyKad, "Malaysian identity card number (MyKad)", "id")
	registerIDClass(ClassTHNationalID, "Thai national identification number", "id")
	registerIDClass(ClassINGSTIN, "Indian GST number (GSTIN)", "id")
	registerIDClass(ClassINVoterID, "Indian voter ID (EPIC)", "id")
	registerIDClass(ClassINDriversLicense, "Indian driving licence number", "id")
}

func apacIDRules() []Rule {
	// "IC" and "FIN" are matched in capitals only, which is how a form
	// prints them; folded, they are inside "ignore" and "final".
	nricCues := cueSet{fold: []string{"nric", "foreign identification number", "identity card", "身份证", "身份證"}, exact: []string{"FIN", "IC"}}

	return []Rule{
		// --- Singapore -------------------------------------------------

		// NRIC (S, T) and FIN (F, G): a series letter, seven digits, and a
		// check letter from weights 2,7,6,5,4,3,2, four added for the
		// series issued from 2000, and one of two eleven-letter tables.
		//
		// Purview matches this shape with no keyword. It is not matched
		// here without one: a letter, seven digits and a letter is also an
		// order, ticket or part number, and one in eleven of those passes
		// the check letter. Singapore forms print "NRIC" beside it.
		cuedRule("sg-nric-labelled", ClassSGNRIC, nricCues, `[STFG]\d{7}[A-Z]`, validNRIC, ConfidenceExact, prioCuedChecked),

		// The M series of FINs, issued since 1 January 2022. ICA has not
		// published its check-letter table and the ones that circulate
		// disagree, so it is matched beside its name and nothing is claimed
		// about the letter: High, not Exact.
		cuedRule("sg-fin-m-labelled", ClassSGNRIC, nricCues, `M\d{7}[A-Z]`, plausibleMFIN, ConfidenceHigh, prioCued),

		// --- Australia -------------------------------------------------

		// The Tax File Number: nine digits, weights
		// 1,4,3,7,5,8,6,9,10, the total divisible by eleven. One in eleven
		// nine-digit runs passes, so its name is required.
		cuedRule("au-tfn-labelled", ClassAUTFN,
			cueSet{fold: []string{"tfn", "tax file number", "tax file no", "tax file"}},
			`\d{3}[ \-]?\d{3}[ \-]?\d{3}`, validTFN, ConfidenceExact, prioCuedChecked),

		// The Medicare card number: ten digits, the first 2 to 6, the ninth
		// a check over the eight before it, the tenth the card's issue
		// number, and sometimes an eleventh, the holder's position on the
		// card.
		cuedRule("au-medicare-labelled", ClassAUMedicare,
			cueSet{fold: []string{"medicare"}},
			`[2-6]\d{3}[ \-]?\d{5}[ \-]?\d(?:[ \-/]?\d)?`, validAUMedicare, ConfidenceExact, prioCuedChecked),

		// The ABN and ACN identify businesses and are on every Australian
		// invoice. Both carry checksums — mod 89 and a complement mod 10 —
		// and both are recorded, not substituted.
		cuedRule("au-abn-labelled", ClassAUABN,
			cueSet{fold: []string{"abn", "australian business number", "a.b.n"}},
			`\d{2}[ \-]?\d{3}[ \-]?\d{3}[ \-]?\d{3}`, validABN, ConfidenceModerate, prioBusiness),
		cuedRule("au-acn-labelled", ClassAUACN,
			cueSet{fold: []string{"acn", "australian company number", "a.c.n"}},
			`\d{3}[ \-]?\d{3}[ \-]?\d{3}`, validACN, ConfidenceModerate, prioBusiness),

		// --- New Zealand -----------------------------------------------

		// The IRD number: eight or nine digits with a mod-11 check, and a
		// second set of weights when the first gives ten.
		cuedRule("nz-ird-labelled", ClassNZIRD,
			cueSet{fold: []string{"ird", "inland revenue"}},
			`\d{2,3}[ \-]?\d{3}[ \-]?\d{3}`, validIRD, ConfidenceExact, prioCuedChecked),

		// The National Health Index number, in both formats: AAANNNC with a
		// mod-11 check digit, and AAANNAX — issued from July 2026 — with a
		// mod-23 check letter. Three letters and four digits is a car
		// registration as often as anything, so its name is required.
		cuedRule("nz-nhi-labelled", ClassNZNHI,
			cueSet{fold: []string{"nhi", "national health index"}},
			`[A-HJ-NP-Z]{3}\d{2}(?:\d{2}|[A-HJ-NP-Z]{2})`, validNHI, ConfidenceExact, prioCuedChecked),

		// --- Japan -----------------------------------------------------

		// My Number, the Individual Number: twelve digits, the last a
		// mod-11 check. Twelve digits in fours is also an Aadhaar number,
		// so the Japanese or English name is required.
		cuedRule("jp-my-number-labelled", ClassJPMyNumber,
			cueSet{fold: []string{"my number", "mynumber", "individual number", "マイナンバー", "個人番号"}},
			`\d{4}[ \-]?\d{4}[ \-]?\d{4}`, validMyNumber, ConfidenceExact, prioCuedChecked),

		// The residence card a foreign resident carries: two letters, eight
		// digits, two letters. Its check characters are not published.
		cuedRule("jp-residence-card-labelled", ClassJPResidenceCard,
			cueSet{fold: []string{"residence card", "zairyu", "在留カード", "在留カード番号", "特別永住者証明書"}},
			`[A-Z]{2}\d{8}[A-Z]{2}`, plausibleResidenceCard, ConfidenceHigh, prioCued),

		// A Japanese driving licence number, twelve digits, beside the
		// Japanese word for one. Beside the English word it is the generic
		// licence rule's.
		cuedRule("jp-drivers-license-labelled", ClassJPDriversLicense,
			cueSet{fold: []string{"運転免許証", "運転免許", "免許証番号", "免許証"}},
			`\d{12}`, plausibleDigits, ConfidenceHigh, prioCued),

		// --- South Korea -----------------------------------------------

		// The resident registration number: YYMMDD, a hyphen, a digit for
		// sex and century, six more. Numbers issued before October 2020
		// end in a mod-11 check digit; numbers issued since have a random
		// tail and no check, so the check is required only where the birth
		// date says the number predates the change (see validRRN), and the
		// name is required. The written form alone is not enough either:
		// YYMMDD-NNNNNNN is how Korean and Japanese shops number their
		// orders.
		//
		// Above the card rule: thirteen digits split six and seven pass
		// Luhn one time in ten, and no card is printed in that grouping.
		cuedRule("kr-rrn-labelled", ClassKRRRN,
			cueSet{fold: []string{"주민등록번호", "주민번호", "외국인등록번호", "resident registration number", "resident registration no", "jumin", "rrn"}},
			`\d{6}-?[1-8]\d{6}`, validRRN, ConfidenceHigh, 81),

		// --- Hong Kong -------------------------------------------------

		// The HKID: one or two letters, six digits, and a check character
		// from weights 9..2, letters valued 10 to 35 and a missing second
		// letter valued 36, printed with the check in brackets or without.
		// Even bracketed it needs its name: one form or reference code of
		// that shape in eleven passes the check, and the generated business
		// text in ids_test.go found them at exactly that rate.
		cuedRule("hk-hkid-labelled", ClassHKID,
			cueSet{fold: []string{"hkid", "hong kong identity", "hong kong id", "hk identity card", "香港身份證", "身份證號碼"}},
			`[A-Z]{1,2}\d{6}(?:\([0-9A]\)|[0-9A])`, validHKID, ConfidenceExact, prioCuedChecked),

		// --- Taiwan ----------------------------------------------------

		// The national ID and, since 2021, the resident certificate (ARC)
		// in the same shape: a letter for the place of registration, a
		// digit for sex (8 or 9 for a resident), seven digits and a check
		// digit, the letter expanded to two digits before weighting.
		cuedRule("tw-national-id-labelled", ClassTWNationalID,
			cueSet{fold: []string{"身分證", "身份證", "統一證號", "居留證", "national id", "taiwan id", "roc id", "resident certificate", "arc number", "arc no"}},
			`[A-Z][1289]\d{8}`, validTWID, ConfidenceExact, prioCuedChecked),

		// --- Philippines -----------------------------------------------

		// PhilSys numbers (the sixteen-digit PSN and PCN) have no published
		// check, and sixteen digits in fours is a card number; the card
		// rule outranks this one, so a Luhn-valid card stays a card. The
		// UMID's common reference number is twelve digits in a 4-7-1
		// grouping. Both need their names; "CRN" alone is not one, because
		// in Britain it is a company registration number.
		cuedRule("ph-philsys-labelled", ClassPHPhilSys,
			cueSet{fold: []string{"philsys", "phil id", "philid", "philippine identification", "philippine national id"}, exact: []string{"PSN", "PCN"}},
			`\d{4}[ \-]?\d{4}[ \-]?\d{4}[ \-]?\d{4}`, plausibleDigits, ConfidenceHigh, prioCued),
		cuedRule("ph-umid-labelled", ClassPHUMID,
			cueSet{fold: []string{"umid", "unified multi-purpose", "common reference number"}},
			`\d{4}-?\d{7}-?\d`, plausibleDigits, ConfidenceHigh, prioCued),

		// --- Indonesia -------------------------------------------------

		// The NIK: two digits of province, four of regency and district,
		// the birth date with forty added to the day for women, and a
		// serial. No check digit, so the province and the date are
		// checked and its name is required.
		cuedRule("id-nik-labelled", ClassIDNIK,
			cueSet{fold: []string{"nik", "ktp", "nomor induk kependudukan", "kartu tanda penduduk", "e-ktp"}},
			`\d{16}`, validNIK, ConfidenceHigh, prioCued),

		// --- Malaysia --------------------------------------------------

		// MyKad: YYMMDD, a two-digit place of birth, four digits. No check
		// digit, so a valid date and a place code the National Registration
		// Department issues are what is checked, and the card's name is
		// required: a date-prefixed ticket number wears the same dashes.
		cuedRule("my-mykad-labelled", ClassMYMyKad,
			cueSet{fold: []string{"mykad", "kad pengenalan", "no. kp", "no kp", "nric", "i/c"}, exact: []string{"IC"}},
			`\d{6}-?\d{2}-?\d{4}`, validMyKad, ConfidenceHigh, prioCued),

		// --- Thailand --------------------------------------------------

		// Thirteen digits, the last a mod-11 check. Written in its 1-4-5-2-1
		// grouping it stands alone; bare, its Thai or English name is
		// required.
		formRule("th-national-id", ClassTHNationalID, `[1-8]-\d{4}-\d{5}-\d{2}-\d`, validThaiID, ConfidenceExact, 82, "-"),
		cuedRule("th-national-id-labelled", ClassTHNationalID,
			cueSet{fold: []string{"เลขประจำตัวประชาชน", "บัตรประชาชน", "เลขบัตรประชาชน", "thai id", "thai national id", "citizen id"}},
			`[1-8][ \-]?\d{4}[ \-]?\d{5}[ \-]?\d{2}[ \-]?\d`, validThaiID, ConfidenceExact, prioCuedChecked),

		// --- India -----------------------------------------------------

		// The GSTIN: a state code, the holder's PAN, an entity number, a Z
		// and a mod-36 check character. Every structural part is checked,
		// so it stands alone; it is public and printed on every GST
		// invoice, so it is recorded, not substituted.
		formRule("in-gstin", ClassINGSTIN, `\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]`, validGSTIN, ConfidenceModerate, prioBusiness, "Z"),

		// The voter ID (EPIC): three letters and seven digits, the digits
		// Luhn-checked. Beside its name.
		cuedRule("in-voter-id-labelled", ClassINVoterID,
			cueSet{fold: []string{"voter id", "voter card", "voter's id", "voters id", "electoral photo identity", "election card", "मतदाता"}, exact: []string{"EPIC"}},
			`[A-Z]{3}\d{7}`, validEPIC, ConfidenceExact, prioCuedChecked),

		// The driving licence: a state code, a two-digit RTO, the year of
		// issue and a seven-digit serial. The state code and the year are
		// checked; the words for a licence are required.
		cuedRule("in-drivers-license-labelled", ClassINDriversLicense, driversLicenseCues,
			`[A-Z]{2}[ \-]?\d{2}[ \-]?(?:19|20)\d{2}[ \-]?\d{7}`, validINDL, ConfidenceHigh, prioCued+1),
	}
}

// validNRIC computes the check letter for the S, T, F and G series.
func validNRIC(s string) bool {
	if len(s) != 9 || allSame(s[1:8]) {
		return false
	}
	weights := [...]int{2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i, w := range weights {
		sum += w * int(s[1+i]-'0')
	}
	table := "JZIHGFEDCBA"
	switch s[0] {
	case 'T':
		sum += 4
	case 'F':
		table = "XWUTRQPNMLK"
	case 'G':
		sum += 4
		table = "XWUTRQPNMLK"
	}
	return table[sum%11] == s[8]
}

func plausibleMFIN(s string) bool { return len(s) == 9 && !allSame(s[1:8]) }

// validTFN is the nine-digit form every TFN issued for decades has taken.
// The old eight-digit numbers are not matched: sources disagree on their
// weights, and a rule that might be wrong about a checksum is a rule that
// might report a random number as verified.
func validTFN(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 9 || allSame(d) {
		return false
	}
	weights := [...]int{1, 4, 3, 7, 5, 8, 6, 9, 10}
	sum := 0
	for i, w := range weights {
		sum += w * int(d[i]-'0')
	}
	return sum%11 == 0
}

// validAUMedicare is weights 1,3,7,9,1,3,7,9 over the first eight digits,
// mod 10, against the ninth.
func validAUMedicare(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || (len(d) != 10 && len(d) != 11) || allSame(d[:8]) {
		return false
	}
	weights := [...]int{1, 3, 7, 9, 1, 3, 7, 9}
	sum := 0
	for i, w := range weights {
		sum += w * int(d[i]-'0')
	}
	return sum%10 == int(d[8]-'0')
}

// validABN subtracts one from the first digit, weights
// 10,1,3,5,7,9,11,13,15,17,19, and requires the total divisible by 89.
func validABN(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 11 || d[0] == '0' {
		return false
	}
	weights := [...]int{10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19}
	sum := 0
	for i, w := range weights {
		v := int(d[i] - '0')
		if i == 0 {
			v--
		}
		sum += w * v
	}
	return sum%89 == 0
}

// validACN weights the first eight digits 8..1; the check is the complement
// of the total mod 10.
func validACN(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 9 || allSame(d) {
		return false
	}
	sum := 0
	for i := 0; i < 8; i++ {
		sum += (8 - i) * int(d[i]-'0')
	}
	return (10-sum%10)%10 == int(d[8]-'0')
}

// validIRD is Inland Revenue's check, padded to eight digits before the
// check digit, within the range IRD issues.
func validIRD(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || (len(d) != 8 && len(d) != 9) {
		return false
	}
	n := num(d)
	if n <= 10000000 || n >= 150000000 {
		return false
	}
	body := strings.Repeat("0", 9-len(d)) + d[:len(d)-1]
	check := func(weights [8]int) int {
		sum := 0
		for i, w := range weights {
			sum += w * int(body[i]-'0')
		}
		return (11 - sum%11) % 11
	}
	c := check([8]int{3, 2, 7, 6, 5, 4, 3, 2})
	if c == 10 {
		c = check([8]int{7, 4, 3, 2, 5, 2, 7, 6})
		if c == 10 {
			return false
		}
	}
	return c == int(d[len(d)-1]-'0')
}

// nhiValue is a character's value in the NHI check: digits as themselves,
// letters 1 to 24 with I and O left out.
func nhiValue(c byte) int {
	if c >= '0' && c <= '9' {
		return int(c - '0')
	}
	v := int(c-'A') + 1
	if c > 'I' {
		v--
	}
	if c > 'O' {
		v--
	}
	return v
}

// validNHI is HISO 10046: weights 7..2 over the first six characters; the
// old format's check digit is (11 - sum mod 11) mod 10, with a remainder of
// zero never issued, and the new format's check letter has the value
// 23 - sum mod 23. Numbers beginning Z are the standard's test range.
func validNHI(s string) bool {
	if len(s) != 7 || s[0] == 'Z' {
		return false
	}
	sum := 0
	for i := 0; i < 6; i++ {
		sum += (7 - i) * nhiValue(s[i])
	}
	last := s[6]
	if last >= '0' && last <= '9' {
		if s[5] < '0' || s[5] > '9' || sum%11 == 0 {
			return false
		}
		return (11-sum%11)%10 == int(last-'0')
	}
	if s[5] >= '0' && s[5] <= '9' {
		return false
	}
	return 23-sum%23 == nhiValue(last)
}

// validMyNumber is weights 6,5,4,3,2,7,6,5,4,3,2 over the first eleven
// digits; the check is eleven less the remainder, or zero when the
// remainder is 0 or 1.
func validMyNumber(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 12 || allSame(d) {
		return false
	}
	weights := [...]int{6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i, w := range weights {
		sum += w * int(d[i]-'0')
	}
	r := sum % 11
	check := 0
	if r > 1 {
		check = 11 - r
	}
	return check == int(d[11]-'0')
}

func plausibleResidenceCard(s string) bool { return len(s) == 12 && !allSame(s[2:10]) }

// rrnDate checks the birth date against the century the seventh digit
// names: 1, 2, 5 and 6 are the 1900s, 3, 4, 7 and 8 the 2000s.
func rrnDate(d string) bool {
	year := 1900
	if strings.IndexByte("3478", d[6]) >= 0 {
		year = 2000
	}
	return validDate(year+num(d[0:2]), num(d[2:4]), num(d[4:6]))
}

// validRRNChecked adds the pre-2020 check: weights 2..9,2..5, the check
// (11 - sum mod 11) mod 10, tested against python-stdnum. It is the check
// on its own, for every number; the rule uses validRRN, which knows which
// numbers can carry it.
func validRRNChecked(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 13 || !rrnDate(d) {
		return false
	}
	return (11-rrnSum(d)%11)%10 == int(d[12]-'0')
}

func rrnSum(d string) int {
	weights := [...]int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	sum := 0
	for i, w := range weights {
		sum += w * int(d[i]-'0')
	}
	return sum
}

// validRRN is the rule's check: the date, and the check digit on every
// number that can only have been issued with one.
//
// Numbers issued since October 2020 have a random tail and no check, which
// is why the rule once checked the date alone — and so reported every
// near-miss with a broken check digit, 3 of 3 in bench/detect on 28 Dec
// 2026, at a confidence the default policy substitutes. But a number is
// issued at birth registration, and the birth date is in it: anybody born
// before 2020 was numbered under the old scheme and their check digit is
// real. So the check is waived only for births from 2020 on. The cut is
// nine months before the scheme changed so that a late registration is not
// refused; the cost is that a near-miss of a 2020 birth is still reported.
// The case this does refuse wrongly is a pre-2020 birth whose number was
// reissued after October 2020, which the law allows after a leak and which
// is rare.
//
// A foreign resident's number (seventh digit 5 to 8) was checked with
// (13 - sum mod 11) mod 10 in older issues, so either result is accepted
// there: one wrong number in five rather than one in ten gets through, and
// no real one is lost to a formula disagreement.
func validRRN(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 13 || !rrnDate(d) {
		return false
	}
	if strings.IndexByte("3478", d[6]) >= 0 && num(d[0:2]) >= 20 {
		return true
	}
	sum, check := rrnSum(d), int(d[12]-'0')
	if (11-sum%11)%10 == check {
		return true
	}
	return strings.IndexByte("5678", d[6]) >= 0 && (13-sum%11)%10 == check
}

func validHKID(s string) bool {
	v := strings.NewReplacer("(", "", ")", "").Replace(s)
	if len(v) != 8 && len(v) != 9 {
		return false
	}
	sum, i := 0, 0
	if len(v) == 8 {
		// One letter: the missing first one is valued 36.
		sum += 9 * 36
	} else {
		sum += 9 * int(v[0]-'A'+10)
		i = 1
	}
	sum += 8 * int(v[i]-'A'+10)
	for k := 0; k < 6; k++ {
		sum += (7 - k) * int(v[i+1+k]-'0')
	}
	check := (11 - sum%11) % 11
	want := byte('0' + check)
	if check == 10 {
		want = 'A'
	}
	return v[len(v)-1] == want && !allSame(v[i+1:i+7])
}

// twLetters is each place-of-registration letter's two-digit value, in
// alphabetical order: A is 10, I is 34, O is 35 and so on, as the Ministry
// of the Interior assigned them.
var twLetters = [26]int{10, 11, 12, 13, 14, 15, 16, 17, 34, 18, 19, 20, 21, 22, 35, 23, 24, 25, 26, 27, 28, 29, 32, 30, 31, 33}

func validTWID(s string) bool {
	if len(s) != 10 {
		return false
	}
	n := twLetters[s[0]-'A']
	sum := n/10 + (n%10)*9
	for i := 1; i <= 8; i++ {
		sum += (9 - i) * int(s[i]-'0')
	}
	sum += int(s[9] - '0')
	return sum%10 == 0 && !allSame(s[2:9])
}

// nikProvinces are the province codes the Dukcapil assigns.
func nikProvince(p int) bool {
	switch {
	case p >= 11 && p <= 19, p == 21, p >= 31 && p <= 36, p >= 51 && p <= 53,
		p >= 61 && p <= 65, p >= 71 && p <= 76, p == 81, p == 82, p >= 91 && p <= 97:
		return true
	}
	return false
}

func validNIK(s string) bool {
	if len(s) != 16 || !nikProvince(num(s[:2])) {
		return false
	}
	return validDate(0, num(s[8:10]), num(s[6:8])%40)
}

// myBirthPlaces are the place-of-birth codes the National Registration
// Department issues: states, then countries and regions abroad.
func myBirthPlace(p int) bool {
	switch {
	case p >= 1 && p <= 16, p >= 21 && p <= 68, p == 71, p == 72, p >= 74 && p <= 79, p >= 82 && p <= 93, p == 98, p == 99:
		return true
	}
	return false
}

func validMyKad(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 12 {
		return false
	}
	return validYYMMDD(d[:6]) && myBirthPlace(num(d[6:8]))
}

// validThaiID is weights 13..2 over twelve digits; the check is
// (11 - sum mod 11) mod 10. The first digit is never 0 or 9.
func validThaiID(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 13 || d[0] == '0' || d[0] == '9' || allSame(d) {
		return false
	}
	sum := 0
	for i := 0; i < 12; i++ {
		sum += (13 - i) * int(d[i]-'0')
	}
	return (11-sum%11)%10 == int(d[12]-'0')
}

const base36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// validGSTIN checks the state code, the embedded PAN and the mod-36 Luhn
// check character.
func validGSTIN(s string) bool {
	if len(s) != 15 {
		return false
	}
	st := num(s[:2])
	if !((st >= 1 && st <= 38) || st == 97 || st == 99) {
		return false
	}
	if !validINPAN(s[2:12]) || s[7:11] == "0000" {
		return false
	}
	sum := 0
	for i := 0; i < 15; i++ {
		v := strings.IndexByte(base36, s[14-i])
		if v < 0 {
			return false
		}
		if i%2 == 1 {
			v *= 2
		}
		sum += v/36 + v%36
	}
	return sum%36 == 0
}

func validEPIC(s string) bool {
	return len(s) == 10 && !allSame(s[3:]) && luhnDigits(s[3:])
}

const indianStates = "AN AP AR AS BR CG CH DD DL DN GA GJ HP HR JH JK KA KL LA LD MH ML MN MP MZ NL OD OR PB PY RJ SK TN TR TS UK UP WB"

func validINDL(s string) bool {
	if !strings.Contains(indianStates, s[:2]) {
		return false
	}
	d, ok := onlyDigits(s[2:])
	if !ok || len(d) != 13 {
		return false
	}
	year := num(d[2:6])
	return year >= 1950 && year <= 2039 && !allSame(d[6:])
}
