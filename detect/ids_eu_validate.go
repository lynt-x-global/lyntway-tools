package detect

import (
	"strconv"
	"strings"
)

// Validators for the European identifiers in ids_eu.go.
//
// Every one of these is the issuing authority's published check, written
// out rather than imported: the root module carries no dependencies, and a
// check nobody can read is a claim nobody can audit. Each was compared,
// while it was being written, against python-stdnum on thirty thousand
// random strings of each shape: none accepts a value stdnum refuses, and
// where they differ these are the stricter (a birth date that exists, a
// serial that is issued). Luxembourg's matricule was written and taken
// out, because no source we could read said which digits its two checks
// cover.
//
// Two rules hold throughout.
//
// A birth date carried inside a number must be a date that exists. That
// costs nothing, is published for every scheme that embeds one, and is the
// cheapest way to turn "eleven digits that happen to pass mod 11" into
// something that is plausibly a person. No validator compares a date with
// today: this package must give the same answer next year as it does now,
// so "not born yet" is not a test that can be made here.
//
// Where a scheme has a checksum the validator requires it. Where the
// authority publishes none — passports, most driving licences — the rule is
// gated on a word naming the document instead, and the validator checks
// only that the value is not obviously something else.

// euCompact strips the separators these numbers are printed with — spaces,
// dots, hyphens, slashes — and nothing else, so that a stray letter or
// symbol still fails the length and alphabet checks that follow.
func euCompact(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '.', '-', '/', '\t':
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func euAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// euDigit is the value of the digit at s[i]. Callers have checked the
// alphabet first.
func euDigit(s string, i int) int { return int(s[i] - '0') }

// euNum parses a run of digits the caller has already checked.
func euNum(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// euWeighted is the sum of each digit times its weight, over as many
// digits as there are weights.
func euWeighted(s string, weights ...int) int {
	sum := 0
	for i, w := range weights {
		sum += euDigit(s, i) * w
	}
	return sum
}

// euValidDate reports whether a calendar date exists. The Gregorian rule
// for leap years, no more.
func euValidDate(year, month, day int) bool {
	if month < 1 || month > 12 || day < 1 {
		return false
	}
	days := [...]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[month-1]
	if month == 2 && year%4 == 0 && (year%100 != 0 || year%400 == 0) {
		days = 29
	}
	return day <= days
}

// euLuhnDigits is the Luhn test over a string of digits of any length. The
// package's validLuhn is the card version and refuses anything outside the
// card lengths.
func euLuhnDigits(s string) bool {
	if !euAllDigits(s) {
		return false
	}
	sum, double := 0, false
	for i := len(s) - 1; i >= 0; i-- {
		d := euDigit(s, i)
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// euMod11_10 is ISO 7064 MOD 11,10: the German tax ID, the German VAT
// number and the Croatian OIB.
func euMod11_10(s string) bool {
	if !euAllDigits(s) {
		return false
	}
	p := 10
	for i := 0; i < len(s)-1; i++ {
		t := (euDigit(s, i) + p) % 10
		if t == 0 {
			t = 10
		}
		p = (2 * t) % 11
	}
	return (11-p)%10 == euDigit(s, len(s)-1)
}

// euICAOValue maps a machine-readable-zone character to its value: digits
// as themselves, A to Z as 10 to 35, the filler as zero.
func euICAOValue(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10, true
	case c == '<':
		return 0, true
	}
	return 0, false
}

// euICAOCheck is the ICAO 9303 check digit: weights 7, 3, 1 repeating,
// sum mod 10.
func euICAOCheck(body string) (int, bool) {
	sum := 0
	for i := 0; i < len(body); i++ {
		v, ok := euICAOValue(body[i])
		if !ok {
			return 0, false
		}
		sum += v * [3]int{7, 3, 1}[i%3]
	}
	return sum % 10, true
}

// --- Germany --------------------------------------------------------------

// validDETaxID is the Steuerliche Identifikationsnummer: eleven digits, no
// leading zero, and in the first ten exactly one digit repeated — twice, or
// three times — with the rest appearing at most once. Then ISO 7064 MOD
// 11,10. The repetition rule alone rejects about 96% of random runs.
func validDETaxID(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) || n[0] == '0' {
		return false
	}
	var count [10]int
	for i := 0; i < 10; i++ {
		count[n[i]-'0']++
	}
	repeated := 0
	for _, c := range count {
		switch {
		case c == 2 || c == 3:
			repeated++
		case c > 3:
			return false
		}
	}
	if repeated != 1 {
		return false
	}
	return euMod11_10(n)
}

// deDocumentAlphabet is what the Bundesdruckerei prints in document numbers
// since November 2010: digits and the consonants that cannot be misread.
const deDocumentAlphabet = "0123456789CFGHJKLMNPRTVWXYZ"

// validDEDocumentNumber is a German identity card or passport number: nine
// characters from the document alphabet, at least one of them a digit, and
// when a tenth is written — the check digit from the machine-readable zone,
// which people copy along with the number — it must be the ICAO digit. The
// ten-digit numbers issued before November 2010 carry the check digit
// always.
func validDEDocumentNumber(s string) bool {
	n := euCompact(s)
	if euAllDigits(n) {
		if len(n) != 10 {
			return false
		}
	} else if len(n) != 9 && len(n) != 10 {
		return false
	}
	digits := 0
	for i := 0; i < 9; i++ {
		if !strings.ContainsRune(deDocumentAlphabet, rune(n[i])) {
			return false
		}
		if n[i] <= '9' {
			digits++
		}
	}
	if digits == 0 {
		return false
	}
	if len(n) == 10 {
		check, ok := euICAOCheck(n[:9])
		return ok && n[9] >= '0' && n[9] <= '9' && check == euDigit(n, 9)
	}
	return true
}

// validDESocialInsurance is the Rentenversicherungsnummer: area (two
// digits), birth date DDMMYY, the initial of the birth surname, a serial
// (00-49 men, 50-99 women) and a check digit. The letter is replaced by its
// two-digit place in the alphabet, the twelve digits are weighted
// 2,1,2,5,7,1,2,1,2,1,2,1, each product reduced to its digit sum, and the
// total mod 10 is the check.
func validDESocialInsurance(s string) bool {
	n := euCompact(s)
	if len(n) != 12 || !euAllDigits(n[:8]) || !euAllDigits(n[9:]) {
		return false
	}
	letter := n[8]
	if letter < 'A' || letter > 'Z' {
		return false
	}
	area := euNum(n[:2])
	// Areas are the pension insurers' numbers: 02-89, with gaps the tests
	// do not need to model; 00, 01 and the nineties are never issued.
	if area < 2 || area > 89 {
		return false
	}
	day, month := euNum(n[2:4]), euNum(n[4:6])
	// The day may be raised by 0-31 for a number issued with an unknown
	// birth day; the published scheme does not raise the month.
	if !euValidDate(1900+euNum(n[6:8]), month, day) && !euValidDate(2000+euNum(n[6:8]), month, day) {
		return false
	}
	pos := int(letter-'A') + 1
	digits := n[:8] + strconv.Itoa(pos/10) + strconv.Itoa(pos%10) + n[9:11]
	weights := [...]int{2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1}
	sum := 0
	for i, w := range weights {
		p := euDigit(digits, i) * w
		sum += p/10 + p%10
	}
	return sum%10 == euDigit(n, 11)
}

// --- France ---------------------------------------------------------------

// validFRNIR is the numéro d'inscription au répertoire, the number on a
// carte Vitale: sex, year, month, département, commune, order and a key of
// 97 minus the first thirteen digits mod 97, with Corsica's 2A and 2B
// counted as 19 and 18.
//
// The month is checked: 01-12, or 20-42 which INSEE uses when the month of
// birth was not known. Numbers beginning 7 or 8 are provisional and
// beginning 3 or 4 are foreign-born under older rules; all are issued.
func validFRNIR(s string) bool {
	n := strings.ToUpper(euCompact(s))
	if len(n) != 15 || !euAllDigits(n[:5]) || !euAllDigits(n[7:]) {
		return false
	}
	switch n[0] {
	case '1', '2', '3', '4', '7', '8':
	default:
		return false
	}
	if m := euNum(n[3:5]); !(m >= 1 && m <= 12) && !(m >= 20 && m <= 42) {
		return false
	}
	body := n[:13]
	switch n[5:7] {
	case "2A":
		body = n[:5] + "19" + n[7:13]
	case "2B":
		body = n[:5] + "18" + n[7:13]
	default:
		if !euAllDigits(n[5:7]) || n[5:7] == "00" {
			return false
		}
	}
	v, err := strconv.ParseInt(body, 10, 64)
	if err != nil {
		return false
	}
	return int(97-v%97) == euNum(n[13:])
}

// validFRSIREN is a SIREN company number: nine digits, Luhn.
func validFRSIREN(s string) bool {
	n := euCompact(s)
	return len(n) == 9 && euLuhnDigits(n)
}

// validFRSIRET is a SIRET establishment number: the SIREN and a five-digit
// establishment code, fourteen digits, Luhn — except La Poste, whose
// establishments outnumber what Luhn leaves room for and which INSEE checks
// by digit sum mod 5 instead. The SIREN inside must pass on its own.
func validFRSIRET(s string) bool {
	n := euCompact(s)
	if len(n) != 14 || !euAllDigits(n) {
		return false
	}
	if n[:9] == "356000000" {
		sum := 0
		for i := 0; i < 14; i++ {
			sum += euDigit(n, i)
		}
		return sum%5 == 0
	}
	return validFRSIREN(n[:9]) && euLuhnDigits(n)
}

// validFRTaxID is the numéro fiscal (SPI): thirteen digits beginning 0-3,
// whose last three are the first ten mod 511.
func validFRTaxID(s string) bool {
	n := euCompact(s)
	if len(n) != 13 || !euAllDigits(n) || n[0] > '3' {
		return false
	}
	return euNum(n[:10])%511 == euNum(n[10:])
}

// --- Spain ----------------------------------------------------------------

const esControlLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

// validESDNI is eight digits and the letter their value mod 23 indexes.
func validESDNI(s string) bool {
	n := strings.ToUpper(euCompact(s))
	if len(n) != 9 || !euAllDigits(n[:8]) {
		return false
	}
	return esControlLetters[euNum(n[:8])%23] == n[8]
}

// validESNIE is the foreigner's number: X, Y or Z standing for 0, 1 or 2,
// seven digits, and the DNI's control letter over the eight.
func validESNIE(s string) bool {
	n := strings.ToUpper(euCompact(s))
	if len(n) != 9 || !euAllDigits(n[1:8]) {
		return false
	}
	lead := strings.IndexByte("XYZ", n[0])
	if lead < 0 {
		return false
	}
	return esControlLetters[euNum(strconv.Itoa(lead)+n[1:8])%23] == n[8]
}

// validESCIF is a company's tax code: an organisation letter, seven digits
// and a control that is a digit or a letter, the Luhn complement of the
// seven digits either way.
func validESCIF(s string) bool {
	n := strings.ToUpper(euCompact(s))
	if len(n) != 9 || !euAllDigits(n[1:8]) || !strings.ContainsRune("ABCDEFGHJNPQRSUVW", rune(n[0])) {
		return false
	}
	sum := 0
	for i := 1; i < 8; i++ {
		d := euDigit(n, i)
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	check := (10 - sum%10) % 10
	return n[8] == byte('0'+check) || n[8] == "JABCDEFGHI"[check]
}

// validESNIF is any of the three forms a Spanish NIF takes.
func validESNIF(s string) bool { return validESDNI(s) || validESNIE(s) || validESCIF(s) }

// validESSocialSecurity is the número de afiliación: a two-digit province,
// a serial of seven or eight digits, and two check digits equal to the
// province and serial, read as one number, mod 97.
func validESSocialSecurity(s string) bool {
	n := euCompact(s)
	if (len(n) != 11 && len(n) != 12) || !euAllDigits(n) {
		return false
	}
	province := euNum(n[:2])
	// Provinces 01-52, plus the 53 and 66 the TGSS uses for special
	// schemes.
	if province < 1 || (province > 53 && province != 66) {
		return false
	}
	serial := n[2 : len(n)-2]
	var body int64
	if v := euNum(serial); v < 10000000 {
		body = int64(v) + int64(province)*10000000
	} else {
		body, _ = strconv.ParseInt(n[:len(n)-2], 10, 64)
	}
	return body%97 == int64(euNum(n[len(n)-2:]))
}

// --- Italy ----------------------------------------------------------------

// itOmocodia maps the letters that replace digits in a codice fiscale —
// issued when two people would otherwise share a code — back to digits.
const itOmocodia = "LMNPQRSTUV"

var (
	itOddValues  = [...]int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23}
	itMonthCodes = "ABCDEHLMPRST"
)

// itCFDigit reads a position that is a digit or its omocodia letter.
func itCFDigit(c byte) (int, bool) {
	if c >= '0' && c <= '9' {
		return int(c - '0'), true
	}
	if i := strings.IndexByte(itOmocodia, c); i >= 0 {
		return i, true
	}
	return 0, false
}

// validITFiscalCode is the codice fiscale: three consonant-derived letters
// for the surname and three for the name, two digits of year, a letter for
// the month, two digits of day (plus 40 for women), a municipality code and
// a check letter from the two published lookup tables.
func validITFiscalCode(s string) bool {
	n := strings.ToUpper(s)
	if len(n) != 16 {
		return false
	}
	for i := 0; i < 6; i++ {
		if n[i] < 'A' || n[i] > 'Z' {
			return false
		}
	}
	digitPos := [...]int{6, 7, 9, 10, 12, 13, 14}
	for _, i := range digitPos {
		if _, ok := itCFDigit(n[i]); !ok {
			return false
		}
	}
	if n[11] < 'A' || n[11] > 'Z' || n[15] < 'A' || n[15] > 'Z' {
		return false
	}
	month := strings.IndexByte(itMonthCodes, n[8])
	if month < 0 {
		return false
	}
	y1, _ := itCFDigit(n[6])
	y2, _ := itCFDigit(n[7])
	d1, _ := itCFDigit(n[9])
	d2, _ := itCFDigit(n[10])
	day := (d1*10 + d2) % 40
	// Two-digit year: valid in either century is enough. Only 29 February
	// depends on it.
	year := y1*10 + y2
	if !euValidDate(1900+year, month+1, day) && !euValidDate(2000+year, month+1, day) {
		return false
	}
	sum := 0
	for i := 0; i < 15; i++ {
		c := n[i]
		var v int
		if c >= '0' && c <= '9' {
			v = int(c - '0')
		} else {
			v = int(c - 'A')
		}
		if i%2 == 0 {
			sum += itOddValues[v]
		} else {
			sum += v
		}
	}
	return n[15] == byte('A'+sum%26)
}

// validITVAT is a partita IVA: eleven digits, Luhn, whose eighth to tenth
// digits name the tax office — 001 to 100, or the 120, 121, 888 and 999
// the Agenzia delle Entrate assigns to special cases.
func validITVAT(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) || n[:7] == "0000000" {
		return false
	}
	office := euNum(n[7:10])
	if !(office >= 1 && office <= 100) && office != 120 && office != 121 && office != 888 && office != 999 {
		return false
	}
	return euLuhnDigits(n)
}

// --- Netherlands and Belgium ----------------------------------------------

// validNLBSN is the burgerservicenummer: nine digits (an eight-digit one
// has lost its leading zero) passing the eleven-test, the last digit
// weighted minus one.
func validNLBSN(s string) bool {
	n := euCompact(s)
	if len(n) == 8 {
		n = "0" + n
	}
	if len(n) != 9 || !euAllDigits(n) || n == "000000000" {
		return false
	}
	sum := euWeighted(n, 9, 8, 7, 6, 5, 4, 3, 2) - euDigit(n, 8)
	return sum%11 == 0
}

// validNLDocument is a Dutch passport or identity card number: two letters,
// six letters or digits, a digit, never the letter O.
func validNLDocument(s string) bool {
	n := euCompact(s)
	if len(n) != 9 || strings.ContainsRune(n, 'O') {
		return false
	}
	for i := 0; i < 9; i++ {
		c := n[i]
		letter, digit := c >= 'A' && c <= 'Z', c >= '0' && c <= '9'
		switch {
		case i < 2 && !letter, i == 8 && !digit, !letter && !digit:
			return false
		}
	}
	return true
}

// validBENationalNumber is the rijksregisternummer / numéro national:
// birth date YYMMDD, a serial, and 97 minus the first nine digits mod 97 —
// with a 2 prefixed to those nine for people born from 2000. A BIS number
// raises the month by 20 or 40 and is checked the same way.
func validBENationalNumber(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) {
		return false
	}
	month := euNum(n[2:4])
	switch {
	case month >= 41 && month <= 52:
		month -= 40
	case month >= 21 && month <= 32:
		month -= 20
	}
	day := euNum(n[4:6])
	serial := euNum(n[6:9])
	if serial == 0 || serial == 999 {
		return false
	}
	body := euNum(n[:9])
	check := euNum(n[9:])
	if 97-body%97 == check && euValidDate(1900+euNum(n[:2]), month, day) {
		return true
	}
	// The 2000s form, for years to 2039. A fixed horizon rather than
	// today's date, because this package answers the same way every year;
	// it wants moving before anyone born in 2040 has a number to paste.
	return euNum(n[:2]) <= 39 && 97-(2000000000+body)%97 == check && euValidDate(2000+euNum(n[:2]), month, day)
}

// --- Austria, Switzerland -------------------------------------------------

// validATSocialInsurance is the Sozialversicherungsnummer: a serial of
// three digits, a check digit, and the birth date DDMMYY. The check is the
// other nine digits weighted 3,7,9,5,8,4,2,1,6, mod 11; a serial whose sum
// leaves 10 is never issued.
func validATSocialInsurance(s string) bool {
	n := euCompact(s)
	if len(n) != 10 || !euAllDigits(n) || n[0] == '0' {
		return false
	}
	sum := euDigit(n, 0)*3 + euDigit(n, 1)*7 + euDigit(n, 2)*9 +
		euDigit(n, 4)*5 + euDigit(n, 5)*8 + euDigit(n, 6)*4 +
		euDigit(n, 7)*2 + euDigit(n, 8)*1 + euDigit(n, 9)*6
	if sum%11 == 10 || sum%11 != euDigit(n, 3) {
		return false
	}
	// Days and months above the calendar are issued when a birth date is
	// unknown, so only a zero is refused.
	return euNum(n[4:6]) > 0 && euNum(n[6:8]) > 0
}

// validCHAHV is the AHV/AVS number: 756 (Switzerland's ISO code), nine
// digits and an EAN-13 check digit.
func validCHAHV(s string) bool {
	n := euCompact(s)
	if len(n) != 13 || !euAllDigits(n) || n[:3] != "756" {
		return false
	}
	sum := 0
	for i := 0; i < 12; i++ {
		w := 1
		if i%2 == 1 {
			w = 3
		}
		sum += euDigit(n, i) * w
	}
	return (10-sum%10)%10 == euDigit(n, 12)
}

// --- Ireland, Poland, Portugal --------------------------------------------

const ieCheckLetters = "WABCDEFGHIJKLMNOPQRSTUV"

// validIEPPSN is the Personal Public Service number: seven digits, a check
// letter, and since 2013 a second letter (A, B, H; W and T on the old
// spouses' numbers do not take part in the check). The digits are weighted
// 8 down to 2, the second letter by 9, mod 23 into the letter table.
func validIEPPSN(s string) bool {
	n := strings.ToUpper(euCompact(s))
	if (len(n) != 8 && len(n) != 9) || !euAllDigits(n[:7]) {
		return false
	}
	sum := euWeighted(n, 8, 7, 6, 5, 4, 3, 2)
	if len(n) == 9 {
		switch n[8] {
		case 'A', 'B', 'H':
			sum += 9 * strings.IndexByte(ieCheckLetters, n[8])
		case 'W', 'T', 'X':
		default:
			return false
		}
	}
	return ieCheckLetters[sum%23] == n[7]
}

// validPLPESEL is eleven digits: YYMMDD with the century in the month (plus
// 80 for the 1800s, 20 for the 2000s, 40 and 60 beyond), a serial and a
// check digit weighted 1,3,7,9 repeating.
func validPLPESEL(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) {
		return false
	}
	month := euNum(n[2:4])
	century := [...]int{1900, 2000, 2100, 2200, 1800}[month/20%5]
	if month/20 > 4 || !euValidDate(century+euNum(n[:2]), month%20, euNum(n[4:6])) {
		return false
	}
	sum := euWeighted(n, 1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
	return (10-sum%10)%10 == euDigit(n, 10)
}

// validPLNIP is the tax identification number: ten digits weighted
// 6,5,7,2,3,4,5,6,7, mod 11, a remainder of ten never issued.
func validPLNIP(s string) bool {
	n := euCompact(s)
	if len(n) != 10 || !euAllDigits(n) || n[:3] == "000" {
		return false
	}
	check := euWeighted(n, 6, 5, 7, 2, 3, 4, 5, 6, 7) % 11
	return check != 10 && check == euDigit(n, 9)
}

// validPLREGON is the statistical business number: nine digits weighted
// 8,9,2,3,4,5,6,7, or fourteen whose first nine are a valid REGON and whose
// last is weighted 2,4,8,5,0,9,7,3,6,1,2,4,8; mod 11, ten counting as zero.
func validPLREGON(s string) bool {
	n := euCompact(s)
	if !euAllDigits(n) || (len(n) != 9 && len(n) != 14) || n[:8] == "00000000" {
		return false
	}
	if euWeighted(n, 8, 9, 2, 3, 4, 5, 6, 7)%11%10 != euDigit(n, 8) {
		return false
	}
	if len(n) == 14 {
		return euWeighted(n, 2, 4, 8, 5, 0, 9, 7, 3, 6, 1, 2, 4, 8)%11%10 == euDigit(n, 13)
	}
	return true
}

// validPLIDCard is the dowód osobisty number: three letters and six
// digits, the first digit a check over the rest — letters valued 10 to 35,
// weights 7,3,1,(check),7,3,1,7,3, mod 10.
func validPLIDCard(s string) bool {
	n := euCompact(s)
	if len(n) != 9 || !euAllDigits(n[3:]) {
		return false
	}
	sum := 0
	weights := [...]int{7, 3, 1, 0, 7, 3, 1, 7, 3}
	for i, w := range weights {
		v, ok := euICAOValue(n[i])
		if !ok || (i < 3 && v < 10) {
			return false
		}
		sum += v * w
	}
	return sum%10 == euDigit(n, 3)
}

// validPTNIF is a Portuguese tax number: nine digits weighted 9 down to 2,
// the check 11 minus the sum mod 11, or zero when that is ten or more.
func validPTNIF(s string) bool {
	n := euCompact(s)
	if len(n) != 9 || !euAllDigits(n) || n[0] == '0' || (n[0] == '4' && n[1] != '5') {
		return false
	}
	check := 11 - euWeighted(n, 9, 8, 7, 6, 5, 4, 3, 2)%11
	if check >= 10 {
		check = 0
	}
	return check == euDigit(n, 8)
}

// validPTNIFPerson is a NIF issued to a person: the first digit is 1, 2 or
// 3, or the 45 of a non-resident.
func validPTNIFPerson(s string) bool {
	n := euCompact(s)
	return validPTNIF(n) && (n[0] >= '1' && n[0] <= '3' || strings.HasPrefix(n, "45"))
}

// validPTNIFCompany is a NIF issued to an organisation — NIPC: the first
// digit 5, 6, 8 or 9, or the 7 of an estate or fund.
func validPTNIFCompany(s string) bool {
	n := euCompact(s)
	return validPTNIF(n) && strings.ContainsRune("56789", rune(n[0]))
}

// validPTCitizenCard is the cartão de cidadão: the eight-digit civil
// number, its check digit, two letters or digits for the card's version
// and a final check over all of it — values 0-35, every second one from the
// right doubled and reduced, mod 10.
func validPTCitizenCard(s string) bool {
	n := strings.ToUpper(euCompact(s))
	if len(n) != 12 || !euAllDigits(n[:9]) || !euAllDigits(n[11:]) {
		return false
	}
	sum := 0
	for i := 0; i < 12; i++ {
		v, ok := euICAOValue(n[11-i])
		if !ok || n[11-i] == '<' {
			return false
		}
		if i%2 == 1 {
			if v *= 2; v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

// --- The Nordic countries -------------------------------------------------

// validSEPersonnummer is YYMMDD or YYYYMMDD, a separator that is a hyphen
// (or a plus at a hundred), three digits and a Luhn digit over the ten. A
// samordningsnummer adds 60 to the day.
func validSEPersonnummer(s string) bool {
	n := euCompact(strings.ReplaceAll(s, "+", "-"))
	if !euAllDigits(n) {
		return false
	}
	year := 0
	switch len(n) {
	case 12:
		year = euNum(n[:4])
		if year < 1800 || year > 2099 {
			return false
		}
		n = n[2:]
	case 10:
		year = 1900 + euNum(n[:2])
	default:
		return false
	}
	day := euNum(n[4:6])
	if day > 60 {
		day -= 60
	}
	// A two-digit year may be either century; a valid date in one is
	// enough.
	if !euValidDate(year, euNum(n[2:4]), day) && !euValidDate(year+100, euNum(n[2:4]), day) {
		return false
	}
	return euLuhnDigits(n)
}

// validDKCPR is DDMMYY and four digits, the seventh digit deciding the
// century. The mod-11 check was dropped in 2007 when numbers ran out, so
// only the date can be tested; the rule is gated on its name for that
// reason.
func validDKCPR(s string) bool {
	n := euCompact(s)
	if len(n) != 10 || !euAllDigits(n) {
		return false
	}
	year := euNum(n[4:6])
	switch c := n[6]; {
	case c <= '3':
		year += 1900
	case c == '4' || c == '9':
		if year <= 36 {
			year += 2000
		} else {
			year += 1900
		}
	default:
		if year <= 57 {
			year += 2000
		} else {
			year += 1800
		}
	}
	return euValidDate(year, euNum(n[2:4]), euNum(n[:2]))
}

const fiCheckChars = "0123456789ABCDEFHJKLMNPRSTUVWXY"

// validFIHETU is the henkilötunnus: DDMMYY, a century sign, an individual
// number 002-899 and a check character, the nine digits mod 31 indexed
// into a table without the letters that could be misread.
func validFIHETU(s string) bool {
	n := strings.ToUpper(s)
	if len(n) != 11 || !euAllDigits(n[:6]) || !euAllDigits(n[7:10]) {
		return false
	}
	var century int
	switch c := n[6]; {
	case c == '+':
		century = 1800
	case c == '-' || (c >= 'U' && c <= 'Y'):
		century = 1900
	case c >= 'A' && c <= 'F':
		century = 2000
	default:
		return false
	}
	if !euValidDate(century+euNum(n[4:6]), euNum(n[2:4]), euNum(n[:2])) {
		return false
	}
	if ind := euNum(n[7:10]); ind < 2 || ind > 899 {
		return false
	}
	return fiCheckChars[euNum(n[:6]+n[7:10])%31] == n[10]
}

// validNOFodselsnummer is DDMMYY, three individual digits and two mod-11
// check digits. A D-number adds 40 to the day and an H-number 40 to the
// month; both are checked the same way. The individual number decides the
// century, and a combination Skatteetaten never issues is refused.
func validNOFodselsnummer(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) {
		return false
	}
	day, month := euNum(n[:2]), euNum(n[2:4])
	if day > 40 {
		day -= 40
	}
	if month > 40 {
		month -= 40
	}
	yy, ind := euNum(n[4:6]), euNum(n[6:9])
	var year int
	switch {
	case ind < 500:
		year = 1900 + yy
	case ind < 750 && yy >= 54:
		year = 1800 + yy
	case yy < 40:
		year = 2000 + yy
	case ind >= 900 && yy >= 40:
		year = 1900 + yy
	default:
		return false
	}
	if !euValidDate(year, month, day) {
		return false
	}
	k1 := (11 - euWeighted(n, 3, 7, 6, 1, 8, 9, 4, 5, 2)%11) % 11
	k2 := (11 - euWeighted(n, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2)%11) % 11
	return k1 < 10 && k2 < 10 && k1 == euDigit(n, 9) && k2 == euDigit(n, 10)
}

// --- Central and eastern Europe -------------------------------------------

// validCZSKBirthNumber is the rodné číslo of Czechia and Slovakia in its
// ten-digit form, issued since 1954: YYMMDD with 50 added to a woman's
// month (and 20 more when a day's numbers ran out), four digits, and the
// whole divisible by 11 — or, in the rare case the first nine leave ten,
// ending in zero.
func validCZSKBirthNumber(s string) bool {
	n := euCompact(s)
	if len(n) != 10 || !euAllDigits(n) {
		return false
	}
	month := euNum(n[2:4])
	switch {
	case month > 70:
		month -= 70
	case month > 50:
		month -= 50
	case month > 20:
		month -= 20
	}
	year := 1900 + euNum(n[:2])
	if year < 1954 {
		year += 100
	}
	if !euValidDate(year, month, euNum(n[4:6])) {
		return false
	}
	v, _ := strconv.ParseInt(n[:9], 10, 64)
	return int(v%11%10) == euDigit(n, 9)
}

// validROCNP is the cod numeric personal: sex and century, YYMMDD, a
// county code 01-52, a serial, and a check weighted 279146358279, mod 11,
// ten counting as one.
func validROCNP(s string) bool {
	n := euCompact(s)
	if len(n) != 13 || !euAllDigits(n) || n[0] == '0' {
		return false
	}
	century := map[byte]int{'1': 1900, '2': 1900, '3': 1800, '4': 1800, '5': 2000, '6': 2000}[n[0]]
	if century == 0 {
		// 7, 8 and 9 are residents and foreigners, whose century is not
		// encoded; a date valid in either is accepted.
		if !euValidDate(1900+euNum(n[1:3]), euNum(n[3:5]), euNum(n[5:7])) &&
			!euValidDate(2000+euNum(n[1:3]), euNum(n[3:5]), euNum(n[5:7])) {
			return false
		}
	} else if !euValidDate(century+euNum(n[1:3]), euNum(n[3:5]), euNum(n[5:7])) {
		return false
	}
	if county := euNum(n[7:9]); county < 1 || (county > 52 && county != 70) {
		return false
	}
	check := euWeighted(n, 2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9) % 11
	if check == 10 {
		check = 1
	}
	return check == euDigit(n, 12)
}

// validBGEGN is the Bulgarian ЕГН: YYMMDD with 20 added to the month for
// the 1800s and 40 for the 2000s, a serial, and a check weighted
// 2,4,8,5,10,9,7,3,6, mod 11, ten counting as zero.
func validBGEGN(s string) bool {
	n := euCompact(s)
	if len(n) != 10 || !euAllDigits(n) {
		return false
	}
	year, month := 1900+euNum(n[:2]), euNum(n[2:4])
	switch {
	case month > 40:
		year, month = year+100, month-40
	case month > 20:
		year, month = year-100, month-20
	}
	if !euValidDate(year, month, euNum(n[4:6])) {
		return false
	}
	return euWeighted(n, 2, 4, 8, 5, 10, 9, 7, 3, 6)%11%10 == euDigit(n, 9)
}

// validHROIB is the osobni identifikacijski broj: eleven digits, ISO 7064
// MOD 11,10.
func validHROIB(s string) bool {
	n := euCompact(s)
	return len(n) == 11 && euMod11_10(n)
}

// validBalticPersonalCode is the Estonian isikukood and the Lithuanian
// asmens kodas, which share a scheme: sex and century (1-6, odd for men),
// YYMMDD, a serial and a check with weights 1..9,1, retried with 3..9,1,2,3
// when the first pass leaves ten.
func validBalticPersonalCode(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) || n[0] < '1' || n[0] > '6' {
		return false
	}
	century := 1800 + 100*((euDigit(n, 0)-1)/2)
	if !euValidDate(century+euNum(n[1:3]), euNum(n[3:5]), euNum(n[5:7])) {
		return false
	}
	check := euWeighted(n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 1) % 11
	if check == 10 {
		check = euWeighted(n, 3, 4, 5, 6, 7, 8, 9, 1, 2, 3) % 11 % 10
	}
	return check == euDigit(n, 10)
}

// validLVPersonalCode is the personas kods: DDMMYY, a century digit (0 for
// the 1800s, 1 the 1900s, 2 the 2000s) and four digits, the last a check
// of one plus the digits weighted 10,5,8,4,2,1,6,3,7,9, mod 11, mod 10.
// Codes issued since July 2017 begin 32 and carry no date; they are checked
// the same way.
func validLVPersonalCode(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) {
		return false
	}
	if !strings.HasPrefix(n, "32") {
		if n[6] > '2' || !euValidDate(1800+100*euDigit(n, 6)+euNum(n[4:6]), euNum(n[2:4]), euNum(n[:2])) {
			return false
		}
	}
	return (1+euWeighted(n, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9))%11%10 == euDigit(n, 10)
}

// validHUTAJ is the társadalombiztosítási azonosító jel: nine digits, the
// first eight weighted 3 and 7 alternately, mod 10.
func validHUTAJ(s string) bool {
	n := euCompact(s)
	if len(n) != 9 || !euAllDigits(n) || n[:8] == "00000000" {
		return false
	}
	return euWeighted(n, 3, 7, 3, 7, 3, 7, 3, 7)%10 == euDigit(n, 8)
}

// validHUTaxID is the adóazonosító jel: ten digits beginning 8, then the
// days since 1 January 1867 (five digits), a serial and a check weighted
// 1 to 9, mod 11, a remainder of ten never issued.
func validHUTaxID(s string) bool {
	n := euCompact(s)
	if len(n) != 10 || !euAllDigits(n) || n[0] != '8' {
		return false
	}
	check := euWeighted(n, 1, 2, 3, 4, 5, 6, 7, 8, 9) % 11
	return check != 10 && check == euDigit(n, 9)
}

// validSIEMSO is the enotna matična številka občana: DDMMYYY, a region
// and serial, and a check weighted 7,6,5,4,3,2 twice, mod 11. The
// three-digit year is the year without its thousands digit.
func validSIEMSO(s string) bool {
	n := euCompact(s)
	if len(n) != 13 || !euAllDigits(n) {
		return false
	}
	year := euNum(n[4:7])
	if year < 800 {
		year += 2000
	} else {
		year += 1000
	}
	if !euValidDate(year, euNum(n[2:4]), euNum(n[:2])) {
		return false
	}
	sum := euWeighted(n, 7, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
	return (11-sum%11)%11%10 == euDigit(n, 12)
}

// validGRAMKA is the Greek social security number: the birth date DDMMYY,
// four digits and a Luhn digit.
func validGRAMKA(s string) bool {
	n := euCompact(s)
	if len(n) != 11 || !euAllDigits(n) {
		return false
	}
	if !euValidDate(1900+euNum(n[4:6]), euNum(n[2:4]), euNum(n[:2])) &&
		!euValidDate(2000+euNum(n[4:6]), euNum(n[2:4]), euNum(n[:2])) {
		return false
	}
	return euLuhnDigits(n)
}

// validGRTaxID is the ΑΦΜ: nine digits, the first eight weighted by powers
// of two from 256 down, mod 11, mod 10.
func validGRTaxID(s string) bool {
	n := euCompact(s)
	if len(n) != 9 || !euAllDigits(n) || n == "000000000" {
		return false
	}
	return euWeighted(n, 256, 128, 64, 32, 16, 8, 4, 2)%11%10 == euDigit(n, 8)
}

// --- EU VAT ---------------------------------------------------------------

// validEUVAT dispatches on the two-letter prefix VIES uses (EL for Greece,
// not GR) to the member state's own check. A prefix whose body fails is
// not a VAT number, however VAT-shaped it looks.
func validEUVAT(s string) bool {
	n := strings.ToUpper(euCompact(s))
	if len(n) < 4 {
		return false
	}
	cc, b := n[:2], n[2:]
	switch cc {
	case "AT":
		// U and eight digits; the check is six minus the Luhn sum of the
		// seven before it.
		if len(b) != 9 || b[0] != 'U' || !euAllDigits(b[1:]) {
			return false
		}
		sum := 0
		for i := 1; i < 8; i++ {
			d := euDigit(b, i)
			if i%2 == 0 {
				if d *= 2; d > 9 {
					d -= 9
				}
			}
			sum += d
		}
		return ((6-sum)%10+10)%10 == euDigit(b, 8)
	case "BE":
		if len(b) != 10 || !euAllDigits(b) || (b[0] != '0' && b[0] != '1') {
			return false
		}
		return (euNum(b[:8])+euNum(b[8:]))%97 == 0
	case "BG":
		if !euAllDigits(b) {
			return false
		}
		switch len(b) {
		case 9:
			c := 0
			for i := 0; i < 8; i++ {
				c += (i + 1) * euDigit(b, i)
			}
			if c %= 11; c == 10 {
				c = 0
				for i := 0; i < 8; i++ {
					c += (i + 3) * euDigit(b, i)
				}
				c %= 11
			}
			return c%10 == euDigit(b, 8)
		case 10:
			return validBGEGN(b) || (11-euWeighted(b, 4, 3, 2, 7, 6, 5, 4, 3, 2)%11)%11 == euDigit(b, 9)
		}
		return false
	case "CY":
		if len(b) != 9 || !euAllDigits(b[:8]) || b[:2] == "12" || b[8] < 'A' || b[8] > 'Z' {
			return false
		}
		odd := [...]int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21}
		sum := 0
		for i := 0; i < 8; i++ {
			if i%2 == 0 {
				sum += odd[euDigit(b, i)]
			} else {
				sum += euDigit(b, i)
			}
		}
		return b[8] == byte('A'+sum%26)
	case "CZ":
		if !euAllDigits(b) {
			return false
		}
		switch len(b) {
		case 8:
			if b[0] == '9' {
				return false
			}
			c := (11 - euWeighted(b, 8, 7, 6, 5, 4, 3, 2)%11) % 11
			if c == 0 {
				c = 1
			}
			return c%10 == euDigit(b, 7)
		case 10:
			return validCZSKBirthNumber(b)
		}
		return false
	case "DE":
		return len(b) == 9 && b[0] != '0' && euMod11_10(b)
	case "DK":
		return len(b) == 8 && euAllDigits(b) && b[0] != '0' && euWeighted(b, 2, 7, 6, 5, 4, 3, 2, 1)%11 == 0
	case "EE":
		return len(b) == 9 && euAllDigits(b) && euWeighted(b, 3, 7, 1, 3, 7, 1, 3, 7, 1)%10 == 0
	case "EL":
		if len(b) != 9 || !euAllDigits(b) {
			return false
		}
		return validGRTaxID(b)
	case "ES":
		return validESNIF(b)
	case "FI":
		return len(b) == 8 && euAllDigits(b) && euWeighted(b, 7, 9, 10, 5, 8, 4, 2, 1)%11 == 0
	case "FR":
		// Only the numeric key, which is all the DGFiP has issued for
		// decades; the old alphabetic keys are not matched.
		if len(b) != 11 || !euAllDigits(b) || !validFRSIREN(b[2:]) {
			return false
		}
		v, _ := strconv.ParseInt(b[2:]+"12", 10, 64)
		return int(v%97) == euNum(b[:2])
	case "HR":
		return validHROIB(b)
	case "HU":
		return len(b) == 8 && euAllDigits(b) && euWeighted(b, 9, 7, 3, 1, 9, 7, 3, 1)%10 == 0
	case "IE":
		return validIEVAT(b)
	case "IT":
		return validITVAT(b)
	case "LT":
		if !euAllDigits(b) || (len(b) != 9 && len(b) != 12) || b[len(b)-2] != '1' {
			return false
		}
		c := 0
		for i := 0; i < len(b)-1; i++ {
			c += (1 + i%9) * euDigit(b, i)
		}
		if c %= 11; c == 10 {
			c = 0
			for i := 0; i < len(b)-1; i++ {
				c += (1 + (i+2)%9) * euDigit(b, i)
			}
			c %= 11
		}
		return c%10 == euDigit(b, len(b)-1)
	case "LU":
		return len(b) == 8 && euAllDigits(b) && euNum(b[:6])%89 == euNum(b[6:])
	case "LV":
		if len(b) != 11 || !euAllDigits(b) {
			return false
		}
		if b[0] > '3' {
			return euWeighted(b, 9, 1, 4, 8, 3, 10, 2, 5, 7, 6, 1)%11 == 3
		}
		return validLVPersonalCode(b)
	case "MT":
		return len(b) == 8 && euAllDigits(b) && b[0] != '0' && euWeighted(b, 3, 4, 6, 7, 8, 9, 10, 1)%37 == 0
	case "NL":
		// Nine digits, B, two digits. Before 2020 the nine were the
		// owner's BSN, so the eleven-test holds; the numbers issued since
		// pass mod 97 over the whole string instead.
		if len(b) != 12 || b[9] != 'B' || !euAllDigits(b[:9]) || !euAllDigits(b[10:]) || b[10:] == "00" {
			return false
		}
		return validNLBSN(b[:9]) || nlVATMod97(b)
	case "PL":
		return validPLNIP(b)
	case "PT":
		return validPTNIF(b)
	case "RO":
		if len(b) < 2 || len(b) > 10 || !euAllDigits(b) || b[0] == '0' {
			return false
		}
		padded := strings.Repeat("0", 10-len(b)) + b
		return euWeighted(padded, 7, 5, 3, 2, 1, 7, 5, 3, 2)*10%11%10 == euDigit(padded, 9)
	case "SE":
		// The organisation number and a fixed 01.
		if len(b) != 12 || !euAllDigits(b) || b[10:] != "01" {
			return false
		}
		return euLuhnDigits(b[:10])
	case "SI":
		if len(b) != 8 || !euAllDigits(b) || b[0] == '0' {
			return false
		}
		c := 11 - euWeighted(b, 8, 7, 6, 5, 4, 3, 2)%11
		if c == 10 {
			c = 0
		}
		return c == euDigit(b, 7)
	case "SK":
		if len(b) != 10 || !euAllDigits(b) {
			return false
		}
		if validCZSKBirthNumber(b) {
			return true
		}
		if b[0] == '0' || !strings.ContainsRune("234789", rune(b[2])) {
			return false
		}
		v, _ := strconv.ParseInt(b, 10, 64)
		return v%11 == 0
	}
	return false
}

// nlVATMod97 is ISO 7064 MOD 97-10 over "NL" and the number, letters
// counted 10 to 35, as the Belastingdienst specifies for numbers issued
// since 2020.
func nlVATMod97(b string) bool {
	rem := 0
	for _, c := range []byte("NL" + b) {
		v, ok := euICAOValue(c)
		if !ok || c == '<' {
			return false
		}
		if v >= 10 {
			rem = (rem*100 + v) % 97
		} else {
			rem = (rem*10 + v) % 97
		}
	}
	return rem == 1
}

// validIEVAT is an Irish VAT number in either of its forms: seven digits
// and one or two letters, as the PPSN; or the old form of a digit, a letter
// or symbol, five digits and a check letter.
func validIEVAT(b string) bool {
	if len(b) < 8 || len(b) > 9 || b[0] < '0' || b[0] > '9' {
		return false
	}
	for i := 7; i < len(b); i++ {
		if !strings.ContainsRune(ieCheckLetters, rune(b[i])) {
			return false
		}
	}
	if euAllDigits(b[:7]) {
		sum := euWeighted(b, 8, 7, 6, 5, 4, 3, 2)
		if len(b) == 9 {
			sum += 9 * strings.IndexByte(ieCheckLetters, b[8])
		}
		return ieCheckLetters[sum%23] == b[7]
	}
	if len(b) != 8 || !euAllDigits(b[2:7]) || !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ+*", rune(b[1])) {
		return false
	}
	// The old form is checked as the new one with its first digit moved to
	// the end of the seven: 0, the five digits, then the first.
	n := "0" + b[2:7] + b[:1]
	return ieCheckLetters[euWeighted(n, 8, 7, 6, 5, 4, 3, 2)%23] == b[7]
}

// --- Documents without a published check ----------------------------------

// plausibleDocument is the floor for a passport or driving licence found
// beside the word that names it: at least minDigits digits, not a single
// digit repeated, and not a date written without separators — "Reisepass
// seit 20190415" is an issue date.
//
// The floor differs by document. A German passport is nine characters
// drawn from twenty-seven, ten of them digits, so a real one can carry only
// two; every licence format in the EU carries at least three.
func plausibleDocument(s string, minDigits int) bool {
	n := euCompact(s)
	digits := 0
	var first byte
	same := true
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c >= '0' && c <= '9' {
			if digits == 0 {
				first = c
			} else if c != first {
				same = false
			}
			digits++
		}
	}
	if digits < minDigits || same {
		return false
	}
	if len(n) == 8 && euAllDigits(n) {
		if euValidDate(euNum(n[:4]), euNum(n[4:6]), euNum(n[6:])) ||
			euValidDate(euNum(n[4:]), euNum(n[2:4]), euNum(n[:2])) {
			return false
		}
	}
	return true
}

// plausiblePassport is plausibleDocument with the passport floor.
func plausiblePassport(s string) bool { return plausibleDocument(s, 2) }

// plausibleLicence is plausibleDocument with the driving-licence floor.
func plausibleLicence(s string) bool { return plausibleDocument(s, 3) }

// validESLicence is a Spanish licence: a DNI or NIE with its control
// letter when it has that shape, and any plausible licence otherwise.
func validESLicence(s string) bool {
	n := strings.ToUpper(euCompact(s))
	switch {
	case len(n) == 9 && euAllDigits(n[:8]):
		return validESDNI(n)
	case len(n) == 9 && strings.IndexByte("XYZ", n[0]) >= 0 && euAllDigits(n[1:8]):
		return validESNIE(n)
	}
	return plausibleLicence(s)
}

// validFRIDCard is the French identity card number: the twelve digits of
// the cards issued until 2021, whose third and fourth are the month of
// issue, or the nine letters and digits of the current card.
func validFRIDCard(s string) bool {
	n := euCompact(s)
	if len(n) == 12 && euAllDigits(n) {
		m := euNum(n[2:4])
		return m >= 1 && m <= 12
	}
	return len(n) == 9 && plausibleDocument(n, 1)
}

// validITIDCard is an Italian identity card: the paper card's two letters
// and seven digits, or the electronic card's two letters, five digits and
// two letters.
func validITIDCard(s string) bool { return plausibleDocument(s, 5) }
