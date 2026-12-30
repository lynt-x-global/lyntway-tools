package detect

import (
	"regexp"
	"strings"
)

// National identifiers outside the EU: what they are, how the rules for
// them are built, and the few that belong to no one country.
//
// These arrived together, in core-2026.12.15b, because the comparison that
// matters to a buyer is Microsoft Purview's catalogue of built-in types,
// and on 15 December 2026 this ruleset matched 4 of its 72 national
// identifiers. The rules are spread over ids_americas.go, ids_apac.go,
// ids_gcc.go and ids_uk.go by region; this file holds what they share.
//
// # The precision rule every one of them follows
//
// A false positive here is substituted on its way out — personal data at
// high confidence is tokenised by the default policy — so a wrong guess
// corrupts a customer's order number, invoice or spreadsheet, and a
// receipt that names "Saudi national ID" for a customer reference claims
// something that did not happen. So:
//
//   - A check digit is verified wherever the issuer publishes one.
//   - A check digit is not enough on its own for a bare run of digits.
//     One random number in ten passes a mod-10 check and one in eleven a
//     mod-11 one, and a nine- or ten-digit run is an order number far more
//     often than it is an identifier. Those rules require the word that
//     names the number — in the languages it is actually written in — and
//     the checksum both, the arrangement us-routing-number already uses.
//   - A number is matched without a cue only where its written form is
//     itself distinctive and a checksum or an encoded birth date backs it:
//     a Brazilian CPF written 000.000.000-00, an Emirates ID beginning 784,
//     a Mexican CURP. Even then the form is required, never the bare digits.
//   - Where no checksum exists (passports, licences, most Gulf IDs) the cue
//     is required and the confidence is High rather than Exact, because
//     nothing was verified, only recognised.
//   - A country is named only when something in the value or the cue
//     identifies it. "Passport no. 123456789" says nothing about which
//     country issued it, so it is reported as pii.passport_number and not
//     as a US or UK passport; guessing the country would be the receipt
//     claiming more than the text showed.
//   - Business registration numbers (ABN, ACN, CNPJ, GSTIN) and bank codes
//     (SWIFT/BIC) are public by design and printed on every invoice. They
//     are reported at Moderate, which the default policy records without
//     substituting: an invoice whose supplier number was replaced is a
//     corrupted invoice.

// idGap is what a cue may be separated from its number by: punctuation,
// and a closed list of filler words in the languages these numbers are
// written in. Twelve items at most, so a cue cannot claim a number further
// down the page.
//
// Every alternative is a single character or a whole word, never "any few
// words": "passport photo 12345678" is not a passport number, and it is
// the word "photo" ending the match that keeps it so. The words have no
// leading \b: they follow a cue or punctuation, and an underscore before
// one — "passport_number" — would otherwise hide it.
const idGap = `(?:[\s:#.,;=()\[\]/|*'"_\-–—№：（）「」、]` +
	`|(?i:(?:no|nos|nr|nro|num|numb|number|numbers|numero|número|nomor|is|are|was|of|the|code|codes|código|codigo|identifier|identification|my|his|her|your|their|our|card|id|ids|holder|de|do|da|del|la|el|le|du|est|é|es)\b)` +
	`|nº|n°|n\.º|は|の|が|는|은|번호|番号|号码|號碼|字號|رقم|מספר){0,12}`

// idTail ends a number: a word boundary, or a further group of digits,
// which refuses the match. The first ten digits of a grouped card number
// are not an NHS number, and a reject group is how RE2, which has no
// lookahead, says so. A short group after a space — "12 March" — is not a
// continuation, so only a run of three or more refuses.
const idTail = `(?:(?P<reject>[ \-.]\d{3}|-?\d)|\b|$|[^\w])`

// cueSet is the words that name a number. Fold are matched in any case;
// exact are abbreviations that are only the cue in capitals — "SIN" is a
// social insurance number and "sin" is not, "DL" is a licence and "dl" a
// download.
type cueSet struct {
	fold, exact []string
}

// pattern is the cue alternation. A word is bounded only on an ASCII edge:
// RE2's \b is ASCII, so it would never hold between a space and an Arabic
// or Japanese letter, and a cue written in one would never match. An
// underscore counts as a boundary too, because most of what passes through
// here is JSON, and "passport_number" and "customer_tfn" are field names
// whose words \b cannot see.
// Spaces inside a cue accept any run of spaces, dots, hyphens or
// underscores, which is how "tax file number", "tax-file-number" and
// "TAX_FILE_NO" are all written in somebody's form.
func (c cueSet) pattern() string {
	alts := func(words []string) []string {
		out := make([]string, 0, len(words))
		for _, w := range words {
			parts := strings.Fields(w)
			for i, p := range parts {
				parts[i] = regexp.QuoteMeta(p)
			}
			s := strings.Join(parts, `[\s._\-]*`)
			if isASCIIWordByte(w[0]) {
				s = `(?:\b|_)` + s
			}
			if isASCIIWordByte(w[len(w)-1]) {
				s += `(?:\b|_)`
			}
			out = append(out, s)
		}
		return out
	}
	var groups []string
	if len(c.fold) > 0 {
		groups = append(groups, `(?i:`+strings.Join(alts(c.fold), "|")+`)`)
	}
	if len(c.exact) > 0 {
		groups = append(groups, strings.Join(alts(c.exact), "|"))
	}
	return `(?:` + strings.Join(groups, "|") + `)`
}

// prefilters are literals every match must contain: one word of each cue,
// which the pattern cannot match without, whatever separates it from the
// others. The longest word, counting letters only, because the prefilter
// is a substring test: "no", from "no kp", is inside "ignore", and letting
// it through ran the MyKad pattern over every prompt that said ignore —
// a third of the cost of scanning ordinary prose, measured.
func (c cueSet) prefilters() (exact, fold []string) {
	pick := func(w string) string {
		best, bestLen := "", -1
		for _, f := range strings.Fields(w) {
			n := 0
			for _, r := range f {
				if r != '.' && r != '-' && r != '/' && r != '\'' && r != '"' {
					n++
				}
			}
			if n >= bestLen {
				best, bestLen = f, n
			}
		}
		return best
	}
	for _, w := range c.fold {
		fold = append(fold, pick(w))
	}
	for _, w := range c.exact {
		exact = append(exact, pick(w))
	}
	return minimalLiterals(exact, false), minimalLiterals(fold, true)
}

// minimalLiterals drops every literal that contains another one in the
// list: wherever "passport no" is, "passport" is too, so testing both only
// costs a second pass over the text. Each literal is a substring search of
// the whole content on every scan, and with sixty rules carrying a handful
// each, the searches themselves cost more than the patterns they skip —
// prose with nothing in it was scanned a third slower until this.
//
// The order kept is the order given, so the digest is stable.
func minimalLiterals(lits []string, folded bool) []string {
	norm := func(s string) string {
		if folded {
			return string(foldCase([]byte(s)))
		}
		return s
	}
	var out []string
	for i, a := range lits {
		redundant := false
		for j, b := range lits {
			if i == j {
				continue
			}
			na, nb := norm(a), norm(b)
			// a is redundant if it contains a different, shorter b, or
			// is a duplicate of an earlier one.
			if (na != nb && strings.Contains(na, nb)) || (na == nb && j < i) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, a)
		}
	}
	return out
}

func isASCIIWordByte(b byte) bool {
	return b == '_' || ('0' <= b && b <= '9') || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

// cuedRule is a rule that requires one of cues before the number: the cue
// is context and stays out of the span, so substitution leaves the field
// heading readable.
func cuedRule(id string, class Class, cues cueSet, target string, validate func(string) bool, confidence Confidence, priority int) Rule {
	exact, fold := cues.prefilters()
	return Rule{
		ID:            id,
		Class:         class,
		Pattern:       regexp.MustCompile(cues.pattern() + idGap + `(?P<target>` + target + `)` + idTail),
		Confidence:    confidence,
		Validate:      validate,
		Priority:      priority,
		Prefilter:     exact,
		PrefilterFold: fold,
	}
}

// Priorities, relative to the rules already in rules.go: the card and IBAN
// rules sit at 80, Aadhaar and routing numbers at 75, SSN, PAN and NINO at
// 70, phones below 60.
const (
	// A number with its cue and its checksum. Above Aadhaar, so a Kuwaiti
	// civil ID or a My Number — twelve digits that pass Verhoeff one time
	// in ten — written after its own name is reported as what the text says
	// it is.
	prioCuedChecked = 79
	// A cue and a structure, no checksum. Above every form matched without
	// a cue: when the text names the number, the name wins over a shape
	// another country's number happens to share.
	prioCued = 78
	// A distinctive written form with a checksum and no cue.
	prioFormChecked = 77
	// Public business identifiers, recorded not substituted.
	prioBusiness = 74
	// Passports and licences whose country the text does not say.
	prioGeneric = 72
)

// Classes that belong to no single country.
const (
	// The EU set named a licence pii.driving_licence_number first, and it
	// shipped. One licence is one kind of finding, whichever rule saw it.
	ClassDriversLicense       = ClassDrivingLicence
	ClassSWIFTBIC       Class = "pci.swift_bic"
	ClassILNationalID   Class = "pii.il_national_id"
	ClassZANationalID   Class = "pii.za_national_id"
)

// globalIDLabels and globalIDCategories are merged into the shared tables
// at init, so the rules and their names live in the same files and the
// shared tables are not edited by three changes at once. A class named
// twice panics, so this cannot silently rename something.
var globalIDLabels = map[Class]string{}
var globalIDCategories = map[Class]string{}

func registerIDClass(class Class, label, category string) {
	if _, dup := globalIDLabels[class]; dup {
		panic("detect: class registered twice: " + string(class))
	}
	globalIDLabels[class] = label
	globalIDCategories[class] = category
}

func init() {
	registerIDClass(ClassSWIFTBIC, "Bank identifier code (SWIFT/BIC)", "financial")
	registerIDClass(ClassILNationalID, "Israeli identity number (Teudat Zehut)", "id")
	registerIDClass(ClassZANationalID, "South African identity number", "id")
	registerAmericas()
	registerAPAC()
	registerGCC()
	registerUK()

	for class, label := range globalIDLabels {
		if _, taken := classLabels[class]; taken {
			panic("detect: class already labelled: " + string(class))
		}
		classLabels[class] = label
	}
	for class, cat := range globalIDCategories {
		if _, taken := classCategories[class]; taken {
			panic("detect: class already categorised: " + string(class))
		}
		classCategories[class] = cat
	}
	// The passport class was the model tier's alone, so it had a name and
	// no category; rules produce it now, here and in the EU set, which may
	// have categorised it first. Agreeing is fine; disagreeing is a bug.
	switch cat, taken := classCategories[ClassPassportNumber]; {
	case !taken:
		classCategories[ClassPassportNumber] = "id"
	case cat != "id":
		panic("detect: pii.passport_number categorised as " + cat + ", not id")
	}
}

// globalIDRules is every rule in the ids_*.go files.
func globalIDRules() []Rule {
	var rules []Rule
	rules = append(rules, otherIDRules()...)
	rules = append(rules, americasIDRules()...)
	rules = append(rules, apacIDRules()...)
	rules = append(rules, gccIDRules()...)
	rules = append(rules, ukIDRules()...)
	return rules
}

var passportCues = cueSet{fold: []string{
	"passport", "passport no", "pasaporte", "passaporte", "passeport", "reisepass",
	"paspor", "pasport", "pasaport",
	"パスポート", "旅券", "护照", "護照", "여권", "جواز السفر", "جواز سفر", "דרכון", "หนังสือเดินทาง",
}}

var driversLicenseCues = cueSet{
	fold: []string{
		"driver's license", "drivers license", "driver license", "driver's licence",
		"drivers licence", "driver licence", "driving licence", "driving license",
		"driver’s license", "driver’s licence", "licencia de conducir", "licencia de manejo",
		"carteira de motorista", "carteira nacional de habilitação", "permis de conduire",
		"رخصة القيادة", "رخصة قيادة",
	},
	exact: []string{"DL", "DLN", "CDL", "D.L.", "CNH"},
}

func otherIDRules() []Rule {
	return []Rule{
		// A passport number beside the word for one, in any of the
		// languages it is printed in. Which country issued it is not in
		// the number — nine digits is a US and a UK passport alike, a
		// letter and seven digits half of Asia — so the class says
		// passport and nothing more. One or two letters, six to nine
		// digits, an optional trailing letter (Singapore's E1234567A) is
		// every national format Purview lists outside the EU.
		cuedRule("passport-labelled", ClassPassportNumber, passportCues,
			`[A-Z]{1,2}\d{6,9}[A-Z]?|\d{8,9}`, plausibleGlobalPassport, ConfidenceHigh, prioGeneric),

		// A driver's licence number, only beside the words for one. No
		// country's format has a checksum anyone publishes, and the US
		// alone has fifty formats, so this does not try to tell states
		// apart: up to two letters and six to fourteen digits, in the
		// groups Florida, Ontario and Illinois print them in. The UK,
		// Indian and Japanese formats say which country they are, and
		// have rules of their own that outrank this one.
		cuedRule("drivers-license-labelled", ClassDriversLicense, driversLicenseCues,
			`[A-Z]{0,2}[ \-]?\d(?:-?\d){5,13}`, plausibleGlobalLicence, ConfidenceHigh, prioGeneric),

		// A SWIFT/BIC code: four letters for the bank, two for the
		// country, two for the location, three optional for the branch.
		// Eight capitals is also a word, so the cue is required, the
		// country must be an ISO 3166 code and the value must be written
		// in capitals: "the swift code is BUSINESS" fails on the case of
		// the word around it and on NE being Niger only by accident.
		// Moderate: a BIC names a bank, not a person, and is printed on
		// every invoice, so it is recorded and never substituted.
		//
		// The cues include the MT message fields that hold a BIC — :52A:
		// ordering institution through :58A: beneficiary institution — so
		// a pasted SWIFT message is read by its own syntax, and the words
		// Scandinavian forms put after SWIFT ("SWIFT-kod", "BIC-kode"),
		// which the gap between a cue and its number does not include.
		cuedRule("swift-bic-labelled", ClassSWIFTBIC,
			cueSet{fold: []string{"swift", "bic", "iso 9362", "swift/bic", "bic/swift", "código swift", "code swift",
				"swift kod", "swift kode", "bic kod", "bic kode",
				":51a:", ":52a:", ":53a:", ":54a:", ":55a:", ":56a:", ":57a:", ":58a:"}},
			`[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?`, validBIC, ConfidenceModerate, prioBusiness),

		// Israel's Teudat Zehut: nine digits, the last a Luhn check over
		// the nine. A bare nine digits is not claimed — one in ten passes —
		// so the Hebrew or English name of the card is required.
		cuedRule("il-national-id-labelled", ClassILNationalID,
			cueSet{fold: []string{"teudat zehut", "israeli id", "israel id", "israeli identity", "ת.ז", "ת\"ז", "תעודת זהות", "מספר זהות"}},
			`\d{8}-?\d`, validILID, ConfidenceExact, prioCuedChecked),

		// South Africa's identity number: YYMMDD, four digits, a
		// citizenship digit (0 citizen, 1 permanent resident, 2 refugee),
		// one more digit, and a Luhn check. The birth date and the
		// citizenship digit are checked as well as Luhn, and South
		// Africa's own words for the number are required. "ID number" alone
		// is not one of them: it is the commonest label there is, and one
		// thirteen-digit customer ID in a thousand passes all three checks.
		//
		// Above the card rule: an identity number is Luhn-checked, so one
		// whose leading digits fall in a card range would otherwise be
		// reported as a card although the text names it.
		cuedRule("za-id-labelled", ClassZANationalID,
			cueSet{fold: []string{"identity number", "sa id", "rsa id", "south african id", "identiteitsnommer", "id-nommer"}},
			`\d{6} ?\d{4} ?\d{3}`, validZAID, ConfidenceExact, 81),
	}
}

// --- shared validation helpers -------------------------------------------

// onlyDigits returns the digits of s, refusing any character that is not a
// digit or a separator a number is written with.
func onlyDigits(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c == ' ' || c == '-' || c == '.' || c == '/':
		default:
			return "", false
		}
	}
	return b.String(), true
}

// compactID strips the separators a person writes an identifier with.
func compactID(s string) string {
	return strings.NewReplacer(" ", "", "-", "", ".", "", "/", "", "(", "", ")", "").Replace(s)
}

// luhnDigits is the Luhn check over a string of digits of any length.
// validLuhn in rules.go insists on a card's thirteen to nineteen.
func luhnDigits(d string) bool {
	if d == "" {
		return false
	}
	sum, double := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

// num parses a short run of digits. The caller has already checked they
// are digits.
func num(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// validDate reports whether a day exists in a month of a year. A year of
// zero means unknown, so 29 February is allowed.
//
// No comparison with today: this package must answer the same months
// later, so "born in the future" is not something it can check.
func validDate(year, month, day int) bool {
	if month < 1 || month > 12 || day < 1 {
		return false
	}
	days := [...]int{31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[month-1]
	if month == 2 && year != 0 && !(year%4 == 0 && (year%100 != 0 || year%400 == 0)) {
		days = 28
	}
	return day <= days
}

// validYYMMDD reports whether six digits are a date in some century.
func validYYMMDD(s string) bool {
	yy, mm, dd := num(s[0:2]), num(s[2:4]), num(s[4:6])
	return validDate(1900+yy, mm, dd) || validDate(2000+yy, mm, dd)
}

// allSame is a run of one repeated digit: 000000000, 111.111.111-11. Several
// checksums pass them, and none is ever issued.
func allSame(d string) bool {
	for i := 1; i < len(d); i++ {
		if d[i] != d[0] {
			return false
		}
	}
	return true
}

// plausibleGlobalPassport refuses what a passport number never is: one digit
// repeated, or a run so short of digits it is a code. The pattern has
// already fixed the shape.
func plausibleGlobalPassport(s string) bool {
	digits := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		}
	}
	d, _ := onlyDigits(strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return -1
		}
		return r
	}, s))
	return digits >= 6 && !allSame(d)
}

// plausibleGlobalLicence asks for six to fourteen digits, so a flight number
// written "DL 1234" is not a licence and a phone number is not either.
func plausibleGlobalLicence(s string) bool {
	letters, digits := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9':
			digits++
		}
	}
	if digits < 6 || digits > 14 || letters > 2 {
		return false
	}
	d, _ := onlyDigits(s[letters:])
	return !allSame(d)
}

// bicCountries is ISO 3166-1 alpha-2, plus XK, which SWIFT assigns to
// Kosovo.
const bicCountries = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
	"CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR " +
	"GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP " +
	"KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT " +
	"MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW " +
	"SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG " +
	"UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW"

// validBIC checks the country and the one location rule SWIFT publishes:
// a second location character of 0 is a test BIC, which is not a bank
// anybody sends money to, and the letter O is never used there either.
func validBIC(s string) bool {
	if len(s) != 8 && len(s) != 11 {
		return false
	}
	if !strings.Contains(bicCountries, s[4:6]) {
		return false
	}
	return s[7] != '0' && s[7] != 'O'
}

// validILID is Luhn over nine digits, padded on the left as the Population
// Authority writes shorter ones.
func validILID(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 9 || allSame(d) {
		return false
	}
	return luhnDigits(d)
}

// validZAID checks the encoded birth date, the citizenship digit and Luhn.
func validZAID(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 13 {
		return false
	}
	if !validYYMMDD(d[:6]) || d[10] > '2' {
		return false
	}
	return luhnDigits(d)
}
