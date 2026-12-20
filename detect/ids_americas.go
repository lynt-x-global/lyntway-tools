package detect

import (
	"regexp"
	"strings"
)

// Identifiers issued in the Americas. See ids_global.go for the rules
// every one of these follows; what is here is what is particular to each.

const (
	ClassUSITIN         Class = "pii.us_itin"
	ClassUSMBI          Class = "pii.us_mbi"
	ClassUSDEA          Class = "pii.us_dea"
	ClassCASIN          Class = "pii.ca_sin"
	ClassCAHealthNumber Class = "pii.ca_health_number"
	ClassBRCPF          Class = "pii.br_cpf"
	ClassBRCNPJ         Class = "pii.br_cnpj"
	ClassBRRG           Class = "pii.br_rg"
	ClassMXCURP         Class = "pii.mx_curp"
	ClassMXRFC          Class = "pii.mx_rfc"
	ClassARDNI          Class = "pii.ar_dni"
	ClassARCUIT         Class = "pii.ar_cuit"
	ClassCLRUT          Class = "pii.cl_rut"
	ClassCOCedula       Class = "pii.co_cedula"
	ClassCONIT          Class = "pii.co_nit"
)

func registerAmericas() {
	registerIDClass(ClassUSITIN, "US Individual Taxpayer Identification Number (ITIN)", "id")
	registerIDClass(ClassUSMBI, "US Medicare Beneficiary Identifier (MBI)", "medical")
	registerIDClass(ClassUSDEA, "US DEA registration number", "medical")
	registerIDClass(ClassCASIN, "Canadian Social Insurance Number", "id")
	registerIDClass(ClassCAHealthNumber, "Canadian provincial health card number", "medical")
	registerIDClass(ClassBRCPF, "Brazilian CPF number", "id")
	registerIDClass(ClassBRCNPJ, "Brazilian company number (CNPJ)", "id")
	registerIDClass(ClassBRRG, "Brazilian identity card number (RG)", "id")
	registerIDClass(ClassMXCURP, "Mexican population registry code (CURP)", "id")
	registerIDClass(ClassMXRFC, "Mexican taxpayer registry code (RFC)", "id")
	registerIDClass(ClassARDNI, "Argentine national identity number (DNI)", "id")
	registerIDClass(ClassARCUIT, "Argentine tax identification number (CUIT/CUIL)", "id")
	registerIDClass(ClassCLRUT, "Chilean national identity number (RUT/RUN)", "id")
	registerIDClass(ClassCOCedula, "Colombian national identity number (cédula)", "id")
	registerIDClass(ClassCONIT, "Colombian tax identification number (NIT)", "id")
}

// formRule is a rule with no cue, for a written form distinctive enough to
// stand alone. The form is bounded on the left by anything that is not part
// of a longer number, and refused when more digits follow it. A form that
// ends in a bracket — an HKID's check digit — has no word boundary after
// it, so the end of the text or any non-word character closes it too.
func formRule(id string, class Class, target string, validate func(string) bool, confidence Confidence, priority int, prefilter ...string) Rule {
	return Rule{
		ID:         id,
		Class:      class,
		Pattern:    regexp.MustCompile(`(?:^|[^\w.\-/+])(?P<target>` + target + `)(?:(?P<reject>[.\-/]?\d)|\b|$|[^\w])`),
		Confidence: confidence,
		Validate:   validate,
		Priority:   priority,
		Prefilter:  prefilter,
	}
}

func americasIDRules() []Rule {
	cpfCues := cueSet{fold: []string{"cpf", "c.p.f", "cadastro de pessoas físicas", "cadastro de pessoa física", "cadastro de pessoas fisicas"}}
	cnpjCues := cueSet{fold: []string{"cnpj", "c.n.p.j", "cadastro nacional da pessoa jurídica", "cadastro nacional da pessoa juridica"}}
	cuitCues := cueSet{fold: []string{"cuit", "cuil", "c.u.i.t", "c.u.i.l", "clave única de identificación tributaria", "clave unica de identificacion tributaria"}}
	rutCues := cueSet{fold: []string{"rut", "run", "r.u.t", "r.u.n", "rol único tributario", "rol unico tributario", "rol único nacional", "rol unico nacional"}}

	return []Rule{
		// --- United States ---------------------------------------------

		// An ITIN is an SSN-shaped number the IRS issues to people who
		// cannot have one: area 9, and a group from the ranges the IRS
		// publishes (50-65, 70-88, 90-92, 94-99). The SSN rule's validator
		// refuses area 9, so the two never claim the same number.
		//
		// Unlike the SSN, it is not matched on its written form alone. An
		// area-9 number in SSN dress is what a test fixture or a redacted
		// placeholder uses precisely because no SSN can have it, and the
		// detection benchmark's "impossible SSN" negatives are exactly that;
		// half of them fall in an ITIN group. With nothing to check but the
		// ranges, the word is what separates the two.
		cuedRule("us-itin-labelled", ClassUSITIN,
			cueSet{fold: []string{"itin", "individual taxpayer identification", "taxpayer identification number"}},
			`9\d{2}[ .\-]?\d{2}[ .\-]?\d{4}`, validITIN, ConfidenceHigh, prioCued),

		// The Medicare Beneficiary Identifier that replaced the SSN-based
		// HICN in 2020. No check digit, but CMS fixes the kind of every
		// position and excludes S, L, O, I, B and Z from all of them, which
		// the validator enforces. Required beside its name anyway: eleven
		// mixed capitals and digits is also a licence key.
		cuedRule("us-mbi-labelled", ClassUSMBI,
			cueSet{fold: []string{"mbi", "medicare beneficiary", "medicare beneficiary identifier", "medicare number", "medicare id", "medicare no", "medicare card"}},
			`[1-9][A-Z][A-Z0-9]\d-?[A-Z][A-Z0-9]\d-?[A-Z]{2}\d{2}`, validMBI, ConfidenceHigh, prioCued),

		// A prescriber's DEA registration: a registrant-type letter, a
		// letter, seven digits, the last a check over the six before it.
		// Two letters and seven digits is also a Japanese passport, so
		// "DEA" is required beside it.
		cuedRule("us-dea-labelled", ClassUSDEA,
			cueSet{fold: []string{"drug enforcement administration", "dea number", "dea registration", "dea no"}, exact: []string{"DEA"}},
			`[A-Z]{2}\d{7}`, validDEA, ConfidenceExact, prioCuedChecked),

		// --- Canada ----------------------------------------------------

		// Nine digits with Luhn, never starting 0 or 8. Nine digits in
		// threes is also an Australian company number and a tax file
		// number, so the English or French name of the number is required.
		cuedRule("ca-sin-labelled", ClassCASIN,
			cueSet{fold: []string{"social insurance", "numéro d'assurance sociale", "numero d'assurance sociale", "assurance sociale"}, exact: []string{"SIN", "NAS"}},
			`\d{3}[ \-]?\d{3}[ \-]?\d{3}`, validCASIN, ConfidenceExact, prioCuedChecked),

		// Provincial health card numbers. Ontario's ten digits carry a
		// Luhn check and are followed by a two-letter version code that is
		// part of the card. British Columbia's personal health number
		// begins 9 and carries a weighted mod-11 check. Quebec's RAMQ
		// number is four letters of the holder's name and the birth date,
		// with fifty added to the month for women. All three need the
		// card's name: a ten-digit number is a phone number first.
		cuedRule("ca-on-health-labelled", ClassCAHealthNumber,
			cueSet{fold: []string{"ohip", "ontario health", "health card", "carte santé"}},
			`\d{4}[ \-]?\d{3}[ \-]?\d{3}(?:[ \-]?[A-Z]{2})?`, validONHealth, ConfidenceExact, prioCuedChecked),
		cuedRule("ca-bc-phn-labelled", ClassCAHealthNumber,
			cueSet{fold: []string{"phn", "personal health number", "bc services card", "carecard", "health card", "health number"}},
			`9\d{3}[ \-]?\d{3}[ \-]?\d{3}`, validBCPHN, ConfidenceExact, prioCuedChecked),
		cuedRule("ca-qc-ramq-labelled", ClassCAHealthNumber,
			cueSet{fold: []string{"ramq", "assurance maladie", "assurance-maladie", "carte soleil", "quebec health", "québec health", "health insurance card"}},
			`[A-Z]{4}[ \-]?\d{4}[ \-]?\d{4}`, validRAMQ, ConfidenceHigh, prioCued),

		// --- Brazil ----------------------------------------------------

		// The CPF, Brazil's universal personal number, with its two mod-11
		// check digits. Written 000.000.000-00 it is unmistakable and
		// stands alone; eleven bare digits need the word.
		formRule("br-cpf", ClassBRCPF, `\d{3}\.\d{3}\.\d{3}-\d{2}`, validCPF, ConfidenceExact, prioFormChecked, "-"),
		cuedRule("br-cpf-labelled", ClassBRCPF, cpfCues, `\d{3}\.?\d{3}\.?\d{3}-?\d{2}`, validCPF, ConfidenceExact, prioCuedChecked),

		// The CNPJ, a company's registration, with two mod-11 check
		// digits. Letters are allowed in the first twelve positions: the
		// Receita Federal issues alphanumeric CNPJs from July 2026, and the
		// check digits are computed over the characters' code points less
		// 48, which leaves a numeric CNPJ's checksum unchanged. Public and
		// printed on every nota fiscal, so recorded, not substituted.
		formRule("br-cnpj", ClassBRCNPJ, `[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-\d{2}`, validCNPJ, ConfidenceModerate, prioBusiness, "/"),
		cuedRule("br-cnpj-labelled", ClassBRCNPJ, cnpjCues, `[0-9A-Z]{2}\.?[0-9A-Z]{3}\.?[0-9A-Z]{3}/?[0-9A-Z]{4}-?\d{2}`, validCNPJ, ConfidenceModerate, prioBusiness),

		// The RG is issued by each state in its own format, and only some
		// states publish a check digit, so none is verified: the card's
		// name is required and the confidence is High.
		cuedRule("br-rg-labelled", ClassBRRG,
			cueSet{fold: []string{"registro geral", "carteira de identidade", "cédula de identidade", "cedula de identidade"}, exact: []string{"RG", "R.G."}},
			`\d{1,2}\.?\d{3}\.?\d{3}-?[\dX]`, plausibleRG, ConfidenceHigh, prioCued),

		// --- Mexico ----------------------------------------------------

		// The CURP: four letters of the name, the birth date, sex, state of
		// birth, three consonants, a disambiguator and a check digit over
		// the seventeen before it. Eighteen characters of fixed kinds with
		// a valid date, a real state code and a checksum stand alone.
		//
		// The prefilter is the sex letter, H, M or X in capitals: every CURP
		// holds one, and lower-case prose skips the pattern.
		formRule("mx-curp", ClassMXCURP, `[A-Z]{4}\d{6}[HMX][A-Z]{5}[0-9A-Z]\d`, validCURP, ConfidenceExact, prioFormChecked,
			"H", "M", "X"),

		// The RFC, the taxpayer code: four letters (three for a company),
		// a date and a three-character homoclave. The homoclave's check
		// digit is not reliably honoured by issued codes, so it is not
		// verified, and "RFC" is required beside it — which also keeps the
		// IETF's "RFC 9110", all digits, out of it.
		cuedRule("mx-rfc-labelled", ClassMXRFC,
			cueSet{fold: []string{"rfc", "registro federal de contribuyentes", "r.f.c"}},
			`[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}`, validRFC, ConfidenceHigh, prioCued),

		// --- Argentina -------------------------------------------------

		// The DNI has no checksum, and "DNI" is also Spain's and Peru's
		// card. The Argentine form groups the digits with dots, 12.345.678;
		// that and the name together are what is matched.
		cuedRule("ar-dni-labelled", ClassARDNI,
			cueSet{fold: []string{"dni", "documento nacional de identidad", "d.n.i"}},
			`\d{1,2}\.\d{3}\.\d{3}`, plausibleDigits, ConfidenceHigh, prioCued),

		// The CUIT and CUIL: a type prefix, the eight-digit DNI and a mod-11
		// check digit. Written 20-12345678-9 with a known prefix it stands
		// alone.
		formRule("ar-cuit", ClassARCUIT, `(?:20|23|24|27|30|33|34|50|51|55)-\d{8}-\d`, validCUIT, ConfidenceExact, prioFormChecked, "-"),
		cuedRule("ar-cuit-labelled", ClassARCUIT, cuitCues, `\d{2}-?\d{8}-?\d`, validCUIT, ConfidenceExact, prioCuedChecked),

		// --- Chile -----------------------------------------------------

		// The RUT/RUN: up to eight digits and a mod-11 check character,
		// K standing for ten. Not matched without its name, although its
		// written form looks distinctive: 12.345.678-5 is also exactly how
		// São Paulo prints an RG, and one RG in eleven passes the RUT's
		// check. Calling a Brazilian identity card a Chilean one would be
		// the receipt naming a country the text never did.
		cuedRule("cl-rut-labelled", ClassCLRUT, rutCues, `\d{1,2}\.?\d{3}\.?\d{3}-?[\dkK]`, validRUT, ConfidenceExact, prioCuedChecked),

		// --- Colombia --------------------------------------------------

		// The cédula de ciudadanía has no checksum. "C.C." and the card's
		// full name are Colombian usage; "cédula" alone is half of Latin
		// America's, so it is not a cue, and neither is a bare "CC", which
		// is an email header and a card abbreviation first.
		cuedRule("co-cedula-labelled", ClassCOCedula,
			cueSet{fold: []string{"cédula de ciudadanía", "cedula de ciudadania", "cédula de ciudadania"}, exact: []string{"C.C."}},
			`\d{1,3}(?:\.\d{3}){1,3}|\d{6,10}`, plausibleDigits, ConfidenceHigh, prioCued),

		// The NIT, the tax number, with a mod-11 check digit over prime
		// weights.
		cuedRule("co-nit-labelled", ClassCONIT,
			cueSet{fold: []string{"nit", "número de identificación tributaria", "numero de identificacion tributaria", "n.i.t"}},
			`\d{3}\.?\d{3}\.?\d{3}-?\d`, validNIT, ConfidenceExact, prioCuedChecked),
	}
}

// validITIN checks the area and the IRS's published group ranges.
func validITIN(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 9 || d[0] != '9' {
		return false
	}
	g := num(d[3:5])
	return (g >= 50 && g <= 65) || (g >= 70 && g <= 88) || (g >= 90 && g <= 92) || g >= 94
}

// mbiLetters are the letters CMS allows anywhere in an MBI.
const mbiLetters = "ACDEFGHJKMNPQRTUVWXY"

// validMBI checks every position's kind: numeric at 1, 4, 7, 10 and 11
// (the first never zero), alphabetic at 2, 5, 8 and 9, either at 3 and 6,
// and no letter outside mbiLetters anywhere.
func validMBI(s string) bool {
	v := strings.ReplaceAll(s, "-", "")
	if len(v) != 11 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		isDigit := c >= '0' && c <= '9'
		isLetter := strings.IndexByte(mbiLetters, c) >= 0
		switch i {
		case 0:
			if !isDigit || c == '0' {
				return false
			}
		case 3, 6, 9, 10:
			if !isDigit {
				return false
			}
		case 1, 4, 7, 8:
			if !isLetter {
				return false
			}
		default:
			if !isDigit && !isLetter {
				return false
			}
		}
	}
	return true
}

// validDEA checks the registrant type and the check digit: the first,
// third and fifth digits summed, plus twice the second, fourth and sixth;
// the last digit of that is the seventh. The second letter is the
// registrant's surname initial, or 9 for a business, which the pattern
// already restricts to a letter.
func validDEA(s string) bool {
	if len(s) != 9 || strings.IndexByte("ABCDEFGHJKLMPRSTUX", s[0]) < 0 {
		return false
	}
	d := s[2:]
	sum := int(d[0]-'0') + int(d[2]-'0') + int(d[4]-'0') + 2*(int(d[1]-'0')+int(d[3]-'0')+int(d[5]-'0'))
	return sum%10 == int(d[6]-'0') && !allSame(d)
}

func validCASIN(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 9 || d[0] == '0' || d[0] == '8' || allSame(d) {
		return false
	}
	return luhnDigits(d)
}

func validONHealth(s string) bool {
	d := strings.TrimRight(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	d, ok := onlyDigits(strings.TrimSpace(strings.TrimRight(d, " -")))
	if !ok || len(d) != 10 || allSame(d) {
		return false
	}
	return luhnDigits(d)
}

// validBCPHN is British Columbia's check: the eight digits after the
// leading 9 weighted 2,4,8,5,10,9,7,3, each product reduced mod 11, the
// total subtracted from 11.
func validBCPHN(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 10 || d[0] != '9' {
		return false
	}
	weights := [...]int{2, 4, 8, 5, 10, 9, 7, 3}
	sum := 0
	for i, w := range weights {
		sum += (w * int(d[1+i]-'0')) % 11
	}
	return (11-sum%11)%11 == int(d[9]-'0') && !allSame(d[1:])
}

// validRAMQ checks the encoded birth date: YYMMDD after the four letters,
// with fifty added to the month for women.
func validRAMQ(s string) bool {
	v := compactID(s)
	if len(v) != 12 {
		return false
	}
	mm := num(v[6:8])
	if mm > 50 {
		mm -= 50
	}
	return validDate(0, mm, num(v[8:10]))
}

// validCPF is the Receita Federal's two mod-11 digits: weights 10..2 over
// the first nine, then 11..2 over the first ten.
func validCPF(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 11 || allSame(d) {
		return false
	}
	check := func(n int) int {
		sum := 0
		for i := 0; i < n; i++ {
			sum += (n + 1 - i) * int(d[i]-'0')
		}
		return (11 - sum%11) % 11 % 10
	}
	return check(9) == int(d[9]-'0') && check(10) == int(d[10]-'0')
}

// validCNPJ is the two mod-11 digits over weights 5,4,3,2,9..2 and then
// 6,5,4,3,2,9..2, on each character's code point less 48.
func validCNPJ(s string) bool {
	v := compactID(s)
	if len(v) != 14 || strings.HasPrefix(v, "000000000000") {
		return false
	}
	for i := 12; i < 14; i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	check := func(n int) int {
		sum, w := 0, n-7
		for i := 0; i < n; i++ {
			sum += w * int(v[i]-'0')
			w--
			if w < 2 {
				w = 9
			}
		}
		return (11 - sum%11) % 11 % 10
	}
	if allSame(v[:12]) {
		return false
	}
	return check(12) == int(v[12]-'0') && check(13) == int(v[13]-'0')
}

// plausibleRG refuses one repeated digit; there is nothing else to check.
func plausibleRG(s string) bool {
	d, _ := onlyDigits(strings.TrimRight(s, "X"))
	return len(d) >= 7 && !allSame(d)
}

// plausibleDigits refuses one repeated digit, the placeholder every form
// shows.
func plausibleDigits(s string) bool {
	d, ok := onlyDigits(s)
	return ok && len(d) >= 6 && !allSame(d)
}

// curpStates are the RENAPO state codes: the 32 states and NE for a birth
// abroad.
const curpStates = "AS BC BS CC CH CL CM CS DF DG GR GT HG JC MC MN MS NE NL NT OC PL QR QT SL SP SR TC TL TS VZ YN ZS"

// curpBlocked are the four-letter words RENAPO never issues; it replaces the
// second letter with an X instead. A CURP beginning with one is not real.
const curpBlocked = "BACA BAKA BUEI BUEY CACA CACO CAGA CAGO CAKA CAKO COGE COGI COJA COJE COJI COJO COLA CULO FALO FETO GETA GUEI " +
	"GUEY JETA JOTO KACA KACO KAGA KAGO KAKA KAKO KOGE KOGI KOJA KOJE KOJI KOJO KOLA KULO LILO LOCA LOCO LOKA LOKO MAME MAMO " +
	"MEAR MEAS MEON MIAR MION MOCO MOKO MULA MULO NACA NACO PEDA PEDO PENE PIPI PITO POPO PUTA PUTO QULO RATA ROBA ROBE ROBO " +
	"RUIN SENO TETA VACA VAGA VAGO VAKA VUEI VUEY WUEI WUEY"

// curpAlphabet gives each character its value in the check digit: digits,
// then the letters with Ñ between N and O.
const curpAlphabet = "0123456789ABCDEFGHIJKLMN&OPQRSTUVWXYZ"

func validCURP(s string) bool {
	if len(s) != 18 || strings.Contains(curpBlocked, s[:4]) {
		return false
	}
	if !validDate(0, num(s[6:8]), num(s[8:10])) || !strings.Contains(curpStates, s[11:13]) {
		return false
	}
	sum := 0
	for i := 0; i < 17; i++ {
		v := strings.IndexByte(curpAlphabet, s[i])
		if v < 0 {
			return false
		}
		sum += v * (18 - i)
	}
	return (10-sum%10)%10 == int(s[17]-'0')
}

// validRFC checks the date inside it.
func validRFC(s string) bool {
	// Ñ is two bytes in UTF-8, so the length depends on how many there are.
	letters := 0
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || r == 'Ñ' || r == '&' {
			letters++
		} else {
			break
		}
	}
	v := []rune(s)
	if len(v) != letters+9 || (letters != 3 && letters != 4) {
		return false
	}
	if letters == 4 && strings.Contains(curpBlocked, string(v[:4])) {
		return false
	}
	date := string(v[letters : letters+6])
	return validDate(0, num(date[2:4]), num(date[4:6]))
}

// validCUIT is the type prefix and the mod-11 check over weights
// 5,4,3,2,7,6,5,4,3,2. Where the arithmetic gives ten, AFIP issues a 9
// (and usually moves the holder to prefix 23 or 24), so a 9 is accepted
// there, as python-stdnum does.
func validCUIT(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 11 {
		return false
	}
	switch d[:2] {
	case "20", "23", "24", "27", "30", "33", "34", "50", "51", "55":
	default:
		return false
	}
	weights := [...]int{5, 4, 3, 2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i, w := range weights {
		sum += w * int(d[i]-'0')
	}
	check := 11 - sum%11
	switch check {
	case 11:
		check = 0
	case 10:
		check = 9
	}
	return check == int(d[10]-'0') && !allSame(d[2:10])
}

// validRUT is the mod-11 check: weights 2..7 cycling from the right, the
// remainder subtracted from 11, ten written K and eleven 0.
func validRUT(s string) bool {
	v := strings.ToUpper(compactID(s))
	if len(v) < 8 || len(v) > 9 {
		return false
	}
	body, check := v[:len(v)-1], v[len(v)-1]
	sum, w := 0, 2
	for i := len(body) - 1; i >= 0; i-- {
		if body[i] < '0' || body[i] > '9' {
			return false
		}
		sum += w * int(body[i]-'0')
		w++
		if w > 7 {
			w = 2
		}
	}
	want := "0123456789K"[(11-sum%11)%11]
	return check == want && !allSame(body)
}

// validNIT is the DIAN's mod-11 check over prime weights, applied from the
// right.
func validNIT(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 10 || allSame(d[:9]) {
		return false
	}
	weights := [...]int{3, 7, 13, 17, 19, 23, 29, 37, 41}
	sum := 0
	for i, w := range weights {
		sum += w * int(d[8-i]-'0')
	}
	return "01987654321"[sum%11] == d[9]
}
