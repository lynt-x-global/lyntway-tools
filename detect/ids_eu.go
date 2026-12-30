package detect

import (
	"regexp"
	"strings"
)

// European identifiers.
//
// Until December 2026 this package knew one European number, the IBAN.
// Measured against Microsoft Purview's built-in types it covered one of the
// 145 the EU has, and none at all for Germany, France, Spain, Italy or the
// Netherlands: a payslip, a tax form or an HR export from any of them went
// to a model with the national ID, the social security number and the tax
// number intact, under a receipt that read mode "full".
//
// # How a rule here decides
//
// Numbers are everywhere in business text — invoice numbers, phone numbers,
// order references, dates — and most of these identifiers are a run of
// digits that a random run of the same length passes one time in ten or
// eleven. So each rule is one of three kinds, and which kind is a property
// of the number, not a preference:
//
//   - Self-evident: the written form and the checksum together are rare
//     enough to stand alone. A codice fiscale, a German pension number with
//     its letter in the middle, a French NIR's fifteen digits with a mod-97
//     key, a VAT number behind its country prefix, the dotted Belgian and
//     Swiss forms. These match anywhere.
//   - Named and checked: a plain run of digits with a checksum. It is found
//     only after a word that names it — "PESEL", "BSN", "Steuer-ID",
//     "numéro fiscal" — and the checksum must pass as well. Between the
//     word and the number the rule steps over punctuation and up to four
//     words of any kind, but never over another number, so the word can
//     only ever claim the next number after it.
//   - Named only: passports, driving licences, identity cards with no
//     published check. Found after the word that names them and a closed
//     list of connectives ("Nr.", "number", "lautet", "est", "de"), and
//     nothing else, because with no checksum the word is all the evidence
//     there is.
//
// The cost is written down rather than hidden: a plain-digit identifier
// with no word near it is not found here. A spreadsheet column headed
// "BSN" is found on its first rows, where the header is near enough, and
// the rest are the model tier's to find.
//
// # Personal or not
//
// A VAT number, a SIREN or a REGON identifies a business, is printed on
// every invoice and is published in public registers. Reporting one as
// personal data would be a receipt claiming more than happened, and
// substituting it would corrupt the invoices it sits on. They are the
// financial family, which the default policy records and does not touch;
// a customer who wants them substituted can say so. A sole trader's VAT
// number is personal data in some member states — the rule cannot tell,
// and says less rather than more.
//
// # Passports and driving licences
//
// One class each, not one per country. A passport number's shape does not
// say which country issued it — Italy's and Poland's are both two letters
// and seven digits — and "Reisepass" says only which language somebody
// wrote in. Naming a country would be a guess dressed as a finding.

// Classes for European identifiers. Only these new ones are declared here;
// the shared tables in labels.go and categories.go are filled from euClasses
// below, so the countries can be added without every concurrent change to
// those files colliding.
const (
	ClassATSocialInsurance Class = "pii.at_social_insurance"
	ClassBEnationalNumber  Class = "pii.be_national_number"
	ClassBGEGN             Class = "pii.bg_egn"
	ClassCHAHV             Class = "pii.ch_ahv"
	ClassCZSKBirthNumber   Class = "pii.cz_sk_birth_number"
	ClassDEIDCard          Class = "pii.de_id_card"
	ClassDESocialInsurance Class = "pii.de_social_insurance"
	ClassDETaxID           Class = "pii.de_tax_id"
	ClassDKCPR             Class = "pii.dk_cpr"
	ClassDrivingLicence    Class = "pii.driving_licence_number"
	ClassEEPersonalCode    Class = "pii.ee_personal_code"
	ClassESDNI             Class = "pii.es_dni"
	ClassESNIE             Class = "pii.es_nie"
	ClassESSocialSecurity  Class = "pii.es_social_security"
	ClassFIHETU            Class = "pii.fi_hetu"
	ClassFRIDCard          Class = "pii.fr_id_card"
	ClassFRINSEE           Class = "pii.fr_insee"
	ClassFRTaxID           Class = "pii.fr_tax_id"
	ClassGRAMKA            Class = "pii.gr_amka"
	ClassGRTaxID           Class = "pii.gr_tax_id"
	ClassHROIB             Class = "pii.hr_oib"
	ClassHUTAJ             Class = "pii.hu_taj"
	ClassHUTaxID           Class = "pii.hu_tax_id"
	ClassIEPPSN            Class = "pii.ie_ppsn"
	ClassITFiscalCode      Class = "pii.it_fiscal_code"
	ClassITIDCard          Class = "pii.it_id_card"
	ClassLTPersonalCode    Class = "pii.lt_personal_code"
	ClassLVPersonalCode    Class = "pii.lv_personal_code"
	ClassNLBSN             Class = "pii.nl_bsn"
	ClassNLIDDocument      Class = "pii.nl_id_document"
	ClassNOFodselsnummer   Class = "pii.no_fodselsnummer"
	ClassPLIDCard          Class = "pii.pl_id_card"
	ClassPLPESEL           Class = "pii.pl_pesel"
	ClassPTCitizenCard     Class = "pii.pt_citizen_card"
	ClassPTNIF             Class = "pii.pt_nif"
	ClassROCNP             Class = "pii.ro_cnp"
	ClassSEPersonnummer    Class = "pii.se_personnummer"
	ClassSIEMSO            Class = "pii.si_emso"
	ClassESCIF             Class = "financial.es_cif"
	ClassEUVAT             Class = "financial.eu_vat"
	ClassFRSIREN           Class = "financial.fr_siren"
	ClassFRSIRET           Class = "financial.fr_siret"
	ClassITVAT             Class = "financial.it_vat"
	ClassPLNIP             Class = "financial.pl_nip"
	ClassPLREGON           Class = "financial.pl_regon"
	ClassPTNIPC            Class = "financial.pt_nipc"
)

// euClasses names each class and places it in a console category.
var euClasses = map[Class]struct{ label, category string }{
	ClassATSocialInsurance: {"Austrian social insurance number", "id"},
	ClassBEnationalNumber:  {"Belgian national number", "id"},
	ClassBGEGN:             {"Bulgarian personal number (EGN)", "id"},
	ClassCHAHV:             {"Swiss social security number (AHV/AVS)", "id"},
	ClassCZSKBirthNumber:   {"Czech or Slovak birth number", "id"},
	ClassDEIDCard:          {"German identity card number", "id"},
	ClassDESocialInsurance: {"German social insurance number", "id"},
	ClassDETaxID:           {"German tax ID (Steuer-ID)", "id"},
	ClassDKCPR:             {"Danish CPR number", "id"},
	ClassDrivingLicence:    {"Driving licence number", "id"},
	ClassEEPersonalCode:    {"Estonian personal identification code", "id"},
	ClassESDNI:             {"Spanish national ID (DNI)", "id"},
	ClassESNIE:             {"Spanish foreigner ID (NIE)", "id"},
	ClassESSocialSecurity:  {"Spanish social security number", "id"},
	ClassFIHETU:            {"Finnish personal identity code", "id"},
	ClassFRIDCard:          {"French identity card number", "id"},
	ClassFRINSEE:           {"French social security number (INSEE)", "id"},
	ClassFRTaxID:           {"French tax number (numéro fiscal)", "id"},
	ClassGRAMKA:            {"Greek social security number (AMKA)", "id"},
	ClassGRTaxID:           {"Greek tax number (AFM)", "id"},
	ClassHROIB:             {"Croatian personal ID (OIB)", "id"},
	ClassHUTAJ:             {"Hungarian social security number (TAJ)", "id"},
	ClassHUTaxID:           {"Hungarian tax ID", "id"},
	ClassIEPPSN:            {"Irish PPS number", "id"},
	ClassITFiscalCode:      {"Italian fiscal code (codice fiscale)", "id"},
	ClassITIDCard:          {"Italian identity card number", "id"},
	ClassLTPersonalCode:    {"Lithuanian personal code", "id"},
	ClassLVPersonalCode:    {"Latvian personal code", "id"},
	ClassNLBSN:             {"Dutch citizen service number (BSN)", "id"},
	ClassNLIDDocument:      {"Dutch passport or identity card number", "id"},
	ClassNOFodselsnummer:   {"Norwegian national identity number", "id"},
	ClassPLIDCard:          {"Polish identity card number", "id"},
	ClassPLPESEL:           {"Polish PESEL number", "id"},
	ClassPTCitizenCard:     {"Portuguese citizen card number", "id"},
	ClassPTNIF:             {"Portuguese tax number (NIF)", "id"},
	ClassROCNP:             {"Romanian personal numeric code (CNP)", "id"},
	ClassSEPersonnummer:    {"Swedish personal identity number", "id"},
	ClassSIEMSO:            {"Slovenian personal number (EMŠO)", "id"},
	ClassESCIF:             {"Spanish company tax code (CIF)", "financial"},
	ClassEUVAT:             {"EU VAT number", "financial"},
	ClassFRSIREN:           {"French company number (SIREN)", "financial"},
	ClassFRSIRET:           {"French establishment number (SIRET)", "financial"},
	ClassITVAT:             {"Italian VAT number (partita IVA)", "financial"},
	ClassPLNIP:             {"Polish tax ID (NIP)", "financial"},
	ClassPLREGON:           {"Polish business number (REGON)", "financial"},
	ClassPTNIPC:            {"Portuguese company tax number (NIPC)", "financial"},
}

func init() {
	for class, c := range euClasses {
		classLabels[class] = c.label
		classCategories[class] = c.category
	}
	// The passport class was the model tier's alone and so had no
	// category; a rule now produces it, and it is an identity document.
	classCategories[ClassPassportNumber] = "id"
}

// Priorities. A checksum that passed beside the word naming it outranks the
// card rule (80): a fourteen-digit SIRET is Luhn-valid by construction and
// would otherwise be reported as a card wherever it begins 36. The
// self-evident forms sit just above the SSN rule.
//
// The named-only documents sit below the card and IBAN rules but above
// Aadhaar (75): the first run of the tests had a twelve-digit French
// licence number written after "Führerscheinnummer" reported as an Aadhaar
// number, because one twelve-digit run in ten passes Verhoeff. A word
// naming the document is better evidence than a one-in-ten check with no
// word at all. Country-specific documents outrank the generic passport
// and licence rules, so the more precise claim wins when both match.
const (
	euPriorityChecked   = 82
	euPriorityNIR       = 81
	euPrioritySelf      = 72
	euPriorityNLDoc     = 78
	euPriorityDocument  = 77
	euPriorityGeneric   = 76
	euPriorityBelowIBAN = 72
)

const (
	// cueSep is what lies between a word and the next: punctuation, quotes,
	// brackets, a colon, a line break — never a letter or a digit.
	cueSep = `[^\pL\pN]{1,8}`

	// cueWindowAny steps over up to four words of any kind, for the rules a
	// checksum stands behind: "BSN van de werknemer: 123456782".
	cueWindowAny = cueSep + `(?:[\pL\pM]{1,24}` + cueSep + `){0,4}`

	// cueConnectives are the words people put between a document's name
	// and its number, in the languages these rules read. A closed list,
	// because for a document with no checksum the word is the only
	// evidence, and "Reisepass-Gebühr 120000" must not become a passport.
	cueConnectives = `(?i:no|nos|nr|nro|num|number|nummer|numer|numero|numéro|número|numeris|numurs|číslo|cislo|broj|szám|szam|n|nº|id|code|ref|` +
		`is|ist|est|es|è|é|e|er|är|on|je|jest|lautet|the|a|an|my|your|our|his|her|their|` +
		`mein|meine|ihr|ihre|ihres|sein|seine|des|der|die|das|den|dem|` +
		`mon|ma|votre|notre|son|sa|du|de|la|le|el|il|lo|del|della|di|da|do|dos|` +
		`mi|su|tu|van|het|uw|mijn|of|for|für|voor|pour|para|per|och|og|ja|i|z|new|neue|neuer|nouveau|nuevo|nuovo|nieuwe)`

	cueWindowClosed = cueSep + `(?:` + cueConnectives + cueSep + `){0,4}`

	// cueEnd closes a cued number. A following separator and digit means
	// the number was the start of something longer — "123456782-01" — and
	// rejects the match rather than report its first part.
	cueEnd = `\b(?P<reject>[./-]\pN)?`
)

// cueAccents widens a written keyword to the spellings it arrives in: with
// and without its accents, and German umlauts spelt out.
var cueAccents = map[rune]string{
	'á': `[aá]`, 'à': `[aà]`, 'â': `[aâ]`, 'ã': `[aã]`, 'ă': `[aă]`, 'ä': `(?:ä|ae|a)`,
	'é': `[eé]`, 'è': `[eè]`, 'ê': `[eê]`, 'ě': `[eě]`,
	'í': `[ií]`, 'î': `[iî]`,
	'ó': `[oó]`, 'ô': `[oô]`, 'õ': `[oõ]`, 'ő': `[oőö]`, 'ö': `(?:ö|oe|o)`, 'ø': `(?:ø|oe|o)`,
	'ú': `[uú]`, 'ű': `[uűü]`, 'ü': `(?:ü|ue|u)`, 'ý': `[yý]`,
	'ç': `[cç]`, 'č': `[cč]`, 'ñ': `[nñ]`, 'ł': `[lł]`, 'ę': `[eę]`, 'ś': `[sś]`, 'š': `[sš]`,
	'ž': `[zž]`, 'ř': `[rř]`, 'ș': `[sșş]`, 'ț': `[tțţ]`, 'å': `(?:å|aa|a)`, 'ß': `(?:ß|ss)`,
}

// cueWord turns one keyword into a pattern fragment and the literal a
// prefilter may rely on. Spaces, hyphens and dots in the keyword match any
// of them or none — "Steuer-ID", "Steuer ID", "SteuerID", "steuer_id" — and
// an apostrophe is optional, straight or curly.
//
// The literal is the longest stretch of the keyword that every spelling
// shares, which is what makes it safe as a prefilter: the pattern cannot
// match without it.
func cueWord(word string) (pattern, literal string) {
	var b, run strings.Builder
	best := ""
	flush := func() {
		if run.Len() > len(best) {
			best = run.String()
		}
		run.Reset()
	}
	sep := false
	for _, r := range strings.ToLower(word) {
		switch {
		case r == ' ' || r == '-' || r == '.' || r == '_':
			if !sep {
				b.WriteString(`[\s_.\-]{0,2}`)
			}
			sep = true
			flush()
			continue
		case r == '\'' || r == '’':
			b.WriteString(`['’]?`)
			flush()
		case cueAccents[r] != "":
			b.WriteString(cueAccents[r])
			flush()
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
			run.WriteRune(r)
		}
		sep = false
	}
	flush()
	return b.String(), best
}

// cuedPattern builds the pattern for a number found after a word that
// names it. words are matched in any case and may run on into a compound
// ("Personalausweisnummer"); acronyms are matched exactly as written and
// must stand alone, because "CIF" in capitals is a tax code and in "cifra"
// it is not.
func cuedPattern(words, acronyms []string, window, target string) (re *regexp.Regexp, exact, fold []string) {
	var alts []string
	for _, w := range words {
		p, lit := cueWord(w)
		alts = append(alts, `(?i:`+p+`)[\pL\pM]{0,24}`)
		fold = append(fold, lit)
	}
	for _, a := range acronyms {
		alts = append(alts, regexp.QuoteMeta(a))
		exact = append(exact, a)
	}
	re = regexp.MustCompile(`(?:^|[^\pL\pN])(?:` + strings.Join(alts, "|") + `)` +
		window + `(?P<target>` + target + `)` + cueEnd)
	return re, exact, fold
}

// cued is a rule whose number must follow a word naming it. A validator
// means a checksum stands behind it, which earns ConfidenceExact and the
// generous window; none means the word is all there is, which earns High
// and the closed one.
func cued(id string, class Class, priority int, validate func(string) bool, checked bool,
	words, acronyms []string, target string) Rule {
	window, conf := cueWindowClosed, ConfidenceHigh
	if checked {
		window, conf = cueWindowAny, ConfidenceExact
	}
	re, exact, fold := cuedPattern(words, acronyms, window, target)
	return Rule{
		ID:            id,
		Class:         class,
		Pattern:       re,
		Confidence:    conf,
		Validate:      validate,
		Priority:      priority,
		Prefilter:     exact,
		PrefilterFold: fold,
	}
}

// selfEvident is a rule for a written form that needs no word beside it. A
// separator and a digit after it means it is the start of something
// longer, so the pattern fails there.
//
// These rules have no word to prefilter on, so they run over every byte,
// and their cost is the cost of the whole family. A leading guard against
// a digit and separator before the number — the tail of something longer —
// doubled each one's cost, measured, for a case \b already mostly covers;
// it was taken out. Where a literal is implied, as the AHV number's "756.",
// it is passed as a prefilter.
func selfEvident(id string, class Class, priority int, validate func(string) bool, prefilter []string, target string) Rule {
	return Rule{
		ID:    id,
		Class: class,
		Pattern: regexp.MustCompile(`\b(?P<target>` + target + `)\b` +
			`(?:$|[^./\-]|[./-](?:$|[^\pN]))`),
		Confidence: ConfidenceExact,
		Validate:   validate,
		Priority:   priority,
		Prefilter:  prefilter,
	}
}

// euAnyDigit is the prefilter for a self-evident form that cannot match
// without a digit: chat prose often has none, and then the rule is skipped.
// The codice fiscale does not get it, because the letters that replace
// digits in a duplicated code can, in principle, replace all of them.
var euAnyDigit = []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}

// euIDRules returns the European identifier rules, sorted by nothing in
// particular: NewRuleset sorts by ID.
func euIDRules() []Rule {
	rules := []Rule{
		// --- Self-evident forms ---------------------------------------

		// A codice fiscale: sixteen characters in a fixed pattern of
		// letters and digits, a valid birth date and a check letter. In
		// any case, because people type it into forms however they like;
		// the digit positions also accept the letters substituted for
		// digits when two people would otherwise share a code.
		selfEvident("it-fiscal-code", ClassITFiscalCode, euPrioritySelf, validITFiscalCode, nil,
			`(?i:[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z])`),

		// The French NIR spaced as a carte Vitale prints it, 1 85 05 78
		// 006 084 36: a sex digit, a birth month and a mod-97 key. Above
		// the card rule because a NIR beginning 1 is fifteen digits, which
		// is a UATP card's length, and one in ten pass Luhn.
		//
		// Only the spaced form stands alone. Fifteen plain digits did too,
		// briefly, and the first run of the benchmark called a labelled
		// fifteen-digit bank account a social security number: one plain
		// run in about four thousand passes the month and the key, which is
		// far too often for a number that sits beside account numbers. The
		// plain form is cued below.
		selfEvident("fr-insee", ClassFRINSEE, euPriorityNIR, validFRNIR, euAnyDigit,
			`[1-478] \d{2} \d{2} (?:\d{2}|2[AB]) \d{3} \d{3} \d{2}`),

		// The German pension number has its surname initial in the middle
		// — "15 070649 C 103" — which nothing else does.
		selfEvident("de-social-insurance", ClassDESocialInsurance, euPrioritySelf, validDESocialInsurance, euAnyDigit,
			`\d{2} ?\d{6} ?[A-Z] ?\d{2} ?\d`),

		// The Belgian national number in its printed form, YY.MM.DD-XXX.CC.
		// The plain eleven digits are cued below.
		selfEvident("be-national-number", ClassBEnationalNumber, euPrioritySelf, validBENationalNumber, euAnyDigit,
			`\d{2}\.\d{2}\.\d{2}[-.]\d{3}[-.]\d{2}`),

		// The Swiss AHV number in its printed form, 756.XXXX.XXXX.XX.
		selfEvident("ch-ahv", ClassCHAHV, euPrioritySelf, validCHAHV, []string{"756."}, `756\.\d{4}\.\d{4}\.\d{2}`),

		// A Finnish identity code whose century sign is a letter: births
		// since 2000, and the 1900s letters added in 2023. The older hyphen
		// form looks like any six-and-four digit reference and is cued.
		selfEvident("fi-hetu", ClassFIHETU, euPrioritySelf, validFIHETU, euAnyDigit, `\d{6}[A-FU-Y]\d{3}[0-9A-Y]`),

		// The Portuguese citizen card: the civil number, its check digit,
		// a version that must contain a letter, and a final check. The
		// letter is required so that twelve plain digits are never this.
		selfEvident("pt-citizen-card", ClassPTCitizenCard, euPrioritySelf, validPTCitizenCard, euAnyDigit,
			`\d{8} ?\d ?(?:[A-Z][A-Z0-9]|\d[A-Z]) ?\d`),

		// --- Germany ---------------------------------------------------

		cued("de-tax-id", ClassDETaxID, euPriorityChecked, validDETaxID, true,
			[]string{"steuer-id", "steuerid", "steueridentifikationsnummer", "steuerliche identifikationsnummer",
				"identifikationsnummer", "steuernummer", "steuer-nr", "tax id", "tax identification number"},
			[]string{"IdNr", "TIN"},
			`\d{2} ?\d{3} ?\d{3} ?\d{3}`),
		cued("de-id-card", ClassDEIDCard, euPriorityDocument, validDEDocumentNumber, false,
			[]string{"personalausweis", "ausweisnummer", "ausweis-nr", "ausweis nr", "identity card"},
			nil,
			`[0-9CFGHJKLMNPRTVWXYZ]{9}\d?`),

		// --- France ----------------------------------------------------

		cued("fr-insee-labelled", ClassFRINSEE, euPriorityNIR, validFRNIR, true,
			[]string{"sécurité sociale", "securite sociale", "secu", "carte vitale", "numéro insee", "social security number"},
			[]string{"NIR", "nir", "INSEE"},
			`[1-478][ .]?\d{2}[ .]?\d{2}[ .]?(?:\d{2}|2[ABab])[ .]?\d{3}[ .]?\d{3}[ .]?\d{2}`),
		cued("fr-id-card", ClassFRIDCard, euPriorityDocument, validFRIDCard, false,
			[]string{"carte nationale d'identité", "numéro de carte nationale"},
			[]string{"CNI"},
			`\d{12}|[0-9A-Z]{9}`),
		cued("fr-tax-id", ClassFRTaxID, euPriorityChecked, validFRTaxID, true,
			[]string{"numéro fiscal", "numéro d'identification fiscale", "identifiant fiscal", "référence fiscale"},
			[]string{"SPI", "NIF"},
			`[0-3]\d ?\d{2} ?\d{3} ?\d{3} ?\d{3}`),
		cued("fr-siren", ClassFRSIREN, euPriorityChecked, validFRSIREN, true,
			[]string{"numéro siren"},
			[]string{"SIREN", "RCS"},
			`\d{3} ?\d{3} ?\d{3}`),
		cued("fr-siret", ClassFRSIRET, euPriorityChecked, validFRSIRET, true,
			[]string{"numéro siret"},
			[]string{"SIRET"},
			`\d{3} ?\d{3} ?\d{3} ?\d{5}`),

		// --- Spain -----------------------------------------------------

		cued("es-dni", ClassESDNI, euPriorityChecked, validESDNI, true,
			[]string{"documento nacional de identidad"},
			[]string{"DNI", "D.N.I.", "NIF", "dni", "nif"},
			`\d{2}\.?\d{3}\.?\d{3}[ -]?[A-Za-z]`),
		cued("es-nie", ClassESNIE, euPriorityChecked, validESNIE, true,
			[]string{"identidad de extranjero", "número de extranjero"},
			[]string{"NIE", "N.I.E.", "TIE", "NIF"},
			`[XYZxyz][ -]?\d{7}[ -]?[A-Za-z]`),
		cued("es-cif", ClassESCIF, euPriorityChecked, validESCIF, true,
			[]string{"código de identificación fiscal"},
			[]string{"CIF", "C.I.F.", "NIF"},
			`[ABCDEFGHJNPQRSUVW][ -]?\d{7}[0-9A-J]`),
		cued("es-social-security", ClassESSocialSecurity, euPriorityChecked, validESSocialSecurity, true,
			[]string{"seguridad social", "número de afiliación", "afiliación"},
			[]string{"NUSS", "NAF"},
			`\d{2}[ /-]?\d{7,8}[ /-]?\d{2}`),

		// --- Italy -----------------------------------------------------

		cued("it-vat", ClassITVAT, euPriorityChecked, validITVAT, true,
			[]string{"partita iva", "p.iva", "codice iva"},
			[]string{"IVA"},
			`\d{11}`),
		cued("it-id-card", ClassITIDCard, euPriorityDocument, validITIDCard, false,
			[]string{"carta d'identità", "carta di identità", "carta identità", "documento d'identità"},
			[]string{"CIE"},
			`[A-Z]{2}\d{7}|[A-Z]{2}\d{5}[A-Z]{2}`),

		// --- Netherlands and Belgium -----------------------------------

		cued("nl-bsn", ClassNLBSN, euPriorityChecked, validNLBSN, true,
			[]string{"burgerservicenummer", "sofinummer", "sofi-nummer", "citizen service number", "fiscaal nummer"},
			[]string{"BSN", "bsn"},
			`\d{4}\.\d{2}\.\d{3}|\d{3} \d{3} \d{3}|\d{8,9}`),
		cued("nl-id-document", ClassNLIDDocument, euPriorityNLDoc, validNLDocument, false,
			[]string{"paspoort", "identiteitskaart", "id-kaart", "identiteitsbewijs", "documentnummer", "reisdocument"},
			nil,
			`[A-NP-Z]{2}[A-NP-Z0-9]{6}\d`),
		cued("be-national-number-labelled", ClassBEnationalNumber, euPriorityChecked, validBENationalNumber, true,
			[]string{"rijksregisternummer", "rijksregister", "numéro national", "registre national",
				"national register number", "nationalregisternummer", "identificatienummer"},
			[]string{"INSZ", "NISS", "RRN"},
			`\d{11}|\d{6}[ -]\d{3}[ -]?\d{2}`),

		// --- Austria and Switzerland -----------------------------------

		cued("at-social-insurance", ClassATSocialInsurance, euPriorityChecked, validATSocialInsurance, true,
			[]string{"sozialversicherungsnummer", "versicherungsnummer"},
			[]string{"SVNR", "VSNR", "SV-Nr", "SV-Nummer", "SV Nr"},
			`\d{4} ?\d{6}`),
		cued("ch-ahv-labelled", ClassCHAHV, euPriorityChecked, validCHAHV, true,
			[]string{"ahv", "avs", "sozialversicherungsnummer", "social security number"},
			[]string{"AHVN13", "NAVS13"},
			`756 ?\d{4} ?\d{4} ?\d{2}`),

		// --- Ireland ----------------------------------------------------

		cued("ie-ppsn", ClassIEPPSN, euPriorityChecked, validIEPPSN, true,
			[]string{"personal public service", "pps number", "pps no", "ppsn"},
			[]string{"PPS", "PPSN", "RSI"},
			`\d{7} ?[A-Wa-w][ABHWTXabhwtx]?`),

		// --- Poland -----------------------------------------------------

		cued("pl-pesel", ClassPLPESEL, euPriorityChecked, validPLPESEL, true,
			[]string{"pesel"}, nil, `\d{11}`),
		cued("pl-nip", ClassPLNIP, euPriorityChecked, validPLNIP, true,
			[]string{"numer identyfikacji podatkowej"},
			[]string{"NIP"},
			`\d{3}-?\d{3}-?\d{2}-?\d{2}|\d{3}-\d{2}-\d{2}-\d{3}`),
		cued("pl-regon", ClassPLREGON, euPriorityChecked, validPLREGON, true,
			[]string{"regon"}, nil, `\d{14}|\d{9}`),
		cued("pl-id-card", ClassPLIDCard, euPriorityChecked, validPLIDCard, true,
			[]string{"dowód osobisty", "dowodu osobistego", "numer dowodu", "nr dowodu", "seria i numer"},
			nil,
			`[A-Z]{3} ?\d{6}`),

		// --- Portugal ---------------------------------------------------

		cued("pt-nif", ClassPTNIF, euPriorityChecked, validPTNIFPerson, true,
			[]string{"número de contribuinte", "contribuinte", "número de identificação fiscal"},
			[]string{"NIF"},
			`\d{3} ?\d{3} ?\d{3}`),
		cued("pt-nipc", ClassPTNIPC, euPriorityChecked, validPTNIFCompany, true,
			[]string{"número de contribuinte", "contribuinte", "número de identificação de pessoa coletiva"},
			[]string{"NIPC", "NIF"},
			`\d{3} ?\d{3} ?\d{3}`),

		// --- The Nordic countries ---------------------------------------

		cued("se-personnummer", ClassSEPersonnummer, euPriorityChecked, validSEPersonnummer, true,
			[]string{"personnummer", "personnr", "samordningsnummer", "personal identity number"},
			nil,
			`(?:19|20)?\d{6}[-+ ]?\d{4}`),
		// No checksum since 2007, so the closed window: the date alone is
		// what is checked.
		cued("dk-cpr", ClassDKCPR, euPriorityDocument, validDKCPR, false,
			[]string{"cpr", "cpr-nummer", "personnummer"},
			[]string{"CPR"},
			`\d{6}-?\d{4}`),
		cued("fi-hetu-labelled", ClassFIHETU, euPriorityChecked, validFIHETU, true,
			[]string{"henkilötunnus", "henkilötunnukse", "hetu", "sotu", "personbeteckning", "personal identity code"},
			nil,
			`\d{6}[-+A-FU-Y]\d{3}[0-9A-Y]`),
		cued("no-fodselsnummer", ClassNOFodselsnummer, euPriorityChecked, validNOFodselsnummer, true,
			[]string{"fødselsnummer", "personnummer", "fnr", "national identity number"},
			nil,
			`\d{6} ?\d{5}`),

		// --- Central and eastern Europe ---------------------------------

		cued("cz-sk-birth-number", ClassCZSKBirthNumber, euPriorityChecked, validCZSKBirthNumber, true,
			[]string{"rodné číslo", "rodného čísla", "birth number"},
			[]string{"RČ", "R.Č."},
			`\d{6}/?\d{4}`),
		cued("ro-cnp", ClassROCNP, euPriorityChecked, validROCNP, true,
			[]string{"cod numeric personal"},
			[]string{"CNP", "cnp"},
			`\d{13}`),
		cued("bg-egn", ClassBGEGN, euPriorityChecked, validBGEGN, true,
			[]string{"единен граждански номер"},
			[]string{"ЕГН", "EGN"},
			`\d{10}`),
		cued("hr-oib", ClassHROIB, euPriorityChecked, validHROIB, true,
			[]string{"osobni identifikacijski broj"},
			[]string{"OIB"},
			`\d{11}`),
		cued("ee-personal-code", ClassEEPersonalCode, euPriorityChecked, validBalticPersonalCode, true,
			[]string{"isikukood"}, nil, `\d{11}`),
		cued("lt-personal-code", ClassLTPersonalCode, euPriorityChecked, validBalticPersonalCode, true,
			[]string{"asmens kodas", "asmens kodo"}, nil, `\d{11}`),
		cued("lv-personal-code", ClassLVPersonalCode, euPriorityChecked, validLVPersonalCode, true,
			[]string{"personas kods", "personas koda"}, nil, `\d{6}-?\d{5}`),
		cued("hu-taj", ClassHUTAJ, euPriorityChecked, validHUTAJ, true,
			[]string{"társadalombiztosítási azonosító"},
			[]string{"TAJ"},
			`\d{3}[ -]?\d{3}[ -]?\d{3}`),
		cued("hu-tax-id", ClassHUTaxID, euPriorityChecked, validHUTaxID, true,
			[]string{"adóazonosító"}, nil, `8\d{9}`),
		cued("si-emso", ClassSIEMSO, euPriorityChecked, validSIEMSO, true,
			[]string{"enotna matična številka občana"},
			[]string{"EMŠO", "EMSO"},
			`\d{13}`),
		cued("gr-amka", ClassGRAMKA, euPriorityChecked, validGRAMKA, true,
			[]string{"amka"},
			[]string{"ΑΜΚΑ", "Α.Μ.Κ.Α."},
			`\d{11}`),
		cued("gr-tax-id", ClassGRTaxID, euPriorityChecked, validGRTaxID, true,
			[]string{"αριθμός φορολογικού μητρώου"},
			[]string{"ΑΦΜ", "Α.Φ.Μ.", "AFM"},
			`\d{9}`),

		// --- Documents with no published check ---------------------------

		// A passport number in any EU member state's format, after the
		// word for passport in any of their languages. The shapes are the
		// union of the issuing formats; the class names no country.
		cued("eu-passport", ClassPassportNumber, euPriorityGeneric, plausiblePassport, false,
			[]string{"passport", "reisepass", "passnummer", "passeport", "pasaporte", "passaporto",
				"paspoort", "paszport", "passaporte", "passinumero", "cestovní pas", "útlevél", "putovnica",
				"potni list", "pașaport", "διαβατήριο", "паспорт"},
			nil,
			`[A-Z]{1,3}[ -]?\d{6,8}|\d{2}[A-Z]{2}\d{5}|[CFGHJK][0-9CFGHJKLMNPRTVWXYZ]{8}|[A-NP-Z]{2}[A-NP-Z0-9]{6}\d|\d{7,9}`),

		// A driving licence number, likewise across the member states.
		cued("eu-driving-licence", ClassDrivingLicence, euPriorityGeneric, plausibleLicence, false,
			[]string{"driver's license", "driver's licence", "drivers license", "drivers licence",
				"driver license", "driver licence", "driving licence", "driving license",
				"führerschein", "führerausweis", "permis de conduire",
				"patente di guida", "numero patente", "rijbewijs", "prawo jazdy", "prawa jazdy",
				"carta de condução", "körkort", "kørekort", "førerkort", "ajokortti", "řidičský průkaz",
				"vodičský preukaz", "vozniško dovoljenje", "vozačka dozvola", "permis de conducere",
				"permisul de conducere", "jogosítvány", "vezetői engedély", "άδεια οδήγησης",
				"шофьорска книжка", "vadītāja apliecība", "vairuotojo pažymėjimas", "juhiluba"},
			nil,
			euLicenceShapes),

		// The same, after the Spanish words for one. A Spanish licence has
		// carried its holder's DNI — or, for a foreign resident, NIE —
		// number since 1985, so a value of that shape has to pass the
		// mod-23 letter. Before this rule the Spanish words were in the
		// list above, and a DNI-shaped licence with its letter wrong was
		// reported and substituted (bench/detect near-miss/es-dl, 28 Dec
		// 2026). Other shapes after the same words are still read as the
		// generic rule reads them, because "permiso de conducir" is also
		// what some Latin American licences are called.
		cued("es-driving-licence", ClassDrivingLicence, euPriorityGeneric, validESLicence, false,
			[]string{"permiso de conducir", "permiso de conducción", "carnet de conducir", "carné de conducir"},
			nil,
			euLicenceShapes),
	}
	return append(rules, euVATRules()...)
}

// euLicenceShapes is every member state's licence number format, as one
// alternation.
const euLicenceShapes = `[A-Z0-9]\d{2}[A-Z0-9]{6}\d[A-Z0-9]|\d{2}[A-Z]{2}\d{5}|\d{5}/\d{2}/\d{4,7}|\d{6}-\d{3,4}|` +
	`[A-Z]{1,3}[ -]?\d{5,9}[A-Z]{0,2}|\d{5,13}[A-Z]{0,4}`

// euVATBodies is each member state's VAT number after its prefix, as VIES
// lists them (EL for Greece, not GR), with the spaces people put in.
var euVATBodies = []struct{ cc, body string }{
	{"AT", `U ?\d{8}`}, {"BE", `[01](?:[ .]?\d){9}`}, {"BG", `\d{9,10}`}, {"CY", `\d{8}[A-Z]`},
	{"CZ", `\d{8}(?:\d{2})?`}, {"DE", `\d{3} ?\d{3} ?\d{3}`}, {"DK", `\d{2} ?\d{2} ?\d{2} ?\d{2}`},
	{"EE", `\d{9}`}, {"EL", `\d{9}`}, {"ES", `[0-9A-Z]\d{7}[0-9A-Z]`}, {"FI", `\d{8}`},
	{"FR", `\d{2} ?\d{3} ?\d{3} ?\d{3}`}, {"HR", `\d{11}`}, {"HU", `\d{8}`},
	{"IE", `\d[0-9A-Z+*]\d{5}[A-W][AH]?`}, {"IT", `\d{11}`}, {"LT", `\d{12}|\d{9}`}, {"LU", `\d{8}`},
	{"LV", `\d{11}`}, {"MT", `\d{8}`}, {"NL", `\d{9}B\d{2}`}, {"PL", `\d{10}`}, {"PT", `\d{9}`},
	{"RO", `\d{6,10}`}, {"SE", `\d{12}`}, {"SI", `\d{8}`}, {"SK", `\d{10}`},
}

// euVATRules is a VAT number behind its country prefix, checked by that
// member state's own rule.
//
// One rule per country, all of one class, because the prefix is a literal
// each can be prefiltered on. A single rule with all twenty-seven
// alternatives ran whenever any one prefix appeared — and "DE" begins every
// German IBAN — and was then the costliest pattern in the family.
//
// Below the IBAN rule (80): an IBAN begins with the same two letters, and
// the full IBAN must win when both match. A space and a digit straight
// after the number means a grouped IBAN whose own check failed, and
// rejects the match.
func euVATRules() []Rule {
	rules := make([]Rule, 0, len(euVATBodies))
	for _, v := range euVATBodies {
		rules = append(rules, Rule{
			ID:         "eu-vat-" + strings.ToLower(v.cc),
			Class:      ClassEUVAT,
			Pattern:    regexp.MustCompile(`\b(?P<target>` + v.cc + ` ?(?:` + v.body + `))\b(?P<reject>[ .]\d)?`),
			Confidence: ConfidenceExact,
			Validate:   validEUVAT,
			Priority:   euPriorityBelowIBAN,
			Prefilter:  []string{v.cc},
		})
	}
	return rules
}
