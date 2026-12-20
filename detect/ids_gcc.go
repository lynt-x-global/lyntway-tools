package detect

import "strings"

// Identifiers issued in the Gulf. See ids_global.go for the rules every
// one of these follows.
//
// Only the Emirates ID has a published check and a written form distinctive
// enough to stand alone. Saudi numbers carry a Luhn check but are ten bare
// digits; Qatar, Kuwait and Bahrain encode a birth date or a nationality
// that can be checked; Oman's has nothing to check at all. Every one but
// the Emirates ID needs its name, in Arabic or in English, beside it.

const (
	ClassAEEmiratesID Class = "pii.ae_emirates_id"
	ClassSANationalID Class = "pii.sa_national_id"
	ClassQAQID        Class = "pii.qa_qid"
	ClassKWCivilID    Class = "pii.kw_civil_id"
	ClassBHCPR        Class = "pii.bh_cpr"
	ClassOMCivilID    Class = "pii.om_civil_id"
)

func registerGCC() {
	registerIDClass(ClassAEEmiratesID, "UAE Emirates ID number", "id")
	registerIDClass(ClassSANationalID, "Saudi national ID or Iqama number", "id")
	registerIDClass(ClassQAQID, "Qatari ID number (QID)", "id")
	registerIDClass(ClassKWCivilID, "Kuwaiti civil ID number", "id")
	registerIDClass(ClassBHCPR, "Bahraini personal number (CPR)", "id")
	registerIDClass(ClassOMCivilID, "Omani civil number", "id")
}

func gccIDRules() []Rule {
	return []Rule{
		// The Emirates ID: 784, the UAE's ISO country code, a four-digit
		// year, a seven-digit serial and a Luhn check over all fifteen.
		// Printed 784-YYYY-NNNNNNN-N, as on the card, it stands alone.
		// Fifteen bare digits beginning 784 need its name: one batch or
		// order number of that shape in five hundred passes the year and
		// the Luhn check, which the generated business text in ids_test.go
		// measured. The priority puts both above the card rule, so one
		// number is one finding.
		formRule("ae-emirates-id", ClassAEEmiratesID, `784[ \-]\d{4}[ \-]\d{7}[ \-]\d`, validEmiratesID, ConfidenceExact, 85, "784"),
		cuedRule("ae-emirates-id-labelled", ClassAEEmiratesID,
			cueSet{fold: []string{"emirates id", "emirates identity", "uae id", "eida", "الهوية الإماراتية", "رقم الهوية", "بطاقة الهوية"}, exact: []string{"EID"}},
			`784\d{12}`, validEmiratesID, ConfidenceExact, 85),

		// Saudi national ID (beginning 1) and Iqama (beginning 2): ten
		// digits, Luhn. One ten-digit run in ten passes, so the name is
		// required — and only Saudi names: "national ID" alone is every
		// country's, and the class says Saudi.
		cuedRule("sa-national-id-labelled", ClassSANationalID,
			cueSet{fold: []string{
				"iqama", "saudi id", "saudi national id", "absher", "muqeem", "hawiya", "hawiyah",
				"الهوية الوطنية", "هوية وطنية", "رقم الهوية", "رقم الإقامة", "رقم الاقامة", "الإقامة", "الاقامة", "إقامة", "اقامة", "السجل المدني",
			}},
			`[12]\d{9}`, validSaudiID, ConfidenceExact, prioCuedChecked),

		// The QID: a century digit, the year of birth, the ISO numeric code
		// of the holder's nationality and a five-digit serial. No check
		// digit is published; the century, the year and the nationality
		// code are checked.
		cuedRule("qa-qid-labelled", ClassQAQID,
			cueSet{fold: []string{"qid", "qatar id", "qatari id", "qatar identity", "البطاقة الشخصية", "الرقم الشخصي", "رقم البطاقة الشخصية"}},
			`[23]\d{10}`, validQID, ConfidenceHigh, prioCued),

		// The Kuwaiti civil ID: a century digit, the date of birth, a
		// four-digit serial and a check digit over weights
		// 2,1,6,3,7,9,10,5,8,4,2.
		cuedRule("kw-civil-id-labelled", ClassKWCivilID,
			cueSet{fold: []string{"civil id", "civil no", "civil number", "kuwait id", "kuwaiti id", "paci", "الرقم المدني", "البطاقة المدنية"}},
			`[123]\d{11}`, validKWCivilID, ConfidenceExact, prioCuedChecked),

		// Bahrain's CPR: the year and month of birth, a serial and a final
		// digit whose computation is not published. The month is checked.
		cuedRule("bh-cpr-labelled", ClassBHCPR,
			cueSet{fold: []string{"cpr no", "cpr number", "c.p.r", "bahrain id", "bahraini id", "الرقم الشخصي", "الرقم السكاني"}, exact: []string{"CPR"}},
			`\d{9}`, validCPR, ConfidenceHigh, prioCued),

		// Oman's civil number has no structure anyone publishes beyond its
		// length. It is matched only beside a name that says Oman, or the
		// Arabic for civil number with a length no other Gulf ID has.
		cuedRule("om-civil-id-labelled", ClassOMCivilID,
			cueSet{fold: []string{"omani id", "oman id", "omani civil", "oman civil", "omani resident card", "الرقم المدني", "البطاقة الشخصية العمانية"}},
			`\d{7,9}`, plausibleOmanID, ConfidenceHigh, prioCued),
	}
}

func validEmiratesID(s string) bool {
	d, ok := onlyDigits(s)
	if !ok || len(d) != 15 || !strings.HasPrefix(d, "784") {
		return false
	}
	year := num(d[3:7])
	return year >= 1900 && year <= 2099 && !allSame(d[7:14]) && luhnDigits(d)
}

func validSaudiID(s string) bool {
	return len(s) == 10 && !allSame(s[1:]) && luhnDigits(s)
}

// isoNumeric is every ISO 3166-1 numeric country code, for the nationality
// a QID encodes.
const isoNumeric = "004 008 010 012 016 020 024 028 031 032 036 040 044 048 050 051 052 056 060 064 068 070 072 074 076 084 086 090 " +
	"092 096 100 104 108 112 116 120 124 132 136 140 144 148 152 156 158 162 166 170 174 175 178 180 184 188 191 192 196 203 204 208 212 " +
	"214 218 222 226 231 232 233 234 238 239 242 246 248 250 254 258 260 262 266 268 270 275 276 288 292 296 300 304 308 312 316 320 324 " +
	"328 332 334 336 340 344 348 352 356 360 364 368 372 376 380 384 388 392 398 400 404 408 410 414 417 418 422 426 428 430 434 438 440 " +
	"442 446 450 454 458 462 466 470 474 478 480 484 492 496 498 499 500 504 508 512 516 520 524 528 531 533 534 535 540 548 554 558 562 " +
	"566 570 574 578 580 581 583 584 585 586 591 598 600 604 608 612 616 620 624 626 630 634 638 642 643 646 652 654 659 660 662 663 666 " +
	"670 674 678 682 686 688 690 694 702 703 704 705 706 710 716 724 728 729 732 740 744 748 752 756 760 762 764 768 772 776 780 784 788 " +
	"792 795 796 798 800 804 807 818 826 831 832 833 834 840 850 854 858 860 862 876 882 887 894"

// validQID checks the century, the year and the nationality. A century of 3
// with a year above 39 would be a birth not yet possible for any reading of
// this text; the bound is a constant, not today's date, so the answer does
// not change with the day it is asked.
func validQID(s string) bool {
	if s[0] == '3' && num(s[1:3]) > 39 {
		return false
	}
	return strings.Contains(isoNumeric, s[3:6]) && !allSame(s[6:])
}

func validKWCivilID(s string) bool {
	if len(s) != 12 {
		return false
	}
	year := map[byte]int{'1': 1800, '2': 1900, '3': 2000}[s[0]] + num(s[1:3])
	if !validDate(year, num(s[3:5]), num(s[5:7])) {
		return false
	}
	weights := [...]int{2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i, w := range weights {
		sum += w * int(s[i]-'0')
	}
	return 11-sum%11 == int(s[11]-'0')
}

func validCPR(s string) bool {
	mm := num(s[2:4])
	return mm >= 1 && mm <= 12 && !allSame(s[4:])
}

func plausibleOmanID(s string) bool { return !allSame(s) }
