package detect

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// Tests for the national identifiers in ids_*.go.
//
// Every positive is generated here, at run time, from random digits with
// the check computed — never a real person's number. The generators find
// the check character by trying each candidate against the validator, so
// a validator that rejects everything fails generation outright; the
// published examples in TestIDChecksumsAgreeWithPublishedExamples pin the
// algorithms themselves independently of that, and the validators were
// compared against python-stdnum, python-nhi and django-localflavor on
// 120,000 generated values when they were written (identical except where
// a comment says why not: ITIN groups 50-65, which the IRS added in 2011
// and stdnum lacks, and the BIC location rules stdnum does not apply).

const upperAZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
const digits09 = "0123456789"

func rnd(r *rand.Rand, alphabet string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[r.Intn(len(alphabet))])
	}
	return b.String()
}

// nonRepeating is n random digits that are not all the same, which every
// validator refuses as a placeholder.
func nonRepeating(r *rand.Rand, n int) string {
	for {
		if s := rnd(r, digits09, n); !allSame(s) {
			return s
		}
	}
}

// completeWith appends the first character of alphabet that makes body
// valid, or reports false when none does (a body whose check would be
// ten under a scheme that never issues one).
func completeWith(body, alphabet string, valid func(string) bool) (string, bool) {
	for i := 0; i < len(alphabet); i++ {
		if s := body + alphabet[i:i+1]; valid(s) {
			return s, true
		}
	}
	return "", false
}

// until calls gen until it succeeds; random bodies fail only rarely.
func until(gen func() (string, bool)) string {
	for i := 0; i < 1000; i++ {
		if s, ok := gen(); ok {
			return s
		}
	}
	panic("no valid value generated in 1000 attempts")
}

func dobDigits(r *rand.Rand) string {
	return fmt.Sprintf("%02d%02d%02d", r.Intn(100), 1+r.Intn(12), 1+r.Intn(28))
}

// idCase is one kind of identifier: how to make a valid one in the form it
// is written, the sentences it is written in, and whether a check
// character exists to break for the negative test.
type idCase struct {
	name      string
	class     Class
	gen       func(r *rand.Rand) string
	templates []string
	checked   bool
}

func idCases() []idCase {
	luhnTail := func(body string) (string, bool) { return completeWith(body, digits09, luhnDigits) }
	return []idCase{
		{"passport", ClassPassportNumber, func(r *rand.Rand) string {
			switch r.Intn(3) {
			case 0:
				return rnd(r, upperAZ, 1) + nonRepeating(r, 7)
			case 1:
				return rnd(r, upperAZ, 2) + nonRepeating(r, 7)
			}
			return "5" + nonRepeating(r, 8)
		}, []string{"Passport No.: %s", "passport number %s, expires 2031", "パスポート番号：%s", "رقم جواز السفر: %s",
			"Número de pasaporte: %s", `{"passport_number": "%s"}`, "护照号码 %s", "여권번호 %s"}, false},

		{"drivers licence", ClassDriversLicense, func(r *rand.Rand) string {
			switch r.Intn(3) {
			case 0:
				return rnd(r, upperAZ, 1) + nonRepeating(r, 7)
			case 1:
				return nonRepeating(r, 8)
			}
			d := nonRepeating(r, 12)
			return rnd(r, upperAZ, 1) + d[:3] + "-" + d[3:6] + "-" + d[6:8] + "-" + d[8:11] + "-" + d[11:]
		}, []string{"Driver's License #: %s", "driving licence no %s", "DL: %s", `{"drivers_license": "%s"}`,
			"Licencia de conducir: %s"}, false},

		{"SWIFT/BIC", ClassSWIFTBIC, func(r *rand.Rand) string {
			cc := []string{"DE", "GB", "AE", "SA", "IN", "SG", "BR", "US"}[r.Intn(8)]
			s := rnd(r, upperAZ, 4) + cc + rnd(r, upperAZ+digits09, 1) + rnd(r, "ABCDEFGHJKLMN123456789", 1)
			if r.Intn(2) == 0 {
				s += rnd(r, upperAZ+digits09, 3)
			}
			return s
		}, []string{"SWIFT: %s", "SWIFT/BIC code %s", "BIC %s", "Código SWIFT: %s", `{"swift_code": "%s"}`,
			// An MT103's institution fields, and the Scandinavian spelling.
			":57A:%s", ":52A:%s\n:59:/12345678", "SWIFT-kod: %s", "BIC-kode: %s"}, false},

		{"Israel ID", ClassILNationalID, func(r *rand.Rand) string {
			return until(func() (string, bool) { return luhnTail(nonRepeating(r, 8)) })
		}, []string{"ת.ז. %s", "מספר זהות: %s", "Teudat Zehut %s", "Israeli ID number: %s"}, true},

		{"South Africa ID", ClassZANationalID, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return luhnTail(dobDigits(r) + nonRepeating(r, 4) + "08") })
			if r.Intn(2) == 0 {
				return s[:6] + " " + s[6:10] + " " + s[10:]
			}
			return s
		}, []string{"SA ID Number: %s", "RSA ID %s", "Identiteitsnommer: %s", "identity number is %s"}, true},

		{"US ITIN", ClassUSITIN, func(r *rand.Rand) string {
			return fmt.Sprintf("9%02d-%d-%04d", r.Intn(100), 70+r.Intn(19), 1+r.Intn(9998))
		}, []string{"ITIN: %s", "individual taxpayer identification number %s", `{"itin": "%s"}`}, false},

		{"US MBI", ClassUSMBI, func(r *rand.Rand) string {
			a := func() string { return rnd(r, mbiLetters, 1) }
			an := func() string { return rnd(r, mbiLetters+digits09, 1) }
			n := func() string { return rnd(r, digits09, 1) }
			return rnd(r, "123456789", 1) + a() + an() + n() + "-" + a() + an() + n() + "-" + a() + a() + n() + n()
		}, []string{"MBI: %s", "Medicare Beneficiary Identifier %s", "Medicare number: %s"}, false},

		{"US DEA", ClassUSDEA, func(r *rand.Rand) string {
			return until(func() (string, bool) {
				return completeWith(rnd(r, "ABFGM", 1)+rnd(r, upperAZ, 1)+nonRepeating(r, 6), digits09, validDEA)
			})
		}, []string{"DEA# %s", "DEA number: %s", "prescriber DEA %s"}, true},

		{"Canada SIN", ClassCASIN, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return luhnTail(rnd(r, "1234567", 1) + nonRepeating(r, 7)) })
			return s[:3] + " " + s[3:6] + " " + s[6:]
		}, []string{"SIN: %s", "Social Insurance Number %s", "NAS : %s", "numéro d'assurance sociale %s"}, true},

		{"Ontario health", ClassCAHealthNumber, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return luhnTail(rnd(r, "123456789", 1) + nonRepeating(r, 8)) })
			return s[:4] + "-" + s[4:7] + "-" + s[7:] + "-" + rnd(r, upperAZ, 2)
		}, []string{"OHIP: %s", "Ontario health card number %s"}, true},

		{"BC PHN", ClassCAHealthNumber, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return completeWith("9"+nonRepeating(r, 8), digits09, validBCPHN) })
			return s[:4] + " " + s[4:7] + " " + s[7:]
		}, []string{"PHN %s", "BC personal health number: %s"}, true},

		{"Quebec RAMQ", ClassCAHealthNumber, func(r *rand.Rand) string {
			return rnd(r, upperAZ, 4) + " " + fmt.Sprintf("%02d%02d", r.Intn(100), 51+r.Intn(12)) + " " + fmt.Sprintf("%02d", 1+r.Intn(28)) + nonRepeating(r, 2)
		}, []string{"RAMQ: %s", "numéro d'assurance maladie %s"}, false},

		{"Brazil CPF", ClassBRCPF, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				b := nonRepeating(r, 9)
				for i := 0; i < 100; i++ {
					if c := fmt.Sprintf("%s%02d", b, i); validCPF(c) {
						return c, true
					}
				}
				return "", false
			})
			return s[:3] + "." + s[3:6] + "." + s[6:9] + "-" + s[9:]
		}, []string{"CPF: %s", "Cliente João Silva, %s, São Paulo", "o CPF do titular é %s", "Maria,%s,Recife", `{"cpf": "%s"}`}, true},

		{"Brazil CNPJ", ClassBRCNPJ, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				b := nonRepeating(r, 8) + "0001"
				for i := 0; i < 100; i++ {
					if c := fmt.Sprintf("%s%02d", b, i); validCNPJ(c) {
						return c, true
					}
				}
				return "", false
			})
			return s[:2] + "." + s[2:5] + "." + s[5:8] + "/" + s[8:12] + "-" + s[12:]
		}, []string{"CNPJ: %s", "Fornecedor ACME Ltda, %s", "inscrita no CNPJ sob o nº %s"}, true},

		{"Brazil RG", ClassBRRG, func(r *rand.Rand) string {
			d := nonRepeating(r, 8)
			return d[:2] + "." + d[2:5] + "." + d[5:] + "-" + rnd(r, digits09+"X", 1)
		}, []string{"RG: %s", "Carteira de identidade nº %s"}, false},

		{"Mexico CURP", ClassMXCURP, func(r *rand.Rand) string {
			return until(func() (string, bool) {
				body := rnd(r, "BCDFGHJLMPRSTV", 1) + rnd(r, "AEIOU", 1) + rnd(r, "BCDFGHJLMPRSTV", 2) + dobDigits(r) +
					rnd(r, "HM", 1) + []string{"DF", "JC", "NL", "PL"}[r.Intn(4)] + rnd(r, "BCDFGHJKLMNPQRSTVWXZ", 3) + rnd(r, digits09, 1)
				return completeWith(body, digits09, validCURP)
			})
		}, []string{"CURP: %s", "Clave Única de Registro de Población %s", "Juan Pérez,%s,CDMX", `{"curp":"%s"}`}, true},

		{"Mexico RFC", ClassMXRFC, func(r *rand.Rand) string {
			return rnd(r, "BCDFGHJLMPRSTV", 1) + rnd(r, "AEIOU", 1) + rnd(r, "BCDFGHJLMPRSTV", 2) + dobDigits(r) + rnd(r, upperAZ+digits09, 3)
		}, []string{"RFC: %s", "R.F.C. %s"}, false},

		{"Argentina DNI", ClassARDNI, func(r *rand.Rand) string {
			d := nonRepeating(r, 8)
			return d[:2] + "." + d[2:5] + "." + d[5:]
		}, []string{"DNI: %s", "Documento Nacional de Identidad nº %s"}, false},

		{"Argentina CUIT", ClassARCUIT, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				return completeWith([]string{"20", "27", "30"}[r.Intn(3)]+nonRepeating(r, 8), digits09, validCUIT)
			})
			return s[:2] + "-" + s[2:10] + "-" + s[10:]
		}, []string{"CUIT: %s", "Proveedor S.A., %s, Buenos Aires", "CUIL %s"}, true},

		{"Chile RUT", ClassCLRUT, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				return completeWith(rnd(r, "123456789", 1)+nonRepeating(r, 7), digits09+"K", validRUT)
			})
			return s[:2] + "." + s[2:5] + "." + s[5:8] + "-" + s[8:]
		}, []string{"RUT: %s", "su RUT es %s", "RUN %s", `{"rut": "%s"}`}, true},

		{"Colombia cédula", ClassCOCedula, func(r *rand.Rand) string {
			d := "1" + nonRepeating(r, 9)
			return d[:1] + "." + d[1:4] + "." + d[4:7] + "." + d[7:]
		}, []string{"C.C. %s", "cédula de ciudadanía No. %s"}, false},

		{"Colombia NIT", ClassCONIT, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return completeWith("9"+nonRepeating(r, 8), digits09, validNIT) })
			return s[:3] + "." + s[3:6] + "." + s[6:9] + "-" + s[9:]
		}, []string{"NIT: %s", "NIT %s"}, true},

		{"Singapore NRIC", ClassSGNRIC, func(r *rand.Rand) string {
			return until(func() (string, bool) { return completeWith(rnd(r, "STFG", 1)+nonRepeating(r, 7), upperAZ, validNRIC) })
		}, []string{"NRIC: %s", "NRIC/FIN %s", "IC No. %s", `{"nric":"%s"}`}, true},

		{"Singapore M FIN", ClassSGNRIC, func(r *rand.Rand) string {
			return "M" + nonRepeating(r, 7) + rnd(r, upperAZ, 1)
		}, []string{"FIN: %s", "NRIC/FIN no. %s"}, false},

		{"Australia TFN", ClassAUTFN, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return completeWith(nonRepeating(r, 8), digits09, validTFN) })
			return s[:3] + " " + s[3:6] + " " + s[6:]
		}, []string{"TFN: %s", "Tax File Number %s", `{"tfn": "%s"}`}, true},

		{"Australia Medicare", ClassAUMedicare, func(r *rand.Rand) string {
			body := rnd(r, "23456", 1) + nonRepeating(r, 7)
			sum := 0
			for i, w := range [...]int{1, 3, 7, 9, 1, 3, 7, 9} {
				sum += w * int(body[i]-'0')
			}
			s := body + fmt.Sprint(sum%10) + rnd(r, "123456789", 1)
			return s[:4] + " " + s[4:9] + " " + s[9:]
		}, []string{"Medicare card: %s", "Medicare No. %s"}, true},

		{"Australia ABN", ClassAUABN, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				b := nonRepeating(r, 9)
				for i := 10; i < 100; i++ {
					if c := fmt.Sprintf("%02d%s", i, b); validABN(c) {
						return c, true
					}
				}
				return "", false
			})
			return s[:2] + " " + s[2:5] + " " + s[5:8] + " " + s[8:]
		}, []string{"ABN %s", "Australian Business Number: %s"}, true},

		{"Australia ACN", ClassAUACN, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return completeWith(nonRepeating(r, 8), digits09, validACN) })
			return s[:3] + " " + s[3:6] + " " + s[6:]
		}, []string{"ACN %s", "A.C.N. %s"}, true},

		{"NZ IRD", ClassNZIRD, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return completeWith("1"+nonRepeating(r, 7), digits09, validIRD) })
			return s[:3] + "-" + s[3:6] + "-" + s[6:]
		}, []string{"IRD number: %s", "Inland Revenue no %s"}, true},

		{"NZ NHI", ClassNZNHI, func(r *rand.Rand) string {
			letters := "ABCDEFGHJKLMNPQRSTUVWXY"
			return until(func() (string, bool) {
				if r.Intn(2) == 0 {
					return completeWith(rnd(r, letters, 3)+rnd(r, digits09, 3), digits09, validNHI)
				}
				return completeWith(rnd(r, letters, 3)+rnd(r, digits09, 2)+rnd(r, letters, 1), "ABCDEFGHJKLMNPQRSTUVWXYZ", validNHI)
			})
		}, []string{"NHI: %s", "National Health Index number %s"}, true},

		{"Japan My Number", ClassJPMyNumber, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return completeWith(nonRepeating(r, 11), digits09, validMyNumber) })
			return s[:4] + " " + s[4:8] + " " + s[8:]
		}, []string{"マイナンバー：%s", "個人番号は%sです", "My Number: %s"}, true},

		{"Japan residence card", ClassJPResidenceCard, func(r *rand.Rand) string {
			return rnd(r, upperAZ, 2) + nonRepeating(r, 8) + rnd(r, upperAZ, 2)
		}, []string{"在留カード番号：%s", "Residence card No. %s"}, false},

		{"Japan driving licence", ClassJPDriversLicense, func(r *rand.Rand) string {
			return nonRepeating(r, 12)
		}, []string{"運転免許証番号：%s", "免許証番号 %s"}, false},

		{"Korea RRN", ClassKRRRN, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				return completeWith(fmt.Sprintf("%02d%02d%02d", 50+r.Intn(49), 1+r.Intn(12), 1+r.Intn(28))+rnd(r, "12", 1)+nonRepeating(r, 5), digits09, validRRNChecked)
			})
			return s[:6] + "-" + s[6:]
		}, []string{"주민등록번호: %s", "RRN %s", "외국인등록번호 %s"}, true},

		// Issued since October 2020: a random tail, no check digit, and a
		// birth date from 2020 on that says so.
		{"Korea RRN, 2020s birth", ClassKRRRN, func(r *rand.Rand) string {
			return fmt.Sprintf("%02d%02d%02d", 20+r.Intn(6), 1+r.Intn(12), 1+r.Intn(28)) + "-" + rnd(r, "34", 1) + nonRepeating(r, 6)
		}, []string{"주민등록번호: %s", "RRN %s"}, false},

		{"Hong Kong ID", ClassHKID, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				return completeWith(rnd(r, upperAZ, 1+r.Intn(2))+nonRepeating(r, 6), digits09+"A", validHKID)
			})
			return s[:len(s)-1] + "(" + s[len(s)-1:] + ")"
		}, []string{"HKID: %s", "Hong Kong ID card %s", "香港身份證號碼 %s"}, true},

		{"Taiwan ID", ClassTWNationalID, func(r *rand.Rand) string {
			return until(func() (string, bool) {
				return completeWith(rnd(r, upperAZ, 1)+rnd(r, "12", 1)+nonRepeating(r, 7), digits09, validTWID)
			})
		}, []string{"身分證字號：%s", "National ID: %s"}, true},

		{"PhilSys", ClassPHPhilSys, func(r *rand.Rand) string {
			d := "0" + nonRepeating(r, 15)
			return d[:4] + "-" + d[4:8] + "-" + d[8:12] + "-" + d[12:]
		}, []string{"PhilSys Number: %s", "PSN %s"}, false},

		{"UMID", ClassPHUMID, func(r *rand.Rand) string {
			d := nonRepeating(r, 12)
			return d[:4] + "-" + d[4:11] + "-" + d[11:]
		}, []string{"UMID No. %s", "Common Reference Number: %s"}, false},

		{"Indonesia NIK", ClassIDNIK, func(r *rand.Rand) string {
			day := 1 + r.Intn(28)
			if r.Intn(2) == 0 {
				day += 40
			}
			return fmt.Sprintf("32%04d%02d%02d%02d%04d", r.Intn(10000), day, 1+r.Intn(12), r.Intn(100), 1+r.Intn(9998))
		}, []string{"NIK: %s", "Nomor Induk Kependudukan %s", "KTP %s"}, false},

		{"Malaysia MyKad", ClassMYMyKad, func(r *rand.Rand) string {
			return dobDigits(r) + "-" + fmt.Sprintf("%02d", 1+r.Intn(14)) + "-" + fmt.Sprintf("%04d", 1+r.Intn(9998))
		}, []string{"MyKad: %s", "No. KP %s", "Kad Pengenalan %s", `{"mykad": "%s"}`}, false},

		{"Thailand ID", ClassTHNationalID, func(r *rand.Rand) string {
			s := until(func() (string, bool) {
				return completeWith(rnd(r, "1235", 1)+nonRepeating(r, 11), digits09, validThaiID)
			})
			return s[:1] + "-" + s[1:5] + "-" + s[5:10] + "-" + s[10:12] + "-" + s[12:]
		}, []string{"เลขประจำตัวประชาชน %s", "Thai ID: %s", "สมชาย,%s,กรุงเทพ"}, true},

		{"India GSTIN", ClassINGSTIN, func(r *rand.Rand) string {
			return until(func() (string, bool) {
				pan := rnd(r, upperAZ, 3) + rnd(r, "PCF", 1) + rnd(r, upperAZ, 1) + fmt.Sprintf("%04d", 1+r.Intn(9998)) + rnd(r, upperAZ, 1)
				return completeWith(fmt.Sprintf("%02d", 1+r.Intn(37))+pan+"1Z", base36, validGSTIN)
			})
		}, []string{"GSTIN: %s", "Supplier GST No. %s", "Tax invoice from %s"}, true},

		{"India voter ID", ClassINVoterID, func(r *rand.Rand) string {
			return until(func() (string, bool) { return completeWith(rnd(r, upperAZ, 3)+nonRepeating(r, 6), digits09, validEPIC) })
		}, []string{"Voter ID: %s", "EPIC No. %s"}, true},

		{"India driving licence", ClassINDriversLicense, func(r *rand.Rand) string {
			return []string{"MH", "KA", "DL", "TN"}[r.Intn(4)] + fmt.Sprintf("%02d", 1+r.Intn(50)) + " " + fmt.Sprint(1995+r.Intn(30)) + nonRepeating(r, 7)
		}, []string{"Driving Licence No: %s", "DL No. %s"}, false},

		{"UAE Emirates ID", ClassAEEmiratesID, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return luhnTail(fmt.Sprintf("784%d", 1970+r.Intn(40)) + nonRepeating(r, 7)) })
			return s[:3] + "-" + s[3:7] + "-" + s[7:14] + "-" + s[14:]
		}, []string{"Emirates ID: %s", "رقم الهوية الإماراتية %s", "Ahmed,%s,Dubai", `{"emirates_id": "%s"}`}, true},

		{"UAE Emirates ID bare", ClassAEEmiratesID, func(r *rand.Rand) string {
			return until(func() (string, bool) { return luhnTail(fmt.Sprintf("784%d", 1970+r.Intn(40)) + nonRepeating(r, 7)) })
		}, []string{"Emirates ID: %s", "EID %s", "رقم الهوية: %s", `{"emirates_id": "%s"}`}, true},

		{"Saudi ID", ClassSANationalID, func(r *rand.Rand) string {
			return until(func() (string, bool) { return luhnTail(rnd(r, "12", 1) + nonRepeating(r, 8)) })
		}, []string{"رقم الهوية الوطنية: %s", "Iqama No. %s", "رقم الإقامة %s"}, true},

		{"Qatar QID", ClassQAQID, func(r *rand.Rand) string {
			return "2" + fmt.Sprintf("%02d", 60+r.Intn(39)) + []string{"356", "634", "586", "818"}[r.Intn(4)] + nonRepeating(r, 5)
		}, []string{"QID: %s", "الرقم الشخصي %s"}, false},

		{"Kuwait civil ID", ClassKWCivilID, func(r *rand.Rand) string {
			return until(func() (string, bool) {
				return completeWith("2"+dobDigits(r)+nonRepeating(r, 4), digits09, validKWCivilID)
			})
		}, []string{"Civil ID: %s", "الرقم المدني %s"}, true},

		{"Bahrain CPR", ClassBHCPR, func(r *rand.Rand) string {
			return fmt.Sprintf("%02d%02d", r.Intn(100), 1+r.Intn(12)) + nonRepeating(r, 5)
		}, []string{"CPR: %s", "CPR No. %s"}, false},

		{"Oman civil", ClassOMCivilID, func(r *rand.Rand) string { return nonRepeating(r, 8) },
			[]string{"Omani ID %s", "Oman civil number: %s"}, false},

		{"UK NHS", ClassUKNHS, func(r *rand.Rand) string {
			s := until(func() (string, bool) { return completeWith(nonRepeating(r, 9), digits09, validNHS) })
			return s[:3] + " " + s[3:6] + " " + s[6:]
		}, []string{"NHS Number: %s", "NHS no %s", `{"nhs_number": "%s"}`}, true},

		{"UK UTR", ClassUKUTR, func(r *rand.Rand) string {
			return until(func() (string, bool) {
				body := nonRepeating(r, 9)
				for c := '0'; c <= '9'; c++ {
					if s := string(c) + body; validUTR(s) {
						return s, true
					}
				}
				return "", false
			})
		}, []string{"UTR: %s", "Unique Taxpayer Reference %s"}, true},

		{"UK driving licence", ClassUKDriversLicense, func(r *rand.Rand) string {
			surname := rnd(r, upperAZ, 3+r.Intn(3))
			surname += strings.Repeat("9", 5-len(surname))
			month := 1 + r.Intn(12)
			if r.Intn(2) == 0 {
				month += 50
			}
			year := r.Intn(100)
			return fmt.Sprintf("%s%d%02d%02d%d%s9%s", surname, year/10, month, 1+r.Intn(28), year%10, rnd(r, upperAZ, 2), rnd(r, upperAZ, 2))
		}, []string{"Licence number %s", "Driver: J Smith, %s", "%s"}, false},
	}
}

// Every identifier is found, with its class and exactly its span, in each
// of the sentences, forms, CSV rows and JSON fields it is written in.
func TestIDsAreFoundWhereverTheyAreWritten(t *testing.T) {
	rs := Default()
	r := rand.New(rand.NewSource(15))
	for _, c := range idCases() {
		for i := 0; i < 25; i++ {
			v := c.gen(r)
			tmpl := c.templates[i%len(c.templates)]
			text := fmt.Sprintf(tmpl, v)
			found := false
			for _, s := range rs.Scan([]byte(text)) {
				if s.Class == c.class && s.Value == v {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: %q not found as %s in %q; got %+v", c.name, v, c.class, text, rs.Scan([]byte(text)))
			}
		}
	}
}

// breakCheck changes the character the check lives in: the last for most
// formats, the first for the UTR and the ABN, the last digit before an
// Ontario card's version letters, and the ninth digit of a Medicare
// number, whose tenth is the card's issue number.
func breakCheck(name, v string) string {
	i := len(v) - 1
	switch name {
	case "UK UTR", "Australia ABN":
		i = 0
	case "Ontario health":
		i = len(v) - 4
	case "Australia Medicare":
		i = strings.LastIndexByte(v, ' ') - 1
	}
	if v[i] == ')' {
		i--
	}
	b := []byte(v)
	switch {
	case b[i] >= '0' && b[i] <= '9':
		b[i] = '0' + (b[i]-'0'+1)%10
	case b[i] == 'K':
		b[i] = '0'
	default:
		b[i] = 'A' + (b[i]-'A'+1)%26
	}
	return string(b)
}

// One character wrong and the identifier is not reported as itself. Not
// "nothing is reported": a CPF with a broken check is still digits, and a
// rule for something else may rightly claim them.
func TestIDsWithABrokenCheckAreNotReported(t *testing.T) {
	rs := Default()
	r := rand.New(rand.NewSource(16))
	for _, c := range idCases() {
		if !c.checked {
			continue
		}
		for i := 0; i < 25; i++ {
			v := breakCheck(c.name, c.gen(r))
			text := fmt.Sprintf(c.templates[i%len(c.templates)], v)
			for _, s := range rs.Scan([]byte(text)) {
				if s.Class == c.class {
					t.Errorf("%s: %q, check broken, still reported as %s in %q", c.name, v, c.class, text)
				}
			}
		}
	}
}

// The published examples, so the algorithms are pinned to something other
// than the generators above.
func TestIDChecksumsAgreeWithPublishedExamples(t *testing.T) {
	for _, c := range []struct {
		name  string
		valid func(string) bool
		good  string
		bad   string
	}{
		// ICA's and every textbook's NRIC example.
		{"NRIC", validNRIC, "S1234567D", "S1234567A"},
		// The Immigration Department's HKID example.
		{"HKID", validHKID, "A123456(3)", "A123456(4)"},
		// The Ministry of the Interior's example.
		{"Taiwan", validTWID, "A123456789", "A123456788"},
		// NHS Digital's example.
		{"NHS", validNHS, "943 476 5919", "943 476 5918"},
		// django-localflavor's Kuwaiti example.
		{"Kuwait", validKWCivilID, "282040701483", "282040701484"},
		// The Receita Federal's frequently quoted test CPF.
		{"CPF", validCPF, "111.444.777-35", "111.444.777-36"},
		// The example the NZ Brain Research Institute's validator documents.
		{"NHI", validNHI, "JBX3656", "JBX3657"},
	} {
		if !c.valid(c.good) {
			t.Errorf("%s: the published example %q is refused", c.name, c.good)
		}
		if c.valid(c.bad) {
			t.Errorf("%s: %q, one digit off the example, is accepted", c.name, c.bad)
		}
	}
	if validNHI("ZAA0105") {
		t.Error("NHI: a number in the Z test range is reported as a real one")
	}
}

// Business identifiers and bank codes are public and printed on invoices,
// so they are recorded and never substituted: below High, which is where
// the default policy starts tokenising personal data.
func TestPublicBusinessIdentifiersAreRecordedNotSubstituted(t *testing.T) {
	public := map[Class]bool{ClassAUABN: true, ClassAUACN: true, ClassBRCNPJ: true, ClassINGSTIN: true, ClassSWIFTBIC: true}
	seen := map[Class]bool{}
	for _, r := range Default().Rules() {
		if public[r.Class] {
			seen[r.Class] = true
			if r.Confidence >= ConfidenceHigh {
				t.Errorf("%s (%s) is at confidence %d; a public business identifier would be substituted on an invoice", r.ID, r.Class, r.Confidence)
			}
		}
	}
	if len(seen) != len(public) {
		t.Errorf("only %d of the %d public identifier classes have rules", len(seen), len(public))
	}
}

// The prefilters on the new rules must not suppress a match, on the
// positives above.
func TestIDPrefiltersDoNotSuppressMatches(t *testing.T) {
	stripped := defaultRules()
	for i := range stripped {
		stripped[i].Prefilter = nil
		stripped[i].PrefilterFold = nil
	}
	without := NewRuleset(RulesetVersion, stripped)
	with := Default()
	r := rand.New(rand.NewSource(17))
	for _, c := range idCases() {
		for _, tmpl := range c.templates {
			text := fmt.Sprintf(tmpl, c.gen(r))
			a, b := with.Scan([]byte(text)), without.Scan([]byte(text))
			if fmt.Sprint(a) != fmt.Sprint(b) {
				t.Errorf("%s: prefilters changed the result for %q:\n with:    %+v\n without: %+v", c.name, text, a, b)
			}
		}
	}
}

// newIDClasses is every class the ids_*.go files report.
func newIDClasses() map[Class]bool {
	out := map[Class]bool{}
	for _, r := range globalIDRules() {
		out[r.Class] = true
	}
	return out
}

// Hard negatives: things that sit next to identifiers in real text and must
// not become one. Cards and IBANs must stay what they are.
func TestIDRulesLeaveConfusableValuesAlone(t *testing.T) {
	rs := Default()
	fresh := newIDClasses()
	for _, c := range []struct {
		text string
		want Class // the one class allowed, or "" for none of the new ones
	}{
		{"Card 4111 1111 1111 1111 exp 12/29", ClassCreditCard},
		{"PhilSys card payment 4111 1111 1111 1111", ClassCreditCard},
		{"NIK 4111111111111111", ClassCreditCard},
		{"IBAN GB82 WEST 1234 5698 7654 32", ClassIBAN},
		{"SWIFT payment to IBAN DE89370400440532013000", ClassIBAN},
		{"Call 943-476-5919 for the clinic", ""},
		{"Phone (416) 555-0199, Toronto", ""},
		{"Order 784198512345671 shipped", ""}, // Emirates prefix, Luhn fails
		{"Ref 123.456.789-00 on the CPF form", ""},
		{"Invoice 2024-12-15, total 1.234.567,89", ""},
		{"Build 12.345.678-9 released", ""},
		{"Medicare spending reached $839 billion in 2023", ""},
		{"NHS waiting list: 7,600,000 patients", ""},
		{"The TFN declaration form (NAT 3092) is due", ""},
		{"See RFC 9110 and RFC 7231 for HTTP semantics", ""},
		{"Flight DL 1234 departs 09:40", ""},
		{"Passport photo 600x600 pixels", ""},
		// Lower case, as prose is written. "swift code is BUSINESS" in
		// capitals would be reported: eight capitals with a country in the
		// middle is a BIC's whole structure, and nothing else is checkable.
		// That is why the class is Moderate — recorded, never substituted.
		{"swift code is business as usual", ""},
		{"The SWIFT message was CONFIRMED", ""},
		{"CPR training on 12 March 2025 for 30 staff", ""},
		{"IC 555 timer, NE555P, 100 units", ""},
		{"ABN AMRO Bank N.V. branch 1234", ""},
		{"SIN(x) is 0.5 at 30 degrees", ""},
		{"Epic games invoice EPIC-2024-0012345", ""},
		{"Civil engineering ref 202212150001", ""},
		{"DNI y NIE: 12345678Z", ""},
	} {
		for _, s := range rs.Scan([]byte(c.text)) {
			if fresh[s.Class] && s.Class != c.want {
				t.Errorf("%q: reported %s (%s, rule %s)", c.text, s.Class, s.Value, s.Rule)
			}
		}
		if c.want != "" {
			ok := false
			for _, s := range rs.Scan([]byte(c.text)) {
				ok = ok || s.Class == c.want
			}
			if !ok {
				t.Errorf("%q: expected %s to survive the new rules", c.text, c.want)
			}
		}
	}
}

// businessText is ordinary correspondence in the languages these rules
// read: invoices, orders, tracking, phone numbers, dates and amounts, and
// the cue words used for things that are not identifiers. None of it holds
// an identifier, so every finding of a new class is a false alarm.
func businessText(r *rand.Rand) string {
	n := func(k int) string { return nonRepeating(r, k) }
	templates := []func() string{
		func() string {
			return fmt.Sprintf("Invoice INV-%s dated 2024-%02d-%02d, total %d.%02d EUR. Order no. %s. Call +44 20 7946 %s.",
				n(6), 1+r.Intn(12), 1+r.Intn(28), r.Intn(99999), r.Intn(100), n(10), n(4))
		},
		func() string {
			return fmt.Sprintf("Bestellnummer %s vom %02d.%02d.2025, Kundennummer %s, Tel. 030 %s", n(9), 1+r.Intn(28), 1+r.Intn(12), n(8), n(7))
		},
		func() string {
			return fmt.Sprintf("Número de pedido %s, fecha %02d/%02d/2025, teléfono (55) %s-%s, importe $%s", n(10), 1+r.Intn(28), 1+r.Intn(12), n(4), n(4), n(6))
		},
		func() string {
			return fmt.Sprintf("Pedido nº %s, CEP %s-%s, nota fiscal %s, valor R$ %d,%02d", n(8), n(5), n(3), n(9), r.Intn(9999), r.Intn(100))
		},
		func() string {
			return fmt.Sprintf("注文番号：%s　お問い合わせ：03-%s-%s　金額：¥%s", n(12), n(4), n(4), n(6))
		},
		func() string {
			return fmt.Sprintf("رقم الطلب %s بتاريخ 2025-%02d-%02d، الهاتف +971 4 %s، المبلغ %s درهم", n(10), 1+r.Intn(12), 1+r.Intn(28), n(7), n(5))
		},
		func() string {
			return fmt.Sprintf("Tracking 1Z%s%s, SKU AB-%s, batch %s, version %d.%d.%d", rnd(r, upperAZ+digits09, 6), n(10), n(7), n(13), r.Intn(9), r.Intn(20), r.Intn(99))
		},
		func() string {
			return fmt.Sprintf("Ticket %s%s raised by ops; account balance %s; PO %s; ref %s/%s", rnd(r, upperAZ, 3), n(4), n(7), n(9), n(4), n(5))
		},
		func() string {
			return fmt.Sprintf("SWIFT transfer CONFIRMED on %02d %s; the BIC field was EMPTY; MT103 ref %s", 1+r.Intn(28), "March", n(16))
		},
		func() string {
			return fmt.Sprintf("Passport renewal fee $%d; driver's license renewal at the DMV, queue %s; NHS 111 is open; Medicare Part B premium $%d.%02d", 100+r.Intn(100), n(4), 150+r.Intn(50), r.Intn(100))
		},
		func() string {
			return fmt.Sprintf("Lot %s, serial SN%s, timestamp %s, uuid %s-%s", n(8), n(12), n(13), rnd(r, "0123456789abcdef", 8), rnd(r, "0123456789abcdef", 4))
		},
		func() string {
			return fmt.Sprintf("Facture n° %s du %02d/%02d/2025, SIRET %s, téléphone 01 %s %s %s %s", n(7), 1+r.Intn(28), 1+r.Intn(12), n(14), n(2), n(2), n(2), n(2))
		},
		func() string {
			return fmt.Sprintf("ใบแจ้งหนี้เลขที่ %s วันที่ %02d/%02d/2568 โทร 02-%s-%s", n(10), 1+r.Intn(28), 1+r.Intn(12), n(3), n(4))
		},
		func() string {
			return fmt.Sprintf("주문번호 %s, 연락처 010-%s-%s, 금액 %s원", n(12), n(4), n(4), n(6))
		},
		func() string {
			return fmt.Sprintf("Nomor pesanan %s, telepon 0812-%s-%s, total Rp %s", n(12), n(4), n(4), n(7))
		},
		func() string {
			return fmt.Sprintf("Customer ID %s, member no. %s, case %s-%s, %s units at %d.%02d", n(10), n(9), n(4), n(6), n(3), r.Intn(999), r.Intn(100))
		},
		// Generic labels on numbers of every length the new rules read:
		// none of these words names a national identifier, so whatever the
		// digits happen to pass, nothing may be claimed.
		func() string {
			label := []string{"ID no:", "ID number", "Ref No.", "Policy number", "Claim no.", "Employee ID", "Member ID",
				"Licence key", "License number", "Serial No.", "Patient ID", "Student no.", "Reference", "Número de cliente",
				"Kundennummer", "رقم العميل", "会員番号", "Nº de protocolo"}[r.Intn(18)]
			return fmt.Sprintf("%s %s", label, n(7+r.Intn(10)))
		},
		// Shapes the dropped no-keyword forms used to claim: date-prefixed
		// order numbers, a letter-digits-letter ticket, a bracketed check.
		func() string {
			return fmt.Sprintf("주문번호 %s-%s, 注文 %s-%s-%s, ticket %s%s%s, form %s%s(%s), batch 784%s",
				dobDigits(r), n(7), dobDigits(r), n(2), n(4), rnd(r, "STFG", 1), n(7), rnd(r, upperAZ, 1),
				rnd(r, upperAZ, 1), n(6), rnd(r, digits09, 1), n(12))
		},
		func() string {
			return fmt.Sprintf("Model %s%s, part %s-%s%s, lot %s%s", rnd(r, upperAZ, 2), n(7), rnd(r, upperAZ, 3), n(6), rnd(r, upperAZ, 2), rnd(r, upperAZ, 1), n(8))
		},
	}
	return templates[r.Intn(len(templates))]()
}

// The bar is zero: on generated business text in eleven languages, none of
// the new rules reports anything.
func TestIDRulesRaiseNoFalseAlarmsOnBusinessText(t *testing.T) {
	rs := Default()
	fresh := newIDClasses()
	r := rand.New(rand.NewSource(18))
	alarms := 0
	const docs = 20000
	for i := 0; i < docs; i++ {
		text := businessText(r)
		for _, s := range rs.Scan([]byte(text)) {
			if fresh[s.Class] {
				alarms++
				if alarms <= 10 {
					t.Errorf("false alarm: %s (%q, rule %s) in %q", s.Class, s.Value, s.Rule, text)
				}
			}
		}
	}
	if alarms > 0 {
		t.Errorf("%d false alarms in %d documents", alarms, docs)
	}
}
