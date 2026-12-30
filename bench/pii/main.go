// Command pii-bench scores Lyntway's deterministic tier on a corpus somebody
// else labelled: the test split of Gretel's synthetic_pii_finance_multilingual
// (Apache-2.0, 5,594 financial documents in seven languages).
//
//	go run ./bench/pii -fetch -data /tmp/gretel-test.jsonl   # once
//	go run ./bench/pii -data /tmp/gretel-test.jsonl -out bench/pii
//	go run ./bench/pii -from bench/pii/results.json -out bench/pii  # prose only
//
// # Why it exists
//
// bench/detect scores us on a corpus we generated, and its report says so:
// our rules were tuned against it, so its numbers are an upper bound and
// are not to be quoted outside. This is the independent counterpart. Nobody
// here chose the documents, the labels or the formats, and anyone can rerun
// it with the commands above.
//
// # How it scores, and what it does not claim
//
//   - A label counts as found when a finding of an accepted class overlaps
//     its span. The accepted classes per label are in the mapping below and
//     are printed in the report, so the mapping can be argued with.
//   - Labels this tier does not attempt — names, companies, street
//     addresses, dates, free-form ids — are reported as not attempted, not
//     as misses. Names and addresses belong to the model tier (GLiNER), which
//     this run does not include.
//   - Card numbers and IBANs are split by whether the labelled value passes
//     its checksum. Lyntway's rules refuse a number that fails Luhn or
//     mod-97 on purpose, because a failing number is not one a bank would
//     accept; a synthetic corpus contains many. Both rates are printed.
//   - A finding that overlaps no label is reported as unlabelled, not as a
//     false alarm: Gretel labels what its generator meant to plant, and a
//     document can hold more than that. The report lists them by class with
//     examples, so a reader can judge.
//
// Root module, standard library only. The data is not committed; -fetch
// reads it from Hugging Face's public rows API.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lynt-x-global/lyntway-tools/bench/internal/panel"
	"github.com/lynt-x-global/lyntway-tools/detect"
)

// baselineCommit is where the report from before any rule was changed in
// response to it can be read.
const baselineCommit = "14400538"

const (
	dataset  = "gretelai/synthetic_pii_finance_multilingual"
	rowsURL  = "https://datasets-server.huggingface.co/rows?dataset=" + dataset + "&config=default&split=test"
	testRows = 5594
)

// doc is one labelled document. Span offsets are Python string indices —
// code points, not bytes — as Gretel publishes them.
type doc struct {
	ID       json.RawMessage `json:"id"`
	Language string          `json:"language"`
	Type     string          `json:"document_type"`
	Text     string          `json:"text"`
	Spans    []span          `json:"spans"`
}

type span struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Label string `json:"label"`
}

// accepted is which Lyntway classes count as finding each Gretel label. A
// label absent here is not attempted by the deterministic tier.
var accepted = map[string]func(class string) bool{
	"email":               is("pii.email"),
	"phone_number":        is("pii.phone"),
	"iban":                is("pci.iban"),
	"swift_bic_code":      is("pci.swift_bic"),
	"credit_card_number":  is("pci.card_number"),
	"bank_routing_number": is("pci.us_routing_number"),
	"bban":                is("pii.bank_account_number"),
	"ipv4":                is("pii.ip_address"),
	"ipv6":                is("pii.ip_address"),
	"passport_number":     is("pii.passport_number"),
	"driver_license_number": func(c string) bool {
		return c == "pii.driving_licence_number" || strings.HasSuffix(c, "_drivers_license")
	},
	// Gretel's "ssn" is written per language: a French document's is an
	// INSEE number, a Swedish one's a personnummer. Any national-identifier
	// class counts.
	"ssn":     nationalID,
	"api_key": func(c string) bool { return strings.HasPrefix(c, "secret.") || strings.HasPrefix(c, "provider.") },
	// date_of_birth is not here on purpose: pii.date_of_birth comes from the
	// model tier (GLiNER), and the deterministic tier has no rule for it.
	"password": func(c string) bool { return strings.HasPrefix(c, "secret.") },
}

func is(want string) func(string) bool { return func(c string) bool { return c == want } }

// nationalID is any pii.<country>_<id> class, plus the US SSN.
func nationalID(c string) bool {
	if !strings.HasPrefix(c, "pii.") {
		return false
	}
	rest := strings.TrimPrefix(c, "pii.")
	return len(rest) > 3 && rest[2] == '_' && rest != "ip_address"
}

func main() {
	data := flag.String("data", filepath.Join(os.TempDir(), "gretel-test.jsonl"), "the test split as JSON lines")
	fetch := flag.Bool("fetch", false, "download the test split to -data first")
	out := flag.String("out", "", "directory to write REPORT.md and results.json (default: print the report)")
	from := flag.String("from", "", "render REPORT.md from a results.json already written, without the corpus")
	flag.Parse()

	// -from re-renders a past run's numbers when only the report's prose
	// has changed. The corpus is not in the repository, so without it a
	// change to what the report explains would mean downloading 5,594
	// documents to print the same numbers again. The run's own date and
	// ruleset come from the file, so the report still says what was
	// measured and when.
	if *from != "" {
		raw, err := os.ReadFile(*from)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var res results
		if err := json.Unmarshal(raw, &res); err != nil {
			fmt.Fprintln(os.Stderr, *from+":", err)
			os.Exit(1)
		}
		report := render(res)
		if *out == "" {
			fmt.Print(report)
			return
		}
		if err := os.WriteFile(filepath.Join(*out, "REPORT.md"), []byte(report), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *fetch {
		if err := download(*data); err != nil {
			fmt.Fprintln(os.Stderr, "fetch:", err)
			os.Exit(1)
		}
	}
	docs, err := load(*data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	res := score(docs)
	report := render(res)
	if *out == "" {
		fmt.Print(report)
		return
	}
	if err := os.WriteFile(filepath.Join(*out, "REPORT.md"), []byte(report), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "results.json"), append(raw, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// download reads the split a hundred rows at a time, backing off when the
// API says too many requests — it rate-limits a straight run at about row
// 4,800.
func download(path string) error {
	var docs []doc
	client := &http.Client{Timeout: 60 * time.Second}
	for off := 0; off < testRows; off += 100 {
		var page struct {
			Rows []struct {
				Row struct {
					Index    json.RawMessage `json:"index"`
					Language string          `json:"language"`
					Type     string          `json:"document_type"`
					Text     string          `json:"generated_text"`
					Spans    string          `json:"pii_spans"`
				} `json:"row"`
			} `json:"rows"`
		}
		var err error
		for attempt := 0; attempt < 8; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Duration(15*attempt) * time.Second)
			}
			var resp *http.Response
			resp, err = client.Get(fmt.Sprintf("%s&offset=%d&length=100", rowsURL, off))
			if err != nil {
				continue
			}
			body, rerr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || rerr != nil {
				err = fmt.Errorf("offset %d: HTTP %d", off, resp.StatusCode)
				continue
			}
			err = json.Unmarshal(body, &page)
			if err == nil {
				break
			}
		}
		if err != nil {
			return err
		}
		for _, r := range page.Rows {
			d := doc{ID: r.Row.Index, Language: r.Row.Language, Type: r.Row.Type, Text: r.Row.Text}
			if err := json.Unmarshal([]byte(r.Row.Spans), &d.Spans); err != nil {
				return fmt.Errorf("row %s: spans: %w", d.ID, err)
			}
			docs = append(docs, d)
		}
		time.Sleep(1500 * time.Millisecond)
	}
	if len(docs) != testRows {
		return fmt.Errorf("read %d rows, want %d", len(docs), testRows)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, d := range docs {
		if err := enc.Encode(d); err != nil {
			return err
		}
	}
	return nil
}

func load(path string) ([]doc, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w (run with -fetch first)", err)
	}
	var docs []doc
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var d doc
		if err := json.Unmarshal([]byte(line), &d); err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		docs = append(docs, d)
	}
	if len(docs) != testRows {
		return nil, fmt.Errorf("%s holds %d documents, want %d", path, len(docs), testRows)
	}
	return docs, nil
}

// byteOffsets maps each code-point index to its byte offset, one past the
// end included. Without it every span in a document with an accent lands
// on the wrong bytes.
func byteOffsets(s string) []int {
	offs := make([]int, 0, utf8.RuneCountInString(s)+1)
	for i := range s {
		offs = append(offs, i)
	}
	return append(offs, len(s))
}

type labelStats struct {
	Label     string `json:"label"`
	Attempted bool   `json:"attempted"`
	Labelled  int    `json:"labelled"`
	Found     int    `json:"found"`
	// Checksummed labels only: how many values pass their checksum, and of
	// those how many were found.
	Valid int `json:"valid,omitempty"`
	// Email only: labels whose value holds an @ at all. Some of Gretel\'s
	// email labels are placeholders ("[Shipper\'s Email Address]"), and no
	// detector should find those.
	WithAt      int      `json:"with_at,omitempty"`
	WithAtFound int      `json:"with_at_found,omitempty"`
	ValidFound  int      `json:"valid_found,omitempty"`
	Missed      []string `json:"missed_examples,omitempty"`
}

type unlabelled struct {
	Class    string   `json:"class"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

type results struct {
	Dataset    string         `json:"dataset"`
	Split      string         `json:"split"`
	Documents  int            `json:"documents"`
	Ruleset    string         `json:"ruleset"`
	Generated  string         `json:"generated"`
	Labels     []*labelStats  `json:"labels"`
	Unlabelled []*unlabelled  `json:"unlabelled"`
	Findings   int            `json:"findings"`
	Languages  map[string]int `json:"languages"`
}

func score(docs []doc) results {
	rs := detect.Default()
	res := results{Dataset: dataset, Split: "test", Documents: len(docs), Ruleset: rs.Version(),
		Generated: time.Now().UTC().Format("2006-01-02"), Languages: map[string]int{}}
	stats := map[string]*labelStats{}
	unl := map[string]*unlabelled{}
	for _, d := range docs {
		res.Languages[d.Language]++
		offs := byteOffsets(d.Text)
		found, _ := rs.ScanDecoded([]byte(d.Text))
		res.Findings += len(found)
		used := make([]bool, len(found))
		for _, sp := range d.Spans {
			st := stats[sp.Label]
			if st == nil {
				st = &labelStats{Label: sp.Label}
				_, st.Attempted = accepted[sp.Label]
				stats[sp.Label] = st
			}
			st.Labelled++
			if sp.Start < 0 || sp.End > len(offs)-1 || sp.Start >= sp.End {
				continue
			}
			bs, be := offs[sp.Start], offs[sp.End]
			value := d.Text[bs:be]
			ok := accepted[sp.Label]
			hit := false
			for i, f := range found {
				if f.Start < be && f.End > bs {
					if ok != nil && ok(string(f.Class)) {
						hit = true
					}
					used[i] = true
				}
			}
			if sp.Label == "email" && strings.Contains(value, "@") {
				st.WithAt++
				if hit {
					st.WithAtFound++
				}
			}
			valid, checksummed := checksum(sp.Label, value)
			if checksummed && valid {
				st.Valid++
				if hit {
					st.ValidFound++
				}
			}
			if hit {
				st.Found++
			} else if st.Attempted && len(st.Missed) < 5 {
				st.Missed = append(st.Missed, value)
			}
		}
		for i, f := range found {
			if used[i] {
				continue
			}
			u := unl[string(f.Class)]
			if u == nil {
				u = &unlabelled{Class: string(f.Class)}
				unl[string(f.Class)] = u
			}
			u.Count++
			if len(u.Examples) < 3 {
				u.Examples = append(u.Examples, context(d.Text, f.Start, f.End))
			}
		}
	}
	for _, st := range stats {
		res.Labels = append(res.Labels, st)
	}
	sort.Slice(res.Labels, func(i, j int) bool {
		if res.Labels[i].Attempted != res.Labels[j].Attempted {
			return res.Labels[i].Attempted
		}
		if res.Labels[i].Labelled != res.Labels[j].Labelled {
			return res.Labels[i].Labelled > res.Labels[j].Labelled
		}
		return res.Labels[i].Label < res.Labels[j].Label
	})
	for _, u := range unl {
		res.Unlabelled = append(res.Unlabelled, u)
	}
	// Ties broken by class, so a rerun on the same data writes the same
	// bytes and a diff of the committed report shows only what changed.
	sort.Slice(res.Unlabelled, func(i, j int) bool {
		if res.Unlabelled[i].Count != res.Unlabelled[j].Count {
			return res.Unlabelled[i].Count > res.Unlabelled[j].Count
		}
		return res.Unlabelled[i].Class < res.Unlabelled[j].Class
	})
	return res
}

// checksum says whether a labelled value passes the check its format
// defines, for the labels that have one.
func checksum(label, value string) (valid, checksummed bool) {
	switch label {
	case "credit_card_number":
		return luhn(digits(value)), true
	case "iban":
		return mod97(value), true
	case "bank_routing_number":
		return aba(digits(value)), true
	}
	return false, false
}

func digits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func luhn(d string) bool {
	if len(d) < 12 || len(d) > 19 {
		return false
	}
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// aba is the ABA routing number check: weights 3, 7, 1 across nine digits.
func aba(d string) bool {
	if len(d) != 9 {
		return false
	}
	w := [3]int{3, 7, 1}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(d[i]-'0') * w[i%3]
	}
	return sum%10 == 0
}

func mod97(s string) bool {
	var c strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			c.WriteRune(r)
		}
	}
	v := c.String()
	if len(v) < 15 || len(v) > 34 {
		return false
	}
	v = v[4:] + v[:4]
	rem := 0
	for _, r := range v {
		var n int
		if r >= 'A' {
			n = int(r-'A') + 10
			rem = (rem*100 + n) % 97
			continue
		}
		n = int(r - '0')
		rem = (rem*10 + n) % 97
	}
	return rem == 1
}

// context is a finding with a little text either side, on one line, for
// a reader to judge an unlabelled finding.
func context(text string, start, end int) string {
	a, b := start-25, end+25
	if a < 0 {
		a = 0
	}
	if b > len(text) {
		b = len(text)
	}
	for a > 0 && !utf8.RuneStart(text[a]) {
		a--
	}
	for b < len(text) && !utf8.RuneStart(text[b]) {
		b++
	}
	s := text[a:start] + "[[" + text[start:end] + "]]" + text[end:b]
	return strings.Join(strings.Fields(s), " ")
}

func pct(n, d int) string {
	if d == 0 {
		return "—"
	}
	return fmt.Sprintf("%.1f%% (%d/%d)", 100*float64(n)/float64(d), n, d)
}

func render(r results) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("# Detection on an independent corpus — Gretel synthetic PII (finance)\n\n")
	w("Generated by `go run ./bench/pii` on %s. Dataset: [%s](https://huggingface.co/datasets/%s), test split, %d documents (Apache-2.0); ruleset %s. ",
		r.Generated, r.Dataset, r.Dataset, r.Documents, r.Ruleset)
	w("Detector: `detect.Default().ScanDecoded`, the gateway's deterministic tier as the gateway runs it. The model tier (GLiNER) is not run.\n\n")
	langs := make([]string, 0, len(r.Languages))
	for l, n := range r.Languages {
		langs = append(langs, fmt.Sprintf("%s %d", l, n))
	}
	sort.Strings(langs)
	w("Languages: %s.\n\n", strings.Join(langs, ", "))

	w("## Read this before quoting a number\n\n")
	w("- **Nobody at Lyntway chose these documents or labels.** That is the point of this run, and the difference from `bench/detect`, whose corpus we generated and tuned against.\n")
	w("- **The values are synthetic, and many fail their own checksum.** Lyntway refuses a card number that fails Luhn, an IBAN that fails mod-97 and a routing number that fails the ABA check, on purpose. Both rates are shown; the checksum-valid one is what the rule is for. Some email labels are placeholders with no address in them; the email row also shows the rate on labels that hold an @.\n")
	w("- **Gretel labels what its generator meant to plant.** A finding with no label is listed as unlabelled with examples, not counted as a false alarm, because a document can hold more than was labelled.\n")
	w("- **Labels this tier does not attempt are not misses.** Names, companies, addresses and dates are the model tier's, which is not run here.\n")
	w("- **The label-to-class mapping is ours** and is printed below, so it can be argued with.\n")
	w("- **Four rule changes were made after the first run of this report, and because of it:** Aadhaar no longer matches inside a longer spaced number or on an unspaced YYYYMMDDhhmm timestamp, an address with non-ASCII letters is matched whole, and IPv6 is detected (ruleset core-2026.12.25a). Their effect on these numbers is therefore not independent of this corpus. The baseline before them is in git at %s.\n\n", baselineCommit)
	w("%s\n", panel.Markdown("bench/pii"))

	w("## Labels the deterministic tier attempts\n\n")
	w("| Gretel label | Labelled | Found | Recall | Well-formed values | Recall on well-formed |\n|---|---:|---:|---:|---:|---:|\n")
	tl, tf := 0, 0
	for _, s := range r.Labels {
		if !s.Attempted {
			continue
		}
		tl += s.Labelled
		tf += s.Found
		valid, vrec := "—", "—"
		if s.Label == "credit_card_number" || s.Label == "iban" || s.Label == "bank_routing_number" {
			valid = fmt.Sprintf("%d of %d", s.Valid, s.Labelled)
			vrec = pct(s.ValidFound, s.Valid)
		}
		if s.Label == "email" {
			valid = fmt.Sprintf("%d of %d hold an @", s.WithAt, s.Labelled)
			vrec = pct(s.WithAtFound, s.WithAt)
		}
		w("| `%s` | %d | %d | %s | %s | %s |\n", s.Label, s.Labelled, s.Found, pct(s.Found, s.Labelled), valid, vrec)
	}
	w("| **all attempted** | %d | %d | %s | | |\n\n", tl, tf, pct(tf, tl))

	w("## Labels it does not attempt\n\n| Gretel label | Labelled |\n|---|---:|\n")
	for _, s := range r.Labels {
		if !s.Attempted {
			w("| `%s` | %d |\n", s.Label, s.Labelled)
		}
	}
	w("\n## Findings with no label (%d of %d findings)\n\n", sumUnl(r.Unlabelled), r.Findings)
	w("| Lyntway class | Count | Examples (finding in [[ ]]) |\n|---|---:|---|\n")
	for _, u := range r.Unlabelled {
		ex := make([]string, len(u.Examples))
		for i, e := range u.Examples {
			ex[i] = "`" + strings.ReplaceAll(e, "`", "'") + "`"
		}
		w("| `%s` | %d | %s |\n", u.Class, u.Count, strings.ReplaceAll(strings.Join(ex, "<br>"), "|", "\\|"))
	}
	w("\n## Missed, examples\n\n")
	for _, s := range r.Labels {
		if s.Attempted && len(s.Missed) > 0 {
			ex := make([]string, len(s.Missed))
			for i, m := range s.Missed {
				ex[i] = "`" + strings.ReplaceAll(m, "`", "'") + "`"
			}
			w("- `%s`: %s\n", s.Label, strings.Join(ex, ", "))
		}
	}
	writeDecisions(w, r)
	w("\n## Mapping\n\n")
	w("`email`→`pii.email`; `phone_number`→`pii.phone`; `iban`→`pci.iban`; `swift_bic_code`→`pci.swift_bic`; `credit_card_number`→`pci.card_number`; `bank_routing_number`→`pci.us_routing_number`; `bban`→`pii.bank_account_number`; `ipv4`,`ipv6`→`pii.ip_address`; `passport_number`→`pii.passport_number`; `driver_license_number`→`pii.driving_licence_number` or any `*_drivers_license`; `ssn`→any national-identifier class (`pii.<cc>_…`), because Gretel writes it per language; `api_key`→any `secret.*`/`provider.*`; `password`→any `secret.*`.\n")
	return b.String()
}

// decisions say, per attempted label that falls short, which of its misses
// are a rule choosing not to report and why, so that the headline recall is
// a list of stated choices rather than a number to guess at. They are
// statements about the ruleset, not about this run's values, and are
// written beside the run's numbers so each can be checked against them.
var decisions = []struct{ label, text string }{
	{"bban", "**Not attempted, by decision.** A BBAN is a bank's domestic account format: no country code, no shared length, and for most countries no published check. Gretel's (`GPTZ91601562274667`) are letters and digits with nothing to say what they are, which is also what an order or tracking reference looks like. `pii.bank_account_number` reads an account number only beside a word for one. Inside an IBAN, the BBAN is found as the IBAN."},
	{"bank_routing_number", "**Refused on purpose.** A routing number that fails the ABA check is not one any bank was issued, and most of these fail it (see *Well-formed values*)."},
	{"credit_card_number", "**Refused on purpose.** A number that fails Luhn is not a card, and about half of these fail it; on the ones that pass, recall is in the last column."},
	{"iban", "**Refused on purpose.** An IBAN that fails mod-97 is not an account; on the ones that pass, recall is in the last column."},
	{"email", "**Placeholders.** The labels with no @ are template text (`[Consignee's Email Address]`), and no detector should find them."},
	{"phone_number", "**Two choices.** Without a leading +, only North American numbers written with separators are read; a national format such as `069-847 96 07` or `0800 012 3456` is not, because groups of digits with no country code are how invoice and order numbers are written, and that is the model tier's call with context. And a North American number whose area code or exchange begins with 0 or 1 — `(123) 456-7890`, `1-800-123-4567` — is refused, because the numbering plan never assigns one, so it is a placeholder rather than somebody's number."},
	{"swift_bic_code", "**Not a length defect.** The 11-character form with a branch code is read (`FQWFDELU634` after *SWIFT Code:* is found); a BIC is read only beside a word for one, because eight capitals are also a word. Ruleset core-2026.12.28a added the MT message fields that hold a BIC (`:52A:` to `:58A:`) and the Scandinavian *SWIFT-kod*/*BIC-kode* to those words, after this run; the corpus is not in the repository, so the effect is not measured here. A BIC in a table cell or a sentence that does not name it is still not read."},
	{"password", "**Found only where it is named.** A password is reported beside a word for one — `password=`, `password: …`, *the password is …* — or in a connection string, a curl `-u` or a PowerShell `-AsPlainText`. A short random string with no such word is not a password to any rule here, because an identifier, a reference and a hash look the same."},
	{"api_key", "**Found by vendor format or by name.** A key with its vendor's prefix is found anywhere; one without (`PGMSWCU7`, 36 hex digits) only beside a name that says key, token or secret. A bare random string is not reported: that is every hash, id and nonce in a log."},
}

func writeDecisions(w func(string, ...any), r results) {
	byLabel := map[string]*labelStats{}
	for _, s := range r.Labels {
		byLabel[s.Label] = s
	}
	// Recall with what the rules refuse by construction taken out of the
	// denominator: checksum failures and placeholder emails, then BBANs.
	total, found, malformed, malformedFound := 0, 0, 0, 0
	for _, s := range r.Labels {
		if !s.Attempted {
			continue
		}
		total += s.Labelled
		found += s.Found
		switch s.Label {
		case "credit_card_number", "iban", "bank_routing_number":
			malformed += s.Labelled - s.Valid
			malformedFound += s.Found - s.ValidFound
		case "email":
			malformed += s.Labelled - s.WithAt
			malformedFound += s.Found - s.WithAtFound
		}
	}
	w("\n## Why the misses are misses\n\n")
	w("Of %d attempted labels, %d hold a value the rules refuse by construction — a card, IBAN or routing number failing its own checksum, or an email label with no address in it. Without them, recall is %s. ",
		total, malformed, pct(found-malformedFound, total-malformed))
	if b, ok := byLabel["bban"]; ok {
		w("Without the %d BBANs too, which are not attempted by decision, it is %s. ", b.Labelled, pct(found-malformedFound-b.Found, total-malformed-b.Labelled))
	}
	w("The rest, label by label:\n\n")
	for _, d := range decisions {
		s, ok := byLabel[d.label]
		if !ok || !s.Attempted {
			continue
		}
		w("- `%s` (%d of %d found): %s", d.label, s.Found, s.Labelled, d.text)
		switch {
		case s.Valid > s.ValidFound:
			w(" %d that pass the check are missed, and are not yet explained.", s.Valid-s.ValidFound)
		case s.WithAt > s.WithAtFound:
			w(" %d that hold an @ are missed, and are not yet explained.", s.WithAt-s.WithAtFound)
		}
		w("\n")
	}
	w("\nThe other attempted labels — `ssn`, `driver_license_number`, `passport_number`, `ipv4`, `ipv6` — are read beside their names or in their issuers' formats, and their misses are not yet sorted into choices and defects.\n")
}

func sumUnl(u []*unlabelled) int {
	n := 0
	for _, x := range u {
		n += x.Count
	}
	return n
}
