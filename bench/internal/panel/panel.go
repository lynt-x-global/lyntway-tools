// Package panel holds the one statement of method both benchmark reports
// print: which public corpora would make an independent panel, what is
// fixed before a run, and what Lyntway does and does not publish.
//
// It lives in one place because bench/detect and bench/pii are read
// together, and two hand-kept copies of a methodology drift the same way
// two hand-kept copies of a rule list did: bench/detect's "no rule" column
// went on contradicting its own per-type table for months.
//
// Facts here come from published sources (dataset cards and papers, as of
// 28 Dec 2026). Where a fact was not confirmed — a licence, an access
// procedure — the text says so rather than assuming the convenient answer.
package panel

// Markdown is the section, with a level-2 heading, ready to append to a
// report. here names the harness the reader is looking at, so the status
// column can say which corpus that harness already runs.
func Markdown(here string) string {
	return `## Method: an independent panel, and what we publish

No single corpus covers secrets and personal data, and rankings published in the literature rarely survive a change of corpus, so the plan is a small panel reported corpus by corpus and class by class, never folded into one headline number. Status is as of this report (` + here + `):

| Corpus | What it is | Licence / access | Status |
|---|---|---|---|
| [Gretel synthetic_pii_finance_multilingual](https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual) | Synthetic financial documents, seven languages, 29 PII types; test split of 5,594 documents | Apache-2.0 | Run by ` + "`bench/pii`" + `, deterministic tier only. A later paper found its values repetitive and low in diversity (arXiv 2601.17480), so a rate here says little about messy real-world formatting. |
| [Nemotron-PII](https://huggingface.co/datasets/nvidia/Nemotron-PII), test split | NVIDIA, synthetic, US English, 100k held-out rows, 55+ types including account and routing numbers, SWIFT/BIC, passwords and CVVs | CC BY 4.0; no gating visible on the card | Not run. NVIDIA's own gliner-PII model was trained on this data, so it must not be used to compare any tool against that model. |
| [SPY](https://aclanthology.org/2025.naacl-srw.23) (NAACL SRW 2025) | 4,491 medical consultations and 4,197 legal questions; the dataset stores placeholders and values are generated with Faker from a seed, so a run is reproducible | Licence not confirmed here; to be checked before any number is published | Not run. Only some PII is annotated, so precision measured on it is understated. |
| [SecretBench](https://arxiv.org/abs/2303.06729) (MSR 2023) | 97,479 candidate secrets from 818 public repositories, 15,084 labelled true; the only public labelled corpus of real leaked secrets we know of | Hosted on Google BigQuery / Cloud Storage; access terms not confirmed. Used only if they permit running and publishing | Not run. Its candidates were found with TruffleHog's regexes, so it cannot measure recall on a secret shape none of those regexes matches. |
| Boundary-mutation battery ([method: arXiv 2609.02983](https://arxiv.org/abs/2609.02983)) | Credentials generated from each rule's own pattern, placed in source contexts and mutated at their edges (a trailing hyphen, an adjoining character), plus real code for false alarms | Generated, so nothing to licence; reproducible from the rules alone | Not built. ` + "`bench/detect`" + ` plants each format in 16 contexts but does not mutate boundaries. |

Left out on purpose: the larger ai4privacy sets (300k and 400k are licensed for academic and non-commercial use only) and Lakera's PINT (its dataset is private).

**Fixed before a run, and printed with its results:** the dataset and its revision, the label-to-class mapping, the matching rule (a finding counts when it overlaps a labelled span), and, for the model tier, the model, the file loaded and the score threshold. Results are per class. The deterministic tier and the model tier are reported separately, the way a receipt's finding ` + "`detector`" + ` field keeps a rule's match apart from a model's opinion, so neither is ever credited with the other's finding.

**On this panel Lyntway publishes its own numbers only**, and none about anyone else's tools. (` + "`bench/detect`" + ` also runs gitleaks and TruffleHog, on a corpus we generated, to find our own gaps; that report says why its columns are not a comparison to quote.) The harness is open source and standard library only, so another tool can be added and run by whoever wants its numbers: in ` + "`bench/detect`" + ` a tool is one more case in ` + "`run.go`" + ` that returns findings as file, line and class; in ` + "`bench/pii`" + ` it is findings over each document's text. No figure here is a claim about how Lyntway compares with any other product.
`
}
