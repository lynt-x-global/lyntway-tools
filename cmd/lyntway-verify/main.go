// Command lyntway-verify checks Lyntway action receipts offline.
//
// It makes no network calls, requires no Lyntway account, and shares no code
// path with the issuer beyond the receipt package itself. Anyone handed a
// receipt and a public key can confirm what it says — which is the entire
// point of signing receipts rather than hosting a lookup service.
//
// Exit codes:
//
//	0  receipt verified
//	1  receipt did not verify
//	2  usage or input error
//
// A degraded or bypassed receipt exits 0: it verified, and it honestly
// reports partial governance. Use -require-full to treat that as a failure.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lynt-x-global/lyntway-tools/anchor"
	"github.com/lynt-x-global/lyntway-tools/cose"
	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

const usage = `lyntway-verify — verify Lyntway action receipts offline

Usage:
  lyntway-verify [flags] <receipt.json>
  lyntway-verify [flags] -            read the receipt from stdin

Keys:
  -key ID=VALUE      public key as ID=<base64-or-hex>, repeatable
                     ID may carry an algorithm: -key "k1:es256=BFq..."
  -keys FILE         JSON key file, as published at
                     /.well-known/lyntway-keys.json:
                     {"keys": {"<id>": "..."}, "algorithms": {"<id>": "es256"},
                      "revoked": [{"key_id": "<id>", "revoked_at": "...", "compromised": true}]}
                     Revoked keys are honoured: a retired key's later
                     receipts and every receipt of a compromised key fail.

Options:
  -chain             input is a chain of receipts — a JSON array or one
                     receipt per line, as the local tools write — and the
                     links between them are verified
  -require-full      exit non-zero unless governance ran at full strength
  -max-age DURATION  reject receipts older than this (e.g. 720h)
  -json              emit machine-readable JSON instead of text
  -file PATH         hash this file and compare it with the digest the
                     receipt names. For a receipt over a document — an
                     assessment report, an audit export — this is the check
                     that matters: without it you have verified a signature
                     over a number, not the file in front of you

Both serialisations are accepted. A COSE_Sign1 envelope is recognised by its
tag, so nobody handed a receipt needs to know which form it is first.

Transparency:
  -inclusion FILE    a COSE Receipt (RFC 9942) from the transparency log,
                     raw or hex, proving this receipt is in the log; the
                     tree size and root it reconstructs are printed
  -log-keys FILE     key file for the log's signing key; the keys given
                     with -key and -keys are used when absent
  -h, -help          show this message

Exit codes:
  0  verified   1  not verified   2  usage or input error
`

// attestedFile records the outcome of hashing a file against the digest a
// receipt names.
type attestedFile struct {
	Path     string `json:"path"`
	Digest   string `json:"digest"`
	Expected string `json:"expected"`
	Matches  bool   `json:"matches"`
}

// hashFile digests a file for comparison with what a receipt attests.
//
// Read in chunks rather than whole: an evidence pack can be a hundred
// megabytes of packet captures, and a verifier that needs the file to fit in
// memory fails exactly on the evidence that most needed keeping.
func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// keyMaterial is a public key together with the scheme it belongs to.
type keyMaterial struct {
	raw       []byte
	algorithm string
}

// keyFlag collects repeated -key ID=VALUE arguments.
type keyFlag map[string]keyMaterial

func (k keyFlag) String() string { return "" }

func (k keyFlag) Set(v string) error {
	id, encoded, ok := strings.Cut(v, "=")
	if !ok || id == "" || encoded == "" {
		return errors.New(`expected ID=VALUE, for example "key-1=3b6a..."`)
	}
	// The algorithm may be appended as ID:alg=VALUE. Ed25519 is assumed
	// otherwise, since it is what every deployment issues unless it has
	// deliberately moved its key into hardware.
	alg := "ed25519"
	if name, suffix, found := strings.Cut(id, ":"); found {
		id, alg = name, suffix
	}
	raw, err := decodeKey(encoded, alg)
	if err != nil {
		return err
	}
	k[id] = keyMaterial{raw: raw, algorithm: alg}
	return nil
}

// decodeKey accepts a public key as base64 (standard or URL-safe, padded or
// not) or as hex. Accepting several encodings costs little and removes a
// tedious class of "it looked right" support conversation.
// keySizes are the raw encoded lengths of the public keys this tool
// accepts. An Ed25519 key is 32 bytes; a P-256 key is an uncompressed
// point — one 0x04 tag byte and two 32-byte coordinates.
var keySizes = map[string]int{"ed25519": 32, "es256": 65}

func decodeKey(s, algorithm string) ([]byte, error) {
	s = strings.TrimSpace(s)
	want, ok := keySizes[algorithm]
	if !ok {
		return nil, fmt.Errorf("unsupported key algorithm %q", algorithm)
	}

	if raw, err := hex.DecodeString(s); err == nil && len(raw) == want {
		return raw, nil
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == want {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("not a %d-byte %s public key in hex or base64", want, algorithm)
}

type keyFile struct {
	Keys map[string]string `json:"keys"`

	// Algorithms names the scheme for each key. A deployment publishes it
	// alongside the key, and without it a P-256 key is indistinguishable
	// from a corrupt Ed25519 one — which is exactly how it used to be
	// reported.
	Algorithms map[string]string `json:"algorithms"`

	// Revoked lists keys the deployment no longer stands behind. It rides
	// in the same file so a saved key set carries its own warnings.
	Revoked []receipt.Revocation `json:"revoked,omitempty"`
}

// version is stamped at link time by the release workflow. "dev" means a
// build from source.
var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	keys := keyFlag{}
	fs := flag.NewFlagSet("lyntway-verify", flag.ContinueOnError)
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.SetOutput(io.Discard)
	fs.Var(keys, "key", "public key as ID=<base64-or-hex>, repeatable")
	keysPath := fs.String("keys", "", "path to a JSON key file")
	asChain := fs.Bool("chain", false, "input is an array of receipts")
	requireFull := fs.Bool("require-full", false, "require full-strength governance")
	maxAge := fs.Duration("max-age", 0, "reject receipts older than this")
	asJSON := fs.Bool("json", false, "emit JSON output")
	filePath := fs.String("file", "", "path to the attested file, hashed and compared with the digest the receipt names")
	inclusionPath := fs.String("inclusion", "", "path to a COSE Receipt proving inclusion in the transparency log")
	logKeysPath := fs.String("log-keys", "", "path to a JSON key file for the transparency log")
	help := fs.Bool("help", false, "show usage")
	fs.BoolVar(help, "h", false, "show usage")

	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(os.Stdout, usage)
			return 0
		}
		fmt.Fprintf(os.Stderr, "lyntway-verify: %v\n\n%s", err, usage)
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	if *help {
		fmt.Fprint(os.Stdout, usage)
		return 0
	}

	if fs.NArg() != 1 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}

	var revoked receipt.RevocationList
	if *keysPath != "" {
		entries, err := loadKeyFile(*keysPath, keys)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lyntway-verify: %v\n", err)
			return 2
		}
		// A malformed revocation is refused rather than skipped: skipping
		// it would trust exactly the key somebody meant to withdraw.
		if revoked, err = receipt.NewRevocationList(entries); err != nil {
			fmt.Fprintf(os.Stderr, "lyntway-verify: %s: %v\n", *keysPath, err)
			return 2
		}
	}
	if len(keys) == 0 {
		fmt.Fprintf(os.Stderr, "lyntway-verify: no public keys supplied; use -key or -keys\n")
		return 2
	}

	data, err := readInput(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "lyntway-verify: %v\n", err)
		return 2
	}

	resolver, err := buildResolver(keys)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lyntway-verify: %v\n", err)
		return 2
	}

	opts := receipt.VerifyOptions{
		MaxAge:              *maxAge,
		RequireFullStrength: *requireFull,
		Revoked:             revoked,
	}

	if *asChain {
		if *inclusionPath != "" {
			fmt.Fprintf(os.Stderr, "lyntway-verify: -inclusion proves one receipt; it cannot be combined with -chain\n")
			return 2
		}
		return verifyChain(data, resolver, opts, *asJSON)
	}

	var incl *inclusionOutput
	if *inclusionPath != "" {
		logResolver := resolver
		if *logKeysPath != "" {
			logKeys := keyFlag{}
			if _, err := loadKeyFile(*logKeysPath, logKeys); err != nil {
				fmt.Fprintf(os.Stderr, "lyntway-verify: %v\n", err)
				return 2
			}
			if logResolver, err = buildResolver(logKeys); err != nil {
				fmt.Fprintf(os.Stderr, "lyntway-verify: %v\n", err)
				return 2
			}
		}
		var code int
		if incl, code = verifyInclusion(data, *inclusionPath, resolver, logResolver, *asJSON); code != 0 {
			return code
		}
	}
	return verifyOne(data, resolver, opts, *asJSON, incl, *filePath)
}

// inclusionOutput is what a verified COSE Receipt established.
type inclusionOutput struct {
	// Entry is the receipt digest as logged: the value a verifier hands to
	// the log to ask for a proof, and the one a successor receipt records
	// as its prev_hash.
	Entry    string `json:"entry"`
	TreeSize uint64 `json:"tree_size"`
	Root     string `json:"root"`
}

// verifyInclusion checks a COSE Receipt from the transparency log against
// the receipt's digest.
//
// The digest is taken over the document as read, exactly as the signature
// is, so a receipt carrying fields this build does not know about is still
// looked up under the digest the log holds for it.
func verifyInclusion(data []byte, proofPath string, keys, logKeys receipt.KeyResolver, jsonOut bool) (*inclusionOutput, int) {
	proof, err := readProof(proofPath)
	if err != nil {
		return nil, fail(jsonOut, err, 2)
	}
	entry, err := receiptEntry(data, keys)
	if err != nil {
		return nil, fail(jsonOut, fmt.Errorf("computing the receipt's digest: %w", err), 2)
	}
	size, root, err := cose.VerifyInclusionReceipt(proof, entry, logKeys)
	if err != nil {
		// The receipt itself may be perfectly sound; what failed is its
		// claim to be in the log. The headline says which, because
		// "NOT VERIFIED" alone reads as forgery.
		if jsonOut {
			emitJSON(output{Status: "NOT VERIFIED — INCLUSION NOT PROVEN", Valid: false, Error: err.Error()})
			return nil, 1
		}
		fmt.Printf("%s\n\n  the log's receipt does not prove that entry %s is in the log:\n  %v\n\n",
			statusLine("NOT VERIFIED — INCLUSION NOT PROVEN", false), entry, err)
		return nil, 1
	}
	return &inclusionOutput{Entry: string(entry), TreeSize: size, Root: hex.EncodeToString(root)}, 0
}

// readProof reads a COSE Receipt, accepting hex because that is how the log
// hands it over in JSON and how a person pastes it.
func readProof(path string) ([]byte, error) {
	raw, err := readInput(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if decoded, err := hex.DecodeString(string(trimmed)); err == nil && len(decoded) > 0 {
		return decoded, nil
	}
	return raw, nil
}

// receiptEntry returns the bytes the transparency log hashed for this
// receipt: its digest, as 64 characters of lowercase hex.
//
// The digest is SHA-256 over the receipt's signing input, derived from the
// document as it arrived rather than from a parsed struct, for the same
// reason the signature is: a field this build does not know must not
// change which entry is looked up.
func receiptEntry(data []byte, keys receipt.KeyResolver) ([]byte, error) {
	raw := data
	if looksLikeCOSE(data) {
		res, err := cose.Verify1(data, keys)
		if err != nil {
			return nil, err
		}
		raw = res.Payload
	} else {
		raw, _ = unwrapEnvelope(data)
	}
	input, err := receipt.SigningInputFromJSON(raw)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(input)
	return []byte(hex.EncodeToString(sum[:])), nil
}

func readInput(path string) ([]byte, error) {
	if path == "-" {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		return data, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return data, nil
}

func loadKeyFile(path string, into keyFlag) ([]receipt.Revocation, error) {
	// A URL is the natural mistake and deserves a real answer.
	//
	// -keys takes a file, and the help says where to get one — so people
	// paste that URL. os.ReadFile then reports it as a bad filename,
	// which on Windows reads "The filename, directory name, or volume
	// label syntax is incorrect" and explains nothing.
	//
	// This verifier does not fetch anything, and that is the point of it:
	// a check that reaches the issuer's server to decide whether the
	// issuer's signature is good is not an independent check. So the
	// remedy is to download the file, and it is spelled out rather than
	// implied.
	if strings.HasPrefix(strings.ToLower(path), "http://") || strings.HasPrefix(strings.ToLower(path), "https://") {
		return nil, fmt.Errorf("-keys takes a file, not a URL. This verifier fetches nothing, "+
			"so that checking a signature never depends on the party that made it. Download it first:\n"+
			"  curl -fsSL %s -o keys.json\n"+
			"  lyntway-verify -keys keys.json <receipt.json>", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading key file: %w", err)
	}
	var kf keyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, fmt.Errorf("parsing key file: %w", err)
	}
	if len(kf.Keys) == 0 {
		return nil, fmt.Errorf("key file %s contains no keys", path)
	}
	for id, encoded := range kf.Keys {
		alg := kf.Algorithms[id]
		if alg == "" {
			alg = "ed25519"
		}
		decoded, err := decodeKey(encoded, alg)
		if err != nil {
			return nil, fmt.Errorf("key %q in %s: %w", id, path, err)
		}
		into[id] = keyMaterial{raw: decoded, algorithm: alg}
	}
	return kf.Revoked, nil
}

// output is the machine-readable shape emitted under -json.
type output struct {
	Status       string `json:"status"`
	Valid        bool   `json:"valid"`
	FullStrength bool   `json:"full_strength"`
	// Named separately from the warnings so automation can tell "upgrade
	// the verifier" from "the governance really was degraded".
	Unrecognised []string `json:"unrecognised_fields,omitempty"`
	Mode         string   `json:"mode,omitempty"`
	Decision     string   `json:"decision,omitempty"`
	// Reported is what the reporting system says it decided and found, on
	// an attested receipt. A field of its own, and never folded into
	// Decision: Decision is what the issuer did about the report it was
	// sent, and automation reading only that took a laptop's tokenised
	// card number for traffic that was let through. Absent on an attested
	// receipt means the reporter said nothing, which the warnings state.
	Reported *receipt.ReportedAction `json:"reported,omitempty"`
	// Approval is who resolved a held action and which way. Without it a
	// require_approval decision with a digest of released content reads
	// as a hold that was quietly waved through.
	Approval   *receipt.Approval `json:"approval,omitempty"`
	KeyID      string            `json:"key_id,omitempty"`
	Provenance string            `json:"provenance,omitempty"`
	Vantage    string            `json:"vantage,omitempty"`
	Algorithm  string            `json:"algorithm,omitempty"`
	IssuedAt   string            `json:"issued_at,omitempty"`
	Digest     string            `json:"digest,omitempty"`
	// Subject is what the digest was taken over. Absent from the receipt
	// means the payload; anything else means a record about the traffic,
	// and a consumer reading the digest without this field would take it
	// for a hash of the data.
	Subject string `json:"subject,omitempty"`
	// Attested is the file this receipt was checked against, when one was
	// given. A document receipt names a digest; only hashing the file
	// settles whether the file in hand is the file that was attested, and
	// a consumer reading "verified" without this has confirmed a signature
	// over a number, not a document.
	Attested *attestedFile `json:"attested_file,omitempty"`
	// Truncated means the digests cover the prefix of a stream that was
	// cut, by policy or because it could not be read to its end; the
	// warning says which. The remainder never reached the caller.
	Truncated   bool   `json:"truncated,omitempty"`
	ChainID     string `json:"chain_id,omitempty"`
	ChainLength int    `json:"chain_length,omitempty"`
	ChainHead   string `json:"chain_head,omitempty"`
	// ChainFirstSeq and ChainLastSeq are the run the chain check covered.
	// A run that verifies says nothing was removed between them, and
	// nothing about before the first or after the last.
	ChainFirstSeq *uint64 `json:"chain_first_seq,omitempty"`
	ChainLastSeq  *uint64 `json:"chain_last_seq,omitempty"`
	// SignerNote says what the signing key can show when it is one a
	// deployment or a machine generated for itself. See selfSignedNote.
	SignerNote string   `json:"signer_note,omitempty"`
	ChainKeys  []string `json:"chain_key_ids,omitempty"`
	Degraded   int      `json:"degraded_count,omitempty"`
	Bypassed   int      `json:"bypassed_count,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
	Error      string   `json:"error,omitempty"`

	// Inclusion is present when -inclusion was given and the log's receipt
	// verified. Its absence means nothing was checked, not that the
	// receipt is absent from the log.
	Inclusion *inclusionOutput `json:"inclusion,omitempty"`
}

// looksLikeCOSE reports whether the input is a COSE_Sign1 rather than JSON.
//
// Detected rather than declared by a flag. Somebody handed a receipt should
// not have to know which serialisation it is before they can check it —
// and the two are trivially distinguishable, since a COSE_Sign1 begins with
// its tag and JSON with a brace.
func looksLikeCOSE(data []byte) bool {
	for _, b := range data {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case 0xd2: // tag 18, the COSE_Sign1 tag
			return true
		default:
			return false
		}
	}
	return false
}

// unwrapEnvelope returns the receipt inside a document that carries one.
//
// Detected rather than declared, for the same reason looksLikeCOSE is:
// somebody handed a file should not have to know its shape before they can
// check it. /v1/demo answers with the governed content, the decision, the
// findings and the receipt together, because a person looking at the demo
// wants all four. Piping that straight into this tool is the obvious next
// move, and it used to fail with a type error about Receipt.content — which
// reads as "your receipt is malformed" rather than "look one level down".
// Our own analyst brief shipped that exact broken sequence.
//
// The bytes returned are the inner document verbatim. The signature covers
// those and not the envelope, and re-encoding here would drop any field
// this build has never heard of and report a good receipt as tampered.
func unwrapEnvelope(data []byte) ([]byte, bool) {
	var envelope struct {
		Receipt json.RawMessage `json:"receipt"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return data, false
	}
	inner := bytes.TrimSpace(envelope.Receipt)
	if len(inner) == 0 || inner[0] != '{' {
		return data, false
	}
	// A receipt nested under "receipt" inside something that is itself a
	// receipt would be a different document; only unwrap when the outer one
	// is not already valid on its own terms.
	var outer receipt.Receipt
	if err := json.Unmarshal(data, &outer); err == nil && outer.Version != "" {
		return data, false
	}
	return inner, true
}

// unwrapPack recognises a compliance pack: a signed attestation beside
// the "attested" object whose canonical digest it commits to.
//
// Handing this tool a pack used to fail with "no signature present",
// because it read the pack as a malformed receipt. The evidence bundle's
// own instructions said to do exactly that, so an auditor following our
// README would have concluded our evidence was invalid. A pack is now
// verified as what it is: the attestation's signature, and then whether
// the attested object in hand is the one that signature covers.
func unwrapPack(data []byte) (attestation, attested []byte, ok bool) {
	var pack struct {
		Attestation json.RawMessage `json:"attestation"`
		Attested    json.RawMessage `json:"attested"`
	}
	if err := json.Unmarshal(data, &pack); err != nil {
		return nil, nil, false
	}
	a, b := bytes.TrimSpace(pack.Attestation), bytes.TrimSpace(pack.Attested)
	if len(a) == 0 || a[0] != '{' || len(b) == 0 || b[0] != '{' {
		return nil, nil, false
	}
	return a, b, true
}

// checkPackLogo holds a pack's logo to the digest its signed part names.
//
// The picture travels outside the signed object, as a data URI, and its
// SHA-256 inside it. A pack whose picture was swapped would otherwise
// verify: the signature covers the digest, and only this comparison ties
// the digest to the picture a reader actually sees. A picture with no
// signed digest is refused as well, since nothing then says the preparer
// attached it. A pack with neither has nothing to check.
func checkPackLogo(data []byte) error {
	var pack struct {
		Logo     string `json:"prepared_by_logo"`
		Attested struct {
			PreparedBy *struct {
				Logo *struct {
					SHA256 string `json:"sha256"`
				} `json:"logo"`
			} `json:"prepared_by"`
		} `json:"attested"`
	}
	if err := json.Unmarshal(data, &pack); err != nil {
		return fmt.Errorf("reading the pack: %w", err)
	}
	var signed string
	if p := pack.Attested.PreparedBy; p != nil && p.Logo != nil {
		signed = p.Logo.SHA256
	}
	if pack.Logo == "" {
		return nil
	}
	if signed == "" {
		return errors.New("this pack carries a logo that its signed part does not name, so nothing says its preparer attached it")
	}
	encoded, ok := strings.CutPrefix(pack.Logo, "data:image/png;base64,")
	if !ok {
		return errors.New("this pack's logo is not a PNG data URI")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("this pack's logo could not be decoded: %w", err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != signed {
		return fmt.Errorf("this pack's logo has been changed since it was signed: it hashes to %s, "+
			"and the signed prepared_by names %s", got, signed)
	}
	return nil
}

// checkPackInstructions holds a pack's own verification instructions to the
// digest its signed part names.
//
// how_to_verify and limits travel outside the signed object. how_to_verify
// carries public_keys — the address this document tells its reader to fetch
// our keys from — so a pack whose instructions could be edited without
// breaking the signature can be pointed at a key file the editor controls:
// re-sign the attested object with the matching key, and a recipient
// following the document's own first step is told it verifies.
//
// Canonicalised from the bytes as read rather than through a struct, so a
// field this build has never heard of is still hashed. Dropping one would
// report an intact pack as edited, which is the failure that costs most.
//
// A pack with no signed digest is accepted with a warning rather than
// refused. Packs issued before this binding existed are honest documents
// and must not start reading as tampered with; a pack that carries the
// digest and disagrees with it is a different matter.
func checkPackInstructions(data []byte) error {
	var pack struct {
		Verify   json.RawMessage `json:"how_to_verify"`
		Limits   json.RawMessage `json:"limits"`
		Attested struct {
			InstructionsSHA256 string `json:"instructions_sha256"`
		} `json:"attested"`
	}
	if err := json.Unmarshal(data, &pack); err != nil {
		return fmt.Errorf("reading the pack: %w", err)
	}
	signed := pack.Attested.InstructionsSHA256
	if signed == "" {
		fmt.Fprintln(os.Stderr,
			"warning: this pack's signature does not cover its own verification instructions. "+
				"It predates that binding. The address it gives for our public keys is therefore "+
				"not attested — compare it against the one you already trust.")
		return nil
	}
	canonical, err := receipt.Canonicalize(map[string]json.RawMessage{
		"how_to_verify": pack.Verify,
		"limits":        pack.Limits,
	})
	if err != nil {
		return fmt.Errorf("reading the pack's instructions: %w", err)
	}
	sum := sha256.Sum256(canonical)
	if got := hex.EncodeToString(sum[:]); got != signed {
		return fmt.Errorf("this pack's verification instructions have been changed since it was "+
			"signed: they hash to %s, and the signed attested.instructions_sha256 names %s. Do not "+
			"follow them — in particular, do not fetch keys from the address they give", got, signed)
	}
	return nil
}

func verifyOne(data []byte, keys receipt.KeyResolver, opts receipt.VerifyOptions, jsonOut bool, incl *inclusionOutput, filePath string) int {
	// A pack is checked in two steps, and both must pass: the signature on
	// its attestation, and that the attested object in this file is the one
	// that signature covers. Canonicalised from the bytes as read, so a
	// field this build has never heard of is still hashed — dropping it
	// would report an intact pack as edited.
	if attestation, attested, isPack := unwrapPack(data); isPack {
		canonical, err := receipt.Canonicalize(json.RawMessage(attested))
		if err != nil {
			return fail(jsonOut, fmt.Errorf("reading the pack's attested content: %w", err), 2)
		}
		var att receipt.Receipt
		if err := json.Unmarshal(attestation, &att); err != nil {
			return fail(jsonOut, fmt.Errorf("parsing the pack's attestation: %w", err), 2)
		}
		if sum := receipt.DigestContent(canonical); sum != att.Content.InputDigest {
			return fail(jsonOut, fmt.Errorf(
				"this pack's content has been changed since it was signed: it hashes to %s, "+
					"and the attestation names %s", sum, att.Content.InputDigest), 1)
		}
		if err := checkPackLogo(data); err != nil {
			return fail(jsonOut, err, 1)
		}
		if err := checkPackInstructions(data); err != nil {
			return fail(jsonOut, err, 1)
		}
		if !jsonOut {
			fmt.Println("  (compliance pack: its attested content matches the signed digest;" +
				" verifying the attestation)")
		}
		data = attestation
	}

	if looksLikeCOSE(data) {
		r, err := cose.DecodeReceipt(data, keys)
		if err != nil {
			fmt.Printf("%s\n\n  %v\n\n", statusLine("NOT VERIFIED", false), err)
			return 1
		}
		// The COSE signature already covers these exact bytes, so what
		// remains is to report what the receipt says — the schema checks
		// and the policy options still apply.
		encoded, err := json.Marshal(r)
		if err != nil {
			fmt.Printf("%s\n\n  %v\n\n", statusLine("NOT VERIFIED", false), err)
			return 1
		}
		fmt.Println("  (COSE_Sign1 envelope verified; reporting the receipt inside)")
		data = encoded
	}

	// Say so when the receipt came out of something larger. The signature
	// covers the receipt and nothing around it, so a person who edits the
	// surrounding fields and sees VERIFIED has been told the truth by a tool
	// that failed to make it obvious — and the demo in our own analyst brief
	// invites exactly that edit.
	data, unwrapped := unwrapEnvelope(data)
	if unwrapped && !jsonOut {
		fmt.Println("  (verifying the receipt inside this document; the fields around it" +
			" are not covered by its signature)")
	}

	var r receipt.Receipt
	if err := json.Unmarshal(data, &r); err != nil {
		return fail(jsonOut, fmt.Errorf("parsing receipt: %w", err), 2)
	}

	// Verified over the document as read from disk, not over the struct
	// this build parsed it into. A receipt from a newer deployment can
	// carry fields this binary has never heard of, and hashing the parsed
	// struct would drop them and report a perfectly good receipt as
	// tampered — the one failure that would make an old verifier worse than
	// useless.
	// A signature proves the document is intact. It says nothing about
	// whether this build understood every claim in it, and the field it
	// could not read might be the one that matters.
	//
	// Only once the signature has verified. Handed something that is not a
	// receipt at all, every field is "unknown", and this note followed
	// "no signature present" with "nothing is wrong with the receipt" — the
	// public-repo audit of 20 December 2026 caught it.
	signatureVerified := false
	if unknown, uerr := receipt.UnknownFields(data); uerr == nil && len(unknown) > 0 {
		defer func() {
			if !signatureVerified {
				return
			}
			fmt.Printf("\n  ! this receipt carries fields this verifier does not understand: %s\n"+
				"    the signature covers them, so nothing is wrong with the receipt — but a newer\n"+
				"    build of this tool would tell you what they say.\n",
				strings.Join(unknown, ", "))
		}()
	}

	// Hashed before the signature is reported, because a good signature over
	// a file nobody has checked is exactly the situation somebody would
	// otherwise call "verified". A mismatch fails outright: the receipt may
	// be flawless and the document in hand is still not the one it covers.
	var af *attestedFile
	if filePath != "" {
		sum, herr := hashFile(filePath)
		if herr != nil {
			return fail(jsonOut, fmt.Errorf("hashing %s: %w", filePath, herr), 2)
		}
		expected := r.Content.InputDigest
		af = &attestedFile{Path: filePath, Digest: sum, Expected: expected, Matches: sum == expected}
		if !af.Matches {
			return fail(jsonOut, fmt.Errorf(
				"%s is not the file this receipt attests: it hashes to %s, and the receipt names %s",
				filePath, sum, expected), 1)
		}
	}

	res, err := receipt.VerifyJSON(data, keys, opts)
	if err != nil {
		// A result alongside an error means the receipt verified
		// cryptographically but was refused by policy, typically
		// -require-full. Say so precisely rather than implying forgery.
		if res != nil {
			signatureVerified = true
			return reportWith(jsonOut, res, &r, err, incl, af)
		}
		return fail(jsonOut, err, 1)
	}
	signatureVerified = true
	return reportWith(jsonOut, res, &r, nil, incl, af)
}

func verifyChain(data []byte, keys receipt.KeyResolver, opts receipt.VerifyOptions, jsonOut bool) int {
	raws, err := decodeReceipts(data)
	var partial *partialLastError
	if errors.As(err, &partial) {
		// Said for what it is, with what the complete receipts before it
		// show, and still a failure: a file with a broken last line is not
		// the file that was written.
		what := "they do not verify either"
		if _, cerr := receipt.VerifyChainJSON(raws, keys, opts); cerr == nil {
			what = "they verify as a chain on their own"
		} else {
			what += ": " + cerr.Error()
		}
		return fail(jsonOut, fmt.Errorf("%v; %s", partial, what), 1)
	}
	if err != nil {
		return fail(jsonOut, err, 2)
	}

	chain, err := receipt.VerifyChainJSON(raws, keys, opts)
	if err != nil {
		return fail(jsonOut, err, 1)
	}

	out := output{
		Status: "VERIFIED",
		Valid:  true,
		// Unrecognised is in here because a governance mode this build
		// does not know matches neither the degraded nor the bypassed
		// counter, so a chain of such receipts reported 0 and 0 and
		// printed a green, full-strength VERIFIED over governance it could
		// not read. The absent value reads as the weakest; an unreadable
		// one cannot read as the strongest.
		FullStrength: chain.Degraded == 0 && chain.Bypassed == 0 && chain.Unrecognised == 0,
		ChainID:      chain.ChainID,
		ChainLength:  chain.Length,
		ChainHead:    chain.Head,
		Degraded:     chain.Degraded,
		Bypassed:     chain.Bypassed,
	}
	var firstSeq, lastSeq uint64
	if n := len(chain.Results); n > 0 {
		var head, tail struct {
			Chain receipt.Chain `json:"chain"`
		}
		_ = json.Unmarshal(raws[0], &head)
		_ = json.Unmarshal(raws[len(raws)-1], &tail)
		firstSeq, lastSeq = head.Chain.Seq, tail.Chain.Seq
		out.ChainFirstSeq, out.ChainLastSeq = &firstSeq, &lastSeq
		seen := map[string]bool{}
		for _, r := range chain.Results {
			if r != nil && !seen[r.KeyID] {
				seen[r.KeyID] = true
				out.ChainKeys = append(out.ChainKeys, r.KeyID)
				if note := selfSignedNote(r.KeyID); note != "" && out.SignerNote == "" {
					out.SignerNote = note
				}
			}
		}
	}
	if chain.Bypassed > 0 {
		out.Status = "VERIFIED — CONTAINS BYPASSED ACTIONS"
	} else if chain.Degraded > 0 {
		out.Status = "VERIFIED — CONTAINS DEGRADED GOVERNANCE"
	} else if chain.Unrecognised > 0 {
		// The same wording the single-receipt path uses, for the same
		// reason: the signatures are good and this build cannot read
		// everything the receipts say.
		out.Status = "VERIFIED — NEWER THAN THIS VERIFIER"
	}

	if jsonOut {
		emitJSON(out)
		return 0
	}

	fmt.Printf("%s\n\n", statusLine(out.Status, out.FullStrength))
	fmt.Printf("  chain          %s\n", chain.ChainID)
	fmt.Printf("  receipts       %d, seq %d to %d (links intact, no gaps between them)\n", chain.Length, firstSeq, lastSeq)
	// The limit of a chain check, printed beside it: any contiguous run
	// verifies, so a run cut at either end reads the same as a whole one.
	fmt.Printf("  covers         this run only: a receipt removed before seq %d or after seq %d\n", firstSeq, lastSeq)
	fmt.Printf("                 leaves no trace here; only a head held elsewhere can show that\n")
	fmt.Printf("  head           %s\n", chain.Head)
	for _, id := range out.ChainKeys {
		fmt.Printf("  signed by      %s\n", id)
	}
	if out.SignerNote != "" {
		fmt.Printf("                 %s\n", out.SignerNote)
	}
	if chain.Degraded > 0 {
		fmt.Printf("  degraded       %d of %d actions ran with reduced detection\n", chain.Degraded, chain.Length)
	}
	if chain.Bypassed > 0 {
		fmt.Printf("  bypassed       %d of %d actions passed unexamined\n", chain.Bypassed, chain.Length)
	}
	fmt.Println()
	return 0
}

func report(jsonOut bool, res *receipt.Result, r *receipt.Receipt, policyErr error) int {
	return reportWith(jsonOut, res, r, policyErr, nil, nil)
}

// reportWith is report with the result of an inclusion check, when one
// was asked for.
func reportWith(jsonOut bool, res *receipt.Result, r *receipt.Receipt, policyErr error, incl *inclusionOutput, af *attestedFile) int {
	out := output{
		Inclusion:    incl,
		Valid:        res.Valid,
		FullStrength: res.FullStrength,
		Unrecognised: res.Unrecognised,
		Mode:         string(res.Mode),
		Decision:     string(res.Decision),
		Reported:     res.Reported,
		Approval:     r.Governance.Approval,
		KeyID:        res.KeyID,
		SignerNote:   selfSignedNote(res.KeyID),
		Provenance:   string(res.Provenance),
		Vantage:      res.Vantage,
		Algorithm:    string(res.Algorithm),
		IssuedAt:     res.IssuedAt.UTC().Format(time.RFC3339),
		Digest:       res.Digest,
		Subject:      string(r.EffectiveSubject()),
		ChainID:      r.Chain.ID,
		Warnings:     res.Warnings,
	}
	// The receipt library's warnings say nothing about the subject, and a
	// JSON consumer that only reads warnings would otherwise take a
	// metadata digest for a hash of the data.
	if note := subjectWarning(r.EffectiveSubject()); note != "" {
		out.Warnings = append(append([]string(nil), out.Warnings...), note)
	}

	out.Attested = af
	if af == nil && r.EffectiveSubject() == receipt.SubjectDocument {
		// Absent reads weak. A document receipt verified without a file has
		// established that somebody signed a digest, and nothing at all
		// about the document somebody is holding.
		out.Warnings = append(append([]string(nil), out.Warnings...),
			"no file was given, so nothing here has been compared with a document: pass -file PATH to check that the "+
				"file you hold is the one this receipt attests")
	}
	if r.Content.Truncated {
		// A cut stream carries "block" beside an output digest, which on
		// any other receipt would be a contradiction. Said plainly so a
		// reader neither takes the prefix for the whole response nor
		// takes the pairing for tampering.
		out.Truncated = true
		out.Warnings = append(append([]string(nil), out.Warnings...), truncationWarning(r))
	}

	// Anchors are checked before the headline is chosen. A token that
	// provably commits to different content is not a curiosity to mention
	// further down the page — it is evidence the receipt was interfered
	// with after signing, in the one region a signature cannot cover.
	anchorResults, anchorErr := anchor.VerifyAll(r)

	switch {
	case policyErr != nil:
		out.Status = "REJECTED BY POLICY"
		out.Error = policyErr.Error()
	case anchorErr != nil:
		// The signature is still sound, and saying otherwise would be
		// inaccurate. What failed is the receipt's claim to independent
		// corroboration of its time, so the headline says exactly that and
		// the exit code is non-zero so automation cannot miss it.
		out.Status = "VERIFIED — ANCHOR NOT VALID"
		out.Error = anchorErr.Error()
	case res.Mode == receipt.ModeBypassed:
		out.Status = "VERIFIED — GOVERNANCE BYPASSED"
	case res.Mode == receipt.ModeDegraded:
		out.Status = "VERIFIED — GOVERNANCE DEGRADED"
	case len(res.Unrecognised) > 0:
		// The signature is sound and the bytes are unaltered, so this is
		// not "NOT VERIFIED" — but it is not a plain "VERIFIED" either,
		// because part of what was signed is illegible to this build.
		// Colour alone would not carry it: a pipe, a log or -json shows
		// the text and nothing else.
		out.Status = "VERIFIED — NEWER THAN THIS VERIFIER"
	default:
		out.Status = "VERIFIED"
	}

	if jsonOut {
		emitJSON(out)
		if policyErr != nil || anchorErr != nil {
			return 1
		}
		return 0
	}

	fmt.Printf("%s\n\n", statusLine(out.Status, out.FullStrength))
	fmt.Printf("  action         %s %s\n", r.Action.Method, r.Action.Target)
	if r.Action.Destination != "" {
		fmt.Printf("  destination    %s\n", r.Action.Destination)
	}
	fmt.Printf("  actor          %s (%s", r.Actor.ID, r.Actor.Source)
	if r.Actor.Verified {
		fmt.Print(", verified)")
	} else {
		fmt.Print(", unverified)")
	}
	fmt.Println()
	for _, hop := range r.Actor.Delegation {
		fmt.Printf("  on behalf of   %s (%s)\n", hop.ID, hop.Source)
	}
	if res.Provenance == receipt.ProvenanceAttested {
		// Said on the line itself, not left to the warnings below. The
		// issuer examined a report and found nothing in it to refuse, so
		// this reads "allow" for a request the laptop tokenised or refused
		// outright — and the acceptance walk in December 2026 found every
		// reader taking it for what happened to the traffic.
		fmt.Printf("  decision       %s  (%s)\n", res.Decision, issuerDecisionCaveat(r))
		printReported(r, res)
	} else {
		fmt.Printf("  decision       %s\n", res.Decision)
	}
	if a := r.Governance.Approval; a != nil {
		// Directly under the decision, because it changes what the
		// decision means: require_approval with content released is a
		// person's doing, and the person is named here or nowhere.
		switch a.Outcome {
		case receipt.ApprovalApproved:
			fmt.Printf("  approval       released by %s at %s (%s)\n", a.DecidedBy, a.DecidedAt, a.ID)
		case receipt.ApprovalDenied:
			fmt.Printf("  approval       denied by %s at %s (%s)\n", a.DecidedBy, a.DecidedAt, a.ID)
		default:
			fmt.Printf("  approval       nobody decided by %s (%s)\n", a.DecidedAt, a.ID)
		}
	}
	if len(r.Governance.Findings) > 0 {
		var parts []string
		for _, f := range r.Governance.Findings {
			// Named as well as identified. Whoever is reading this is
			// often an auditor rather than an engineer, and they are the
			// least likely person in the chain to know that
			// "injection.instruction_override" describes somebody trying
			// to talk the assistant out of its instructions. The
			// identifier stays so the line can still be matched against
			// the receipt it came from.
			part := fmt.Sprintf("%s (%s) ×%d → %s",
				detect.Label(detect.Class(f.Class)), f.Class, f.Count, f.Decision)
			// A finding a model made is said to be one. The receipt
			// keeps the two apart — a rule's match can be re-run and a
			// model's opinion cannot — and this line printed them
			// identically, so the person reading the verifier's output,
			// who is the person the distinction was written down for,
			// took a name a model guessed at for a pattern that matched.
			if f.Detector != "" {
				part += fmt.Sprintf(" [a model's finding, not a rule's: %s]", f.Detector)
			}
			parts = append(parts, part)
		}
		fmt.Printf("  findings       %s\n", strings.Join(parts, ", "))
	}
	fmt.Printf("  detector       %s %s / ruleset %s (%s)\n",
		r.Governance.Detector.Engine,
		r.Governance.Detector.EngineVersion,
		r.Governance.Detector.RulesetVersion,
		r.Governance.Detector.Health)
	// The version already carries its own "v" in every ruleset shipped so
	// far, so prefixing another produced "vv1". Printing it verbatim is
	// right regardless: the value is the policy's, not ours to reformat.
	fmt.Printf("  policy         %s %s\n", r.Governance.Policy.ID, r.Governance.Policy.Version)
	fmt.Printf("  signed by      %s (%s)\n", res.KeyID, res.Algorithm)
	if note := selfSignedNote(res.KeyID); note != "" {
		fmt.Printf("                 %s\n", note)
	}
	// Printed high, next to the action rather than among the footnotes: a
	// reader deciding what a receipt is worth needs to know whether the
	// issuer saw this or was told about it before they read the details.
	switch res.Provenance {
	case receipt.ProvenanceObserved:
		if r.EffectiveSubject() != receipt.SubjectPayload {
			// A tunnel receipt is first-hand about the connection and
			// blind to its content. "Observed" on its own reads as
			// observation of the bytes, which is the one thing the
			// issuer never did.
			fmt.Printf("  evidence       first-hand, observed at %s (the connection only; the content was not read)\n", res.Vantage)
		} else {
			fmt.Printf("  evidence       first-hand, observed at %s\n", res.Vantage)
		}
	case receipt.ProvenanceAttested:
		fmt.Printf("  evidence       second-hand, reported by %s\n", res.Vantage)
	default:
		fmt.Printf("  evidence       the caller described its own action\n")
	}

	reportAnchors(r, anchorResults, anchorErr)
	if att := r.Issuer.KeyAttestation; att != nil {
		// Without this line the key ID is an opaque string and the reader
		// has no way to see that the deployment vouched for it, which is
		// the entire basis on which they just accepted the receipt.
		fmt.Printf("  authorised by  %s for chains under %q\n", att.RootKeyID, att.Scope)
	}
	fmt.Printf("  issued         %s\n", res.IssuedAt.UTC().Format(time.RFC3339))
	if incl != nil {
		// Stated as what was checked: the log's own signature over a root
		// this receipt's digest leads to. Nothing here says the log is
		// honest, only that it has committed to this entry.
		fmt.Printf("  logged         proven by the log's receipt at tree size %d\n                 root %s\n", incl.TreeSize, incl.Root)
	}
	switch {
	case r.EffectiveSubject() == receipt.SubjectDocument:
		// A document receipt's digest covers the artefact, not a record
		// about traffic, and the generic line would understate it.
		fmt.Printf("  digest         %s\n                 (covers the attested file, not this receipt)\n", r.Content.InputDigest)
	case r.EffectiveSubject() != receipt.SubjectPayload:
		// Without this a reader sees a digest and reasonably assumes the
		// data was hashed, when what was hashed is a record describing it.
		fmt.Printf("  digest         %s\n                 (covers a record about the traffic, not the traffic itself)\n", res.Digest)
	default:
		fmt.Printf("  digest         %s\n", res.Digest)
	}

	// The line an auditor is actually looking for. Printed beside the
	// digest rather than among the warnings, because a match is the result
	// of the check and warnings are what was not checked.
	if af != nil {
		fmt.Printf("  file           %s\n                 hashes to the digest above, so this is the attested file\n", af.Path)
	}

	if len(out.Warnings) > 0 {
		fmt.Println()
		for _, w := range out.Warnings {
			fmt.Printf("  ! %s\n", w)
		}
	}
	if policyErr != nil {
		fmt.Printf("\n  rejected: %v\n", policyErr)
	}
	if anchorErr != nil {
		fmt.Printf("\n  the receipt's claim of independent timestamping does not hold:\n  %v\n", anchorErr)
	}
	fmt.Println()

	if policyErr != nil || anchorErr != nil {
		return 1
	}
	return 0
}

// issuerDecisionCaveat says what an attested receipt's own decision is a
// decision about, in the words the digest line already uses for the same
// distinction.
func issuerDecisionCaveat(r *receipt.Receipt) string {
	if r.EffectiveSubject() == receipt.SubjectDocument {
		// No traffic is involved in registering a file's digest, and the
		// traffic wording would describe something that never existed.
		return "the issuer's own, about the registration it was sent, not the file's contents"
	}
	return "the issuer's own, about a record of the traffic, not the traffic itself"
}

// printReported prints what the reporting system says it did, under the
// issuer's own decision and under a label that is not "decision" or
// "findings".
//
// Those two words are the issuer's on every other receipt. A reported
// tokenise printed under either would read as something this service did
// to traffic it never saw, which is the opposite error to the one this
// line exists to correct.
func printReported(r *receipt.Receipt, res *receipt.Result) {
	who := res.Vantage
	if who == "" {
		who = "the reporting system"
	}
	unseen := "the issuer did not see this traffic"
	if r.EffectiveSubject() == receipt.SubjectDocument {
		unseen = "the issuer did not examine the file"
	}
	rep := res.Reported
	switch {
	case rep == nil && r.EffectiveSubject() == receipt.SubjectDocument:
		// A registered digest has no enforcement to report.
		return
	case rep == nil:
		// Stated, not skipped. With nothing printed here the line above
		// stands alone and "allow" is read as the whole account.
		fmt.Printf("  reported       no decision — %s did not say what it did, and %s\n", who, unseen)
		return
	case r.EffectiveSubject() == receipt.SubjectDocument && rep.Decision == receipt.DecisionLogOnly && len(rep.Findings) == 0:
		// The endpoint's default for a caller that sent no decision.
		// Nobody decides anything about a file by hashing it, and printing
		// the default would attribute a decision to a tool that made none.
		return
	}
	line := string(rep.Decision)
	if len(rep.Findings) > 0 {
		var parts []string
		for _, f := range rep.Findings {
			part := fmt.Sprintf("%s (%s) ×%d → %s",
				detect.Label(detect.Class(f.Class)), f.Class, f.Count, f.Decision)
			if f.Detector != "" {
				part += fmt.Sprintf(" [a model's finding, not a rule's: %s]", f.Detector)
			}
			parts = append(parts, part)
		}
		line += " — " + strings.Join(parts, ", ")
	}
	fmt.Printf("  reported       %s\n                 [%s's own report; %s]\n", line, who, unseen)
}

// truncatedWarning is shared word for word with the SDKs and the verify page.
const truncatedWarning = "stream cut by policy — digests cover the delivered prefix only"

// endedEarlyWarning is what a truncated receipt says when no policy cut
// it, shared word for word with the SDKs and the verify page.
//
// Truncated means the digests cover a prefix of what the provider sent.
// There are two ways to get one. A policy refused something part-way and
// the rest was withheld: the receipt's decision is block. Or the stream
// could not be read to its end — a dropped connection, a line too long, a
// possible credential that never resolved — and no rule refused anything:
// the decision is not block. Every verifier said "cut by policy" for
// both, so a provider whose connection failed was reported, to whoever
// read the receipt, as a customer's policy having stopped it.
const endedEarlyWarning = "stream ended early, not by policy — digests cover the delivered prefix only"

// truncationWarning says which it was, from the receipt.
func truncationWarning(r *receipt.Receipt) string {
	if r.Governance.Decision == receipt.DecisionBlock {
		return truncatedWarning
	}
	return endedEarlyWarning
}

// subjectWarning states what a digest covers when it is not the data.
//
// Every value other than payload is treated as "a record about the traffic",
// including values this build has never heard of. A future subject that
// this verifier does not recognise must read weak, not strong: an unknown
// word next to a digest would otherwise be taken for a hash of the data.
func subjectWarning(subject receipt.ContentSubject) string {
	const head = "the digests cover a record about the traffic, not the traffic itself: "
	switch subject {
	case receipt.SubjectPayload:
		return ""
	case receipt.SubjectMetadata:
		return head + "the issuer carried the bytes without reading them, so nothing here attests to what they contained"
	case receipt.SubjectTelemetry:
		return head + "another system reported the action, so nothing here attests to what it carried"
	case receipt.SubjectDocument:
		// Deliberately not built from `head`. For every other weak subject
		// the digest covers a record about something; here it covers the
		// artefact itself, byte for byte, and a reader can recompute it
		// from the file in their hand. That part is strong and saying
		// otherwise would understate it. What stays weak is the contents:
		// hashing a report is not reviewing it.
		return "the digests cover the attested file itself, so this shows it has not been altered — " +
			"it says nothing about whether what the file claims is correct, which belongs to whoever signed the assessment"
	default:
		return head + fmt.Sprintf("subject %q is not one this verifier knows, so nothing here attests to what the traffic contained", string(subject))
	}
}

func fail(jsonOut bool, err error, code int) int {
	if jsonOut {
		emitJSON(output{Status: "NOT VERIFIED", Valid: false, Error: err.Error()})
		return code
	}
	fmt.Printf("%s\n\n  %v\n\n", statusLine("NOT VERIFIED", false), err)
	return code
}

// statusLine renders the headline verdict, colourised when attached to a
// terminal that is not suppressing colour.
//
// Degraded and bypassed receipts deliberately do not get the green treatment.
// A reader scanning for a green tick must not be shown one by a receipt that
// admits governance was partial — the badge would then assert more than the
// evidence does, which is the failure this whole design exists to avoid.
func statusLine(status string, full bool) string {
	const (
		reset  = "\x1b[0m"
		green  = "\x1b[1;32m"
		yellow = "\x1b[1;33m"
		red    = "\x1b[1;31m"
	)
	if !useColour() {
		return status
	}
	switch {
	case strings.HasPrefix(status, "NOT VERIFIED"), strings.HasPrefix(status, "REJECTED"):
		return red + status + reset
	case full:
		return green + status + reset
	default:
		return yellow + status + reset
	}
}

func useColour() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func emitJSON(o output) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(o)
}

// buildResolver turns the collected key material into a resolver.
//
// Parsing is delegated to the receipt package rather than repeated here, so
// the one place that knows how each algorithm encodes a public key stays
// the one place that decides.
func buildResolver(keys keyFlag) (receipt.KeyResolver, error) {
	out := receipt.StaticKeyResolver{}
	for id, material := range keys {
		pub, err := receipt.ParsePublicKey(receipt.Algorithm(material.algorithm), material.raw)
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", id, err)
		}
		out[id] = pub
	}
	return out, nil
}

// reportAnchors checks any timestamp tokens and says what they prove.
//
// A receipt that carries an anchor is claiming its time is corroborated by
// someone other than its issuer. Printing "anchored" without checking would
// pass that claim straight through, which is the opposite of what this tool
// is for.
func reportAnchors(r *receipt.Receipt, results []anchor.AnchorResult, err error) {
	if len(r.Anchors) == 0 {
		return
	}
	if err != nil {
		fmt.Printf("  anchors        %d present, NOT VALID: %v\n", len(r.Anchors), err)
		return
	}
	for _, res := range results {
		fmt.Printf("  anchored       %s by %s\n",
			res.GenTime.Format(time.RFC3339), string(res.Type))
		// Who signed it. The result carried this and never printed it, so
		// the line told an auditor to quote a serial to "the authority"
		// without saying which authority that was.
		if res.SignerSubject != "" {
			fmt.Printf("                 signed by %s\n", res.SignerSubject)
		}
		if res.Authority != "" {
			fmt.Printf("                 under policy %s\n", res.Authority)
		}
		if res.SerialNumber != "" {
			// The serial is what an auditor quotes when asking the
			// authority to confirm the token independently.
			fmt.Printf("                 authority serial %s\n", res.SerialNumber)
		}
		// What was checked, said in the same breath as the claim.
		//
		// This line used to be absent and the word "anchored" stood alone,
		// which read as corroboration by a third party when at the time
		// nothing had checked that anybody had signed the token at all.
		switch {
		case res.SignatureVerified && !res.ChainVerified:
			fmt.Printf("                 (token signature valid; the signing certificate was not checked against any trust store)\n")
		case !res.SignatureVerified:
			fmt.Printf("                 (the token's signature was NOT checked)\n")
		}
	}
}

// decodeReceipts accepts a chain as a JSON array or as one receipt per line.
//
// The local tools append a line per receipt, because a file that is
// rewritten as an array on every event is a file that is corrupt whenever
// the process dies mid-write. Asking a person to convert the format before
// they can check it is one more reason not to check.
// decodeReceipts returns each receipt's own bytes, not a parsed struct.
//
// The bytes are what the signature covers. Parsing and re-marshalling
// drops any member this build has never heard of, and the signature then
// fails and is reported as tampering — the worst false alarm available,
// and the one that would make an old verifier untrustworthy rather than
// merely old. The single-receipt path has verified raw bytes since the
// forward-vocabulary work; -chain parsed into structs and threw the bytes
// away, so a chain containing one newer receipt printed NOT VERIFIED and
// exited 1.
// partialLastError reports input that ends in an incomplete receipt.
type partialLastError struct{ complete int }

func (e *partialLastError) Error() string {
	return fmt.Sprintf("the last line is an incomplete receipt — a write that did not finish — after %d complete %s", e.complete, map[bool]string{true: "receipt", false: "receipts"}[e.complete == 1])
}

func decodeReceipts(data []byte) ([][]byte, error) {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var raws []json.RawMessage
		if err := json.Unmarshal(trimmed, &raws); err != nil {
			return nil, fmt.Errorf("parsing receipt array: %w", err)
		}
		out := make([][]byte, 0, len(raws))
		for _, raw := range raws {
			out = append(out, []byte(raw))
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no receipts in input")
		}
		return out, nil
	}
	var out [][]byte
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if err == io.EOF {
				break
			}
			if errors.Is(err, io.ErrUnexpectedEOF) && len(out) > 0 {
				// The input ends part-way through a receipt: a write a
				// crash cut short, the commonest damage a JSONL file takes.
				// Named as that, so it is not read as tampering, and never
				// passed over: the file as given does not verify.
				return out, &partialLastError{complete: len(out)}
			}
			return nil, fmt.Errorf("parsing receipt %d: %w", len(out)+1, err)
		}
		out = append(out, []byte(raw))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no receipts in input")
	}
	return out, nil
}

// selfSignedNote says what a key that signed for itself can show, for the
// two id prefixes Lyntway's own tools give such keys: a Community Edition
// deployment's (selfhosted-) and a laptop's (local-).
//
// Printed under "signed by" because that is the line a reader decides on.
// VERIFIED over a self-signed receipt is true and easy to over-read: it
// says the receipt matches the key in the keys file you were handed, and
// whoever handed you that file controls the key. The prefix is only a
// name, so this adds a caveat and never removes one: a key without either
// prefix gets no note, not a promotion.
func selfSignedNote(keyID string) string {
	switch {
	case strings.HasPrefix(keyID, "selfhosted-"):
		return "a key a self-hosted deployment generated for itself: this shows what that deployment recorded, not that Lyntway did"
	case strings.HasPrefix(keyID, "local-"):
		return "a key one machine generated for itself: this shows what that machine recorded, not that Lyntway did"
	}
	return ""
}
