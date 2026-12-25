package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The Community Edition's policy, as a file a person edits.
//
// JSON because the standard library has no YAML parser and the module
// takes no dependency. Strict about field names, because a misspelt
// "decison" read leniently is a rule that silently does nothing, and the
// receipts would then record a policy nobody wrote.
//
// # The version on a receipt includes a digest of the rules
//
// A receipt names the policy that decided it by id and version. People
// edit a file and forget to bump its version, and then two different rule
// sets would sign under one name, which makes the policy field on a
// receipt claim something that is not true. So the version recorded is
// the file's own version plus a digest of what the file actually says:
// "3+a1b2c3d4e5f6". An edit that kept the version still changes what the
// receipts say.

// cePolicyFile is the file's shape.
type cePolicyFile struct {
	// Comment is free text for the person editing the file. Not read.
	Comment string         `json:"comment,omitempty"`
	ID      string         `json:"id"`
	Version string         `json:"version"`
	Default string         `json:"default"`
	Rules   []cePolicyRule `json:"rules"`
}

type cePolicyRule struct {
	Class    string `json:"class,omitempty"`
	Family   string `json:"family,omitempty"`
	Upstream string `json:"upstream,omitempty"`
	// MinConfidence is a word (exact, high, moderate, low) or 0-100.
	MinConfidence json.RawMessage `json:"min_confidence,omitempty"`
	Decision      string          `json:"decision"`
}

var ceConfidenceWords = map[string]detect.Confidence{
	"exact":    detect.ConfidenceExact,
	"high":     detect.ConfidenceHigh,
	"moderate": detect.ConfidenceModerate,
	"low":      detect.ConfidenceLow,
}

// parseCEPolicy reads a policy file's bytes into a policy the engine can
// use, and refuses anything it cannot read exactly.
// cePolicyNames is what a policy file may name. A rule naming anything else
// is refused, the way a misspelt field is: "pci.card_numbr" or an upstream
// "openia" would otherwise load, match nothing, and leave the receipts
// recording a policy whose rule never ran.
type cePolicyNames struct {
	classes   map[string]bool
	families  map[string]bool
	upstreams map[string]bool
}

// ceKnownNames is the default ruleset's classes and families and the
// routes this deployment mounts.
func ceKnownNames(routes []*ceRoute) cePolicyNames {
	k := cePolicyNames{classes: map[string]bool{}, families: map[string]bool{}, upstreams: map[string]bool{}}
	for _, r := range detect.Default().Rules() {
		k.classes[string(r.Class)] = true
		fam, _, _ := strings.Cut(string(r.Class), ".")
		k.families[fam] = true
	}
	for _, r := range routes {
		k.upstreams[r.Name] = true
	}
	return k
}

func (k *cePolicyNames) check(i int, r govern.PolicyRule) error {
	if k == nil {
		return nil
	}
	if r.Class != "" && !k.classes[string(r.Class)] {
		return fmt.Errorf("rule %d: class %q is not one the rules find (classes are dotted, like pci.card_number)", i, r.Class)
	}
	if r.Family != "" && !k.families[r.Family] {
		return fmt.Errorf("rule %d: family %q is not one the rules find (families are the first part of a class, like pci)", i, r.Family)
	}
	if r.Upstream != "" && !k.upstreams[r.Upstream] {
		return fmt.Errorf("rule %d: upstream %q is not a route this deployment mounts (lyntway up --routes)", i, r.Upstream)
	}
	return nil
}

func parseCEPolicy(raw []byte, known *cePolicyNames) (*govern.Policy, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f cePolicyFile
	if err := dec.Decode(&f); err != nil {
		return nil, nil, fmt.Errorf("not a policy file: %w", err)
	}
	if dec.More() {
		return nil, nil, errors.New("not a policy file: more than one JSON document")
	}
	f.ID, f.Version = strings.TrimSpace(f.ID), strings.TrimSpace(f.Version)
	if f.ID == "" || f.Version == "" {
		return nil, nil, errors.New(`a policy needs an "id" and a "version": a receipt names the policy that decided it`)
	}
	p := &govern.Policy{ID: f.ID, Default: receipt.Decision(f.Default)}
	if f.Default == "" {
		p.Default = receipt.DecisionAllow
	}
	if p.Default == receipt.DecisionRequireApproval {
		return nil, nil, errors.New("default: require_approval needs somebody to approve, and the Community Edition has no approvals; use block")
	}
	for i, r := range f.Rules {
		if receipt.Decision(r.Decision) == receipt.DecisionRequireApproval {
			// Refused at load rather than at the call. Nothing in the
			// Community Edition can hold a call while a person decides,
			// and a receipt saying require_approval over a call that was
			// simply refused would describe a wait that never happened.
			return nil, nil, fmt.Errorf("rule %d: require_approval needs somebody to approve, and the Community Edition has no approvals; use block", i)
		}
		rule := govern.PolicyRule{
			Class:    detect.Class(strings.TrimSpace(r.Class)),
			Family:   strings.TrimSpace(r.Family),
			Upstream: r.Upstream,
			Decision: receipt.Decision(r.Decision),
		}
		if len(r.MinConfidence) > 0 {
			c, err := parseCEConfidence(r.MinConfidence)
			if err != nil {
				return nil, nil, fmt.Errorf("rule %d: %w", i, err)
			}
			rule.MinConfidence = c
		}
		if err := known.check(i, rule); err != nil {
			return nil, nil, err
		}
		p.Rules = append(p.Rules, rule)
	}

	// The digest covers what decides, in a fixed encoding, so formatting
	// and the comment do not change it and every rule does.
	canon, err := json.Marshal(struct {
		ID      string
		Version string
		Default receipt.Decision
		Rules   []govern.PolicyRule
	}{f.ID, f.Version, p.Default, p.Rules})
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(canon)
	p.Version = f.Version + "+" + hex.EncodeToString(sum[:6])

	if err := p.Validate(); err != nil {
		return nil, nil, err
	}
	// A rule shadowed by an earlier one loads, and is said out loud: it is
	// legal, and it is almost never what the person meant.
	return p, p.Warnings(), nil
}

func parseCEConfidence(raw json.RawMessage) (detect.Confidence, error) {
	var word string
	if json.Unmarshal(raw, &word) == nil {
		if c, ok := ceConfidenceWords[strings.ToLower(strings.TrimSpace(word))]; ok {
			return c, nil
		}
		if n, err := strconv.Atoi(word); err == nil {
			return confidenceInRange(n)
		}
		return 0, fmt.Errorf("min_confidence %q is not exact, high, moderate, low or 0-100", word)
	}
	var n int
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, fmt.Errorf("min_confidence %s is not a word or a number", raw)
	}
	return confidenceInRange(n)
}

func confidenceInRange(n int) (detect.Confidence, error) {
	if n < 0 || n > 100 {
		return 0, fmt.Errorf("min_confidence %d is outside 0-100", n)
	}
	return detect.Confidence(n), nil
}

// defaultCEPolicyFile is what a first start writes: the engine's default
// policy, spelt out so a person can see what decides before changing it.
func defaultCEPolicyFile() []byte {
	d := govern.DefaultPolicy()
	words := map[detect.Confidence]string{}
	for w, c := range ceConfidenceWords {
		words[c] = w
	}
	f := cePolicyFile{
		Comment: "Edit and save: lyntway up reloads this within a second, and refuses a file it cannot read, keeping the last good one. " +
			"Decisions: allow, log_only, tokenize, redact, block (require_approval is refused here: nothing in the Community Edition can hold a call for a person). " +
			"First matching rule wins. Receipts record id, version and a digest of these rules.",
		ID:      "local",
		Version: "1",
		Default: string(d.Default),
	}
	for _, r := range d.Rules {
		rule := cePolicyRule{Class: string(r.Class), Family: r.Family, Upstream: r.Upstream, Decision: string(r.Decision)}
		if r.MinConfidence != 0 {
			w, ok := words[r.MinConfidence]
			if !ok {
				w = strconv.Itoa(int(r.MinConfidence))
			}
			rule.MinConfidence, _ = json.Marshal(w)
		}
		f.Rules = append(f.Rules, rule)
	}
	out, _ := json.MarshalIndent(f, "", "  ")
	return append(out, '\n')
}

// loadCEPolicyFile reads the file, writing the default first if there is
// none.
func loadCEPolicyFile(path string, known *cePolicyNames) (*govern.Policy, []string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		raw = defaultCEPolicyFile()
		if werr := replaceFile(path, raw, 0o644); werr != nil {
			return nil, nil, fmt.Errorf("writing the default policy to %s: %w", path, werr)
		}
	} else if err != nil {
		return nil, nil, err
	}
	p, warnings, err := parseCEPolicy(raw, known)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, warnings, nil
}
