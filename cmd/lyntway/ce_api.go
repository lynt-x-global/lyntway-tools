package main

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The receipts UI and the API behind it.
//
// Plain files embedded in the binary: an HTML page, one stylesheet, one
// script, and the two typefaces the site uses with their licences. No
// build step, so `go build` is the whole of making the Community Edition,
// and the CSP below forbids inline script and style outright. The script
// sets classes, never a style attribute.

//go:embed ceui
var ceUIFiles embed.FS

// ceCSP is strict on purpose: nothing inline, nothing from elsewhere. The
// UI talks only to this server.
const ceCSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func ceSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", ceCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
}

func (s *ceServer) serveUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	name := "index.html"
	if r.URL.Path != "/" {
		name = strings.TrimPrefix(path.Clean(r.URL.Path), "/ui/")
	}
	data, err := fs.ReadFile(ceUIFiles, "ceui/"+name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ceSecurityHeaders(w)
	switch {
	case strings.HasSuffix(name, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".woff2"):
		w.Header().Set("Content-Type", "font/woff2")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	case strings.HasSuffix(name, ".txt"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	_, _ = w.Write(data)
}

func (s *ceServer) serveAPI(w http.ResponseWriter, r *http.Request) {
	ceSecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeCEJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "GET only"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/")
	switch {
	case rest == "status":
		s.apiStatus(w, r)
	case rest == "receipts":
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 500 {
			limit = 50
		}
		list, total := s.store.list(limit, r.URL.Query().Get("before"))
		if list == nil {
			list = []ceEntry{}
		}
		writeCEJSON(w, http.StatusOK, map[string]any{"receipts": list, "total": total})
	case strings.HasPrefix(rest, "receipts/"):
		id, action, _ := strings.Cut(strings.TrimPrefix(rest, "receipts/"), "/")
		switch action {
		case "":
			raw, _, err := s.store.raw(id)
			if err != nil {
				writeCEJSON(w, http.StatusNotFound, map[string]any{"error": "no such receipt"})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		case "verify":
			s.apiVerify(w, id)
		default:
			writeCEJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		}
	default:
		writeCEJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func (s *ceServer) apiStatus(w http.ResponseWriter, r *http.Request) {
	s.policyMu.RLock()
	pol, perr, loaded, warnings := s.policy, s.policyErr, s.policyLoaded, s.policyWarnings
	s.policyMu.RUnlock()
	_, total := s.store.list(0, "")
	origin := ceOrigin(r)
	writeCEJSON(w, http.StatusOK, map[string]any{
		"edition": "community",
		"version": version,
		"key": map[string]any{
			"id": s.signer.KeyID(),
			// Said here so the UI never has to compose it: whoever reads a
			// CE receipt must be told what the key can and cannot show.
			"note": "Signed by a key this deployment generated for itself. A receipt shows what this deployment recorded; it is not signed by Lyntway, and it shows nothing to somebody who does not trust this deployment.",
		},
		"policy": map[string]any{
			"id": pol.ID, "version": pol.Version, "file": s.policyPath,
			"loaded_at": loaded.UTC().Format("2006-01-02T15:04:05Z"), "error": perr,
			"warnings": warnings,
		},
		"routes":   s.routeList(origin),
		"receipts": total,
		"files":    s.store.files(),
		"verify": map[string]any{
			"keys":    s.keysPath(),
			"dir":     s.receiptsDir,
			"command": "lyntway-verify -chain -keys " + s.keysPath() + " " + s.receiptsDir + string(os.PathSeparator) + "<file>",
		},
		"token_required": s.opts.Token != "",
	})
}

// ceVerifyResult is what the verify view shows. It is this deployment
// checking its own receipt, which is a convenience and not an independent
// check; the view says so and prints the command that is one.
type ceVerifyResult struct {
	ID        string `json:"id"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id,omitempty"`
	Error     string `json:"error,omitempty"`
	Chain     struct {
		ID       string `json:"id"`
		Checked  int    `json:"checked"`
		Intact   bool   `json:"intact"`
		Error    string `json:"error,omitempty"`
		First    uint64 `json:"first"`
		Position uint64 `json:"position"`
	} `json:"chain"`
	Mode       string   `json:"mode"`
	Provenance string   `json:"provenance"`
	Warnings   []string `json:"warnings,omitempty"`
	Command    string   `json:"command"`
	Caveat     string   `json:"caveat"`
}

func (s *ceServer) apiVerify(w http.ResponseWriter, id string) {
	raw, entry, err := s.store.raw(id)
	if err != nil {
		writeCEJSON(w, http.StatusNotFound, map[string]any{"error": "no such receipt"})
		return
	}
	keys, err := s.resolver()
	if err != nil {
		writeCEJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	out := ceVerifyResult{
		ID:      id,
		Command: "lyntway-verify -chain -keys " + s.keysPath() + " " + s.receiptsDir + string(os.PathSeparator) + entry.File,
		Caveat: "This page is this deployment checking its own receipt. The independent check is the command, run anywhere, " +
			"with the keys.json and the receipt file copied off this machine. Neither can show that receipts were not removed " +
			"from the start or end of the file: nothing outside this deployment holds the chain's head.",
	}
	res, verr := receipt.VerifyJSON(raw, keys, receipt.VerifyOptions{})
	switch {
	case verr != nil:
		out.Signature, out.Error = "invalid", verr.Error()
	case !res.Valid:
		out.Signature, out.Error = "invalid", "the signature did not verify"
	default:
		out.Signature, out.KeyID = "valid", res.KeyID
		out.Provenance = string(res.Provenance)
		out.Warnings = res.Warnings
	}
	out.Mode = entry.Mode

	// The chain up to and including this receipt, from its own file.
	lines, err := s.store.lines(entry.File)
	if err == nil {
		var upto [][]byte
		for _, l := range lines {
			var head struct {
				ID    string        `json:"id"`
				Chain receipt.Chain `json:"chain"`
			}
			if json.Unmarshal(l, &head) != nil || head.Chain.ID != entry.Chain {
				continue
			}
			upto = append(upto, l)
			if head.ID == id {
				break
			}
		}
		out.Chain.ID, out.Chain.Position, out.Chain.Checked = entry.Chain, entry.Seq, len(upto)
		if len(upto) > 0 {
			var first struct {
				Chain receipt.Chain `json:"chain"`
			}
			_ = json.Unmarshal(upto[0], &first)
			out.Chain.First = first.Chain.Seq
		}
		if _, cerr := receipt.VerifyChainJSON(upto, keys, receipt.VerifyOptions{}); cerr != nil {
			out.Chain.Error = cerr.Error()
		} else {
			out.Chain.Intact = true
		}
	} else {
		out.Chain.Error = err.Error()
	}
	writeCEJSON(w, http.StatusOK, out)
}

// resolver reads the published keys file, the same one a verifier is
// handed, so the UI cannot pass a receipt the offline command would fail.
func (s *ceServer) resolver() (receipt.KeyResolver, error) {
	raw, err := os.ReadFile(s.keysPath())
	if err != nil {
		return nil, err
	}
	var kf struct {
		Keys map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, err
	}
	keys := map[string][]byte{}
	for id, b64 := range kf.Keys {
		pub, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("keys.json: %s: %w", id, err)
		}
		keys[id] = pub
	}
	return receipt.NewEd25519Resolver(keys)
}

// serveExport hands over one chain's file as written: the JSONL a verifier
// reads, byte for byte. Paired with /keys.json it is what an auditor needs.
func (s *ceServer) serveExport(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/export/")
	if !ceFileName(name) {
		writeCEJSON(w, http.StatusNotFound, map[string]any{"error": "not a receipt file", "files": s.store.files()})
		return
	}
	f, err := os.Open(s.receiptsDir + string(os.PathSeparator) + name)
	if errors.Is(err, os.ErrNotExist) {
		writeCEJSON(w, http.StatusNotFound, map[string]any{"error": "no such file", "files": s.store.files()})
		return
	}
	if err != nil {
		writeCEJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/jsonl")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = io.Copy(w, f)
}

// ceMetrics counts governed messages for /metrics, in the Prometheus text
// format written by hand: the format is a few lines, and a client library
// would be the module's first dependency.
//
// Only governed messages are counted. Scrapes, UI loads and health checks
// are this process looking after itself, not AI traffic.
type ceMetrics struct {
	mu        sync.Mutex
	messages  map[[3]string]int // route, direction, decision
	findings  map[[2]string]int // class, decision
	reloads   map[string]int    // ok, refused
	degraded  map[string]int    // route
	processed int
}

func (m *ceMetrics) init() {
	m.messages = map[[3]string]int{}
	m.findings = map[[2]string]int{}
	m.reloads = map[string]int{}
	m.degraded = map[string]int{}
}

func (m *ceMetrics) governed(route string, res *govern.Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.processed++
	m.messages[[3]string{route, string(res.Receipt.Action.Direction), string(res.Decision)}]++
	for _, f := range res.Receipt.Governance.Findings {
		m.findings[[2]string{f.Class, string(f.Decision)}] += f.Count
	}
	if res.Receipt.Governance.Mode != receipt.ModeFull {
		m.degraded[route]++
	}
}

func (m *ceMetrics) policyReload(ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ok {
		m.reloads["ok"]++
	} else {
		m.reloads["refused"]++
	}
}

func promLabel(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func (m *ceMetrics) write(w http.ResponseWriter, s *ceServer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP lyntway_build_info The running build.\n# TYPE lyntway_build_info gauge\n")
	fmt.Fprintf(&b, "lyntway_build_info{version=\"%s\",edition=\"community\"} 1\n", promLabel(version))

	fmt.Fprintf(&b, "# HELP lyntway_governed_messages_total Requests and replies governed, by route, direction and decision. Never counts this server's own endpoints.\n# TYPE lyntway_governed_messages_total counter\n")
	keys3 := make([][3]string, 0, len(m.messages))
	for k := range m.messages {
		keys3 = append(keys3, k)
	}
	sort.Slice(keys3, func(i, j int) bool { return strings.Join(keys3[i][:], "\x00") < strings.Join(keys3[j][:], "\x00") })
	for _, k := range keys3 {
		fmt.Fprintf(&b, "lyntway_governed_messages_total{route=\"%s\",direction=\"%s\",decision=\"%s\"} %d\n",
			promLabel(k[0]), promLabel(k[1]), promLabel(k[2]), m.messages[k])
	}

	fmt.Fprintf(&b, "# HELP lyntway_findings_total Findings by class and the decision the policy made.\n# TYPE lyntway_findings_total counter\n")
	keys2 := make([][2]string, 0, len(m.findings))
	for k := range m.findings {
		keys2 = append(keys2, k)
	}
	sort.Slice(keys2, func(i, j int) bool { return keys2[i][0]+"\x00"+keys2[i][1] < keys2[j][0]+"\x00"+keys2[j][1] })
	for _, k := range keys2 {
		fmt.Fprintf(&b, "lyntway_findings_total{class=\"%s\",decision=\"%s\"} %d\n", promLabel(k[0]), promLabel(k[1]), m.findings[k])
	}

	fmt.Fprintf(&b, "# HELP lyntway_degraded_receipts_total Receipts whose governance mode was not full, by route.\n# TYPE lyntway_degraded_receipts_total counter\n")
	routes := make([]string, 0, len(m.degraded))
	for r := range m.degraded {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	for _, r := range routes {
		fmt.Fprintf(&b, "lyntway_degraded_receipts_total{route=\"%s\"} %d\n", promLabel(r), m.degraded[r])
	}

	fmt.Fprintf(&b, "# HELP lyntway_policy_reloads_total Policy file reloads, applied or refused.\n# TYPE lyntway_policy_reloads_total counter\n")
	for _, res := range []string{"ok", "refused"} {
		fmt.Fprintf(&b, "lyntway_policy_reloads_total{result=\"%s\"} %d\n", res, m.reloads[res])
	}
	_, total := s.store.list(0, "")
	fmt.Fprintf(&b, "# HELP lyntway_receipts Receipts in this deployment's files, including earlier runs.\n# TYPE lyntway_receipts gauge\nlyntway_receipts %d\n", total)
	_, _ = io.WriteString(w, b.String())
}

// summary is the last thing printed on stop.
func (m *ceMetrics) summary(out io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.processed == 0 {
		// Not "nothing found": nothing was looked at.
		fmt.Fprintln(out, "lyntway up: stopped; nothing passed through this run")
		return
	}
	fmt.Fprintf(out, "lyntway up: stopped; governed %d messages this run\n", m.processed)
}
