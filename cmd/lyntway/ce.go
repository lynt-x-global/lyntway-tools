package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/guardrail"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
)

// lyntway up: the Community Edition.
//
// One process, one port, one data directory. Every provider route is the
// same governing listener `lyntway proxy` runs (proxy.go), mounted under a
// path prefix, so the request, reply and stream paths are the ones `proxy`
// and `guard` already have tests for — there is no third implementation to
// drift. Around them: the LiteLLM and Portkey guardrail routes from the
// guardrail package the hosted service also answers with, a receipts UI,
// a Prometheus endpoint and the file store in ce_store.go.
//
// # Whose key signs
//
// The deployment's own, generated on first start and kept in the data
// directory. Every receipt says so in its issuer name and its key id
// (selfhosted-…), and the start-up screen says it in words: a receipt
// signed here shows what this deployment recorded, and nothing to somebody
// who does not trust this deployment. A key the customer did not generate
// is what the hosted service is for. Blurring that would make the free
// edition's receipts read as the paid edition's evidence, which is both
// untrue and the one thing that would make the free edition a substitute
// for the paid one.
//
// # What it never counts
//
// Health checks, UI loads, metric scrapes, exports and key downloads are
// this process looking after itself. None of them is receipted, counted
// in /metrics or shown as traffic.

const (
	ceDefaultListen = "127.0.0.1:8080"
	ceLabel         = "ce"
	ceTool          = "lyntway-ce"
	ceKeyPrefix     = "selfhosted-"
)

// ceBuiltinRoutes are the providers a fresh start answers for, by the name
// their path prefix uses. The hostnames are guard's (guardProviderNames),
// so a route here and a guarded session name a provider the same way.
var ceBuiltinRoutes = []struct{ name, url string }{
	{"openai", "https://api.openai.com"},
	{"anthropic", "https://api.anthropic.com"},
	{"ollama", "http://127.0.0.1:11434"},
	{"lm-studio", "http://127.0.0.1:1234"},
	{"groq", "https://api.groq.com/openai"},
	{"mistral", "https://api.mistral.ai"},
	{"deepseek", "https://api.deepseek.com"},
	{"openrouter", "https://openrouter.ai/api"},
	{"together", "https://api.together.xyz"},
	{"xai", "https://api.x.ai"},
	{"gemini", "https://generativelanguage.googleapis.com"},
}

// ceReservedPrefixes are first path segments the server answers itself.
var ceReservedPrefixes = map[string]bool{
	"api": true, "ui": true, "metrics": true, "healthz": true, "export": true,
	"keys.json": true, "v1": true, "beta": true, "_lyntway": true,
}

type ceOptions struct {
	Listen      string
	Data        string
	Policy      string
	Token       string
	Upstreams   []string
	AllowRemote bool
	PrintRoutes bool

	// policyPoll is how often the policy file is looked at. Zero is a
	// second; tests shorten it.
	policyPoll time.Duration
}

func upUsage() {
	fmt.Fprint(os.Stderr, `lyntway up — the Community Edition: a self-hosted gateway that signs a receipt for every AI call

Usage:
  lyntway up [--listen 127.0.0.1:8080] [--data ~/.lyntway/ce] [--policy FILE]
             [--upstream name=url ...] [--token T] [--allow-remote] [--routes]
  lyntway up --print-token     print this deployment's token as an export line
                               (making one if there is none) and exit

Every provider is a path on one port:
  OPENAI_BASE_URL=http://127.0.0.1:8080/v1
  ANTHROPIC_BASE_URL=http://127.0.0.1:8080/anthropic
  http://127.0.0.1:8080/<route>/...     (--routes lists them)

Receipts are signed with a key this deployment generates for itself, kept in
the data directory, and written as one JSONL file per route (ce-<route>.jsonl;
the guardrail routes write ceg-litellm.jsonl and ceg-webhook.jsonl). Check
them offline with lyntway-verify; the start-up screen prints the exact command.

Environment: LYNTWAY_LISTEN, LYNTWAY_DATA, LYNTWAY_POLICY, LYNTWAY_TOKEN,
LYNTWAY_UPSTREAMS (name=url,name=url), LYNTWAY_ALLOW_REMOTE=1.

With --token (or LYNTWAY_TOKEN) every route needs it: provider routes in the
X-Lyntway-Token header, the LiteLLM route in x-api-key, everything else as
Authorization: Bearer. A non-loopback --listen needs a token or
--allow-remote, so an open relay is never the default.
`)
}

func upCmd(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	fs.Usage = upUsage
	opts := ceOptions{
		Listen: orEnv("LYNTWAY_LISTEN", ceDefaultListen),
		Data:   os.Getenv("LYNTWAY_DATA"),
		Policy: os.Getenv("LYNTWAY_POLICY"),
		Token:  os.Getenv("LYNTWAY_TOKEN"),
	}
	allow, err := ceEnvBool("LYNTWAY_ALLOW_REMOTE")
	if err != nil {
		return err
	}
	opts.AllowRemote = allow
	if env := strings.TrimSpace(os.Getenv("LYNTWAY_UPSTREAMS")); env != "" {
		for _, part := range strings.Split(env, ",") {
			if part = strings.TrimSpace(part); part != "" {
				opts.Upstreams = append(opts.Upstreams, part)
			}
		}
	}
	var ups stringList
	fs.StringVar(&opts.Listen, "listen", opts.Listen, "address to listen on")
	fs.StringVar(&opts.Data, "data", opts.Data, "data directory (default ~/.lyntway/ce)")
	fs.StringVar(&opts.Policy, "policy", opts.Policy, "policy file (default <data>/policy.json)")
	fs.StringVar(&opts.Token, "token", opts.Token, "require this token on every route")
	fs.BoolVar(&opts.AllowRemote, "allow-remote", opts.AllowRemote, "listen on a non-loopback address with no token")
	fs.BoolVar(&opts.PrintRoutes, "routes", false, "list the routes and exit")
	printToken := fs.Bool("print-token", false, "print this deployment's token as an export line, making it if there is none, and exit")
	fs.Var(&ups, "upstream", "name=url, adds or replaces a route (repeatable)")
	_ = fs.Parse(flagsFirst(fs, args))
	opts.Upstreams = append(opts.Upstreams, ups...)

	if *printToken {
		// The quick start's way to the token, and the only one that works
		// on every start: `docker logs` shows it once, a new container on
		// an old volume never does, and the image has no shell to read the
		// file with. Made here if absent, under the same exclusive create
		// the server uses, so this and a starting server agree on one.
		dir, err := ceDataDir(opts)
		if err != nil {
			return err
		}
		token := opts.Token
		if token == "" {
			if token, _, _, err = loadOrCreateCEToken(dir); err != nil {
				return err
			}
		}
		fmt.Fprintf(stdout, "export LYNTWAY_TOKEN=%s\n", token)
		return nil
	}
	if opts.PrintRoutes {
		routes, err := ceRouteTable(opts.Upstreams)
		if err != nil {
			return err
		}
		for _, r := range routes {
			fmt.Fprintf(stdout, "  %-12s %-22s → %s\n", r.Name, r.Prefix+"/…", r.Upstream)
		}
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runUp(ctx, opts, stdout, nil)
}

// ceEnvBool reads a yes/no variable. Only 1, true and yes mean yes, and
// only empty, 0, false and no mean no. Anything else stops the start: a
// switch that opens the gateway to the network must not be turned on by
// LYNTWAY_ALLOW_REMOTE=0, which it was until 23 Dec 2026 because any
// non-empty value counted.
func ceEnvBool(name string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes":
		return true, nil
	case "", "0", "false", "no":
		return false, nil
	}
	return false, fmt.Errorf("%s=%q is neither yes (1, true, yes) nor no (0, false, no)", name, os.Getenv(name))
}

func orEnv(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

// ceRoute is one provider behind one path prefix.
type ceRoute struct {
	Name     string `json:"name"`
	Prefix   string `json:"prefix"`
	Upstream string `json:"upstream"`
	// Hint is the line that points an SDK here, relative to the origin.
	Hint string `json:"hint,omitempty"`

	proxy *localProxy
}

// ceRouteTable is the built-in routes with --upstream applied over them.
func ceRouteTable(extra []string) ([]*ceRoute, error) {
	byName := map[string]*ceRoute{}
	var order []string
	add := func(name, raw string) error {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || sanitiseName(name) != name {
			return fmt.Errorf("route name %q may hold lower-case letters, digits, '-', '_' and '.' only", name)
		}
		if ceReservedPrefixes[name] {
			return fmt.Errorf("route name %q is a path this server answers itself", name)
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("route %s: %q is not an http(s) URL", name, raw)
		}
		if _, ok := byName[name]; !ok {
			order = append(order, name)
		}
		byName[name] = &ceRoute{Name: name, Prefix: "/" + name, Upstream: strings.TrimSuffix(u.String(), "/")}
		return nil
	}
	for _, b := range ceBuiltinRoutes {
		if err := add(b.name, b.url); err != nil {
			return nil, err
		}
	}
	for _, e := range extra {
		name, raw, ok := strings.Cut(e, "=")
		if !ok {
			return nil, fmt.Errorf("--upstream %q is not name=url", e)
		}
		if err := add(name, raw); err != nil {
			return nil, err
		}
	}
	out := make([]*ceRoute, 0, len(order))
	for _, n := range order {
		r := byName[n]
		switch n {
		case "openai":
			r.Hint = "OPENAI_BASE_URL={origin}/v1"
		case "anthropic":
			r.Hint = "ANTHROPIC_BASE_URL={origin}/anthropic"
		default:
			r.Hint = "{origin}/" + n
		}
		out = append(out, r)
	}
	return out, nil
}

// ceServer is everything one running Community Edition holds.
type ceServer struct {
	opts        ceOptions
	dataDir     string
	receiptsDir string
	policyPath  string

	signer  *receipt.Ed25519Signer
	keyNote string
	chains  *proxyChainStore
	store   *ceStore

	routes []*ceRoute
	byName map[string]*ceRoute

	// guard governs the guardrail routes: the same signer, chains store
	// and policy as the provider routes, so every receipt this deployment
	// writes is under one key and one policy version.
	guard      *govern.Engine
	guardScope *tokenize.Scope
	exchanges  guardrail.Exchanges

	sinkMu sync.Mutex
	sinks  map[string]*os.File

	policyMu     sync.RWMutex
	policy       *govern.Policy
	policyErr    string
	policyLoaded time.Time
	policyStamp  string

	metrics ceMetrics
	started time.Time
	unlock  func()

	// guardStore advances a guardrail chain's stored position only after
	// its receipt is written, and guardLocks holds a chain across issuing
	// and writing. See receiptfile.go.
	guardStore *writeFirstStore
	guardLocks chainLocks

	tokenNote string
	// known is what the policy file may name: the ruleset's classes and
	// families, and the routes.
	known          cePolicyNames
	policyWarnings []string
}

// runUp starts the server and blocks until ctx ends. ready, when set, is
// called with the bound address once it is accepting; tests use it.
func runUp(ctx context.Context, opts ceOptions, out io.Writer, ready func(addr string)) error {
	host, _, err := net.SplitHostPort(opts.Listen)
	if err != nil {
		return fmt.Errorf("--listen %q is not host:port", opts.Listen)
	}
	tokenNote := ""
	if !ceLoopbackHost(host) && opts.Token == "" && !opts.AllowRemote {
		// Not left open, and not refused either: a container has to bind
		// every interface and cannot tell how its port was published. A
		// token is made on first start, kept in the data directory, and
		// printed once; every later start reads it back.
		dir, err := ceDataDir(opts)
		if err != nil {
			return err
		}
		token, created, path, err := loadOrCreateCEToken(dir)
		if err != nil {
			return err
		}
		opts.Token = token
		if created {
			// The export line starts the line, so the quick start can pick it
			// out of `docker logs` with grep and nothing cleverer.
			tokenNote = "  token      generated for this non-loopback listener and kept in " + path + ".\n" +
				"             Shown this once; every request needs it:\n\nexport LYNTWAY_TOKEN=" + token + "\n"
		} else {
			tokenNote = "  token      required on every route; it is in " + path + "\n" +
				"             (lyntway up --print-token prints it)\n"
		}
	}

	s, err := newCEServer(opts)
	if err != nil {
		return err
	}
	defer s.close()

	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", opts.Listen, err)
	}
	addr := ln.Addr().String()
	s.tokenNote = tokenNote
	s.banner(out, addr)

	srv := &http.Server{
		Handler: s,
		// No write timeout: a generation can run for minutes and a deadline
		// over the whole response cuts it mid-stream with no error.
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	go s.watchPolicy(ctx, out)
	if ready != nil {
		ready(addr)
	}

	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		<-errc
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	s.metrics.summary(out)
	return nil
}

func ceDataDir(opts ceOptions) (string, error) {
	if opts.Data != "" {
		return opts.Data, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("no home directory for the data; pass --data: %w", err)
	}
	return filepath.Join(home, ".lyntway", "ce"), nil
}

func newCEServer(opts ceOptions) (*ceServer, error) {
	dataDir, err := ceDataDir(opts)
	if err != nil {
		return nil, err
	}
	receiptsDir := filepath.Join(dataDir, "receipts")
	if err := os.MkdirAll(receiptsDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating %s: %w", receiptsDir, err)
	}
	unlock, err := lockCEData(filepath.Join(dataDir, "lyntway.lock"))
	if err != nil {
		return nil, err
	}

	s := &ceServer{
		opts: opts, dataDir: dataDir, receiptsDir: receiptsDir,
		policyPath: opts.Policy,
		chains:     &proxyChainStore{path: filepath.Join(receiptsDir, "chain.json")},
		byName:     map[string]*ceRoute{},
		sinks:      map[string]*os.File{},
		started:    time.Now(),
		unlock:     unlock,
	}
	s.metrics.init()
	if s.policyPath == "" {
		s.policyPath = filepath.Join(dataDir, "policy.json")
	}
	fail := func(err error) (*ceServer, error) {
		s.close()
		return nil, err
	}

	if s.signer, err = loadOrCreateCEKey(filepath.Join(dataDir, "signing.key")); err != nil {
		return fail(err)
	}
	s.keyNote = "self-hosted deployment key " + s.signer.KeyID() + ", generated by this deployment"

	routes, err := ceRouteTable(opts.Upstreams)
	if err != nil {
		return fail(err)
	}
	s.known = ceKnownNames(routes)

	policy, warnings, err := loadCEPolicyFile(s.policyPath, &s.known)
	if err != nil {
		// Refused at start rather than started on the default: a person who
		// wrote a policy and made a typo would otherwise get receipts under
		// a policy they did not write, with nothing to say so but the name.
		return fail(err)
	}
	s.policy, s.policyLoaded, s.policyStamp, s.policyWarnings = policy, time.Now(), ceFileStamp(s.policyPath), warnings
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "lyntway up: %s: %s\n", s.policyPath, w)
	}

	// Every file is repaired before it is indexed or appended to, and each
	// guardrail chain's stored position is brought forward to its file.
	// The provider routes do the same for their own files as they open.
	files, err := ceReceiptFiles(receiptsDir)
	if err != nil {
		return fail(err)
	}
	for _, path := range files {
		last, err := repairReceiptFile(path, "", os.Stderr)
		if err != nil {
			return fail(err)
		}
		if strings.HasPrefix(filepath.Base(path), ceGuardPrefix) && last != nil {
			if err := reconcileChain(s.chains, last, last.Chain.ID, os.Stderr); err != nil {
				return fail(err)
			}
		}
	}

	if s.store, err = openCEStore(receiptsDir); err != nil {
		return fail(fmt.Errorf("reading the receipts in %s: %w", receiptsDir, err))
	}

	for _, r := range routes {
		route := r
		file := ceLabel + "-" + route.Name + ".jsonl"
		p, err := newLocalProxy(proxyOptions{
			Upstream: route.Upstream, Name: route.Name, Receipts: receiptsDir,
			label: ceLabel, tool: ceTool, store: s.chains,
			mounted: true, standalone: true, lazySink: true, signer: s.signer, keyNote: s.keyNote,
			onWritten: func(rc *receipt.Receipt, at receiptAt) {
				s.store.add(rc, file, at)
			},
			onDecision: func(res *govern.Result, dir receipt.Direction) {
				s.metrics.governed(route.Name, res)
			},
		})
		if err != nil {
			return fail(fmt.Errorf("route %s: %w", route.Name, err))
		}
		if err := p.engine.SetPolicy(policy); err != nil {
			return fail(err)
		}
		route.proxy = p
		s.routes = append(s.routes, route)
		s.byName[route.Name] = route
	}

	s.guardStore = newWriteFirstStore(s.chains)
	if s.guard, err = govern.New(govern.Config{
		Signer: s.signer, Issuer: "lyntway " + ceLabel + " (" + s.keyNote + ")",
		ChainStore: s.guardStore, Policy: policy,
	}); err != nil {
		return fail(err)
	}
	key := make([]byte, tokenize.KeySize)
	if _, err := rand.Read(key); err != nil {
		return fail(err)
	}
	if s.guardScope, err = tokenize.NewScope(key, tokenize.NewMemoryStore()); err != nil {
		return fail(err)
	}

	return s, nil
}

// loadOrCreateCEToken returns the deployment's token, making one the first
// time. created says whether it was made now, which is the only time it is
// printed.
func loadOrCreateCEToken(dataDir string) (token string, created bool, path string, err error) {
	path = filepath.Join(dataDir, "token")
	if raw, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(raw)); len(t) >= 16 {
			return t, false, path, nil
		}
		return "", false, path, fmt.Errorf("%s is not a token; delete it to generate a new one", path)
	} else if !os.IsNotExist(err) {
		return "", false, path, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", false, path, err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", false, path, err
	}
	token = "lwce_" + hex.EncodeToString(b)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return loadOrCreateCEToken(dataDir)
	}
	if err != nil {
		return "", false, path, err
	}
	if _, err := fmt.Fprintln(f, token); err != nil {
		f.Close()
		return "", false, path, err
	}
	return token, true, path, f.Close()
}

func ceLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *ceServer) close() {
	for _, r := range s.routes {
		if r.proxy != nil {
			r.proxy.close()
		}
	}
	s.sinkMu.Lock()
	for _, f := range s.sinks {
		f.Close()
	}
	s.sinks = map[string]*os.File{}
	s.sinkMu.Unlock()
	if s.unlock != nil {
		s.unlock()
		s.unlock = nil
	}
}

// loadOrCreateCEKey returns the deployment's signing key, creating it the
// first time. Same file format as the machine key (a hex Ed25519 seed), so
// one reader serves both; a different id prefix, so a receipt from a
// deployment is never mistaken for one from a laptop.
func loadOrCreateCEKey(path string) (*receipt.Ed25519Signer, error) {
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		seed, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if derr != nil || len(seed) != ed25519.SeedSize {
			// Refused rather than replaced: a new key over a corrupt one
			// would leave every receipt already written signed by a key
			// that exists nowhere.
			return nil, fmt.Errorf("%s is not a signing key; move it aside to generate a new one", path)
		}
		return ceSigner(seed)
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("reading the signing key: %w", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return loadOrCreateCEKey(path)
	}
	if err != nil {
		return nil, fmt.Errorf("creating the signing key: %w", err)
	}
	if _, err := fmt.Fprintf(f, "%x\n", seed); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return ceSigner(seed)
}

func ceSigner(seed []byte) (*receipt.Ed25519Signer, error) {
	priv := ed25519.NewKeyFromSeed(seed)
	sum := sha256.Sum256(priv.Public().(ed25519.PublicKey))
	return receipt.NewEd25519Signer(ceKeyPrefix+hex.EncodeToString(sum[:8]), priv)
}

func (s *ceServer) keysPath() string { return filepath.Join(s.receiptsDir, "keys.json") }

// banner is the first screen. It says, in order: where the record is, whose
// key signs it and what that key can and cannot show, what to set, and how
// to check a receipt with nothing of ours running.
func (s *ceServer) banner(out io.Writer, addr string) {
	origin := "http://" + addr
	if h, p, err := net.SplitHostPort(addr); err == nil && (h == "0.0.0.0" || h == "::") {
		origin = "http://localhost:" + p
	}
	s.policyMu.RLock()
	pol := s.policy
	s.policyMu.RUnlock()
	_, total := s.store.list(0, "")

	where := "http://" + addr
	if origin != where {
		where = origin + " (every interface)"
	}
	fmt.Fprintf(out, "\nlyntway up — Community Edition, listening on %s\n\n", where)
	fmt.Fprintf(out, "  receipts   %s  (%d so far; files, nothing else to run)\n", s.receiptsDir, total)
	fmt.Fprintf(out, "  signed by  %s — a key this deployment generated for itself.\n", s.signer.KeyID())
	fmt.Fprintf(out, "             Receipts show what this deployment recorded. They are not\n")
	fmt.Fprintf(out, "             signed by Lyntway, and they do not say they are.\n")
	fmt.Fprintf(out, "  policy     %s  (%s %s; reloaded when the file changes)\n", s.policyPath, pol.ID, pol.Version)
	fmt.Fprintf(out, "  receipts UI  %s/\n", origin)
	if s.opts.Token == "" {
		if h, _, _ := net.SplitHostPort(addr); h != "127.0.0.1" && h != "::1" && h != "localhost" {
			fmt.Fprintf(out, "\n  No token is set. Anybody who can reach this port can use it and read\n")
			fmt.Fprintf(out, "  its receipts. Publish it on 127.0.0.1 only, or set LYNTWAY_TOKEN.\n")
		}
	} else if s.tokenNote != "" {
		fmt.Fprint(out, s.tokenNote)
	} else {
		fmt.Fprintf(out, "  token      required on every route (LYNTWAY_TOKEN)\n")
	}
	fmt.Fprintf(out, "\nPoint your SDKs here:\n")
	fmt.Fprintf(out, "  export OPENAI_BASE_URL=%s/v1\n", origin)
	fmt.Fprintf(out, "  export ANTHROPIC_BASE_URL=%s/anthropic\n", origin)
	var others []string
	for _, r := range s.routes {
		if r.Name != "openai" && r.Name != "anthropic" {
			others = append(others, "/"+r.Name)
		}
	}
	fmt.Fprintf(out, "  and %s  (lyntway up --routes)\n", strings.Join(others, " "))
	if s.opts.Token != "" {
		// The token goes in its own header. Authorization on a provider
		// route is the caller's provider key, forwarded untouched, so the
		// token cannot ride in it without taking the provider key's place.
		fmt.Fprintf(out, "\nEvery request carries the token in X-Lyntway-Token:\n")
		fmt.Fprintf(out, "  curl         -H \"X-Lyntway-Token: $LYNTWAY_TOKEN\"\n")
		fmt.Fprintf(out, "  Python       OpenAI(default_headers={\"X-Lyntway-Token\": os.environ[\"LYNTWAY_TOKEN\"]})  (Anthropic(...) the same)\n")
		fmt.Fprintf(out, "  JavaScript   new OpenAI({ defaultHeaders: { \"X-Lyntway-Token\": process.env.LYNTWAY_TOKEN } })  (Anthropic the same)\n")
		fmt.Fprintf(out, "  Claude Code  export ANTHROPIC_CUSTOM_HEADERS=\"X-Lyntway-Token: $LYNTWAY_TOKEN\"\n")
		fmt.Fprintf(out, "\nCheck the receipts offline, with nothing of ours running:\n")
		fmt.Fprintf(out, "  curl -s -H \"Authorization: Bearer $LYNTWAY_TOKEN\" %s/export/ce-openai.jsonl -o ce-openai.jsonl\n", origin)
		fmt.Fprintf(out, "  curl -s %s/keys.json -o keys.json\n", origin)
		fmt.Fprintf(out, "  lyntway-verify -chain -keys keys.json ce-openai.jsonl\n\n")
		return
	}
	fmt.Fprintf(out, "\nCheck the receipts offline, with nothing of ours running:\n")
	fmt.Fprintf(out, "  lyntway-verify -chain -keys %s %s\n\n", s.keysPath(), filepath.Join(s.receiptsDir, "ce-openai.jsonl"))
}

// ServeHTTP routes one request.
func (s *ceServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if !s.browserSafe(w, r) {
		return
	}
	switch {
	case path == "/healthz":
		writeCEJSON(w, http.StatusOK, map[string]any{"ok": true, "edition": "community"})
		return
	case path == "/" || strings.HasPrefix(path, "/ui/"):
		s.serveUI(w, r)
		return
	case path == "/keys.json":
		// Public by nature: a verifying key is useless secret.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="keys.json"`)
		http.ServeFile(w, r, s.keysPath())
		return
	case path == "/metrics":
		if s.bearerOK(w, r) {
			s.metrics.write(w, s)
		}
		return
	case strings.HasPrefix(path, "/api/"):
		if s.bearerOK(w, r) {
			s.serveAPI(w, r)
		}
		return
	case strings.HasPrefix(path, "/export/"):
		if s.bearerOK(w, r) {
			s.serveExport(w, r)
		}
		return
	case path == guardrail.LiteLLMPath:
		if s.liteLLMKeyOK(w, r) {
			s.serveLiteLLM(w, r)
		}
		return
	case path == guardrail.WebhookPath:
		if s.bearerOK(w, r) {
			s.serveWebhook(w, r)
		}
		return
	}

	// A provider. /v1/… is OpenAI's own shape, so OPENAI_BASE_URL can end
	// in /v1 as every SDK expects; everything else names its route.
	var route *ceRoute
	forward := path
	if path == "/v1" || strings.HasPrefix(path, "/v1/") {
		route = s.byName["openai"]
	} else {
		seg, rest, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
		if rt, ok := s.byName[seg]; ok {
			route, forward = rt, "/"+rest
		}
	}
	if route == nil {
		names := make([]string, 0, len(s.routes))
		for _, r := range s.routes {
			names = append(names, r.Prefix)
		}
		writeCEJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{
			"code":    "lyntway_no_route",
			"message": "no route answers " + path + "; the routes are /v1 (openai) and " + strings.Join(names, ", "),
			"source":  ceTool,
		}})
		return
	}
	if !s.providerTokenOK(w, r) {
		return
	}
	r2 := r.Clone(r.Context())
	r2.URL.Path, r2.URL.RawPath = forward, ""
	// Ours, and never the provider's business: forwarded, it would hand
	// this deployment's token to every upstream.
	r2.Header.Del("X-Lyntway-Token")
	route.proxy.ServeHTTP(w, r2)
}

// browserSafe refuses what a web page could make a browser send here, when
// no token stands in the way.
//
// With no token, a loopback listener trusts whatever can reach it, and a
// browser on this machine can reach it on behalf of any site it has open.
// Two attacks follow, both shown in review on 23 Dec 2026: a cross-site
// text/plain POST to a guardrail route writes a signed "observed" receipt
// of the attacker's text, and DNS rebinding — the attacker's name
// resolving to 127.0.0.1 — lets their page read /api/receipts. So, with no
// token: the Host must be a loopback name (a rebinding page carries its
// own), a request a browser marks cross-site or from a non-loopback Origin
// is refused, and a guardrail POST must say it is JSON, which a page
// cannot send cross-site without a preflight this server never answers.
// A token closes all of it, so none of this applies once one is set.
func (s *ceServer) browserSafe(w http.ResponseWriter, r *http.Request) bool {
	if s.opts.Token != "" {
		return true
	}
	refuse := func(why string) bool {
		writeCEJSON(w, http.StatusForbidden, map[string]any{"error": map[string]any{
			"code": "lyntway_browser_refused", "message": why, "source": ceTool,
		}})
		return false
	}
	if !s.opts.AllowRemote {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !ceLoopbackHost(host) {
			return refuse("this deployment has no token and answers only to a loopback Host; set LYNTWAY_TOKEN to reach it by another name")
		}
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return refuse("a request another site made a browser send is refused while this deployment has no token")
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "null" {
		u, err := url.Parse(origin)
		if err != nil || !ceLoopbackHost(u.Hostname()) {
			return refuse("a request from a page at another origin is refused while this deployment has no token")
		}
	} else if origin == "null" {
		return refuse("a request from an opaque origin is refused while this deployment has no token")
	}
	if r.Method == http.MethodPost && (r.URL.Path == guardrail.LiteLLMPath || r.URL.Path == guardrail.WebhookPath) {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			return refuse("a guardrail check must be sent as application/json")
		}
	}
	return true
}

// bearerOK checks Authorization: Bearer against the token, when one is set.
func (s *ceServer) bearerOK(w http.ResponseWriter, r *http.Request) bool {
	if s.opts.Token == "" {
		return true
	}
	got, _ := strings.CutPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	return s.tokenMatch(w, got)
}

// providerTokenOK reads the token from X-Lyntway-Token: Authorization on a
// provider route carries the caller's provider key, which is theirs and is
// forwarded untouched.
func (s *ceServer) providerTokenOK(w http.ResponseWriter, r *http.Request) bool {
	if s.opts.Token == "" {
		return true
	}
	return s.tokenMatch(w, strings.TrimSpace(r.Header.Get("X-Lyntway-Token")))
}

// liteLLMKeyOK reads x-api-key, which is where LiteLLM puts api_key and
// nowhere else; a Bearer header set by hand under headers: also works.
func (s *ceServer) liteLLMKeyOK(w http.ResponseWriter, r *http.Request) bool {
	if s.opts.Token == "" {
		return true
	}
	if k := strings.TrimSpace(r.Header.Get("X-Api-Key")); k != "" {
		return s.tokenMatch(w, k)
	}
	return s.bearerOK(w, r)
}

func (s *ceServer) tokenMatch(w http.ResponseWriter, got string) bool {
	if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.opts.Token)) == 1 {
		return true
	}
	writeCEJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]any{
		"code": "lyntway_token", "message": "this deployment requires its token", "source": ceTool,
	}})
	return false
}

func writeCEJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// Guardrail chains.
//
// Their ids begin "ce+guardrail/", which no route can produce (a route's
// chain is "ce/" and its name), and their files begin "ceg-", which no
// route's file does. Until 23 Dec 2026 a route named "guardrail" shared
// the webhook's chain with a second engine, both numbering from zero into
// one file, and a webhook chain "x" and a route "guardrail-x" wrote one
// file between them.
const (
	ceGuardChainPrefix = "ce+guardrail/"
	ceGuardPrefix      = "ceg-"
)

// ceGuardChain names a guardrail chain and its file. kind is "litellm" or
// "webhook"; named is the caller's chain name, already checked with
// guardrail.ValidID. The file name carries a digest of the exact name, so
// two names never share a file however they sanitise or truncate.
func ceGuardChain(kind, named string) (chain, file string) {
	if named == "" {
		return ceGuardChainPrefix + kind, ceGuardPrefix + kind + ".jsonl"
	}
	seg := sanitiseName(strings.ToLower(named))
	if len(seg) > 24 {
		seg = seg[:24]
	}
	sum := sha256.Sum256([]byte(named))
	return ceGuardChainPrefix + kind + "/" + named, ceGuardPrefix + kind + "-" + seg + "-" + hex.EncodeToString(sum[:5]) + ".jsonl"
}

// guarded runs one guardrail check with its chain held across issuing and
// writing, so the file is in sequence order, and advances the stored
// position only once the line is written.
func (s *ceServer) guarded(chain, file, metric string, check func() (*govern.Result, error)) (*govern.Result, error) {
	m := s.guardLocks.of(chain)
	m.Lock()
	defer m.Unlock()
	res, err := check()
	if err != nil || res == nil {
		return res, err
	}
	s.sinkMu.Lock()
	f := s.sinks[file]
	if f == nil {
		f, err = os.OpenFile(filepath.Join(s.receiptsDir, file), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			s.sinkMu.Unlock()
			fmt.Fprintf(os.Stderr, "lyntway up: opening %s: %v\n", file, err)
			return res, nil
		}
		s.sinks[file] = f
	}
	at, werr := appendReceipt(f, res.Receipt)
	s.sinkMu.Unlock()
	if werr != nil {
		fmt.Fprintf(os.Stderr, "lyntway up: writing receipt %s to %s: %v\n", res.Receipt.ID, file, werr)
		return res, nil
	}
	if err := s.guardStore.commit(chain); err != nil {
		fmt.Fprintf(os.Stderr, "lyntway up: saving the position of chain %s: %v\n", chain, err)
	}
	s.store.add(res.Receipt, file, at)
	// The metric is the contract, never the caller's chain name: a label
	// the caller chooses is a series per name, without bound.
	s.metrics.governed(metric, res)
	return res, nil
}

// guardrailRequest is what the two guardrail routes share: the chain, the
// observed vantage, and the caller as far as this can tell — a gateway
// that said nothing verifiable about itself.
func (s *ceServer) guardrailRequest(chain, vantage, actor string) govern.Request {
	return govern.Request{
		ChainID: chain,
		Actor:   receipt.Actor{Type: receipt.ActorService, ID: actor, Source: receipt.IdentityNone},
		Evidence: &receipt.Evidence{
			// Posted here and read by this process: first-hand about what
			// was posted, and about nothing the other gateway did not send.
			Provenance: receipt.ProvenanceObserved,
			Vantage:    ceLabel + "/" + vantage,
		},
	}
}

func (s *ceServer) verifyHint(r *http.Request) string {
	return ceOrigin(r) + "/ or offline with lyntway-verify"
}

func ceOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *ceServer) serveLiteLLM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeCEJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST only"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxProxyBody))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			// Refused, not passed: passing an oversized check unread would
			// let anybody skip inspection by attaching a large enough image.
			writeCEJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": map[string]any{
				"code": "request_too_large", "message": fmt.Sprintf("The check exceeds the %d byte limit.", maxProxyBody)}})
			return
		}
		writeCEJSON(w, http.StatusOK, guardrail.PassWithoutJudging(guardrail.CouldNotJudge))
		return
	}
	var req guardrail.LiteLLMRequest
	if len(strings.TrimSpace(string(body))) == 0 {
		writeCEJSON(w, http.StatusOK, guardrail.PassWithoutJudging(guardrail.NothingToCheck))
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeCEJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_json", "message": "The check is not valid JSON."}})
		return
	}
	direction, ok := req.Direction()
	if !ok {
		writeCEJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_input_type", "message": `input_type must be "request" or "response".`}})
		return
	}
	if req.Empty() {
		writeCEJSON(w, http.StatusOK, guardrail.PassWithoutJudging(guardrail.NothingToCheck))
		return
	}
	named := strings.TrimSpace(req.Additional.Chain)
	if _, ok := guardrail.LiteLLMChain(named, nil); !ok {
		writeCEJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_chain",
			"message": "additional_provider_specific_params.chain may hold letters, digits, '-', '_', '.', '@' and ':' only, up to 96 characters."}})
		return
	}
	chain, file := ceGuardChain("litellm", named)

	scope := s.guardScope.ForExchange()
	key := chain + "\x00" + req.CallID
	if direction == receipt.DirectionResponse && req.CallID != "" {
		if kept := s.exchanges.Find(key); kept != nil {
			scope = kept
		}
	}
	id, err := proxyReceiptID()
	if err != nil {
		writeCEJSON(w, http.StatusOK, guardrail.PassWithoutJudging(guardrail.CouldNotJudge))
		return
	}
	check := guardrail.LiteLLMCheck{
		Engine:    s.guard,
		Request:   s.guardrailRequest(chain, guardrail.LiteLLMVantage, "litellm-proxy"),
		Scope:     scope,
		Verify:    s.verifyHint(r),
		ReceiptID: func(receipt.Action, []byte) string { return id },
	}
	var out guardrail.LiteLLMOutcome
	_, err = s.guarded(chain, file, guardrail.LiteLLMVantage, func() (*govern.Result, error) {
		var err error
		out, err = check.Run(req, direction)
		return out.Result, err
	})
	if err != nil {
		// A fault of ours passes without judging and records nothing.
		fmt.Fprintf(os.Stderr, "lyntway up: a LiteLLM check could not run: %v\n", err)
		writeCEJSON(w, http.StatusOK, guardrail.PassWithoutJudging(guardrail.CouldNotJudge))
		return
	}
	if out.ParseBack != nil {
		fmt.Fprintf(os.Stderr, "lyntway up: a substituted LiteLLM check did not parse back (receipt %s): %v\n", out.Result.Receipt.ID, out.ParseBack)
	}
	if out.Substituted && req.CallID != "" {
		s.exchanges.Keep(key, scope)
	}
	writeCEJSON(w, http.StatusOK, out.Response)
}

func (s *ceServer) serveWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeCEJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST only"})
		return
	}
	var req guardrail.WebhookRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProxyBody)).Decode(&req); err != nil {
		// An oversized check was answered "not valid JSON", which sent a
		// customer with an inline image looking for a malformed payload.
		// Portkey passes the call on either error unless the check sets
		// failOnError, so the message is all they have to go on.
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeCEJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": map[string]any{
				"code": "request_too_large", "message": fmt.Sprintf("The check is larger than the %d MiB this deployment reads, so nothing in it was examined. "+
					"Usually an image or file is attached inline: send it by URL instead.", maxProxyBody>>20)}})
			return
		}
		writeCEJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_json", "message": "The check is not valid JSON, so nothing in it was examined."}})
		return
	}
	// A Portkey check whose body holds text is answered with changed
	// content when the policy substitutes; see guardrail/portkey.go.
	if req.EventType != "" {
		part := req.Request
		if req.Direction() == receipt.DirectionResponse {
			part = req.Response
		}
		if part != nil {
			if pb, ok := guardrail.ParsePortkeyBody(part.JSON); ok {
				s.servePortkey(w, r, req, pb)
				return
			}
		}
	}
	content := req.Content()
	if strings.TrimSpace(content) == "" {
		writeCEJSON(w, http.StatusOK, guardrail.WebhookPass("there was nothing to check"))
		return
	}
	named := strings.TrimSpace(req.Chain)
	if named != "" && (!guardrail.ValidID(named) || len(named) > 96) {
		writeCEJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_chain", "message": "chain may hold letters, digits, '-', '_', '.', '@' and ':' only."}})
		return
	}
	chain, file := ceGuardChain("webhook", named)
	id, err := proxyReceiptID()
	if err != nil {
		writeCEJSON(w, http.StatusOK, guardrail.WebhookPass(guardrail.WebhookCouldNotJudge))
		return
	}
	var answer guardrail.WebhookResponse
	_, err = s.guarded(chain, file, guardrail.WebhookVantage, func() (*govern.Result, error) {
		a, res, err := guardrail.WebhookCheck(s.guard, s.guardrailRequest(chain, guardrail.WebhookVantage, "guardrail-webhook-caller"), req.Direction(), content, id, s.verifyHint(r))
		answer = a
		return res, err
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "lyntway up: a guardrail check could not run: %v\n", err)
		writeCEJSON(w, http.StatusOK, guardrail.WebhookPass(guardrail.WebhookCouldNotJudge))
		return
	}
	writeCEJSON(w, http.StatusOK, answer)
}

// servePortkey answers a Portkey check that can be changed as well as
// judged, as serveLiteLLM answers LiteLLM's.
func (s *ceServer) servePortkey(w http.ResponseWriter, r *http.Request, req guardrail.WebhookRequest, body *guardrail.PortkeyBody) {
	named := strings.TrimSpace(req.Chain)
	if named != "" && (!guardrail.ValidID(named) || len(named) > 96) {
		writeCEJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": "invalid_chain", "message": "chain may hold letters, digits, '-', '_', '.', '@' and ':' only."}})
		return
	}
	chain, file := ceGuardChain("webhook", named)
	scope := s.guardScope.ForExchange()
	if req.Direction() == receipt.DirectionResponse {
		if key := guardrail.PortkeyReplyKey(req); key != "" {
			if kept := s.exchanges.Find(chain + "\x00portkey:" + key); kept != nil {
				scope = kept
			}
		}
	}
	id, err := proxyReceiptID()
	if err != nil {
		writeCEJSON(w, http.StatusOK, guardrail.WebhookPass(guardrail.WebhookCouldNotJudge))
		return
	}
	check := guardrail.LiteLLMCheck{
		Engine:    s.guard,
		Request:   s.guardrailRequest(chain, guardrail.WebhookVantage, "guardrail-webhook-caller"),
		Scope:     scope,
		Verify:    s.verifyHint(r),
		ReceiptID: func(receipt.Action, []byte) string { return id },
	}
	var out guardrail.PortkeyOutcome
	_, err = s.guarded(chain, file, guardrail.WebhookVantage, func() (*govern.Result, error) {
		var err error
		out, err = check.RunPortkey(req, body)
		return out.Run.Result, err
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "lyntway up: a Portkey check could not run: %v\n", err)
		writeCEJSON(w, http.StatusOK, guardrail.WebhookPass(guardrail.WebhookCouldNotJudge))
		return
	}
	if out.Run.ParseBack != nil {
		fmt.Fprintf(os.Stderr, "lyntway up: a substituted Portkey check did not parse back (receipt %s): %v\n", out.Run.Result.Receipt.ID, out.Run.ParseBack)
	}
	for _, key := range out.Keys {
		s.exchanges.Keep(chain+"\x00portkey:"+key, scope)
	}
	writeCEJSON(w, http.StatusOK, out.Response)
}

// The policy file, watched.
//
// Polled, because the standard library has no file watcher and the module
// takes no dependency; a second is quicker than anybody switches windows.
func (s *ceServer) watchPolicy(ctx context.Context, out io.Writer) {
	every := s.opts.policyPoll
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reloadPolicy(out)
		}
	}
}

func ceFileStamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return "missing"
	}
	return fmt.Sprintf("%d/%d", fi.ModTime().UnixNano(), fi.Size())
}

// reloadPolicy applies the file if it changed. A file that does not parse
// leaves the last good policy deciding, says so on the terminal and in the
// UI, and is counted as refused.
func (s *ceServer) reloadPolicy(out io.Writer) {
	stamp := ceFileStamp(s.policyPath)
	s.policyMu.RLock()
	same := stamp == s.policyStamp
	s.policyMu.RUnlock()
	if same {
		return
	}
	raw, err := os.ReadFile(s.policyPath)
	var p *govern.Policy
	var warnings []string
	if err == nil {
		p, warnings, err = parseCEPolicy(raw, &s.known)
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.policyStamp = stamp
	if err != nil {
		s.policyErr = err.Error()
		s.metrics.policyReload(false)
		fmt.Fprintf(out, "lyntway up: %s refused, still deciding under %s %s: %v\n", s.policyPath, s.policy.ID, s.policy.Version, err)
		return
	}
	for _, r := range s.routes {
		_ = r.proxy.engine.SetPolicy(p)
	}
	_ = s.guard.SetPolicy(p)
	s.policy, s.policyErr, s.policyLoaded, s.policyWarnings = p, "", time.Now(), warnings
	s.metrics.policyReload(true)
	fmt.Fprintf(out, "lyntway up: policy now %s %s\n", p.ID, p.Version)
	for _, w := range warnings {
		fmt.Fprintf(out, "lyntway up: %s: %s\n", s.policyPath, w)
	}
}

// routeList is the routes as the UI and the API describe them.
func (s *ceServer) routeList(origin string) []ceRoute {
	out := make([]ceRoute, 0, len(s.routes))
	for _, r := range s.routes {
		c := *r
		c.proxy = nil
		c.Hint = strings.ReplaceAll(c.Hint, "{origin}", origin)
		out = append(out, c)
	}
	return out
}
