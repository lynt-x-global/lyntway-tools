package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lynt-x-global/lyntway-tools/detect"
	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/receipt"
	"github.com/lynt-x-global/lyntway-tools/tokenize"
	"github.com/lynt-x-global/lyntway-tools/usage"
)

// A local listener in front of a model server that never leaves the
// machine.
//
// # Why the gateway cannot do this
//
// Ollama and LM Studio answer on 127.0.0.1. Nothing on the path between an
// application and a port on the same machine passes through a service of
// ours, so a hosted gateway is blind to every prompt sent to them — and a
// prompt to a local model carries the same customer record as a prompt to
// a hosted one. The only place to see it is on the machine, which is where
// this runs.
//
// # What it does, and where the evidence goes
//
// The application is pointed here instead of at the model server. Every
// request body and every response body passes through the same engine the
// gateway and lyntway-mcp use: detection, substitution under the default
// policy, and a signed receipt for each direction. The receipts are written
// to a file under ~/.lyntway/receipts and signed with a key that lives on
// this machine, and each one says so — a receipt signed here is not a
// receipt signed by the service, and it must not read as one.
//
// When the machine is signed in, the classes and counts of what was found
// are reported to the account so the console shows this traffic at all.
// That report is second-hand from the service's point of view, and the
// service records it as attested. The content, its digests and the values
// found never leave: they were on their way to a model on this machine, and
// sending them anywhere would be the disclosure this exists to prevent.
//
// # Which key signs
//
// Two keys can be on the machine. `lyntway keys sign` writes a keypair whose
// public half is registered with the account under the key's id; lyntway-mcp
// generates one that exists nowhere but this laptop. The first is preferred
// when present: a verifier holding the account's record of that key can tie
// the receipt to the account, where the laptop-only key can only be tied to
// the file it was published beside. Both are still a laptop's key, and the
// issuer name on every receipt says which.

const (
	defaultProxyListen   = "127.0.0.1:11435"
	defaultProxyUpstream = "http://127.0.0.1:11434"

	// proxyStatusPath is where a running proxy describes itself, so
	// `lyntway status` can tell a live listener from a stale pid file.
	proxyStatusPath = "/_lyntway/status"

	// proxyTool is how this names itself to the account. A report whose
	// source is unstated cannot be weighed by whoever reads the receipt.
	proxyTool = "lyntway-proxy"
)

func proxyUsage() {
	fmt.Fprint(os.Stderr, "lyntway proxy — govern a model server on this machine\n"+
		"\n"+
		"Usage:\n"+
		"  lyntway proxy [--listen "+defaultProxyListen+"] [--upstream "+defaultProxyUpstream+"]\n"+
		"                [--name ollama] [--receipts DIR] [--report=false]\n"+
		"\n"+
		"Listens on a loopback port and forwards to Ollama, LM Studio or any\n"+
		"server speaking the OpenAI shape. Each request and response is governed\n"+
		"here, on this machine, and a receipt for each is written to\n"+
		"~/.lyntway/receipts/ signed with this machine's key. Streamed replies are\n"+
		"governed as they pass.\n"+
		"\n"+
		"Point the SDKs at it:\n"+
		"  export OPENAI_BASE_URL=http://"+defaultProxyListen+"/v1\n"+
		"\n"+
		"When this machine is signed in, the classes and counts of what was found\n"+
		"are reported to the account and appear there as attested — the service\n"+
		"did not see the traffic. Content, digests and values never leave.\n"+
		"--report=false keeps even the counts here.\n"+
		"\n"+
		"Verify the receipts with:\n"+
		"  lyntway-verify -chain -keys ~/.lyntway/receipts/keys.json ~/.lyntway/receipts/proxy-ollama.jsonl\n")
}

// proxyOptions is what the flags decide.
type proxyOptions struct {
	Listen   string
	Upstream string
	Name     string
	Receipts string
	Report   bool

	// label is what this listener calls itself in the chain id, the
	// vantage point and the receipt file name. Empty means "proxy".
	// `lyntway guard` sets its own, so a wrapped session's receipts are
	// never mistaken for a standalone proxy's and the two never append to
	// one chain.
	label string

	// tool is the name reported to the account and printed as the source
	// of a refusal. Empty means proxyTool.
	tool string

	// store replaces the chain store that would otherwise be opened on
	// Receipts. guard runs one listener per provider over a single
	// directory, and two stores on one file overwrite each other's
	// positions — which reads afterwards as a broken chain, which is the
	// one thing a receipt must never say when nothing was tampered with.
	store govern.ChainStore

	// policy replaces the engine's default. guard substitutes credentials
	// instead of refusing them; see guardPolicy.
	policy *govern.Policy

	// onDecision, when set, is called for every governed message. guard
	// uses it to put the refusal in front of the person at the terminal,
	// who would otherwise see only whatever their tool makes of a 403.
	onDecision func(*govern.Result, receipt.Direction)

	// onUsage, when set, is called once per model reply with whatever the
	// provider said the call cost. metered is false when it said nothing,
	// which is a state and not a zero.
	onUsage func(model string, u usage.TokenUsage, metered bool)

	// The Community Edition mounts this listener once per provider behind
	// its own server (ce.go). These four are what it changes, and nothing
	// else about the request, reply or stream path differs, so `proxy`,
	// `guard` and `up` cannot drift apart.
	//
	// mounted skips the loopback check: the CE server does its own
	// listening and decides for itself what it may bind to.
	mounted bool
	// signer and keyNote replace the laptop's key with the deployment's
	// own. keyNote is what the issuer name says about the key.
	signer  receipt.Signer
	keyNote string
	// standalone never reads `lyntway login`'s config: no account, no
	// reporting, no request signing. A self-hosted deployment has no
	// account, and a laptop's sign-in leaking into a server it happened to
	// be started on would send that server's counts to somebody's account.
	standalone bool
	// lazySink opens the receipt file on the first receipt rather than at
	// start. The Community Edition mounts a dozen routes and most see no
	// traffic; an empty file per route reads to lyntway-verify as "no
	// receipts in input", which is a failure line about nothing.
	lazySink bool
	// onWritten, when set, is told where each receipt landed in the file,
	// after it is written. The Community Edition indexes by it.
	onWritten func(r *receipt.Receipt, at receiptAt)
}

func proxyCmd(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	fs.Usage = proxyUsage
	var opts proxyOptions
	fs.StringVar(&opts.Listen, "listen", defaultProxyListen, "address to listen on; loopback only")
	fs.StringVar(&opts.Upstream, "upstream", defaultProxyUpstream, "the model server to forward to")
	fs.StringVar(&opts.Name, "name", "", "what to call the upstream in receipts (default: guessed from its port)")
	fs.StringVar(&opts.Receipts, "receipts", "", "directory for receipts (default ~/.lyntway/receipts)")
	fs.BoolVar(&opts.Report, "report", true, "report classes and counts to the account this machine is signed in to")
	_ = fs.Parse(flagsFirst(fs, args))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runProxy(ctx, opts, stdout)
}

// runProxy is the whole of `lyntway proxy` after the flags are read.
func runProxy(ctx context.Context, opts proxyOptions, out io.Writer) error {
	p, err := newLocalProxy(opts)
	if err != nil {
		return err
	}
	defer p.close()

	// Bound before anything is printed, so an address already in use is
	// the first line rather than the last.
	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", opts.Listen, err)
	}
	listen := ln.Addr().String()

	pidPath, err := proxyPIDPath()
	if err == nil {
		_ = writeProxyPID(pidPath, proxyPID{
			PID: os.Getpid(), Listen: listen, Upstream: p.upstream.String(),
			Receipts: p.receiptsPath, Started: time.Now().UTC().Format(time.RFC3339),
		})
		defer os.Remove(pidPath)
	}

	fmt.Fprintf(out, "\nlyntway proxy: listening on %s, fronting %s (%s)\n", listen, p.upstream, p.name)
	if p.receiptsPath != "" {
		fmt.Fprintf(out, "  receipts  %s\n", p.receiptsPath)
		fmt.Fprintf(out, "  signed by %s — verify with:\n", p.keyNote)
		fmt.Fprintf(out, "            lyntway-verify -chain -keys %s %s\n", filepath.Join(filepath.Dir(p.receiptsPath), "keys.json"), p.receiptsPath)
	} else {
		fmt.Fprintf(out, "  receipts  none: this machine has no home directory to keep them in\n")
	}
	switch {
	case p.reporter != nil:
		fmt.Fprintf(out, "  reporting classes and counts to %s, recorded there as attested; content stays here\n", p.reporter.c.Origin)
	case opts.Report:
		fmt.Fprintf(out, "  reporting nothing: this machine is not signed in (`lyntway login`), so the receipts stay here\n")
	default:
		fmt.Fprintf(out, "  reporting nothing (--report=false); the receipts stay here\n")
	}
	fmt.Fprintf(out, "\nPoint the SDKs here:\n  export OPENAI_BASE_URL=http://%s/v1\n\n", listen)

	srv := &http.Server{
		Handler: p,
		// No write timeout: a generation can run for minutes, and a
		// deadline over the whole response cuts it mid-stream with no
		// error. Reads are bounded so an idle client cannot hold a
		// goroutine forever.
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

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
	p.summary(out)
	return nil
}

// localProxy is the listener and everything one request needs.
type localProxy struct {
	engine   *govern.Engine
	scope    *tokenize.Scope
	upstream *url.URL
	name     string
	label    string
	tool     string
	chain    string
	client   *http.Client

	// onDecision is told about every governed message, in the order they
	// were governed. Nil in the standalone proxy, which prints a summary
	// at the end instead.
	onDecision func(*govern.Result, receipt.Direction)
	onUsage    func(model string, u usage.TokenUsage, metered bool)

	receiptsPath string
	sinkMu       sync.Mutex
	sink         *os.File
	lazySink     bool
	onWritten    func(r *receipt.Receipt, at receiptAt)

	// issueMu is this listener's chain, held from the moment the engine
	// numbers a receipt until its line is in the file, so the file is in
	// sequence order. chainStore advances chain.json only after the line
	// is written. See receiptfile.go.
	issueMu    sync.Mutex
	chainStore *writeFirstStore
	// fileLock is released on close; see newLocalProxy.
	fileLock func()
	keyID    string
	keyNote  string

	// reporter is nil when nothing is to be sent, which is an ordinary
	// state: the receipts on disk are the record either way.
	reporter *proxyReporter

	// upstreamSigner signs the traffic this listener forwards, and is nil
	// unless the upstream IS the service this machine is signed in to.
	//
	// A key that registered a signing key is held to it on every request.
	// Until this existed the proxy signed its reports and not the traffic,
	// so `lyntway keys sign` — the strongest step we offer — was what broke
	// `lyntway guard`, with a 401 bad_signature after the governing had
	// already worked.
	//
	// Nil for a provider on purpose. A web-bot-auth signature means nothing
	// at api.openai.com, and a provider that checks its own would be handed
	// a second one to argue with.
	upstreamSigner *requestSigner

	mu       sync.Mutex
	requests int
	findings map[detect.Class]int

	// tokens is what providers reported, by the model that answered.
	// unmetered counts model replies that reported nothing — kept apart
	// from the totals, because folding them in as zero would read as
	// calls that were free.
	tokens    map[string]usage.TokenUsage
	unmetered int
}

func newLocalProxy(opts proxyOptions) (*localProxy, error) {
	if !opts.mounted {
		host, _, err := net.SplitHostPort(opts.Listen)
		if err != nil {
			return nil, fmt.Errorf("--listen %q is not host:port", opts.Listen)
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			// Nothing here authenticates a caller. A listener on a network
			// address would govern anybody's traffic under this machine's key
			// and write it into this user's receipts; `lyntway up` is the
			// tool for that, and it asks for a token before it binds one.
			return nil, fmt.Errorf("--listen %s is not a loopback address; this proxy has no authentication and listens only on this machine", opts.Listen)
		}
	}

	upstream, err := url.Parse(opts.Upstream)
	if err != nil || upstream.Scheme == "" || upstream.Host == "" || (upstream.Scheme != "http" && upstream.Scheme != "https") {
		return nil, fmt.Errorf("--upstream %q is not an http(s) URL", opts.Upstream)
	}
	name := sanitiseName(orDefaultName(opts.Name, guessUpstreamName(upstream)))

	label := opts.label
	if label == "" {
		label = "proxy"
	}
	tool := opts.tool
	if tool == "" {
		tool = proxyTool
	}

	var (
		c        config
		signedIn bool
		signer   receipt.Signer
		keyNote  string
	)
	if !opts.standalone {
		c, signedIn = loadConfigQuietly()
	}
	if opts.signer != nil {
		signer, keyNote = opts.signer, opts.keyNote
	} else if signer, keyNote, err = loadProxySigner(c, signedIn); err != nil {
		return nil, err
	}

	dir := opts.Receipts
	if dir == "" {
		dir = defaultReceiptsDir()
	}
	var (
		receiptsPath string
		store        govern.ChainStore
		sink         *os.File
	)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("creating %s: %w", dir, err)
		}
		if err := publishProxyKey(filepath.Join(dir, "keys.json"), signer); err != nil {
			return nil, fmt.Errorf("publishing the verifying key: %w", err)
		}
		if opts.store != nil {
			store = opts.store
		} else {
			store = &proxyChainStore{path: filepath.Join(dir, "chain.json")}
		}
		receiptsPath = filepath.Join(dir, label+"-"+name+".jsonl")
		if !opts.lazySink {
			sink, err = os.OpenFile(receiptsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return nil, fmt.Errorf("opening the receipt file: %w", err)
			}
		}
	}

	// The file is the record and is repaired before anything appends to
	// it; the stored position follows the file, forward only. See
	// receiptfile.go.
	var wf *writeFirstStore
	var fileLock func()
	if store != nil {
		// Locked before it is repaired. A second `lyntway proxy` started
		// by mistake on the same file used to repair it — cut its last
		// line — while the first was appending to it. The kernel drops the
		// lock when the process dies, so a crash never leaves it held.
		// Not on Windows, where the lock is a file that a crash leaves
		// behind: a laptop proxy refusing to start until somebody finds
		// and deletes it is worse than the rare mistake this guards.
		if runtime.GOOS != "windows" {
			unlock, err := lockCEData(receiptsPath + ".lock")
			if err != nil {
				return nil, fmt.Errorf("%s is in use: %w", receiptsPath, err)
			}
			fileLock = unlock
		}
		last, err := repairReceiptFile(receiptsPath, label+"/"+name, os.Stderr)
		if err != nil {
			return nil, err
		}
		if err := reconcileChain(store, last, label+"/"+name, os.Stderr); err != nil {
			return nil, fmt.Errorf("reading the chain position: %w", err)
		}
		wf = newWriteFirstStore(store)
	}
	var engineStore govern.ChainStore
	if wf != nil {
		engineStore = wf
	}
	engine, err := govern.New(govern.Config{
		Signer:     signer,
		Issuer:     "lyntway " + label + " (" + keyNote + ")",
		ChainStore: engineStore,
		Policy:     opts.policy,
	})
	if err != nil {
		return nil, fmt.Errorf("starting the engine: %w", err)
	}

	// Fresh per run and never written down: a token only has to stay
	// consistent for as long as a reply can refer back to it.
	key := make([]byte, tokenize.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generating a tokenisation key: %w", err)
	}
	scope, err := tokenize.NewScope(key, tokenize.NewMemoryStore())
	if err != nil {
		return nil, fmt.Errorf("creating a token scope: %w", err)
	}

	// Loaded whenever this machine is signed in, not only when reporting:
	// forwarded traffic needs it too, and `guard --report=false` still has
	// to reach a gateway that demands a signature.
	var apiSigner *requestSigner
	if signedIn {
		apiSigner, err = loadRequestSigner(c)
		if err != nil {
			return nil, err
		}
	}
	var reporter *proxyReporter
	if opts.Report && signedIn {
		// The reports go to the account under this machine's key, and a
		// key that registered a signing key is refused unsigned.
		reporter = newProxyReporter(c, apiSigner)
	}
	var upstreamSigner *requestSigner
	if apiSigner != nil && sameHost(upstream, c.Origin) {
		upstreamSigner = apiSigner
	}

	return &localProxy{
		engine:         engine,
		scope:          scope,
		upstream:       upstream,
		name:           name,
		label:          label,
		tool:           tool,
		chain:          label + "/" + name,
		onDecision:     opts.onDecision,
		onUsage:        opts.onUsage,
		client:         &http.Client{Transport: &http.Transport{Proxy: nil}},
		receiptsPath:   receiptsPath,
		sink:           sink,
		lazySink:       opts.lazySink,
		onWritten:      opts.onWritten,
		chainStore:     wf,
		fileLock:       fileLock,
		keyID:          signer.KeyID(),
		keyNote:        keyNote,
		reporter:       reporter,
		upstreamSigner: upstreamSigner,
		findings:       make(map[detect.Class]int),
		tokens:         make(map[string]usage.TokenUsage),
	}, nil
}

// sameHost reports whether the upstream is the origin this machine is
// signed in to. Host and not scheme: a self-hosted deployment reached over
// http on a private network is still the same service, and the question
// here is only "is this ours".
func sameHost(upstream *url.URL, origin string) bool {
	if upstream == nil || strings.TrimSpace(origin) == "" {
		return false
	}
	o, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(origin), "/"))
	if err != nil || o.Host == "" {
		return false
	}
	return strings.EqualFold(upstream.Host, o.Host)
}

func (p *localProxy) close() {
	p.reporter.close()
	p.sinkMu.Lock()
	if p.sink != nil {
		p.sink.Close()
		p.sink = nil
	}
	p.sinkMu.Unlock()
	if p.fileLock != nil {
		p.fileLock()
		p.fileLock = nil
	}
}

// loadConfigQuietly reads what `lyntway login` wrote, and reports not
// being signed in as a state rather than an error: the proxy governs and
// keeps receipts either way.
func loadConfigQuietly() (config, bool) {
	c, err := loadConfig()
	if err != nil || c.Origin == "" || c.Key == "" {
		return config{}, false
	}
	return c, true
}

// guessUpstreamName names the common servers by the port they default to,
// so a receipt reads "ollama" rather than "127.0.0.1:11434".
func guessUpstreamName(u *url.URL) string {
	switch u.Port() {
	case "11434":
		return "ollama"
	case "1234":
		return "lm-studio"
	}
	return u.Hostname()
}

func orDefaultName(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// sanitiseName reduces a label to what a chain id, a vantage and a file
// name can all carry, since it comes from the command line.
func sanitiseName(name string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(name) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			b.WriteRune(c)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= 40 {
			break
		}
	}
	if b.Len() == 0 {
		return "upstream"
	}
	return b.String()
}

func defaultReceiptsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".lyntway", "receipts")
}

// loadProxySigner picks the key that signs this machine's receipts.
//
// The `keys sign` key is used when the machine has one: its public half is
// registered with the account, so a receipt signed with it can be tied to
// the account by anyone holding the account's record of the key. Otherwise
// the machine key lyntway-mcp keeps is used — the same file, so a machine
// has one local key rather than one per tool — and generated if absent.
//
// The note returned is what the receipt's issuer name and the start-up
// message say about the key. It says where the key came from and nothing
// about whether the registration succeeded, which this cannot know.
func loadProxySigner(c config, signedIn bool) (receipt.Signer, string, error) {
	if signedIn && c.SigningKey != "" && c.KeyID != "" {
		priv, err := readSigningKey(c.SigningKey)
		if err != nil {
			return nil, "", err
		}
		signer, err := receipt.NewEd25519Signer(c.KeyID, priv)
		if err != nil {
			return nil, "", err
		}
		return signer, "key " + c.KeyID + " from lyntway keys sign", nil
	}

	signer, err := loadOrCreateMachineKey()
	if err != nil {
		return nil, "", err
	}
	return signer, "this machine's local key " + signer.KeyID(), nil
}

// loadOrCreateMachineKey returns the key lyntway-mcp signs with, creating
// it the first time. The file holds a 32-byte Ed25519 seed as hex and
// nothing else, which is the format the shim reads; the two tools must
// agree on it or a machine ends up with two "machine keys".
func loadOrCreateMachineKey() (*receipt.Ed25519Signer, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("this machine has no home directory to keep a signing key in: %w", err)
	}
	path := filepath.Join(home, ".lyntway", "mcp-signing.key")

	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			// Refused rather than replaced: a new key over a corrupt one
			// would leave every receipt already on disk signed by a key
			// that no longer exists anywhere.
			return nil, fmt.Errorf("%s is not a signing key; move it aside to generate a new one", path)
		}
		return machineSigner(seed)
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, fmt.Errorf("reading the signing key: %w", err)
	}

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// O_EXCL: the shim and the proxy starting together on a fresh machine
	// must not both write a key. The loser reads the winner's.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return loadOrCreateMachineKey()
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
	return machineSigner(seed)
}

// machineSigner names the key after its public half, exactly as
// lyntway-mcp does, so receipts from both tools verify under one id.
func machineSigner(seed []byte) (*receipt.Ed25519Signer, error) {
	priv := ed25519.NewKeyFromSeed(seed)
	sum := sha256.Sum256(priv.Public().(ed25519.PublicKey))
	return receipt.NewEd25519Signer("local-"+hex.EncodeToString(sum[:8]), priv)
}

// publishProxyKey writes the public key in the format lyntway-verify -keys
// reads. Keys already there are kept: receipts written under an earlier
// key are verifiable only while that key is still published.
func publishProxyKey(path string, signer receipt.Signer) error {
	var kf struct {
		Keys       map[string]string `json:"keys"`
		Algorithms map[string]string `json:"algorithms"`
	}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &kf)
	}
	if kf.Keys == nil {
		kf.Keys = map[string]string{}
	}
	if kf.Algorithms == nil {
		kf.Algorithms = map[string]string{}
	}
	pub, err := receipt.RawPublicKey(signer)
	if err != nil {
		return err
	}
	kf.Keys[signer.KeyID()] = base64.StdEncoding.EncodeToString(pub)
	kf.Algorithms[signer.KeyID()] = string(signer.Algorithm())
	encoded, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	return replaceFile(path, append(encoded, '\n'), 0o644)
}

// proxyChainStore keeps each chain's position beside the receipts, so a
// restart continues the chain instead of forking it at zero — which a
// verifier would report as a gap, and a gap reads as deletion.
type proxyChainStore struct {
	path string
	mu   sync.Mutex
}

type proxyChainFile struct {
	Chains map[string]struct {
		NextSeq uint64 `json:"next_seq"`
		Head    string `json:"head"`
	} `json:"chains"`
}

func (s *proxyChainStore) read() (proxyChainFile, error) {
	var cf proxyChainFile
	raw, err := os.ReadFile(s.path)
	if err == nil {
		if err := json.Unmarshal(raw, &cf); err != nil {
			return cf, fmt.Errorf("%s is not a chain file; move it aside to start new chains", s.path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return cf, err
	}
	if cf.Chains == nil {
		cf.Chains = map[string]struct {
			NextSeq uint64 `json:"next_seq"`
			Head    string `json:"head"`
		}{}
	}
	return cf, nil
}

func (s *proxyChainStore) LoadChain(chainID string) (uint64, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cf, err := s.read()
	if err != nil {
		return 0, "", false, err
	}
	pos, ok := cf.Chains[chainID]
	return pos.NextSeq, pos.Head, ok, nil
}

func (s *proxyChainStore) SaveChain(chainID string, nextSeq uint64, head string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cf, err := s.read()
	if err != nil {
		return err
	}
	cf.Chains[chainID] = struct {
		NextSeq uint64 `json:"next_seq"`
		Head    string `json:"head"`
	}{nextSeq, head}
	encoded, err := json.MarshalIndent(cf, "", "  ")
	if err != nil {
		return err
	}
	return replaceFile(s.path, append(encoded, '\n'), 0o600)
}

// replaceFile swaps a file's content in one rename, so a proxy killed
// mid-write leaves the previous version rather than half of the new one.
func replaceFile(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// proxyReceiptID is unique across runs. A counter restarted with the
// process would give two receipts one name.
func proxyReceiptID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "rcpt_" + hex.EncodeToString(b[:]), nil
}

// unreadableFormat is what the receipt says of a stream refused because
// nothing here knows its format. None of it was forwarded and none of it
// was read, so the receipt for it must not say full.
const unreadableFormat = "its streaming format is not one this proxy can read, so none of it was forwarded"

// proxyStreamLineLimit is the longest line of a stream the proxy reads,
// its line ending included: one server-sent event's data, or one line of
// Ollama's JSON. Past it the stream is ended and the receipt says so.
const proxyStreamLineLimit = 4 << 20

// maxProxyBody bounds what is read into memory. A prompt is kilobytes; a
// body past this is not one.
const maxProxyBody = 32 << 20

// hopByHop are the headers that describe one connection rather than the
// message, and must not be carried across to another.
var hopByHop = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func copyEndToEnd(dst, src http.Header) {
	for k, vs := range src {
		skip := false
		for _, h := range hopByHop {
			if strings.EqualFold(k, h) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func (p *localProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == proxyStatusPath {
		p.writeStatus(w)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxProxyBody+1))
	if err != nil {
		p.writeProxyError(w, http.StatusBadRequest, "lyntway_bad_request", "the request body could not be read", "")
		return
	}
	if len(body) > maxProxyBody {
		p.writeProxyError(w, http.StatusRequestEntityTooLarge, "lyntway_too_large", "the request body is larger than this proxy governs", "")
		return
	}

	requestLine := r.Method + " " + r.URL.Path
	actor := proxyActor(r)
	evidence := &receipt.Evidence{
		// This process handled the bytes, on the machine they came from.
		Provenance: receipt.ProvenanceObserved,
		Vantage:    p.label + "/" + p.name,
	}

	// One for this request and its reply: it remembers the substitutes it
	// issues that have no shape to find them by, so the reply can have
	// them put back. See tokenize/exchange.go.
	scope := p.scope.ForExchange()

	id, err := proxyReceiptID()
	if err != nil {
		p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", err.Error(), "")
		return
	}
	outRes, outAt, err := p.governAndWrite(govern.Request{
		ChainID:   p.chain,
		ReceiptID: id,
		Content:   body,
		// The text in the body, not its JSON, for a model tier; the same
		// input the hosted gateway gives its own. See govern/modelinput.go.
		Model: govern.ModelInputForJSON(body),
		Action: receipt.Action{
			Surface:     receipt.SurfaceModel,
			Direction:   receipt.DirectionRequest,
			Method:      requestLine,
			Target:      p.name,
			Destination: p.upstream.Host,
		},
		Actor:    actor,
		Scope:    scope,
		Evidence: evidence,
	})
	if err != nil {
		p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", "the request could not be governed: "+err.Error(), "")
		return
	}
	p.record(outRes, outAt, requestLine, receipt.DirectionRequest)

	w.Header().Set("X-Lyntway-Request-Receipt", outRes.Receipt.ID)
	w.Header().Set("X-Lyntway-Request-Decision", string(outRes.Decision))
	if outRes.Content == nil {
		// Refused before it reached the model. The client is told which
		// receipt records the decision, in the error shape the SDKs raise
		// as a readable exception.
		p.writeProxyError(w, http.StatusForbidden, "lyntway_blocked",
			proxyRefusalMessage(outRes, "request", p.upstream.Host), outRes.Receipt.ID)
		return
	}

	target := *p.upstream
	target.Path = strings.TrimSuffix(p.upstream.Path, "/") + r.URL.Path
	target.RawQuery = r.URL.RawQuery
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(outRes.Content))
	if err != nil {
		p.writeProxyError(w, http.StatusBadGateway, "lyntway_upstream", err.Error(), outRes.Receipt.ID)
		return
	}
	copyEndToEnd(req.Header, r.Header)
	// The transport negotiates its own compression and undoes it on the
	// way back. A client's Accept-Encoding forwarded as-is would produce a
	// body this cannot read, let alone govern.
	req.Header.Del("Accept-Encoding")
	req.Header.Del("Content-Length")
	req.ContentLength = int64(len(outRes.Content))

	// Last, because the signature covers @method, @authority, @path and
	// the digest of the body being sent — which is the governed body, not
	// the one that arrived. Signing earlier would sign a request that no
	// longer exists.
	if p.upstreamSigner != nil {
		if err := p.upstreamSigner.sign(req, outRes.Content); err != nil {
			p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal",
				"the request could not be signed: "+err.Error(), outRes.Receipt.ID)
			return
		}
	}

	resp, err := p.client.Do(req)
	if err != nil {
		p.writeProxyError(w, http.StatusBadGateway, "lyntway_upstream", "the model server did not answer: "+err.Error(), outRes.Receipt.ID)
		return
	}
	defer resp.Body.Close()

	copyEndToEnd(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	inbound := govern.Request{
		ChainID: p.chain,
		Action: receipt.Action{
			Surface:     receipt.SurfaceModel,
			Direction:   receipt.DirectionResponse,
			Method:      requestLine,
			Target:      p.name,
			Destination: p.upstream.Host,
		},
		Actor:    actor,
		Scope:    scope,
		Evidence: evidence,
		// A reply is on its way back to the party whose data it is, so
		// the tokens it echoes are restored rather than substituted again.
		// What matters here is what the model returned and whether policy
		// permits releasing it.
		Inspect: true,
	}

	if frame, ok := streamFraming(resp.Header.Get("Content-Type")); ok {
		p.relayStreamed(w, resp, inbound, requestLine, frame)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxProxyReply)+1))
	if err != nil {
		p.writeProxyError(w, http.StatusBadGateway, "lyntway_upstream", "the model server's reply could not be read", outRes.Receipt.ID)
		return
	}
	if len(raw) > maxProxyReply {
		// Until 23 Dec 2026 the reply was cut here without a word and the
		// first 32 MiB governed and receipted as though they were all of it:
		// a full scan of part of a payload. Now none of it is passed on, and
		// the receipt says what was read and that the rest was not.
		p.refuseOversizeReply(w, inbound, raw[:maxProxyReply], requestLine, outRes.Receipt.ID)
		return
	}
	// String by string when the reply is JSON, so a restored value with a
	// quote or a line break in it cannot break the document.
	//
	// And governed as a stream of it would be: what the model introduced
	// is substituted, what is the caller's own is put back. A reply read
	// whole used to be restored and only inspected, so the same call came
	// back differently with stream on and off. See govern/reply.go. A
	// refusal from the model server is its own diagnostic and is returned
	// as written.
	var restored []byte
	if resp.StatusCode < 400 {
		// The route's name, as the hosted gateway passes its upstream's: a
		// policy rule scoped to one upstream decided requests and was
		// skipped on replies until 23 Dec 2026, because nothing here said
		// which upstream a reply came from.
		governed, gerr := p.engine.GovernReply(scope, raw, govern.WithTarget(p.name))
		switch {
		case errors.Is(gerr, govern.ErrStreamUnsafe), errors.Is(gerr, govern.ErrReplyNotJSON):
			// Something the policy refuses to release, or a reply that is
			// not a document, in which nothing is substituted: left to
			// the path below, which refuses the one and returns the other
			// as it came.
		case gerr != nil:
			p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", "the reply could not be governed: "+gerr.Error(), outRes.Receipt.ID)
			return
		default:
			restored = governed.Content
			inbound.PriorFindings = governed.Findings
			if governed.SubstitutionFailed {
				inbound.Components = append(inbound.Components, receipt.Component{
					Name:   "substitution",
					Health: receipt.HealthUnavailable,
					Detail: "a value the policy asked to substitute could not be substituted and reached the client as it arrived",
				})
			}
		}
	}
	if restored == nil {
		restored, err = govern.RestoreReply(scope, raw)
		if err != nil {
			p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", "restoring tokens in the reply: "+err.Error(), outRes.Receipt.ID)
			return
		}
	}
	inbound.Content = restored
	// The reply's text and not its envelope, for a model tier if this
	// engine has one; the same input the hosted gateway gives its own.
	// See govern/modelinput.go.
	inbound.Model = govern.ModelInputForJSON(restored)
	if inbound.ReceiptID, err = proxyReceiptID(); err != nil {
		p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", err.Error(), outRes.Receipt.ID)
		return
	}
	inRes, inAt, err := p.governAndWrite(inbound)
	if err != nil {
		p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", "the reply could not be governed: "+err.Error(), outRes.Receipt.ID)
		return
	}
	p.record(inRes, inAt, requestLine, receipt.DirectionResponse)
	// Read from what the provider sent, not from the governed copy: the
	// usage object is the provider's own bookkeeping and has nothing to
	// do with what we did to the text around it.
	p.noteUsage(raw)
	w.Header().Set("X-Lyntway-Receipt", inRes.Receipt.ID)
	w.Header().Set("X-Lyntway-Decision", string(inRes.Decision))
	if inRes.Content == nil {
		p.writeProxyError(w, http.StatusForbidden, "lyntway_blocked",
			proxyRefusalMessage(inRes, "reply", p.upstream.Host), inRes.Receipt.ID)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(inRes.Content)))
	w.WriteHeader(resp.StatusCode)
	w.Write(inRes.Content)
}

// proxyActor describes the caller as far as anything here can: a program
// on this machine, named by what it calls itself. Nothing verifies that,
// and the receipt says so.
func proxyActor(r *http.Request) receipt.Actor {
	id := sanitiseName(strings.TrimSpace(r.Header.Get("User-Agent")))
	if id == "upstream" {
		id = "local-application"
	}
	return receipt.Actor{Type: receipt.ActorAgent, ID: id, Source: receipt.IdentityNone}
}

// writeProxyError answers in the shape the OpenAI SDKs decode, so a refusal
// surfaces as a readable exception rather than a parse failure. It is a
// method because the source has to name whichever command refused: a person
// told "lyntway-proxy" blocked them while they were running `lyntway guard`
// has been given a wrong fact to debug with.
func (p *localProxy) writeProxyError(w http.ResponseWriter, status int, kind, message, receiptID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// "code" is the name every error this product originates uses; "type"
	// is what this proxy said first and is kept beside it, because the
	// tools in front of it print it.
	e := map[string]any{"code": kind, "type": kind, "message": message, "source": p.tool}
	if receiptID != "" {
		e["receipt"] = receiptID
	}
	json.NewEncoder(w).Encode(map[string]any{"error": e})
}

// refusalMessage is what the tool prints, and for most people it is the
// only part of this product they will ever read. "withheld by policy" is
// accurate and useless: it names no cause, so the reader cannot tell a
// detection from a bug, and has nothing to act on. So the classes are
// named the way a person says them, with the identifier beside each one so
// the line can be matched against the receipt that records it.
func proxyRefusalMessage(res *govern.Result, what, destination string) string {
	// What did not happen depends on which way the thing was going. A
	// refused request was not sent. A refused reply is the answer to a
	// request that WAS sent — the model server has it, and has answered —
	// and this said "nothing was sent" to it all the same, which is false
	// and is the one sentence about this that most people will read.
	consequence := "Nothing was sent to " + destination
	if what == "reply" {
		consequence = "The request did reach " + destination + "; its reply was not passed on to the application"
	}
	acted := withheldFindings(res.Findings)
	if len(acted) == 0 {
		return "lyntway withheld this " + what + " (" + string(res.Decision) + "). " + consequence + "."
	}
	return "lyntway withheld this " + what + " — it carried " +
		strings.Join(findingPhrases(acted), ", ") + ". " + consequence + "."
}

// record keeps the receipt, the counts, and — when signed in — tells the
// account the classes and counts. Content, digests and values stay here.
// maxProxyReply is the largest reply read whole. A variable so a test can
// reach it without sending 32 MiB.
var maxProxyReply = maxProxyBody

// refuseOversizeReply records a reply too large to govern whole and tells
// the client it was withheld. The receipt covers the part that was read,
// says the reply was truncated, and carries a degraded component naming
// what was not read, so it can never read as a full scan.
func (p *localProxy) refuseOversizeReply(w http.ResponseWriter, inbound govern.Request, head []byte, requestLine, requestReceipt string) {
	inbound.Content = head
	inbound.Inspect = true
	inbound.Truncated = true
	inbound.Components = append(inbound.Components, receipt.Component{
		Name:   "reply-size",
		Health: receipt.HealthDegraded,
		Detail: fmt.Sprintf("the reply was larger than %d bytes; only the first %d were read, and none of it was passed on", maxProxyReply, maxProxyReply),
	})
	id, err := proxyReceiptID()
	if err != nil {
		p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", err.Error(), requestReceipt)
		return
	}
	inbound.ReceiptID = id
	res, at, err := p.governAndWrite(inbound)
	if err != nil {
		p.writeProxyError(w, http.StatusInternalServerError, "lyntway_internal", "the reply could not be receipted: "+err.Error(), requestReceipt)
		return
	}
	p.record(res, at, requestLine, receipt.DirectionResponse)
	w.Header().Set("X-Lyntway-Receipt", res.Receipt.ID)
	p.writeProxyError(w, http.StatusBadGateway, "lyntway_too_large",
		fmt.Sprintf("the model server's reply is larger than the %d bytes this proxy governs, so it was not passed on", maxProxyReply), res.Receipt.ID)
}

// governAndWrite governs one message and writes its receipt, holding the
// chain across both; see issueMu.
func (p *localProxy) governAndWrite(req govern.Request) (*govern.Result, receiptAt, error) {
	p.issueMu.Lock()
	defer p.issueMu.Unlock()
	res, err := p.engine.Govern(req)
	if err != nil {
		return nil, receiptAt{off: -1}, err
	}
	at := p.writeReceipt(res.Receipt)
	if at.off >= 0 && p.chainStore != nil {
		if err := p.chainStore.commit(p.chain); err != nil {
			// The receipt is on disk; the next start reads the position
			// back from the file (reconcileChain).
			fmt.Fprintf(os.Stderr, "lyntway: saving the position of chain %s: %v\n", p.chain, err)
		}
	}
	return res, at, nil
}

// writeReceipt appends one receipt to the file, opening it first if this
// listener opens lazily. A receipt that cannot be written must not stop the
// application working; the failure is printed, and the gap it leaves is
// what a verifier will report.
func (p *localProxy) writeReceipt(r *receipt.Receipt) receiptAt {
	if p.receiptsPath == "" {
		return receiptAt{off: -1}
	}
	p.sinkMu.Lock()
	defer p.sinkMu.Unlock()
	if p.sink == nil && p.lazySink {
		f, err := os.OpenFile(p.receiptsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lyntway: opening %s: %v\n", p.receiptsPath, err)
			return receiptAt{off: -1}
		}
		p.sink = f
	}
	if p.sink == nil {
		return receiptAt{off: -1}
	}
	at, err := appendReceipt(p.sink, r)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lyntway: writing receipt %s to %s: %v\n", r.ID, p.receiptsPath, err)
	}
	return at
}

func (p *localProxy) record(res *govern.Result, at receiptAt, requestLine string, dir receipt.Direction) {
	p.mu.Lock()
	p.requests++
	for _, f := range res.Findings {
		p.findings[detect.Class(f.Class)] += f.Count
	}
	p.mu.Unlock()

	// The line is already written (governAndWrite), so whoever is told can
	// read it back.
	if p.onWritten != nil && at.off >= 0 {
		p.onWritten(res.Receipt, at)
	}

	if p.onDecision != nil {
		p.onDecision(res, dir)
	}

	if p.reporter != nil {
		classes := make(map[string]int, len(res.Findings))
		for _, f := range res.Findings {
			classes[f.Class] += f.Count
		}
		p.reporter.report(proxyAttestation{
			Tool:  p.tool,
			Chain: p.chain, Destination: p.upstream.Host, Target: p.name,
			Method: requestLine, Direction: string(dir),
			Decision: string(res.Decision), Findings: classes,
			Bytes: res.Receipt.Content.Bytes, Reference: res.Receipt.ID,
		})
	}

}

// noteUsage keeps what a provider said one reply cost, by the model that
// answered it.
//
// Nothing here counts anything: the figure is the provider's and is
// labelled as theirs all the way to the screen. A reply that reported no
// figure is counted as unmetered rather than as zero, because zero reads
// as free and absent is the truth.
func (p *localProxy) noteUsage(raw []byte) {
	u, ok := usage.FromBody(raw, receipt.SurfaceModel)
	p.noteParsedUsage(usage.Model(raw), u, ok)
}

func (p *localProxy) noteParsedUsage(model string, u usage.TokenUsage, metered bool) {
	p.mu.Lock()
	if !metered {
		p.unmetered++
	} else {
		have := p.tokens[model]
		have.Input += u.Input
		have.Output += u.Output
		have.ReportedBy = usage.ReportedByProvider
		p.tokens[model] = have
	}
	p.mu.Unlock()

	if p.onUsage != nil {
		p.onUsage(model, u, metered)
	}
}

func (p *localProxy) writeStatus(w http.ResponseWriter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	classes := map[string]int{}
	for c, n := range p.findings {
		classes[string(c)] = n
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"tool":      p.tool,
		"upstream":  p.upstream.String(),
		"name":      p.name,
		"receipts":  p.receiptsPath,
		"key_id":    p.keyID,
		"reporting": p.reporter != nil,
		"requests":  p.requests,
		"findings":  classes,
	})
}

func (p *localProxy) summary(out io.Writer) {
	p.mu.Lock()
	requests, unmetered := p.requests, p.unmetered
	var parts []string
	for class, n := range p.findings {
		parts = append(parts, fmt.Sprintf("%s ×%d", class, n))
	}
	tokens := make(map[string]usage.TokenUsage, len(p.tokens))
	for m, u := range p.tokens {
		tokens[m] = u
	}
	p.mu.Unlock()

	if requests == 0 {
		fmt.Fprintln(out, "lyntway proxy: stopped; nothing passed through")
		return
	}
	switch {
	case len(parts) == 0:
		fmt.Fprintf(out, "lyntway proxy: stopped; governed %d messages, nothing sensitive found\n", requests)
	default:
		fmt.Fprintf(out, "lyntway proxy: stopped; governed %d messages; %s\n", requests, strings.Join(parts, ", "))
	}

	// The same figures `guard` prints. A developer who runs the daemon
	// rather than the wrapper has the same question about what it cost,
	// and two different answers to it would be worse than one.
	book, err := loadPriceBook()
	if err != nil {
		// A broken price file must not swallow the session's summary.
		fmt.Fprintf(out, "  (prices not read: %v)\n", err)
		book = priceBook{}
	}
	guardTokenLines(out, tokens, unmetered, book)
}

// Streamed replies.
//
// Ollama streams newline-delimited JSON from its own API and server-sent
// events from its OpenAI-shaped one; LM Studio streams events. Both carry
// the model's text scattered across many small objects, so the text has to
// be reassembled before it can be governed — the one place this proxy has
// to know a provider's format rather than forward bytes.

type streamFrame int

const (
	frameSSE streamFrame = iota
	frameNDJSON
)

func streamFraming(contentType string) (streamFrame, bool) {
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "text/event-stream"):
		return frameSSE, true
	case strings.Contains(ct, "application/x-ndjson"), strings.Contains(ct, "application/jsonl"):
		return frameNDJSON, true
	}
	return 0, false
}

// streamOutcome is what reached the client, and what the receipt covers.
type streamOutcome struct {
	released  []byte
	findings  []receipt.Finding
	truncated bool
	reason    string

	// unread names the parts of the reply that were forwarded without
	// being read. The receipt says degraded for them rather than full.
	unread string
	// substitutionFailed means a value the policy asked to substitute
	// reached the client as it arrived.
	substitutionFailed bool
	// incomplete says why the stream could not be read to its end, when
	// that is why it stopped.
	incomplete string
	// model is the parts of released a model tier reads.
	model *govern.ModelInput
}

// relayStreamed governs a stream as it passes and issues the response
// receipt once it has finished, since the receipt covers exactly what the
// client received. The receipt id travels as a trailer, and on an event
// stream also as a final event, because the headers were sent long before
// it was known.
func (p *localProxy) relayStreamed(w http.ResponseWriter, resp *http.Response, inbound govern.Request, requestLine string, frame streamFrame) {
	w.Header().Set("Trailer", "X-Lyntway-Receipt, X-Lyntway-Decision")
	w.WriteHeader(resp.StatusCode)

	// The sniffer sits on a tee beside the relay, never inside it: the
	// governed path sees exactly the bytes it saw before, and accounting
	// that went wrong could not corrupt a stream.
	sniff := usage.NewSniffer()
	// One governor per text inside the stream: the answer, the reasoning,
	// each tool call's arguments. Each is told what kind of text it holds,
	// because a value restored into arguments has to stay legal JSON.
	outcome := relayGovernedStream(w, io.TeeReader(resp.Body, sniff), func(context govern.TextContext) *govern.StreamGovernor {
		return p.engine.NewRestoringStreamGovernor(inbound.Scope, govern.WithTextContext(context), govern.WithTarget(p.name))
	}, frame, p.tool)
	u, metered := sniff.Result()
	p.noteParsedUsage(sniff.Model(), u, metered)

	inbound.Content = outcome.released
	inbound.Model = outcome.model
	// The bytes are gone. A block decided now can only be recorded, and
	// the governor saw the whole stream including what it withheld.
	//
	// Every finding the governor made is carried in, as the hosted gateway
	// does, and the engine does not count the delivered text a second
	// time when it is given them.
	//
	// Only the withheld ones used to be, and the rest were left for the
	// receipt's own scan to find again. That scan can say what is in the
	// text and not what was done to it: a substitute is format-preserving
	// and matches the rule its original did, so a value the governor
	// replaced and a value it put back for its owner both came out of the
	// scan with whatever the policy says for the class. The governor is
	// the only thing that knows which happened.
	inbound.Irrevocable = true
	inbound.Truncated = outcome.truncated
	inbound.PriorFindings = outcome.findings
	// A receipt signed on this machine is held to the same rule as one
	// the service signs: it says full only if everything was read. Until
	// 7 December 2026 this relay read one text field, forwarded a tool
	// call's arguments untouched, and added nothing here — so the receipt
	// carried whatever mode the engine's own detectors reported, which on
	// a healthy laptop is full.
	if outcome.unread != "" {
		inbound.Components = append(inbound.Components, govern.UnreadStreamComponent(outcome.unread))
	}
	if outcome.incomplete != "" {
		inbound.Components = append(inbound.Components, govern.StreamCutComponent(outcome.incomplete))
	}
	if outcome.substitutionFailed {
		inbound.Components = append(inbound.Components, receipt.Component{
			Name:   "substitution",
			Health: receipt.HealthUnavailable,
			Detail: "a value the policy asked to substitute could not be substituted and reached the client as it arrived",
		})
	}
	id, err := proxyReceiptID()
	if err != nil {
		return
	}
	inbound.ReceiptID = id
	inRes, inAt, err := p.governAndWrite(inbound)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lyntway proxy: the streamed reply could not be receipted: %v\n", err)
		return
	}
	p.record(inRes, inAt, requestLine, receipt.DirectionResponse)
	w.Header().Set("X-Lyntway-Receipt", inRes.Receipt.ID)
	w.Header().Set("X-Lyntway-Decision", string(inRes.Decision))
	if frame == frameSSE {
		fmt.Fprintf(w, "event: lyntway\ndata: {\"truncated\":%v,\"receipt\":%q}\n\n", outcome.truncated, inRes.Receipt.ID)
	}
}

// withheldFindings keeps the findings whose bytes never left the governor.
func withheldFindings(all []receipt.Finding) []receipt.Finding {
	var out []receipt.Finding
	for _, f := range all {
		switch f.Decision {
		case receipt.DecisionBlock, receipt.DecisionRequireApproval:
			out = append(out, f)
		}
	}
	return out
}

// relayGovernedStream reads events from the upstream, governs every text
// in them, and writes governed events to the client as they become safe.
//
// Which fields are text is not decided here. It was: this file had its own
// table of where each format keeps the model's words, one path per format,
// and anything else in an event — a tool call's arguments, the reasoning —
// was forwarded unread. The hosted gateway had the same defect in its own
// copy and was fixed first. Both now ask govern, which is the one place
// that knows what a stream is made of; what is left here is the framing
// and what the client is told when a stream is cut.
func relayGovernedStream(w http.ResponseWriter, upstream io.Reader, newGovernor func(govern.TextContext) *govern.StreamGovernor, frame streamFrame, tool string) *streamOutcome {
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	out := &streamOutcome{}
	lanes := govern.NewLaneRelay(newGovernor)
	settle := func() *streamOutcome {
		out.released = lanes.Released()
		out.findings = lanes.Findings()
		out.truncated = out.truncated || lanes.Truncated()
		out.unread = lanes.Unread()
		out.substitutionFailed = lanes.SubstitutionFailed()
		out.model = lanes.ModelInput()
		return out
	}

	var (
		known      bool
		held       [][]byte
		dataEvents int
	)

	// A stream whose format is never recognised cannot be reassembled and
	// therefore cannot be governed. Recognition gets a short grace and
	// then the stream is refused rather than forwarded unexamined.
	const unknownEventGrace = 8

	write := func(block []byte) {
		w.Write(block)
		flush()
	}
	frameEvent := func(event string, payload []byte) []byte {
		if frame == frameSSE {
			var b bytes.Buffer
			if event != "" {
				b.WriteString("event: " + event + "\n")
			}
			b.WriteString("data: ")
			b.Write(payload)
			b.WriteString("\n\n")
			return b.Bytes()
		}
		return append(append([]byte(nil), payload...), '\n')
	}
	writeTails := func(tails []govern.StreamTail) {
		for _, tail := range tails {
			write(frameEvent(tail.Event, tail.Payload))
		}
	}
	// refuse ends the stream with an error of this proxy's making, in the
	// one shape every such error has — {"error":{"code","message"}} — and
	// in the stream's own error shape as well where it has one. See
	// LaneRelay.ErrorEvent. A stream of JSON lines gets the line its
	// clients read whatever the format turned out to be: "error" as a
	// string, with the code beside it.
	refuse := func(code, reason, message string) {
		out.truncated, out.reason = true, reason
		held = nil
		if frame == frameSSE {
			writeTails([]govern.StreamTail{lanes.ErrorEvent(code, message)})
			return
		}
		line, _ := json.Marshal(map[string]any{"error": "lyntway: " + message, "code": code, "source": tool})
		write(append(line, '\n'))
	}
	withheld := func(err error) {
		if errors.Is(err, govern.ErrStreamUnresolved) {
			// Not policy: a possible credential that never resolved. The
			// client was told "withheld by policy" and the receipt said
			// nothing about why the reply stopped.
			reason := govern.StreamUnresolved()
			refuse(govern.StreamUnresolvedCode, reason, govern.EndedEarly(reason))
			out.incomplete = reason
			return
		}
		refuse(govern.StreamBlockedCode, err.Error(), "the remainder of this response was withheld by policy")
	}

	// handle takes one event: the raw block as it arrived, the JSON
	// payload inside it (nil for framing with no data), and how to write
	// the event back once its payload has changed.
	handle := func(block, payload []byte, reframe func([]byte) []byte) bool {
		if payload == nil {
			if !known {
				held = append(held, block)
			} else {
				write(block)
			}
			return true
		}
		if frame == frameSSE && bytes.Equal(payload, []byte("[DONE]")) {
			// The terminator releases what the lanes hold. It does not
			// release a stream that was never recognised, which it used
			// to: a short reply that was only a tool call had no text in
			// it, was never recognised, and went out whole and unread.
			if !known {
				held = append(held, block)
				return true
			}
			tails, err := lanes.End()
			if err != nil {
				withheld(err)
				return false
			}
			writeTails(tails)
			write(block)
			return true
		}
		dataEvents++

		ev, parsed := govern.DecodeStreamEvent(payload)
		if !known {
			if parsed {
				known = lanes.Recognise(ev)
			}
			if !known {
				if dataEvents > unknownEventGrace {
					refuse("lyntway_unsupported_format", "the server's streaming format is not recognised, so the response could not be governed",
						"this proxy cannot govern the server's streaming format")
					out.incomplete = unreadableFormat
					return false
				}
				// Held until the format is known. Forwarding meanwhile
				// let a short stream through in full before anything
				// established that none of it had been examined.
				held = append(held, block)
				return true
			}
			for _, b := range held {
				write(b)
			}
			held = nil
		}
		if !parsed {
			// Not JSON, inside a stream that is being read. Forwarded,
			// and counted as something nobody read.
			lanes.NoteUnread("event")
			write(block)
			return true
		}

		tails, changed, err := lanes.Event(ev)
		if err != nil {
			withheld(err)
			return false
		}
		writeTails(tails)
		if !changed {
			write(block)
			return true
		}
		rewritten, err := json.Marshal(ev)
		if err != nil {
			lanes.NoteUnread("event")
			write(block)
			return true
		}
		write(reframe(rewritten))
		return true
	}

	scanner := bufio.NewScanner(upstream)
	scanner.Buffer(make([]byte, 0, 64<<10), proxyStreamLineLimit)

	if frame == frameNDJSON {
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			payload := append([]byte(nil), line...)
			block := append(append([]byte(nil), payload...), '\n')
			if !handle(block, payload, func(p []byte) []byte { return append(p, '\n') }) {
				return settle()
			}
		}
	} else {
		var lines [][]byte
		flushBlock := func() bool {
			if len(lines) == 0 {
				return true
			}
			at := -1
			var payload []byte
			var block bytes.Buffer
			for i, line := range lines {
				block.Write(line)
				block.WriteByte('\n')
				if bytes.HasPrefix(line, []byte("data:")) {
					at = i
					payload = bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
				}
			}
			block.WriteByte('\n')
			own := lines
			lines = nil
			return handle(block.Bytes(), payload, func(p []byte) []byte {
				// The event's other lines stay; only its data changes.
				var b bytes.Buffer
				for i, line := range own {
					if i == at {
						b.WriteString("data: ")
						b.Write(p)
					} else {
						b.Write(line)
					}
					b.WriteByte('\n')
				}
				b.WriteByte('\n')
				return b.Bytes()
			})
		}
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			if len(bytes.TrimSpace(line)) == 0 {
				if !flushBlock() {
					return settle()
				}
				continue
			}
			lines = append(lines, line)
		}
		if !flushBlock() {
			return settle()
		}
	}

	if err := scanner.Err(); err != nil {
		// The read failed: a line over the bound, or the connection.
		// Nothing looked at this, so the loop above ended as it does at
		// the end of a stream and the receipt was signed as though the
		// reply were complete. See StreamCutComponent in govern.
		reason := govern.StreamReadFailure(err, proxyStreamLineLimit)
		out.truncated, out.reason, out.incomplete = true, reason, reason
		if known {
			// What the lanes still hold was read and governed, and is
			// part of what came before the cut.
			if tails, err := lanes.End(); err == nil {
				writeTails(tails)
			}
		}
		held = nil
		writeTails([]govern.StreamTail{lanes.CutEvent(reason)})
		return settle()
	}

	if !known {
		if dataEvents > 0 {
			// Ended without ever being recognised: never examined, still
			// held, and dropped rather than released under a receipt that
			// would say otherwise.
			refuse("lyntway_unsupported_format", "the server's streaming format is not recognised, so the response could not be governed",
				"this proxy cannot govern the server's streaming format")
			out.incomplete = unreadableFormat
			return settle()
		}
		for _, b := range held {
			write(b)
		}
		return settle()
	}
	tails, err := lanes.End()
	if err != nil {
		withheld(err)
		return settle()
	}
	writeTails(tails)
	return settle()
}

// Reporting to the account.
//
// The same boundary lyntway-mcp keeps: classes and counts go to /v1/attest
// and nothing else does. Not the content, not a digest of it, not the
// values. The service records the report as attested — it did not see the
// traffic, and the receipt it issues says so. Every failure here ends in a
// dropped report and a line on stderr; the local receipt is written either
// way, so nothing is lost that was not already kept.

type proxyReporter struct {
	c      config
	signer *requestSigner
	client *http.Client
	queue  chan proxyAttestation
	wg     sync.WaitGroup
	once   sync.Once
	quiet  bool // after one connection-refused, stop printing until it works
}

// proxyAttestation is one governed message, reduced to what may leave.
type proxyAttestation struct {
	// Tool names the command that observed this. Empty means the
	// standalone proxy; `lyntway guard` sets its own, because a console
	// row that says which command was running is the difference between
	// a usable record and a shrug.
	Tool        string
	Chain       string
	Destination string
	Target      string
	Method      string
	Direction   string
	Decision    string
	Findings    map[string]int
	Bytes       int64
	// Reference is the local receipt's id, so a row in the console can be
	// matched to the receipt on the machine that has the evidence.
	Reference string
}

func newProxyReporter(c config, signer *requestSigner) *proxyReporter {
	r := &proxyReporter{
		c:      c,
		signer: signer,
		client: &http.Client{Timeout: 5 * time.Second},
		// Bounded and lossy: a burst while the network is slow must not
		// grow memory, and a dropped summary costs a row in a dashboard
		// rather than a receipt.
		queue: make(chan proxyAttestation, 256),
	}
	r.wg.Add(1)
	go r.run()
	return r
}

func (r *proxyReporter) report(a proxyAttestation) {
	if r == nil {
		return
	}
	select {
	case r.queue <- a:
	default:
	}
}

func (r *proxyReporter) run() {
	defer r.wg.Done()
	for a := range r.queue {
		if err := r.send(a); err != nil {
			if isConnectionRefused(err) {
				if !r.quiet {
					r.quiet = true
					fmt.Fprintf(os.Stderr, "lyntway: the gateway at %s is not reachable; summaries will be sent when it is\n", r.c.Origin)
				}
			} else {
				fmt.Fprintf(os.Stderr, "lyntway: a summary was not reported: %v\n", err)
			}
		} else {
			r.quiet = false
		}
	}
}

func isConnectionRefused(err error) bool {
	s := err.Error()
	return strings.Contains(s, "connection refused") ||
		strings.Contains(s, "connectex: No connection could be made") ||
		strings.Contains(s, "connect: connection refused")
}

func (r *proxyReporter) send(a proxyAttestation) error {
	findings := make([]map[string]any, 0, len(a.Findings))
	for class, count := range a.Findings {
		findings = append(findings, map[string]any{"class": class, "count": count})
	}
	tool := a.Tool
	if tool == "" {
		tool = proxyTool
	}
	body, err := json.Marshal(map[string]any{
		"chain_id": a.Chain,
		"tool":     tool,
		"action": map[string]any{
			"surface":     "model",
			"direction":   a.Direction,
			"method":      a.Method,
			"target":      a.Target,
			"destination": a.Destination,
		},
		"actor":     map[string]any{"type": "agent", "id": tool},
		"decision":  a.Decision,
		"findings":  findings,
		"bytes":     a.Bytes,
		"reference": a.Reference,
	})
	if err != nil {
		return err
	}
	req, err := newAPIRequest(r.c, r.signer, http.MethodPost, "/v1/attest", body, "application/json")
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s answered %d", r.c.Origin, resp.StatusCode)
	}
	return nil
}

// close drains what is queued, briefly. A proxy that hangs on Ctrl-C is a
// proxy somebody kills, and whatever has not gone is in the file.
func (r *proxyReporter) close() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		close(r.queue)
		done := make(chan struct{})
		go func() { r.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
}

// The pid file, and what `lyntway status` says about it.

type proxyPID struct {
	PID      int    `json:"pid"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"`
	Receipts string `json:"receipts"`
	Started  string `json:"started"`
}

func proxyPIDPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".lyntway", "proxy.pid"), nil
}

func writeProxyPID(path string, p proxyPID) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o600)
}

// probeProxy asks a listener to describe itself. Only an answer naming this
// tool counts: the port may have been taken by something else since the
// pid file was written.
func probeProxy(listen string) (map[string]any, bool) {
	client := &http.Client{Timeout: 700 * time.Millisecond}
	resp, err := client.Get("http://" + listen + proxyStatusPath)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	var got map[string]any
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&got) != nil || got["tool"] != proxyTool {
		return nil, false
	}
	return got, true
}

// proxyStatusLine says whether a local model server is fronted, in one
// line. The pid file says a proxy was started; only a live answer from the
// address it named says one is running now.
func proxyStatusLine(pidPath string, probe func(string) (map[string]any, bool)) string {
	const name = "Local models (Ollama, LM Studio)"
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		return fmt.Sprintf("  · %-46s not fronted — `lyntway proxy`", name)
	}
	var pid proxyPID
	if json.Unmarshal(raw, &pid) != nil || pid.Listen == "" {
		return fmt.Sprintf("  ✗ %-46s the pid file at %s is unreadable; run `lyntway proxy` again", name, pidPath)
	}
	got, ok := probe(pid.Listen)
	if !ok {
		return fmt.Sprintf("  ✗ %-46s not running (last started %s on %s); run `lyntway proxy`", name, pid.Started, pid.Listen)
	}
	upstream, _ := got["upstream"].(string)
	reporting, _ := got["reporting"].(bool)
	report := "receipts stay on this machine"
	if reporting {
		report = "counts reported to the account"
	}
	return fmt.Sprintf("  ✓ %-46s proxy on %s fronting %s; %s\n      OPENAI_BASE_URL=http://%s/v1",
		name, pid.Listen, upstream, report, pid.Listen)
}
