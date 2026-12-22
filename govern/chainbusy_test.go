package govern

import (
	"errors"
	"fmt"
	"testing"

	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// busyLocker refuses every chain as busy, the way the Postgres store does
// when a request cannot get its turn in time.
type busyLocker struct{ *memChainStore }

func (busyLocker) LockChain(string, func(uint64, string, bool) (uint64, string, error)) error {
	return fmt.Errorf("store: chain: %w", ErrChainBusy)
}

// A busy chain reaches the caller as ErrChainBusy, with no signed receipt:
// the HTTP layer turns it into a retryable 503 only if the error survives
// the engine's wrapping.
func TestABusyChainSurfacesAsBusyWithNoReceipt(t *testing.T) {
	signer, err := receipt.GenerateEd25519Signer("test-key-busy")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Config{Signer: signer, ChainStore: busyLocker{&memChainStore{}}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Govern(Request{
		ChainID: "t_busy/c", ReceiptID: "rcpt_busy", Content: []byte("nothing sensitive"),
		Action: receipt.Action{Surface: receipt.SurfacePrimitive, Direction: receipt.DirectionRequest, Method: "POST /v1/govern"},
		Actor:  receipt.Actor{Type: receipt.ActorAgent, ID: "agent_busy"},
	})
	if !errors.Is(err, ErrChainBusy) {
		t.Fatalf("Govern returned %v, want ErrChainBusy", err)
	}
	if res != nil && res.Receipt != nil && res.Receipt.Signature != nil {
		t.Error("a busy chain still returned a signed receipt")
	}
}
