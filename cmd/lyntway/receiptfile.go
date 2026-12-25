package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/lynt-x-global/lyntway-tools/govern"
	"github.com/lynt-x-global/lyntway-tools/receipt"
)

// The receipt files `proxy`, `guard` and `up` write, and the order things
// reach the disk in.
//
// # The defects this replaced (review of 23 Dec 2026)
//
// The engine assigns a receipt's sequence number and saved chain.json
// inside Govern; the line was appended to the file afterwards, under a
// different lock. Two requests on one chain could therefore be numbered
// 16 and 17 and written 17 then 16, and lyntway-verify -chain then
// reported the file as broken: "position 16 has seq 17, expected 16".
// Three runs in thirty failed under 100-200 parallel requests. A crash
// between the save and the append left chain.json one ahead of the file,
// a permanent gap that reads as a deleted receipt.
//
// So now: one lock per chain is held across issuing and writing, which
// makes file order sequence order; chain.json is advanced only after the
// line is on disk (writeFirstStore); and a file is repaired on open — a
// line cut short by a crash is moved aside, and a chain.json left behind
// the file is brought forward to it. Forward only: moving chain.json
// back to the file would hide a deleted tail behind reused numbers.

// writeFirstStore holds each chain's new position until the receipt that
// produced it has been written, then saves it.
//
// The engine calls SaveChain as part of issuing. Saved straight through, a
// crash before the append left the stored position past the last receipt
// on disk. Held here, a crash leaves the position at the last receipt
// written, and the next start continues from there.
type writeFirstStore struct {
	inner govern.ChainStore

	mu      sync.Mutex
	pending map[string]chainPos
}

type chainPos struct {
	next uint64
	head string
}

func newWriteFirstStore(inner govern.ChainStore) *writeFirstStore {
	return &writeFirstStore{inner: inner, pending: map[string]chainPos{}}
}

func (s *writeFirstStore) LoadChain(chainID string) (uint64, string, bool, error) {
	s.mu.Lock()
	p, ok := s.pending[chainID]
	s.mu.Unlock()
	if ok {
		return p.next, p.head, true, nil
	}
	return s.inner.LoadChain(chainID)
}

func (s *writeFirstStore) SaveChain(chainID string, nextSeq uint64, head string) error {
	s.mu.Lock()
	s.pending[chainID] = chainPos{nextSeq, head}
	s.mu.Unlock()
	return nil
}

// commit saves the chain's pending position, once its receipt is written.
func (s *writeFirstStore) commit(chainID string) error {
	s.mu.Lock()
	p, ok := s.pending[chainID]
	delete(s.pending, chainID)
	s.mu.Unlock()
	if !ok {
		return nil
	}
	return s.inner.SaveChain(chainID, p.next, p.head)
}

// chainLocks is one mutex per chain, held across issuing a receipt and
// writing it.
type chainLocks struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (c *chainLocks) of(chainID string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locks == nil {
		c.locks = map[string]*sync.Mutex{}
	}
	m := c.locks[chainID]
	if m == nil {
		m = &sync.Mutex{}
		c.locks[chainID] = m
	}
	return m
}

// receiptAt is where a receipt's line sits in its file. off is -1 when it
// was not written.
type receiptAt struct {
	off int64
	n   int
}

// appendReceipt writes one receipt as a line at the end of f and says where.
// The caller holds the chain's lock, so nothing else appends meanwhile.
func appendReceipt(f *os.File, r *receipt.Receipt) (receiptAt, error) {
	encoded, err := json.Marshal(r)
	if err != nil {
		return receiptAt{off: -1}, err
	}
	off, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return receiptAt{off: -1}, err
	}
	line := append(encoded, '\n')
	if _, err := f.Write(line); err != nil {
		return receiptAt{off: -1}, err
	}
	return receiptAt{off: off, n: len(encoded)}, nil
}

// repairReceiptFile makes a receipt file safe to append to and returns its
// last complete receipt, or nil if it has none. chainID, when set, is the
// chain the file holds; empty accepts any.
//
// A file that does not end in a newline either ends in a line a crash cut
// short, or in a whole receipt whose newline alone was lost. Appended to
// as it is, the next receipt would be glued onto it and both would be
// unreadable. A tail that parses as a receipt of this chain is kept and
// given its newline: it is a receipt chain.json may already count, and
// moving it aside read afterwards as a deleted receipt (review, 23 Dec
// 2026). Anything else is moved to a file beside it, named for the time,
// and the file is cut back to its last complete line. Moved rather than
// deleted: it is a fragment somebody may want to see.
func repairReceiptFile(path, chainID string, warn io.Writer) (*receipt.Receipt, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		cut := bytes.LastIndexByte(data, '\n') + 1
		var tail receipt.Receipt
		if json.Unmarshal(data[cut:], &tail) == nil && tail.ID != "" && (chainID == "" || tail.Chain.ID == chainID) {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return nil, err
			}
			_, werr := f.Write([]byte{'\n'})
			if cerr := f.Close(); werr == nil {
				werr = cerr
			}
			if werr != nil {
				return nil, fmt.Errorf("ending the last line of %s: %w", path, werr)
			}
			fmt.Fprintf(warn, "lyntway: %s ended in a complete receipt with no newline after it; the newline was added and the receipt kept\n", path)
			return &tail, nil
		}
		aside := fmt.Sprintf("%s.partial-%d", path, time.Now().UnixNano())
		if err := os.WriteFile(aside, data[cut:], 0o600); err != nil {
			return nil, fmt.Errorf("moving aside the incomplete last line of %s: %w", path, err)
		}
		if err := os.Truncate(path, int64(cut)); err != nil {
			return nil, fmt.Errorf("cutting the incomplete last line from %s: %w", path, err)
		}
		fmt.Fprintf(warn, "lyntway: %s ended in a line that is not a receipt, most likely a write that did not finish; it was moved to %s and the file now ends at its last complete receipt\n", path, aside)
		data = data[:cut]
	}
	lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if len(bytes.TrimSpace(lines[i])) == 0 {
			continue
		}
		var r receipt.Receipt
		if err := json.Unmarshal(lines[i], &r); err != nil {
			// A complete line that is not a receipt is damage, not a cut
			// write. Left for the verifier to report; nothing here guesses
			// what the chain's position should be.
			return nil, nil
		}
		return &r, nil
	}
	return nil, nil
}

// reconcileChain brings a stored chain position forward to the last receipt
// in the file, when the file is ahead: a receipt written and a crash before
// chain.json caught up. Never backward — a stored position past the file's
// last receipt means receipts are missing from the file, and continuing
// from the stored position is what lets a verifier see that.
func reconcileChain(store govern.ChainStore, last *receipt.Receipt, chainID string, warn io.Writer) error {
	if last == nil || last.Chain.ID != chainID {
		return nil
	}
	next, _, found, err := store.LoadChain(chainID)
	if err != nil {
		return err
	}
	if found && next >= last.Chain.Seq+1 {
		return nil
	}
	head, err := receipt.Digest(last)
	if err != nil {
		return err
	}
	if found {
		fmt.Fprintf(warn, "lyntway: chain %s: the file holds seq %d and the stored position was %d; continuing after the file's last receipt\n", chainID, last.Chain.Seq, next)
	}
	return store.SaveChain(chainID, last.Chain.Seq+1, head)
}
