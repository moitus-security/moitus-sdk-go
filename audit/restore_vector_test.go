package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/moitus-security/moitus-api/formats/vectors"
)

type contractHead struct {
	Head
	Bytes     string `json:"bytes"`
	Signature string `json:"signature"`
}

func (c contractHead) head(t *testing.T) Head {
	t.Helper()
	h := c.Head
	var err error
	if h.Signature, err = hex.DecodeString(c.Signature); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(h.Bytes()) != c.Bytes {
		t.Errorf("the head of entry %d, count %d: its bytes are not the contract's", h.Seq, h.Restores)
	}
	return h
}

type restoreVectors struct {
	Restored []struct {
		Description string       `json:"description"`
		Entries     []Entry      `json:"entries"`
		Head        contractHead `json:"head"`
		Before      contractHead `json:"before"`
	} `json:"restored"`
	Refused []struct {
		Description string        `json:"description"`
		Last        *contractHead `json:"last"`
		Entries     []Entry       `json:"entries"`
		Head        contractHead  `json:"head"`
	} `json:"refused"`
}

func contractRestores(t *testing.T) restoreVectors {
	t.Helper()
	raw, err := vectors.Files.ReadFile("audit.json")
	if err != nil {
		t.Fatal(err)
	}
	var v restoreVectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Restored) != 3 || len(v.Refused) != 12 {
		t.Fatalf("the contract's restores: %v", err)
	}
	return v
}

// The contract's restored chains check from their first entry, and from the head signed before
// each restore, the export starting where the contract says (formats/audit.md, "Checking an
// export", 6); a head of a line a later restore lost is checked for its count alone.
func TestTheContractsRestoresCheck(t *testing.T) {
	chains, keys, _ := contract(t)
	heads := []Head{chains[0].Head.Head}
	v := contractRestores(t)
	for _, c := range v.Restored {
		checked, err := VerifyExport(bytes.NewReader(exportOf(c.Entries, c.Head.head(t))), keys, nil)
		if err != nil {
			t.Errorf("%s, from entry 1: %v", c.Description, err)
		}
		if len(checked.Restores) != 1 || checked.Head.Restores != c.Head.Restores || checked.Lost {
			t.Errorf("%s: checked %+v", c.Description, checked)
		}
	}
	for _, c := range []struct {
		what string
		last Head
		from int
		i    int
		lost bool
	}{
		{"a head of the entries lost, from R+1", v.Restored[0].Before.head(t), 3, 0, false},
		{"the account's head before an empty backup, from entry 1", v.Restored[1].Before.head(t), 0, 1, false},
		{"a head of count 1 after the second restore's R", v.Restored[2].Before.head(t), 4, 2, false},
		{"a head of count 0 whose audit.restored entry was lost", heads[0], 0, 2, true},
	} {
		r := v.Restored[c.i]
		checked, err := VerifyExport(bytes.NewReader(exportOf(r.Entries[c.from:], r.Head.head(t))), keys, &c.last)
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
		if checked.Lost != c.lost {
			t.Errorf("%s: lost %v", c.what, checked.Lost)
		}
	}
	// From anywhere else after a restore, nothing confirms the first entry's prev.
	before := v.Restored[0].Before.head(t)
	for _, from := range []int{2, 4} {
		r := v.Restored[0]
		if _, err := VerifyExport(bytes.NewReader(exportOf(r.Entries[from:], r.Head.head(t))), keys, &before); err == nil {
			t.Errorf("an export after a restore from entry %d checked", from+1)
		}
	}
}

// Every export the contract says to refuse is refused, each for its own reason.
func TestTheContractsRefusedExportsAreRefused(t *testing.T) {
	_, keys, _ := contract(t)
	want := map[string]error{
		"a head whose count is below the last head's":                                     ErrRollback,
		"an audit.restored entry whose count does not rise":                               ErrRestore,
		"a restored_hash that is not the chain's hash at R":                               ErrRestore,
		"checked_seq after restored_seq":                                                  ErrRestore,
		"restored_seq not before signed_seq":                                              ErrRestore,
		"a head whose count is not its last audit.restored entry's":                       ErrChain,
		"a head of the lost line at signed_seq with another hash than signed_hash":        ErrRollback,
		"an audit.restored entry without restored":                                        ErrRestore,
		"restored on an entry of another type":                                            ErrRestore,
		"a head whose ECDSA signature has n - s, the same signature but for its encoding": ErrSignature,
		"a head whose ECDSA signature is r and s side by side, not DER":                   ErrSignature,
		"a head whose ECDSA signature has a third INTEGER inside its SEQUENCE":            ErrSignature,
	}
	for _, c := range contractRestores(t).Refused {
		var last *Head
		if c.Last != nil {
			h := c.Last.head(t)
			last = &h
		}
		_, err := VerifyExport(bytes.NewReader(exportOf(c.Entries, c.Head.head(t))), keys, last)
		w, ok := want[c.Description]
		if !ok {
			t.Errorf("a refused case this test does not know: %s", c.Description)
		}
		if !errors.Is(err, w) {
			t.Errorf("%s: %v, not %v", c.Description, err, w)
		}
	}
}

// sealHead signs a chain's head as its last entry's, with count restores.
func (s signer) sealHead(t *testing.T, entries []Entry, restores uint64) Head {
	t.Helper()
	e := entries[len(entries)-1]
	h := Head{Region: e.Region, Account: e.Account, Organisation: e.Organisation, Environment: e.Environment, Seq: e.Seq,
		Hash: e.Hash, Restores: restores, SignedAt: "2026-12-05T10:00:00.000Z", KeyID: s.key.ID}
	h.Signature = sign(t, s.priv, h.Bytes())
	return h
}

// rechain gives entries their prev and hash again, from entry 1.
func rechain(entries []Entry) []Entry {
	prev := make([]byte, 32)
	for i := range entries {
		entries[i].Prev = prev
		entries[i].Hash = Hash(entries[i], prev)
		prev = entries[i].Hash
	}
	return entries
}

// A second audit.restored entry must raise the count the first set: one that repeats it is
// refused, one that raises it checks.
func TestARestoresCountOnlyRises(t *testing.T) {
	s := newSigner(t, "test-restores", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	first := contractRestores(t).Restored[0]
	for _, c := range []struct {
		restores uint64
		want     error
	}{{1, ErrRestore}, {2, nil}} {
		entries := append([]Entry(nil), first.Entries...)
		again := entries[4]
		again.Seq, again.Restored = 7, &Restored{Restores: c.restores, CheckedSeq: 5, RestoredSeq: 6,
			RestoredHash: entries[5].Hash, SignedSeq: 7, SignedHash: make([]byte, 32)}
		entries = rechain(append(entries, again))
		_, err := VerifyExport(bytes.NewReader(exportOf(entries, s.sealHead(t, entries, c.restores))), []Key{s.key}, nil)
		if !errors.Is(err, c.want) {
			t.Errorf("a second restore counted %d: %v, not %v", c.restores, err, c.want)
		}
	}
}
