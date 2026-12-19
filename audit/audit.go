// Package audit checks an export of a moitus audit chain with pinned keys alone, without trusting
// moitus's database or its server (moitus-api formats/audit.md, "Checking an export"): each entry
// follows the one before it, the last is the signed head's, the head's signature checks with a
// pinned key within its time, and the chain is never behind the last head checked, unless an
// audit.restored entry since says what a restore of the audit log kept and lost.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/moitus-security/moitus-sdk-go/internal/format"
)

// TimeFormat is how an entry's and a head's times are written: UTC, with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z"

// Hex is bytes written as lowercase hex, as an export writes hashes.
type Hex []byte

func (h Hex) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }

func (h *Hex) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	out, err := hex.DecodeString(s)
	*h = out
	return err
}

// Base64 is bytes written as base64url without padding, as the API writes bytes.
type Base64 []byte

func (b Base64) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.RawURLEncoding.EncodeToString(b))
}

func (b *Base64) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	out, err := base64.RawURLEncoding.DecodeString(s)
	*b = out
	return err
}

// Entry is one entry of a chain, as an export gives it. Object is sealed, in its text form.
type Entry struct {
	Seq          uint64 `json:"seq"`
	At           string `json:"at"`
	Region       string `json:"region"`
	Account      string `json:"account"`
	Organisation string `json:"organisation"`
	Environment  string `json:"environment"`
	Type         string `json:"type"`
	Result       string `json:"result"`
	Error        string `json:"error"`
	Caller       string `json:"caller"`
	ActingAs     string `json:"acting_as"`
	RequestID    string `json:"request_id"`
	Subject      string `json:"subject"`
	KeyVersion   uint32 `json:"key_version"`
	Purpose      string `json:"purpose"`
	Bucket       string `json:"bucket"`
	Object       string `json:"object"`
	// Restored is an audit.restored entry's own fields, and only its.
	Restored *Restored `json:"restored,omitempty"`
	Prev     Hex       `json:"prev"`
	Hash     Hex       `json:"hash"`
}

// TypeRestored is the type of the entry that records a restore of the audit log, accepted by an
// operator (formats/audit.md, "A restored chain").
const TypeRestored = "audit.restored"

// Restored is what an accepted restore kept and lost: the chain's count of restores, this one
// included; up to CheckedSeq, the chain was checked against heads the vault kept; RestoredSeq is
// the last entry the restore kept, and RestoredHash the chain's hash there; SignedSeq is the last
// entry the vault had signed before, and SignedHash the hash it signed. The entries after
// RestoredSeq up to SignedSeq were lost.
type Restored struct {
	Restores     uint64 `json:"restores"`
	CheckedSeq   uint64 `json:"checked_seq"`
	RestoredSeq  uint64 `json:"restored_seq"`
	RestoredHash Hex    `json:"restored_hash"`
	SignedSeq    uint64 `json:"signed_seq"`
	SignedHash   Hex    `json:"signed_hash"`
}

// checkRestored refuses an entry whose type and restored fields do not go together, or whose
// restored fields are not of the contract's shape.
func (e Entry) checkRestored() error {
	r := e.Restored
	switch {
	case (e.Type == TypeRestored) != (r != nil):
		return fmt.Errorf("entry %d: an audit.restored entry, and only it, has restored", e.Seq)
	case r == nil:
		return nil
	case len(r.RestoredHash) != 32 || len(r.SignedHash) != 32 || r.Restores == 0 ||
		r.CheckedSeq > r.RestoredSeq || r.RestoredSeq >= r.SignedSeq || r.RestoredSeq >= e.Seq:
		return fmt.Errorf("entry %d: its restored fields are not a restore's", e.Seq)
	}
	return nil
}

// Chain is whose chain an entry or a head is of.
type Chain struct {
	Region, Account, Organisation, Environment string
}

func (e Entry) chain() Chain { return Chain{e.Region, e.Account, e.Organisation, e.Environment} }

// Hash is an entry's hash after prev (formats/audit.md, "The hash"); nil for an entry with a
// field too long for its length to say, which never chains.
func Hash(e Entry, prev []byte) []byte {
	version := []byte{}
	if e.KeyVersion != 0 {
		version = binary.BigEndian.AppendUint32(nil, e.KeyVersion)
	}
	var more [][]byte
	if r := e.Restored; r != nil {
		more = [][]byte{u64(r.Restores), u64(r.CheckedSeq), u64(r.RestoredSeq), r.RestoredHash, u64(r.SignedSeq), r.SignedHash}
	}
	b := format.Binding("audit-entry",
		prev, binary.BigEndian.AppendUint64(nil, e.Seq), []byte(e.At), []byte(e.Region), []byte(e.Account),
		[]byte(e.Organisation), []byte(e.Environment), []byte(e.Type), []byte(e.Result), []byte(e.Error),
		[]byte(e.Caller), []byte(e.ActingAs), []byte(e.RequestID), []byte(e.Subject), version, []byte(e.Purpose),
		[]byte(e.Bucket), []byte(e.Object))
	if b == nil || !format.Fits(more...) {
		return nil // no hash: a field too long for its length to say
	}
	for _, f := range more {
		b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
		b = append(b, f...)
	}
	sum := sha256.Sum256(b)
	return sum[:]
}

// chains says whether an entry's hash is its own after prev: an entry with no hash never chains.
func chains(e Entry, prev []byte) bool {
	h := Hash(e, prev)
	return h != nil && bytes.Equal(h, e.Hash)
}

func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// Head is a chain's signed head: its last entry's seq and hash, the chain's count of restores,
// when the vault signed them and with which key.
type Head struct {
	Region       string `json:"region"`
	Account      string `json:"account"`
	Organisation string `json:"organisation"`
	Environment  string `json:"environment"`
	Seq          uint64 `json:"seq"`
	Hash         Hex    `json:"hash"`
	Restores     uint64 `json:"restores"`
	SignedAt     string `json:"signed_at"`
	KeyID        string `json:"key_id"`
	Signature    Base64 `json:"signature"`
}

func (h Head) chain() Chain { return Chain{h.Region, h.Account, h.Organisation, h.Environment} }

// Bytes are the bytes a head's signature covers; nil for a head with a field too long for its
// length to say, which no signature covers.
func (h Head) Bytes() []byte {
	return format.Binding("audit-head", []byte(h.Region), []byte(h.Account), []byte(h.Organisation), []byte(h.Environment),
		binary.BigEndian.AppendUint64(nil, h.Seq), h.Hash, u64(h.Restores), []byte(h.SignedAt), []byte(h.KeyID))
}

// Key is a public key that signs heads, as GET /v1/audit/keys publishes it: its algorithm (Ed25519
// or P256), the time it signs from and, once retired, until; a key made by a rotation names the
// key it replaced, and carries that key's signature of the rotation.
type Key struct {
	ID                string     `json:"id"`
	Algorithm         string     `json:"algorithm"`
	PublicKey         Base64     `json:"public_key"` // in its algorithm's form
	Since             time.Time  `json:"since"`
	Until             *time.Time `json:"until,omitempty"`
	RotatedFrom       string     `json:"rotated_from,omitempty"`
	RotationSignature Base64     `json:"rotation_signature,omitempty"`
}

// RotationBytes are the bytes the key a rotation replaced signs: they name the key's algorithm,
// so it is taken in as of that algorithm alone. Nil for a field too long for its length to say.
func (k Key) RotationBytes() []byte {
	return format.Binding("audit-key-rotation", []byte(k.RotatedFrom), []byte(k.ID), []byte(k.Algorithm), k.PublicKey,
		[]byte(k.Since.UTC().Format(TimeFormat)))
}

// The ways keys and exports do not check.
var (
	ErrRotation   = errors.New("a key's rotation does not check with the key it names")
	ErrUnknownKey = errors.New("the head's key is not among the pinned keys")
	ErrSignature  = errors.New("the head's signature does not check")
	ErrKeyTime    = errors.New("the head was signed outside its key's time")
	ErrChain      = errors.New("the chain does not check")
	ErrRollback   = errors.New("the chain was rewritten: its head is behind, or apart from, the last one checked")
	ErrExport     = errors.New("not an export: entries, one per line, then a line with the head")
	// ErrRestore is an audit.restored entry that does not check: of another shape than the
	// contract's, with a count that does not rise, or naming as kept what is not the chain's.
	ErrRestore = errors.New("an audit.restored entry does not check")
)

// Pin takes into the pinned keys every published key a pinned one was rotated to, in order: one
// that names a pinned key in rotated_from, signed by it in its algorithm, and dated after that
// key's own since. The key it replaced then signs only until it. A published key of no rotation
// from a pinned key is left out. Refused: a pinned key, or a rotation to a key, of an algorithm
// this library does not implement or not of its algorithm's form; a rotation whose signature does
// not check; a pinned id published with another public key or algorithm; a second rotation from
// one key, whether the first is pinned already (a pinned key names it, or it is retired at
// another time) or published beside it, so that the private half of a retired key, kept
// anywhere, never forks the keys.
func Pin(pinned, published []Key) ([]Key, error) {
	out := append([]Key(nil), pinned...)
	index := map[string]int{}
	rotated := map[string]bool{}
	for i, k := range out {
		if checkKey(k.Algorithm, k.PublicKey) != nil {
			return nil, fmt.Errorf("%w: the pinned %s is no %s key this library checks", ErrRotation, k.ID, k.Algorithm)
		}
		index[k.ID] = i
		if k.RotatedFrom != "" {
			rotated[k.RotatedFrom] = true
		}
	}
	for _, k := range published {
		if i, ok := index[k.ID]; ok && (!bytes.Equal(out[i].PublicKey, k.PublicKey) || out[i].Algorithm != k.Algorithm) {
			return nil, fmt.Errorf("%w: key %s is published with another public key or algorithm", ErrRotation, k.ID)
		}
	}
	for added := true; added; {
		added = false
		for _, k := range published {
			if _, ok := index[k.ID]; ok || k.RotatedFrom == "" {
				continue
			}
			i, ok := index[k.RotatedFrom]
			if !ok {
				continue
			}
			from := out[i]
			switch {
			case checkKey(k.Algorithm, k.PublicKey) != nil:
				return nil, fmt.Errorf("%w: %s is no %s key this library checks", ErrRotation, k.ID, k.Algorithm)
			case verify(from.Algorithm, from.PublicKey, k.RotationBytes(), k.RotationSignature) != nil:
				return nil, fmt.Errorf("%w: %s from %s", ErrRotation, k.ID, from.ID)
			case rotated[from.ID], from.Until != nil && !from.Until.Equal(k.Since):
				return nil, fmt.Errorf("%w: a second rotation from %s", ErrRotation, from.ID)
			case !k.Since.After(from.Since):
				return nil, fmt.Errorf("%w: %s signs from before %s", ErrRotation, k.ID, from.ID)
			}
			until := k.Since
			out[i].Until = &until
			rotated[from.ID] = true
			k.Until = nil
			out = append(out, k)
			index[k.ID] = len(out) - 1
			added = true
		}
	}
	return out, nil
}

// Verify checks a head's signature with the pinned key its id names, in that key's algorithm,
// signed within that key's time.
func (h Head) Verify(pinned []Key) error {
	for _, k := range pinned {
		if k.ID != h.KeyID {
			continue
		}
		switch err := verify(k.Algorithm, k.PublicKey, h.Bytes(), h.Signature); {
		case errors.Is(err, errKey):
			return fmt.Errorf("%w: key %s is no %s key this library checks", ErrUnknownKey, k.ID, k.Algorithm)
		case err != nil:
			return ErrSignature
		}
		at, err := time.Parse(TimeFormat, h.SignedAt)
		if err != nil || at.Before(k.Since.Truncate(time.Millisecond)) || (k.Until != nil && at.After(*k.Until)) {
			return ErrKeyTime
		}
		return nil
	}
	return fmt.Errorf("%w: %s", ErrUnknownKey, h.KeyID)
}

// Checked is what an export showed once it checked.
type Checked struct {
	Head     Head
	Entries  uint64  // how many entries the export carried
	Restores []Entry // the audit.restored entries it carried, in order
	// Lost: the last head checked was of a line a later restore lost, so only its count was
	// checked (formats/audit.md, "Checking an export", 6).
	Lost bool
}

// VerifyExport checks an export (GET /v1/audit/export: entries as JSON lines, then {"head": …})
// against pinned keys, with nothing else: no database, no server (formats/audit.md, "Checking an
// export"). Its entries follow each other without a gap, each carrying the hash before it and its
// own; each audit.restored entry raises the count and names the chain's own hash at the entry the
// restore kept; the head is the last entry's, with the count so far, and its signature checks.
//
// It starts at the chain's first entry, or right after last, the last head already checked. With
// last, the chain is never behind it nor apart from it (a lower count, an earlier entry, or
// another hash at the same one is a chain rewritten), unless a restore since says so: then the
// export may start after the entry that restore kept, from the prev its entry confirms, and last
// is one of the entries it lost, no later than the last it says was signed; or, when a later
// restore lost that entry, at entry 1, last checked for its count alone.
func VerifyExport(export io.Reader, pinned []Key, last *Head) (Checked, error) {
	if last != nil {
		if err := last.Verify(pinned); err != nil {
			return Checked{}, fmt.Errorf("the last head checked: %w", err)
		}
	}
	var (
		out      Checked
		head     *Head
		chain    Chain
		start    uint64
		seq      uint64
		prev     = make([]byte, 32)
		count    uint64
		anchored bool     // the hash before the first entry is known, not only its prev
		base     uint64   // the seq hashes[0] is the chain's hash at
		hashes   [][]byte // the chain's hashes from base: where a restore may say it kept
		atLast   []byte   // the chain's hash at last's seq, when the export passes it
		next     *Entry   // the audit.restored entry whose count is one above last's
	)
	lines := bufio.NewReader(export)
	for {
		line, err := lines.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if head != nil {
				return Checked{}, fmt.Errorf("%w: a line after the head", ErrExport)
			}
			var probe struct {
				Head *Head `json:"head"`
			}
			if json.Unmarshal(line, &probe) == nil && probe.Head != nil {
				head = probe.Head
			} else {
				var e Entry
				if err := json.Unmarshal(line, &e); err != nil {
					return Checked{}, fmt.Errorf("%w: %v", ErrExport, err)
				}
				if out.Entries == 0 {
					start = e.Seq
					switch {
					case start == 1:
						anchored = true
					case last != nil && start == last.Seq+1:
						prev, count, anchored = last.Hash, last.Restores, true
					case last != nil:
						// After a restore's R: its entry must confirm this prev.
						prev, count = e.Prev, last.Restores
					default:
						return Checked{}, fmt.Errorf("%w: the export starts at entry %d: check it after the head of entry %d", ErrExport, e.Seq, e.Seq-1)
					}
					seq, base, hashes = start-1, start-1, [][]byte{prev}
				}
				if e.Seq != seq+1 || !bytes.Equal(e.Prev, prev) || !chains(e, prev) {
					if last != nil && anchored && start == last.Seq+1 && out.Entries == 0 {
						return Checked{}, fmt.Errorf("%w: entry %d does not follow it", ErrRollback, e.Seq)
					}
					return Checked{}, fmt.Errorf("%w: entry %d", ErrChain, e.Seq)
				}
				if out.Entries > 0 && e.chain() != chain {
					return Checked{}, fmt.Errorf("%w: entry %d is another chain's", ErrChain, e.Seq)
				}
				if err := e.checkRestored(); err != nil {
					return Checked{}, fmt.Errorf("%w: %v", ErrRestore, err)
				}
				if r := e.Restored; r != nil {
					// Kept at or after where this export starts and the last restore: the chain's hash there.
					if r.Restores <= count || r.RestoredSeq < base || !bytes.Equal(hashes[r.RestoredSeq-base], r.RestoredHash) {
						return Checked{}, fmt.Errorf("%w: entry %d", ErrRestore, e.Seq)
					}
					if last != nil && r.Restores == last.Restores+1 {
						kept := e
						next = &kept
					}
					count = r.Restores
					out.Restores = append(out.Restores, e)
					base, hashes = e.Seq, nil
				}
				chain = e.chain()
				seq, prev = e.Seq, e.Hash
				hashes = append(hashes, e.Hash)
				if last != nil && seq == last.Seq {
					atLast = e.Hash
				}
				out.Entries++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return Checked{}, err
		}
	}
	if head == nil {
		return Checked{}, fmt.Errorf("%w: no head", ErrExport)
	}
	if out.Entries == 0 {
		if last != nil {
			seq, prev, count, anchored = last.Seq, last.Hash, last.Restores, true // nothing new since it
		}
		start = seq + 1
	}
	if err := since(last, head, start, anchored, atLast, next, &out); err != nil {
		return Checked{}, err
	}
	if out.Entries > 0 && head.chain() != chain {
		return Checked{}, fmt.Errorf("%w: the head is another chain's", ErrChain)
	}
	if head.Seq != seq || !bytes.Equal(head.Hash, prev) || head.Restores != count {
		return Checked{}, fmt.Errorf("%w: the head is of entry %d with %d restores, the export ends at entry %d with %d",
			ErrChain, head.Seq, head.Restores, seq, count)
	}
	if err := head.Verify(pinned); err != nil {
		return Checked{}, err
	}
	out.Head = *head
	return out, nil
}

// since checks an export against the last head checked: where it starts, and that it neither
// goes back on it nor leaves it, unless a restore since says so (formats/audit.md, "Checking an
// export", 5 and 6).
func since(last, head *Head, start uint64, anchored bool, atLast []byte, next *Entry, out *Checked) error {
	if last == nil {
		if start != 1 {
			return fmt.Errorf("%w: the export starts at entry %d", ErrExport, start)
		}
		return nil
	}
	if head.chain() != last.chain() {
		return fmt.Errorf("%w: the head is another chain's", ErrChain)
	}
	// The chain at last's seq, when the export starts before it, must be last's.
	matches := start == last.Seq+1 || atLast != nil && bytes.Equal(atLast, last.Hash)
	switch {
	case last.Restores > head.Restores:
		return fmt.Errorf("%w: the head has %d restores, the last checked %d", ErrRollback, head.Restores, last.Restores)
	case last.Restores == head.Restores:
		if head.Seq < last.Seq || !matches {
			return ErrRollback
		}
	case next == nil:
		// The restore after last was lost to a later one: from entry 1, last's count alone.
		if start != 1 {
			return fmt.Errorf("%w: a restore since the last head checked: the export starts at entry 1", ErrChain)
		}
		out.Lost = true
	case last.Seq <= next.Restored.RestoredSeq:
		if !anchored || !matches {
			return fmt.Errorf("%w: a restore kept the last head checked, and the chain is not its", ErrRollback)
		}
	default:
		// last was of the entries the restore lost: no later than the last it says was signed.
		r := next.Restored
		if last.Seq > r.SignedSeq || last.Seq == r.SignedSeq && !bytes.Equal(last.Hash, r.SignedHash) {
			return fmt.Errorf("%w: the last head checked is not among the entries a restore lost", ErrRollback)
		}
		if start != r.RestoredSeq+1 && start != 1 {
			return fmt.Errorf("%w: after the restore, the export starts at entry %d", ErrChain, r.RestoredSeq+1)
		}
	}
	return nil
}
