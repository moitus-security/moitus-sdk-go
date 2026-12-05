// Package audit checks an export of a moitus audit chain with pinned keys alone, without trusting
// moitus's database or its server (moitus-api formats/audit.md, "Checking an export"): each entry
// follows the one before it, the last is the signed head's, the head's signature checks with a
// pinned key within its time, and the chain is never behind the last head checked.
package audit

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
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

// Algorithm is how a head is signed: ECDSA P-256 over the SHA-256 of its bytes, ASN.1 DER.
const Algorithm = "ecdsa-p256-sha256"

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
	Prev         Hex    `json:"prev"`
	Hash         Hex    `json:"hash"`
}

// Chain is whose chain an entry or a head is of.
type Chain struct {
	Region, Account, Organisation, Environment string
}

func (e Entry) chain() Chain { return Chain{e.Region, e.Account, e.Organisation, e.Environment} }

// Hash is an entry's hash after prev (formats/audit.md, "The hash").
func Hash(e Entry, prev []byte) []byte {
	version := []byte{}
	if e.KeyVersion != 0 {
		version = binary.BigEndian.AppendUint32(nil, e.KeyVersion)
	}
	sum := sha256.Sum256(format.Binding("audit-entry",
		prev, binary.BigEndian.AppendUint64(nil, e.Seq), []byte(e.At), []byte(e.Region), []byte(e.Account),
		[]byte(e.Organisation), []byte(e.Environment), []byte(e.Type), []byte(e.Result), []byte(e.Error),
		[]byte(e.Caller), []byte(e.ActingAs), []byte(e.RequestID), []byte(e.Subject), version, []byte(e.Purpose),
		[]byte(e.Bucket), []byte(e.Object)))
	return sum[:]
}

// Head is a chain's signed head: its last entry's seq and hash, when the vault signed them and
// with which key.
type Head struct {
	Region       string `json:"region"`
	Account      string `json:"account"`
	Organisation string `json:"organisation"`
	Environment  string `json:"environment"`
	Seq          uint64 `json:"seq"`
	Hash         Hex    `json:"hash"`
	SignedAt     string `json:"signed_at"`
	KeyID        string `json:"key_id"`
	Signature    Base64 `json:"signature"`
}

func (h Head) chain() Chain { return Chain{h.Region, h.Account, h.Organisation, h.Environment} }

// Bytes are the bytes a head's signature covers.
func (h Head) Bytes() []byte {
	return format.Binding("audit-head", []byte(h.Region), []byte(h.Account), []byte(h.Organisation), []byte(h.Environment),
		binary.BigEndian.AppendUint64(nil, h.Seq), h.Hash, []byte(h.SignedAt), []byte(h.KeyID))
}

// Key is a public key that signs heads, as GET /v1/audit/keys publishes it: the time it signs
// from and, once retired, until; a key made by a rotation names the key it replaced, and carries
// that key's signature of the rotation.
type Key struct {
	ID                string     `json:"id"`
	Algorithm         string     `json:"algorithm"`
	PublicKey         Base64     `json:"public_key"` // the uncompressed point
	Since             time.Time  `json:"since"`
	Until             *time.Time `json:"until,omitempty"`
	RotatedFrom       string     `json:"rotated_from,omitempty"`
	RotationSignature Base64     `json:"rotation_signature,omitempty"`
}

// RotationBytes are the bytes the key a rotation replaced signs.
func (k Key) RotationBytes() []byte {
	return format.Binding("audit-key-rotation", []byte(k.RotatedFrom), []byte(k.ID), k.PublicKey,
		[]byte(k.Since.UTC().Format(TimeFormat)))
}

func (k Key) public() (*ecdsa.PublicKey, error) {
	if k.Algorithm != Algorithm {
		return nil, fmt.Errorf("key %s is no %s key", k.ID, Algorithm)
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k.PublicKey)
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
)

// Pin takes into the pinned keys every published key a pinned one was rotated to, in order: one
// that names a pinned key in rotated_from, signed by it, and dated after that key's own since.
// The key it replaced then signs only until it. A published key of no rotation from a pinned key
// is left out. Refused: a rotation whose signature does not check; a pinned id published with
// another public key; a second rotation from one key, whether the first is pinned already (a
// pinned key names it, or it is retired at another time) or published beside it, so that the
// private half of a retired key, kept anywhere, never forks the keys.
func Pin(pinned, published []Key) ([]Key, error) {
	out := append([]Key(nil), pinned...)
	index := map[string]int{}
	rotated := map[string]bool{}
	for i, k := range out {
		index[k.ID] = i
		if k.RotatedFrom != "" {
			rotated[k.RotatedFrom] = true
		}
	}
	for _, k := range published {
		if i, ok := index[k.ID]; ok && !bytes.Equal(out[i].PublicKey, k.PublicKey) {
			return nil, fmt.Errorf("%w: key %s is published with another public key", ErrRotation, k.ID)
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
			public, err := from.public()
			sum := sha256.Sum256(k.RotationBytes())
			switch {
			case err != nil || k.Algorithm != Algorithm:
				return nil, fmt.Errorf("%w: %s from %s: no %s key", ErrRotation, k.ID, from.ID, Algorithm)
			case !ecdsa.VerifyASN1(public, sum[:], k.RotationSignature):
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

// Verify checks a head's signature with the pinned key its id names, signed within that key's
// time.
func (h Head) Verify(pinned []Key) error {
	for _, k := range pinned {
		if k.ID != h.KeyID {
			continue
		}
		public, err := k.public()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnknownKey, err)
		}
		sum := sha256.Sum256(h.Bytes())
		if !ecdsa.VerifyASN1(public, sum[:], h.Signature) {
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

// Checked is what an export showed once it checked: its head, to keep as the next check's last,
// and how many entries it carried.
type Checked struct {
	Head    Head
	Entries uint64
}

// VerifyExport checks an export (GET /v1/audit/export: entries as JSON lines, then {"head": …})
// against pinned keys alone. It starts at the chain's first entry, or right after last, the last
// head already checked; with last, a head of an earlier entry, or another hash at the same one, is
// a chain that was rewritten (ErrRollback).
func VerifyExport(export io.Reader, pinned []Key, last *Head) (Checked, error) {
	if last != nil {
		if err := last.Verify(pinned); err != nil {
			return Checked{}, fmt.Errorf("the last head checked: %w", err)
		}
	}
	seq, prev := uint64(0), make([]byte, 32)
	var out Checked
	var head *Head
	var chain Chain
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
				if out.Entries == 0 && e.Seq != 1 {
					if last == nil || e.Seq != last.Seq+1 {
						return Checked{}, fmt.Errorf("%w: the export starts at entry %d: check it after the head of entry %d", ErrExport, e.Seq, e.Seq-1)
					}
					seq, prev = last.Seq, last.Hash
				}
				if e.Seq != seq+1 || !bytes.Equal(e.Prev, prev) || !bytes.Equal(Hash(e, prev), e.Hash) {
					if last != nil && seq == last.Seq && out.Entries == 0 {
						return Checked{}, fmt.Errorf("%w: entry %d does not follow it", ErrRollback, e.Seq)
					}
					return Checked{}, fmt.Errorf("%w: entry %d", ErrChain, e.Seq)
				}
				if out.Entries > 0 && e.chain() != chain {
					return Checked{}, fmt.Errorf("%w: entry %d is another chain's", ErrChain, e.Seq)
				}
				chain = e.chain()
				seq, prev = e.Seq, e.Hash
				out.Entries++
				if last != nil && seq == last.Seq && !bytes.Equal(prev, last.Hash) {
					return Checked{}, fmt.Errorf("%w: entry %d has another hash", ErrRollback, seq)
				}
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
	if out.Entries == 0 && last != nil {
		seq, prev = last.Seq, last.Hash
	}
	if last != nil {
		if head.chain() != last.chain() {
			return Checked{}, fmt.Errorf("%w: the head is another chain's", ErrChain)
		}
		if head.Seq < last.Seq || (head.Seq == last.Seq && !bytes.Equal(head.Hash, last.Hash)) {
			return Checked{}, ErrRollback
		}
	}
	if out.Entries > 0 && head.chain() != chain {
		return Checked{}, fmt.Errorf("%w: the head is another chain's", ErrChain)
	}
	if head.Seq != seq || !bytes.Equal(head.Hash, prev) {
		return Checked{}, fmt.Errorf("%w: the head is of entry %d, the export ends at entry %d", ErrChain, head.Seq, seq)
	}
	if err := head.Verify(pinned); err != nil {
		return Checked{}, err
	}
	out.Head = *head
	return out, nil
}
