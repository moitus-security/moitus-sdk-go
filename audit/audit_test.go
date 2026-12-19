package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/moitus-security/moitus-api/formats/vectors"
)

type vectorChain struct {
	Description string  `json:"description"`
	Entries     []Entry `json:"entries"`
	Head        struct {
		Head
		Bytes     string `json:"bytes"`
		Signature string `json:"signature"`
	} `json:"head"`
}

func contract(t *testing.T) (chains []vectorChain, pinned []Key, other Entry) {
	t.Helper()
	raw, err := vectors.Files.ReadFile("audit.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Key          contractKey           `json:"key"`
		Chains       []vectorChain         `json:"chains"`
		OtherAccount struct{ Entry Entry } `json:"other_account"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for i := range file.Chains {
		if file.Chains[i].Head.Head.Signature, err = hex.DecodeString(file.Chains[i].Head.Signature); err != nil {
			t.Fatal(err)
		}
	}
	return file.Chains, []Key{file.Key.key(t)}, file.OtherAccount.Entry
}

// contractKey is a key of the contract's vectors: as GET /v1/audit/keys publishes it, its public
// key in hex.
type contractKey struct {
	ID          string `json:"id"`
	Algorithm   string `json:"algorithm"`
	PublicKey   string `json:"public_key"`
	Since       string `json:"since"`
	RotatedFrom string `json:"rotated_from"`
}

func (c contractKey) key(t *testing.T) Key {
	t.Helper()
	public, err := hex.DecodeString(c.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	since, err := time.Parse(TimeFormat, c.Since)
	if err != nil {
		t.Fatal(err)
	}
	return Key{ID: c.ID, Algorithm: c.Algorithm, PublicKey: public, Since: since, RotatedFrom: c.RotatedFrom}
}

func exportOf(entries []Entry, head Head) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, e := range entries {
		enc.Encode(e)
	}
	enc.Encode(map[string]Head{"head": head})
	return b.Bytes()
}

// The contract's chains hash and sign as it says, and their exports check with its key alone; the
// first entry as another account's has another hash.
func TestTheContractsChainsCheck(t *testing.T) {
	chains, pinned, other := contract(t)
	if len(chains) != 2 {
		t.Fatalf("%d chains", len(chains))
	}
	for _, c := range chains {
		prev := make([]byte, 32)
		for _, e := range c.Entries {
			if !bytes.Equal(Hash(e, prev), e.Hash) || !bytes.Equal(e.Prev, prev) {
				t.Errorf("%s: entry %d's hash", c.Description, e.Seq)
			}
			prev = e.Hash
		}
		if hex.EncodeToString(c.Head.Head.Bytes()) != c.Head.Bytes {
			t.Errorf("%s: the head's bytes", c.Description)
		}
		checked, err := VerifyExport(bytes.NewReader(exportOf(c.Entries, c.Head.Head)), pinned, nil)
		if err != nil || checked.Entries != uint64(len(c.Entries)) || checked.Head.Seq != c.Head.Seq {
			t.Errorf("%s: %+v %v", c.Description, checked, err)
		}
	}
	if !bytes.Equal(Hash(other, make([]byte, 32)), other.Hash) || bytes.Equal(other.Hash, chains[0].Entries[0].Hash) {
		t.Error("the entry of another account")
	}
}

// An entry changed, removed or put in between, a head of another chain, another key or another
// time, or a chain behind the last head checked, does not check.
func TestAnExportThatWasChangedDoesNotCheck(t *testing.T) {
	chains, pinned, _ := contract(t)
	entries, head := chains[0].Entries, chains[0].Head.Head
	verify := func(entries []Entry, head Head, last *Head) error {
		_, err := VerifyExport(bytes.NewReader(exportOf(entries, head)), pinned, last)
		return err
	}
	changed := append([]Entry(nil), entries...)
	changed[1].Purpose = "billing"
	if err := verify(changed, head, nil); !errors.Is(err, ErrChain) {
		t.Errorf("an entry changed: %v", err)
	}
	removed := append(append([]Entry(nil), entries[:2]...), entries[3:]...)
	if err := verify(removed, head, nil); !errors.Is(err, ErrChain) {
		t.Errorf("an entry removed: %v", err)
	}
	if err := verify(entries[:4], head, nil); !errors.Is(err, ErrChain) {
		t.Errorf("the last entry cut: %v", err)
	}
	other := head
	other.Account = "acc_0000000000000000000a"
	if err := verify(entries, other, nil); err == nil {
		t.Error("a head of another account")
	}
	late := head
	late.SignedAt = "2026-11-30T10:00:00.000Z"
	if err := verify(entries, late, nil); err == nil {
		t.Error("a head re-dated")
	}
	if err := verify(entries, head, nil); err != nil {
		t.Fatal(err)
	}
	// Checked once, the next export goes on after its head; one behind it is a rollback.
	if _, err := VerifyExport(bytes.NewReader(exportOf(nil, head)), pinned, &head); err != nil {
		t.Errorf("nothing new: %v", err)
	}
	behind := chains[0].Head.Head
	behind.Seq = 4
	behind.Hash = entries[3].Hash
	if _, err := VerifyExport(bytes.NewReader(exportOf(nil, behind)), pinned, &head); err == nil {
		t.Error("a head behind the last checked")
	}
	if _, err := VerifyExport(bytes.NewReader(exportOf(entries[2:], head)), pinned, nil); !errors.Is(err, ErrExport) {
		t.Errorf("an export from entry 3 with no head before it: %v", err)
	}
	if _, err := VerifyExport(bytes.NewReader([]byte("{}\nnot json\n")), pinned, nil); !errors.Is(err, ErrExport) {
		t.Errorf("not an export: %v", err)
	}
	if err := verify(entries, head, nil); err != nil {
		t.Fatal(err)
	}
	if err := head.Verify(nil); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("no key pinned: %v", err)
	}
	// The key names its algorithm; another one, or one this library does not implement, checks
	// nothing.
	for _, algorithm := range []string{"none", "", "ml-dsa-65", Ed25519} {
		k := pinned[0]
		k.Algorithm = algorithm
		if err := head.Verify([]Key{k}); !errors.Is(err, ErrUnknownKey) {
			t.Errorf("test-audit-1 as %q: %v", algorithm, err)
		}
	}
}

// signer is a key that signs heads, Ed25519: the contract's vectors check P-256.
type signer struct {
	key  Key
	priv ed25519.PrivateKey
}

func newSigner(t *testing.T, id string, since time.Time) signer {
	t.Helper()
	public, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{Key{ID: id, Algorithm: Ed25519, PublicKey: Base64(public), Since: since}, priv}
}

func sign(t *testing.T, priv ed25519.PrivateKey, b []byte) []byte {
	t.Helper()
	return ed25519.Sign(priv, b)
}

// rotate makes next the key from was rotated to: signed by from, from's until its since.
func rotate(t *testing.T, from *signer, next signer) Key {
	t.Helper()
	k := next.key
	k.RotatedFrom = from.key.ID
	k.RotationSignature = sign(t, from.priv, k.RotationBytes())
	until := k.Since
	from.key.Until = &until
	return k
}

func (s signer) head(t *testing.T, at time.Time) Head {
	t.Helper()
	h := Head{Region: "us", Account: "acc_7m2kq9x4c8v1w6tb3hzd", Environment: "live", Seq: 1, Hash: make([]byte, 32),
		SignedAt: at.UTC().Format(TimeFormat), KeyID: s.key.ID}
	h.Signature = sign(t, s.priv, h.Bytes())
	return h
}

// A key pinned once takes in each key it was rotated to, from the published keys alone; nothing
// else is pinned, and a retired key's private half never forks the keys.
func TestARotatedKeyIsPinnedThroughTheKeyItReplaced(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	one := newSigner(t, "audit-us-1", day)
	pinned := []Key{one.key}
	two := newSigner(t, "audit-us-2", day.Add(24*time.Hour))
	three := newSigner(t, "audit-us-3", day.Add(48*time.Hour))
	twoKey := rotate(t, &one, two)
	threeKey := rotate(t, &two, three)

	got, err := Pin(pinned, []Key{one.key, twoKey, threeKey})
	if err != nil || len(got) != 3 || got[1].ID != two.key.ID || got[2].ID != three.key.ID {
		t.Fatalf("pinned: %+v %v", got, err)
	}
	if !got[0].Until.Equal(twoKey.Since) || !got[1].Until.Equal(threeKey.Since) || got[2].Until != nil {
		t.Errorf("each retired key's time: %+v", got)
	}
	if err := three.head(t, day.Add(49*time.Hour)).Verify(got); err != nil {
		t.Errorf("a head of the newest key: %v", err)
	}
	if err := one.head(t, day.Add(25*time.Hour)).Verify(got); !errors.Is(err, ErrKeyTime) {
		t.Errorf("a head of the first key after its rotation: %v", err)
	}
	if err := one.head(t, day.Add(time.Hour)).Verify(got); err != nil {
		t.Errorf("a head of the first key in its time: %v", err)
	}

	stranger := newSigner(t, "audit-us-9", day.Add(24*time.Hour))
	forged := rotate(t, &stranger, newSigner(t, "audit-us-4", day.Add(72*time.Hour)))
	forged.RotatedFrom = one.key.ID
	if _, err := Pin(pinned, []Key{forged}); !errors.Is(err, ErrRotation) {
		t.Errorf("a rotation the pinned key did not sign: %v", err)
	}
	if got, err := Pin(pinned, []Key{stranger.key, threeKey}); err != nil || len(got) != 1 {
		t.Errorf("keys of no rotation from a pinned key: %+v %v", got, err)
	}
	swapped := pinned[0]
	swapped.PublicKey = two.key.PublicKey
	if _, err := Pin(pinned, []Key{swapped}); !errors.Is(err, ErrRotation) {
		t.Errorf("a pinned key swapped: %v", err)
	}
	early := one
	if _, err := Pin(pinned, []Key{rotate(t, &early, newSigner(t, "audit-us-6", day.Add(-time.Hour)))}); !errors.Is(err, ErrRotation) {
		t.Errorf("a rotation before the key it replaces: %v", err)
	}

	// The retired key's private half, kept in an old backup, signs a second rotation: refused
	// beside the first, after the first is pinned, and against the time the first retired it at.
	forkFrom := one
	fork := rotate(t, &forkFrom, newSigner(t, "audit-us-5", day.Add(30*time.Hour)))
	if _, err := Pin(pinned, []Key{twoKey, fork}); !errors.Is(err, ErrRotation) {
		t.Errorf("two rotations from one key: %v", err)
	}
	if _, err := Pin(got, []Key{fork}); !errors.Is(err, ErrRotation) {
		t.Errorf("a second rotation from a key whose rotation is pinned: %v", err)
	}
	unretired := []Key{one.key, twoKey}
	unretired[0].Until = nil
	if _, err := Pin(unretired, []Key{fork}); !errors.Is(err, ErrRotation) {
		t.Errorf("a second rotation from a key a pinned key names: %v", err)
	}
	retired := []Key{got[0]}
	if _, err := Pin(retired, []Key{fork}); !errors.Is(err, ErrRotation) {
		t.Errorf("a rotation from a key retired at another time: %v", err)
	}
	if again, err := Pin(retired, []Key{twoKey}); err != nil || len(again) != 2 {
		t.Errorf("the rotation a retired key was retired by: %+v %v", again, err)
	}
}

// Pin keeps no key that checks nothing: a pinned key of an algorithm this library does not
// implement, or not of its form, is refused with everything it pins, and so is a pinned key's id
// published again under another algorithm or public key.
func TestPinRefusesAKeyThatChecksNothing(t *testing.T) {
	_, pinned, _ := contract(t)
	first := pinned[0]
	if got, err := Pin([]Key{first}, nil); err != nil || len(got) != 1 {
		t.Fatalf("the contract's key, pinned: %+v %v", got, err)
	}
	for name, changed := range map[string]func(*Key){
		"of algorithm none":    func(k *Key) { k.Algorithm = "none" },
		"named Ed25519":        func(k *Key) { k.Algorithm = Ed25519 },
		"the Ed25519 identity": func(k *Key) { k.Algorithm, k.PublicKey = Ed25519, append([]byte{1}, make([]byte, 31)...) },
		"a point off the curve": func(k *Key) {
			k.PublicKey = append(bytes.Clone(k.PublicKey[:64]), k.PublicKey[64]^1)
		},
		"with no public key": func(k *Key) { k.PublicKey = nil },
	} {
		bad := first
		changed(&bad)
		if _, err := Pin([]Key{bad}, nil); !errors.Is(err, ErrRotation) {
			t.Errorf("a pinned key %s: %v", name, err)
		}
		if _, err := Pin([]Key{first}, []Key{bad}); !errors.Is(err, ErrRotation) {
			t.Errorf("the pinned key published again, %s: %v", name, err)
		}
	}
}

// A head checks only with a signature that checks: any signature its key refuses, of whatever
// form, is ErrSignature, never a head that checks; a head too long for its format to say checks
// with no signature.
func TestAHeadFailsClosed(t *testing.T) {
	chains, pinned, _ := contract(t)
	h := chains[0].Head.Head
	for name, sig := range map[string][]byte{
		"empty":                 nil,
		"a byte after its DER":  append(bytes.Clone(h.Signature), 0),
		"64 bytes, not DER":     make([]byte, 64),
		"a signature truncated": h.Signature[:len(h.Signature)-1],
	} {
		changed := h
		changed.Signature = sig
		if err := changed.Verify(pinned); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	long := h
	long.KeyID = pinned[0].ID
	long.Region = strings.Repeat("u", 0x10000)
	if long.Bytes() != nil {
		t.Error("a head with a field of 65,536 bytes has bytes")
	}
	if err := long.Verify(pinned); !errors.Is(err, ErrSignature) {
		t.Errorf("a head too long for its format: %v", err)
	}
}

// An entry with a field too long for its length to say, a restore's hash among them, has no hash
// (nil), and so never chains.
func TestAnEntryTooLongForItsFormatHasNoHash(t *testing.T) {
	chains, _, _ := contract(t)
	e := chains[0].Entries[0]
	long := e
	long.Purpose = strings.Repeat("p", 0x10000)
	if Hash(long, make([]byte, 32)) != nil {
		t.Error("an entry with a purpose of 65,536 bytes has a hash")
	}
	restored := e
	restored.Restored = &Restored{RestoredHash: make([]byte, 0x10000)}
	if Hash(restored, make([]byte, 32)) != nil {
		t.Error("an entry with a restored hash of 65,536 bytes has a hash")
	}
}
