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

type rotationVector struct {
	Key       contractKey  `json:"key"`
	Bytes     string       `json:"bytes"`
	Signature string       `json:"signature"`
	Head      contractHead `json:"head"`
	Refused   []struct {
		Description string      `json:"description"`
		Key         contractKey `json:"key"`
		Signature   string      `json:"signature"`
	} `json:"refused"`
}

func contractRotation(t *testing.T) (Key, rotationVector) {
	t.Helper()
	raw, err := vectors.Files.ReadFile("audit.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Key      contractKey    `json:"key"`
		Rotation rotationVector `json:"rotation"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Rotation.Refused) != 9 {
		t.Fatalf("the contract's rotation: %v", err)
	}
	return file.Key.key(t), file.Rotation
}

// published is a rotation's next key as GET /v1/audit/keys publishes it, with its rotation's
// signature.
func published(t *testing.T, k contractKey, signatureHex string) Key {
	t.Helper()
	next := k.key(t)
	next.RotationSignature, _ = hex.DecodeString(signatureHex)
	return next
}

// The contract's rotation: test-audit-1, a P-256 key, retires and signs test-audit-2, an Ed25519
// key. Its bytes are the contract's, they name the next key's algorithm, and a pinned
// test-audit-1 takes test-audit-2 in through it, and nothing changed; the head test-audit-2 signed
// then checks with it, and with no other.
func TestTheContractsRotationIsPinned(t *testing.T) {
	first, v := contractRotation(t)
	next := published(t, v.Key, v.Signature)
	if hex.EncodeToString(next.RotationBytes()) != v.Bytes {
		t.Fatalf("the rotation's bytes: %x", next.RotationBytes())
	}
	if first.Algorithm != P256 || next.Algorithm != Ed25519 {
		t.Fatalf("the rotation is from %s to %s", first.Algorithm, next.Algorithm)
	}
	pinned := []Key{first}
	got, err := Pin(pinned, []Key{next})
	if err != nil || len(got) != 2 || got[1].ID != "test-audit-2" || got[0].Until == nil || !got[0].Until.Equal(next.Since) {
		t.Fatalf("pinned through the contract's rotation: %+v %v", got, err)
	}
	head := v.Head.head(t)
	if err := head.Verify(got); err != nil {
		t.Errorf("the head test-audit-2 signed: %v", err)
	}
	if err := head.Verify(pinned); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("the head test-audit-2 signed, with test-audit-1 alone: %v", err)
	}
	changedHead := head
	changedHead.Seq++
	if err := changedHead.Verify(got); !errors.Is(err, ErrSignature) {
		t.Errorf("a head of another entry, by test-audit-2: %v", err)
	}
	for name, changed := range map[string]func(*Key){
		"another since":      func(k *Key) { k.Since = k.Since.Add(time.Millisecond) },
		"another public key": func(k *Key) { k.PublicKey = bytes.Repeat([]byte{7}, 32) },
		"another id":         func(k *Key) { k.ID = "test-audit-3" },
		"another algorithm":  func(k *Key) { k.Algorithm = P256 },
		"a signature bit":    func(k *Key) { k.RotationSignature = bytes.Clone(k.RotationSignature); k.RotationSignature[10] ^= 1 },
	} {
		k := next
		changed(&k)
		if _, err := Pin(pinned, []Key{k}); !errors.Is(err, ErrRotation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every rotation the contract refuses is refused: one signed over bytes that do not name the next
// key's algorithm, one to a key of an algorithm this library does not implement, one to a key not
// of its algorithm's form.
func TestTheContractsRefusedRotationsAreRefused(t *testing.T) {
	first, v := contractRotation(t)
	for _, c := range v.Refused {
		if _, err := Pin([]Key{first}, []Key{published(t, c.Key, c.Signature)}); !errors.Is(err, ErrRotation) {
			t.Errorf("%s: %v", c.Description, err)
		}
	}
}
