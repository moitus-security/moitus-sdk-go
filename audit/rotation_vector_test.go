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

// The contract's rotation: test-audit-1 retires and signs test-audit-2. Its bytes are the
// contract's, and a pinned test-audit-1 takes test-audit-2 in through it, and nothing changed.
func TestTheContractsRotationIsPinned(t *testing.T) {
	raw, err := vectors.Files.ReadFile("audit.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		PublicKey string `json:"public_key"`
		Rotation  struct {
			Key struct {
				ID          string `json:"id"`
				Algorithm   string `json:"algorithm"`
				PublicKey   string `json:"public_key"`
				Since       string `json:"since"`
				RotatedFrom string `json:"rotated_from"`
			} `json:"key"`
			Bytes     string `json:"bytes"`
			Signature string `json:"signature"`
		} `json:"rotation"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	v := file.Rotation
	public, _ := hex.DecodeString(v.Key.PublicKey)
	since, err := time.Parse(TimeFormat, v.Key.Since)
	signature, _ := hex.DecodeString(v.Signature)
	if err != nil || len(public) != 65 || len(signature) == 0 {
		t.Fatalf("the vector: %v", err)
	}
	next := Key{ID: v.Key.ID, Algorithm: v.Key.Algorithm, PublicKey: public, Since: since, RotatedFrom: v.Key.RotatedFrom,
		RotationSignature: signature}
	if hex.EncodeToString(next.RotationBytes()) != v.Bytes {
		t.Fatalf("the rotation's bytes: %x", next.RotationBytes())
	}
	first, _ := hex.DecodeString(file.PublicKey)
	pinned := []Key{{ID: "test-audit-1", Algorithm: Algorithm, PublicKey: first, Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
	got, err := Pin(pinned, []Key{next})
	if err != nil || len(got) != 2 || got[1].ID != "test-audit-2" || got[0].Until == nil || !got[0].Until.Equal(since) {
		t.Fatalf("pinned through the contract's rotation: %+v %v", got, err)
	}
	for name, changed := range map[string]func(*Key){
		"another since":      func(k *Key) { k.Since = k.Since.Add(time.Millisecond) },
		"another public key": func(k *Key) { k.PublicKey = bytes.Clone(first) },
		"another id":         func(k *Key) { k.ID = "test-audit-3" },
		"a signature bit":    func(k *Key) { k.RotationSignature = bytes.Clone(signature); k.RotationSignature[10] ^= 1 },
	} {
		k := next
		changed(&k)
		if _, err := Pin(pinned, []Key{k}); !errors.Is(err, ErrRotation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
