package format

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/moitus-security/moitus-api/formats/vectors"
)

type owner struct {
	Region, Environment, Account, Organisation, Subject string
}

func (o owner) owner() Owner { return Owner(o) }

func load(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := vectors.Files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The value and index bindings are the contract's bytes.
func TestTheBindingsAreTheContracts(t *testing.T) {
	var file struct {
		Cases []struct {
			Context    string `json:"context"`
			Owner      owner  `json:"owner"`
			Field      string `json:"field"`
			KeyVersion uint32 `json:"key_version"`
			Binding    string `json:"binding"`
		} `json:"cases"`
	}
	load(t, "binding.json", &file)
	checked := 0
	for _, c := range file.Cases {
		var got []byte
		switch c.Context {
		case "value":
			got = ValueBinding(c.Owner.owner(), c.Field)
		case "index":
			got = IndexBinding(c.Owner.owner(), c.Field, c.KeyVersion)
		default:
			continue
		}
		checked++
		if hex.EncodeToString(got) != c.Binding {
			t.Errorf("%s: %x, not the contract's %s", c.Context, got, c.Binding)
		}
	}
	if checked < 3 {
		t.Fatalf("only %d cases checked", checked)
	}
}

// Every valid value seals to the contract's bytes and opens back; every invalid one is refused
// with the contract's name, and gives nothing of itself.
func TestTheValuesAreTheContracts(t *testing.T) {
	var file struct {
		Valid []struct {
			Description string `json:"description"`
			DataKey     string `json:"data_key"`
			KeyID       string `json:"key_id"`
			ValueKey    string `json:"value_key"`
			Nonce       string `json:"nonce"`
			Owner       owner  `json:"owner"`
			Field       string `json:"field"`
			Plaintext   string `json:"plaintext"`
			Sealed      string `json:"sealed"`
			SealedText  string `json:"sealed_text"`
		} `json:"valid"`
		Invalid []struct {
			Description string `json:"description"`
			DataKey     string `json:"data_key"`
			Owner       owner  `json:"owner"`
			Field       string `json:"field"`
			Sealed      string `json:"sealed"`
			Error       string `json:"error"`
		} `json:"invalid"`
	}
	load(t, "value.json", &file)
	if len(file.Valid) == 0 || len(file.Invalid) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range file.Valid {
		key := unhex(t, c.DataKey)
		if vk, err := ValueKey(key); err != nil || hex.EncodeToString(vk) != c.ValueKey {
			t.Errorf("%s: the value key %x %v", c.Description, vk, err)
		}
		sealed, err := SealWithNonce(key, unhex(t, c.KeyID), c.Owner.owner(), c.Field, unhex(t, c.Plaintext), unhex(t, c.Nonce))
		if err != nil || hex.EncodeToString(sealed) != c.Sealed || Text(sealed) != c.SealedText {
			t.Errorf("%s: sealed %x %v", c.Description, sealed, err)
		}
		region, id, err := Header(sealed)
		if err != nil || region != c.Owner.Region || hex.EncodeToString(id) != c.KeyID {
			t.Errorf("%s: its header %s %x %v", c.Description, region, id, err)
		}
		fromText, err := FromText(c.SealedText)
		if err != nil || !bytes.Equal(fromText, sealed) {
			t.Errorf("%s: its text form", c.Description)
		}
		plain, err := Open(key, c.Owner.owner(), c.Field, sealed)
		if err != nil || hex.EncodeToString(plain) != c.Plaintext {
			t.Errorf("%s: opened %x %v", c.Description, plain, err)
		}
	}
	for _, c := range file.Invalid {
		plain, err := Open(unhex(t, c.DataKey), c.Owner.owner(), c.Field, unhex(t, c.Sealed))
		if err == nil || err.Error() != c.Error || plain != nil {
			t.Errorf("%s: %v, not %s", c.Description, err, c.Error)
		}
	}
}

// Each index key and index is the contract's.
func TestTheIndexesAreTheContracts(t *testing.T) {
	var file struct {
		Cases []struct {
			Description string `json:"description"`
			IndexSecret string `json:"index_secret"`
			Owner       owner  `json:"owner"`
			Field       string `json:"field"`
			Version     uint32 `json:"version"`
			IndexKey    string `json:"index_key"`
			Value       string `json:"value"`
			Index       string `json:"index"`
			IndexText   string `json:"index_text"`
		} `json:"cases"`
	}
	load(t, "index.json", &file)
	if len(file.Cases) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range file.Cases {
		key, err := IndexKey(unhex(t, c.IndexSecret), c.Owner.owner(), c.Field, c.Version)
		if err != nil || hex.EncodeToString(key) != c.IndexKey {
			t.Errorf("%s: the index key %x %v", c.Description, key, err)
		}
		index := Index(key, c.Version, unhex(t, c.Value))
		if hex.EncodeToString(index) != c.Index || Text(index) != c.IndexText {
			t.Errorf("%s: the index %x", c.Description, index)
		}
	}
}

// A field of moitus's own, or of another shape, is never bound; nor an owner the contract refuses.
func TestNothingTheContractRefusesIsSealed(t *testing.T) {
	o := Owner{"us", "live", "acc_7m2kq9x4c8v1w6tb3hzd", "org_5r8n2f6j1p9s4y7kc3ga", ""}
	key, id := make([]byte, 32), make([]byte, 16)
	for _, field := range []string{"moitus.audit.object", "", "a b", string(make([]byte, 129))} {
		if _, err := Seal(key, id, o, field, []byte("x")); err == nil {
			t.Errorf("field %q sealed", field)
		}
	}
	bad := o
	bad.Subject = "ana"
	if _, err := Seal(key, id, bad, "patients.phone", []byte("x")); err == nil {
		t.Error("a subject of another shape sealed")
	}
	a, _ := Seal(key, id, o, "patients.phone", []byte("x"))
	b, _ := Seal(key, id, o, "patients.phone", []byte("x"))
	if bytes.Equal(a, b) {
		t.Error("two seals of one value are the same bytes: the nonce is not fresh")
	}
	if _, err := Open(key, o, "patients.phone", a[:len(a)-1]); !errors.Is(err, ErrDoesNotOpen) {
		t.Errorf("a value cut by a byte: %v", err)
	}
}

// A field longer than its two-byte length can say binds nothing (nil), as moitus refuses it: its
// length is never written modulo 65536.
func TestAFieldTooLongBindsNothing(t *testing.T) {
	if Binding("audit-head", make([]byte, 0xffff)) == nil {
		t.Error("a field of 65,535 bytes")
	}
	if b := Binding("audit-head", []byte("us"), make([]byte, 0x10000)); b != nil {
		t.Errorf("a field of 65,536 bytes bound as %d bytes", len(b))
	}
}

// An index key is derived only for an owner and a field that Seal and Open take: one too long
// for its binding to say would share its key with every other such owner.
func TestNoIndexKeyForAnOwnerOrFieldSealRefuses(t *testing.T) {
	var v struct {
		Cases []struct {
			IndexSecret string `json:"index_secret"`
			Owner       owner  `json:"owner"`
			Field       string `json:"field"`
			Version     uint32 `json:"version"`
		} `json:"cases"`
	}
	load(t, "index.json", &v)
	c := v.Cases[0]
	secret := unhex(t, c.IndexSecret)
	long := c.Owner.owner()
	long.Region = strings.Repeat("u", 0x10000)
	if _, err := IndexKey(secret, long, c.Field, c.Version); err == nil {
		t.Error("an index key for a region of 65,536 bytes")
	}
	for _, field := range []string{strings.Repeat("f", 0x10000), "", "moitus.own"} {
		if _, err := IndexKey(secret, c.Owner.owner(), field, c.Version); err == nil {
			t.Errorf("an index key for field %.20q", field)
		}
	}
	if _, err := IndexKey(secret, c.Owner.owner(), c.Field, c.Version); err != nil {
		t.Errorf("the contract's index key: %v", err)
	}
}
