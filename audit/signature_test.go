package audit

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

// A P-256 signature checks only in its one encoding: strict DER, nothing after it, no needless
// zero, s at most (n - 1) / 2; an Ed25519 one only as its 64 bytes; a key of any other algorithm
// or form checks nothing.
func TestASignatureChecksInItsKeysAlgorithmAndOneEncodingAlone(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	public, _ := key.PublicKey.Bytes()
	message := []byte("a head's bytes")
	digest := sha256.Sum256(message)
	r, s, _ := ecdsa.Sign(rand.Reader, key, digest[:])
	n := elliptic.P256().Params().N
	if s.Cmp(halfOrder) > 0 {
		s.Sub(n, s)
	}
	der := func(r, s *big.Int) []byte { b, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s}); return b }
	good := der(r, s)
	if err := verify(P256, public, message, good); err != nil {
		t.Fatalf("P-256: %v", err)
	}
	padded := append([]byte{0x30, good[1] + 1, 0x02, good[3] + 1, 0x00}, good[4:]...)
	for name, sig := range map[string][]byte{
		"n - s":                    der(r, new(big.Int).Sub(n, s)),
		"r and s side by side":     append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...),
		"a byte after its DER":     append(append([]byte(nil), good...), 0),
		"a needless zero before r": padded,
		"empty":                    nil,
	} {
		if err := verify(P256, public, message, sig); err != errSignature {
			t.Errorf("P-256, %s: %v", name, err)
		}
	}
	edPublic, edPrivate, _ := ed25519.GenerateKey(rand.Reader)
	if err := verify(Ed25519, edPublic, message, ed25519.Sign(edPrivate, message)); err != nil {
		t.Errorf("Ed25519: %v", err)
	}
	if err := verify(Ed25519, edPublic, message, good); err != errSignature {
		t.Errorf("Ed25519 with a P-256 signature: %v", err)
	}
	for name, c := range map[string]struct {
		algorithm string
		public    []byte
	}{
		"none": {"none", public}, "ml-dsa-65": {"ml-dsa-65", public}, "a P-256 key named ed25519": {Ed25519, public},
		"an Ed25519 key named P-256": {P256, edPublic},
		"a compressed point":         {P256, elliptic.MarshalCompressed(elliptic.P256(), key.X, key.Y)},
	} {
		if err := verify(c.algorithm, c.public, message, good); err != errKey {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An Ed25519 key that is not the canonical encoding of a point, or is a point of small order,
// checks nothing: crypto/ed25519 alone takes both, and a key of small order checks a signature
// made without its private half, (R the identity, S zero), for most messages.
func TestAnEd25519KeyOfSmallOrderOrNonCanonicalChecksNothing(t *testing.T) {
	unhex := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	forged := append(unhex("01"+strings.Repeat("00", 31)), make([]byte, 32)...)
	for name, public := range map[string]string{
		"the identity":                   "01" + strings.Repeat("00", 31),
		"the identity, y + p":            "ee" + strings.Repeat("ff", 30) + "7f",
		"the point of order 2, (0, -1)":  "ec" + strings.Repeat("ff", 30) + "7f",
		"the point of order 4, (√-1, 0)": strings.Repeat("00", 32),
		"a point of order 8":             "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"y = 3 written as y + p":         "f0" + strings.Repeat("ff", 30) + "7f",
		"y = 3 written as y + p, x odd":  "f0" + strings.Repeat("ff", 31),
		"not a point: y with no x on it": "02" + strings.Repeat("00", 31),
	} {
		if err := verify(Ed25519, unhex(public), []byte("a head"), forged); err != errKey {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := checkKey(Ed25519, unhex("03"+strings.Repeat("00", 31))); err != nil {
		t.Errorf("y = 3, canonical and of full order: %v", err)
	}
}

// Nothing is checked over bytes too long for their format to say (nil): not even a signature of
// no bytes at all.
func TestNoSignatureCoversNil(t *testing.T) {
	edPublic, edPrivate, _ := ed25519.GenerateKey(rand.Reader)
	if err := verify(Ed25519, edPublic, nil, ed25519.Sign(edPrivate, nil)); err != errSignature {
		t.Errorf("nil checked: %v", err)
	}
}
