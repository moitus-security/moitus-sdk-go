package audit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"

	"filippo.io/edwards25519"
)

// The algorithms a key that signs heads carries (moitus-api formats/README.md, "Signatures"). A
// head and a rotation name a key, never an algorithm: each is checked in its key's algorithm alone.
const (
	Ed25519 = "ed25519"
	P256    = "ecdsa-p256-sha256"
)

var (
	errKey       = errors.New("a key of an algorithm this library does not implement, or not of its form")
	errSignature = errors.New("a signature that does not check")
)

// halfOrder is (n - 1) / 2: the highest s a P-256 signature carries.
var halfOrder = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// checkKey says whether public is a key of algorithm, in its form: for Ed25519, the canonical
// encoding of a point not of small order; for P-256, the uncompressed point on the curve.
func checkKey(algorithm string, public []byte) error {
	switch algorithm {
	case Ed25519:
		// crypto/ed25519 takes any encoding of any point: a y at or above p reads as y - p, and a
		// key of small order checks signatures made without its private half.
		p, err := new(edwards25519.Point).SetBytes(public)
		if err == nil && bytes.Equal(p.Bytes(), public) &&
			new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 0 {
			return nil
		}
	case P256:
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), public); err == nil {
			return nil
		}
	}
	return errKey
}

// verify checks sig, of message, with public, a key of algorithm, in its one encoding: an Ed25519
// signature with S below L, a P-256 one as strict DER with s at most (n - 1) / 2. A nil message
// is bytes too long for their format to say, which nothing signs.
func verify(algorithm string, public, message, sig []byte) error {
	if err := checkKey(algorithm, public); err != nil {
		return err
	}
	if message == nil {
		return errSignature
	}
	if algorithm == Ed25519 {
		// crypto/ed25519 verifies as RFC 8032, 5.1.7: S below L, and R compared as encoded.
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(public, message, sig) {
			return errSignature
		}
		return nil
	}
	var v struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &v)
	if err != nil || len(rest) != 0 || v.R.Sign() <= 0 || v.S.Sign() <= 0 || v.S.Cmp(halfOrder) > 0 {
		return errSignature
	}
	if again, err := asn1.Marshal(v); err != nil || string(again) != string(sig) {
		return errSignature
	}
	key, _ := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), public)
	digest := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(key, digest[:], sig) {
		return errSignature
	}
	return nil
}
