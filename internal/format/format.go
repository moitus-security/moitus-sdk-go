// Package format is what moitus and its libraries write, byte by byte (moitus-api formats/): the
// binding, the sealed value and the blind index. Nothing is ever bound that the contract's
// patterns refuse, and every refusal is one of the contract's names.
package format

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The ways a sealed value is refused (formats/README.md, "A refusal is named").
var (
	ErrUnknownFormat = errors.New("unknown_format")
	ErrMalformed     = errors.New("malformed")
	ErrDoesNotOpen   = errors.New("does_not_open")
)

// Owner is where a key or a sealed value belongs. Subject is empty for an organisation's own.
type Owner struct {
	Region, Environment, Account, Organisation, Subject string
}

var (
	regionPattern       = regexp.MustCompile(`^[a-z0-9-]{1,16}$`)
	accountPattern      = regexp.MustCompile(`^acc_[0-9a-z]{20}$`)
	organisationPattern = regexp.MustCompile(`^org_[0-9a-z]{20}$`)
	subjectPattern      = regexp.MustCompile(`^sub_[0-9a-z]{20}$`)
	fieldPattern        = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// SubjectID says whether s is a subject's id as moitus issues it.
func SubjectID(s string) bool { return subjectPattern.MatchString(s) }

// Check refuses an owner any field of which the contract's patterns do not allow.
func (o Owner) Check() error {
	switch {
	case !regionPattern.MatchString(o.Region):
		return fmt.Errorf("region %q is not a region's name", o.Region)
	case o.Environment != "test" && o.Environment != "live":
		return fmt.Errorf("environment %q is neither test nor live", o.Environment)
	case !accountPattern.MatchString(o.Account):
		return fmt.Errorf("account %q is not an account's id", o.Account)
	case !organisationPattern.MatchString(o.Organisation):
		return fmt.Errorf("organisation %q is not an organisation's id", o.Organisation)
	case o.Subject != "" && !subjectPattern.MatchString(o.Subject):
		return fmt.Errorf("subject %q is not a subject's id", o.Subject)
	}
	return nil
}

// CheckField refuses a field the contract's pattern does not allow, and moitus's own.
func CheckField(field string) error {
	if !fieldPattern.MatchString(field) {
		return fmt.Errorf("field %q is not 1 to 128 characters of A-Z, a-z, 0-9, ., _ and -", field)
	}
	if strings.HasPrefix(field, "moitus.") {
		return fmt.Errorf("field %q: a field starting with moitus. is moitus's own", field)
	}
	return nil
}

// Fits says whether every field is short enough for its two-byte length.
func Fits(fields ...[]byte) bool {
	for _, f := range fields {
		if len(f) > 0xffff {
			return false
		}
	}
	return true
}

func lp(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

// Binding is formats/binding.md: the label, the context, then each field, each length-prefixed.
// Nil when a field is longer than its two-byte length can say (65,535 bytes): such a field binds
// nothing, and nothing is signed or sealed under it.
func Binding(context string, fields ...[]byte) []byte {
	if !Fits(fields...) {
		return nil
	}
	out := lp([]byte("moitus-binding/1"))
	out = append(out, lp([]byte(context))...)
	for _, f := range fields {
		out = append(out, lp(f)...)
	}
	return out
}

// ValueBinding is a sealed value's binding (context value).
func ValueBinding(o Owner, field string) []byte {
	return Binding("value", []byte(o.Region), []byte(o.Environment), []byte(o.Account), []byte(o.Organisation),
		[]byte(o.Subject), []byte(field))
}

// IndexBinding is an index key's binding (context index).
func IndexBinding(o Owner, field string, version uint32) []byte {
	return Binding("index", []byte(o.Region), []byte(o.Environment), []byte(o.Account), []byte(o.Organisation),
		[]byte(field), binary.BigEndian.AppendUint32(nil, version))
}

// ---- sealed values (formats/value.md) ----

const (
	nonceSize = 12
	keyIDSize = 16
	tagSize   = 16
)

var magic = []byte{'M', 'V', 1}

// ValueKey is the key a value is sealed under, derived from its data key.
func ValueKey(dataKey []byte) ([]byte, error) {
	if len(dataKey) != 32 {
		return nil, errors.New("a data key is 32 bytes")
	}
	return hkdf.Key(sha256.New, dataKey, nil, "moitus-value/1", 32)
}

func header(region string, keyID []byte) []byte {
	h := append([]byte{}, magic...)
	h = append(h, byte(len(region)))
	h = append(h, region...)
	return append(h, keyID...)
}

// Seal seals a value for its owner and field under a data key (its id given), with a fresh nonce.
func Seal(dataKey, keyID []byte, o Owner, field string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return SealWithNonce(dataKey, keyID, o, field, plaintext, nonce)
}

// SealWithNonce seals with the nonce given: for the contract's vectors only, a nonce is never
// chosen.
func SealWithNonce(dataKey, keyID []byte, o Owner, field string, plaintext, nonce []byte) ([]byte, error) {
	if err := o.Check(); err != nil {
		return nil, err
	}
	if err := CheckField(field); err != nil {
		return nil, err
	}
	if len(keyID) != keyIDSize || len(nonce) != nonceSize {
		return nil, errors.New("a key id is 16 bytes and a nonce 12")
	}
	aead, err := valueAEAD(dataKey)
	if err != nil {
		return nil, err
	}
	h := header(o.Region, keyID)
	out := append(append([]byte{}, h...), nonce...)
	return aead.Seal(out, nonce, plaintext, append(ValueBinding(o, field), h...)), nil
}

func valueAEAD(dataKey []byte) (cipher.AEAD, error) {
	key, err := ValueKey(dataKey)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Header is what a sealed value's header says: the region it was sealed in and its data key's id.
// It refuses what is not a sealed value of version 1 (unknown_format) and lengths out of range
// (malformed).
func Header(sealed []byte) (region string, keyID []byte, err error) {
	if len(sealed) < len(magic) || string(sealed[:2]) != "MV" || sealed[2] != 1 {
		return "", nil, ErrUnknownFormat
	}
	if len(sealed) < 4 {
		return "", nil, ErrMalformed
	}
	n := int(sealed[3])
	if n == 0 || n > 16 || len(sealed) < 4+n+keyIDSize+nonceSize+tagSize {
		return "", nil, ErrMalformed
	}
	return string(sealed[4 : 4+n]), append([]byte{}, sealed[4+n:4+n+keyIDSize]...), nil
}

// Open opens a value for the owner and field the caller expects, under its data key. A value that
// does not open there gives nothing of itself (does_not_open).
func Open(dataKey []byte, o Owner, field string, sealed []byte) ([]byte, error) {
	region, _, err := Header(sealed)
	if err != nil {
		return nil, err
	}
	if region != o.Region || o.Check() != nil || CheckField(field) != nil {
		return nil, ErrDoesNotOpen
	}
	aead, err := valueAEAD(dataKey)
	if err != nil {
		return nil, ErrDoesNotOpen
	}
	h := 4 + len(region) + keyIDSize
	plain, err := aead.Open(nil, sealed[h:h+nonceSize], sealed[h+nonceSize:], append(ValueBinding(o, field), sealed[:h]...))
	if err != nil {
		return nil, ErrDoesNotOpen
	}
	return plain, nil
}

// Text is a sealed value's text form: base64url without padding, starting with TVYB.
func Text(sealed []byte) string { return base64.RawURLEncoding.EncodeToString(sealed) }

// FromText reads a sealed value's text form; anything else is unknown_format.
func FromText(text string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return nil, ErrUnknownFormat
	}
	return b, nil
}

// ---- the blind index (formats/index.md) ----

// IndexKey derives a field's index key from an index secret's version. Only moitus holds the
// secret; the library is lent the keys, and derives none itself but in tests. Only for an owner
// and a field Seal takes, so each binding says its owner and field.
func IndexKey(secret []byte, o Owner, field string, version uint32) ([]byte, error) {
	if err := o.Check(); err != nil {
		return nil, err
	}
	if err := CheckField(field); err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, secret, nil, string(IndexBinding(o, field, version)), 32)
}

// Index is uint32 version || HMAC-SHA256(index key, value).
func Index(indexKey []byte, version uint32, value []byte) []byte {
	m := hmac.New(sha256.New, indexKey)
	m.Write(value)
	return m.Sum(binary.BigEndian.AppendUint32(nil, version))
}
