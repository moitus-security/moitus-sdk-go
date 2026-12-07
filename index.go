package moitus

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/moitus-security/moitus-sdk-go/internal/format"
)

// Index is a value's blind index in a field, in its text form (formats/index.md): the version of
// the organisation's index secret, then an HMAC-SHA256 of the value under the field's index key.
// Rows with the same value in a field have the same index, so the account finds them by it
// without opening any; and so the index shows which rows share a value, and a value with few
// possibilities can be guessed by whoever holds the field's index key. The value is hashed exactly
// as given: normalise it (case, spaces) the same way before sealing and before indexing.
func (c *Client) Index(ctx context.Context, field string, value []byte) (string, error) {
	return c.indexAt(ctx, field, 0, value)
}

// IndexAt is a value's index under a given version of the index secret, while it exists: to
// search the rows not yet recomputed after the secret rotated.
func (c *Client) IndexAt(ctx context.Context, field string, version uint32, value []byte) (string, error) {
	if version == 0 {
		return "", &Error{Code: CodeInvalidRequest, Detail: "a version is 1 and up"}
	}
	return c.indexAt(ctx, field, version, value)
}

func (c *Client) indexAt(ctx context.Context, field string, version uint32, value []byte) (string, error) {
	if err := checkField(field); err != nil {
		return "", err
	}
	if err := c.keys.use(field, whole); err != nil {
		return "", err
	}
	k, err := c.indexKey(ctx, field, version)
	if err != nil {
		return "", err
	}
	defer clear(k.key)
	return format.Text(format.Index(k.key, k.version, value)), nil
}

// IndexParts are the indexes of a value's parts (its trigrams, for a partial search), under a
// field of the parts' own, never the whole value's: so a short value's index never equals a
// part's. of is the whole value's field, which is refused as the parts' field, as is any field
// this Client has used for whole values. Each part hashed says more about the value.
func (c *Client) IndexParts(ctx context.Context, of, field string, parts [][]byte) ([]string, error) {
	if of == field {
		return nil, &Error{Code: CodeInvalidRequest, Detail: fmt.Sprintf("parts are indexed under a field of their own, not %q", of)}
	}
	if err := errors.Join(checkField(of), checkField(field)); err != nil {
		return nil, err
	}
	if err := errors.Join(c.keys.use(of, whole), c.keys.use(field, part)); err != nil {
		return nil, err
	}
	k, err := c.indexKey(ctx, field, 0)
	if err != nil {
		return nil, err
	}
	defer clear(k.key)
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = format.Text(format.Index(k.key, k.version, p))
	}
	return out, nil
}

// Trigrams are a text's every run of three characters, each once, in order: the parts of a
// partial search. Normalise the text first, the same way for the rows and the search.
func Trigrams(text string) [][]byte {
	runes := []rune(text)
	var out [][]byte
	seen := map[string]bool{}
	for i := 0; i+3 <= len(runes); i++ {
		t := string(runes[i : i+3])
		if !seen[t] && utf8.ValidString(t) {
			seen[t] = true
			out = append(out, []byte(t))
		}
	}
	return out
}

// indexKey is the field's index key from memory, or borrowed for its lease.
func (c *Client) indexKey(ctx context.Context, field string, version uint32) (indexKey, error) {
	if err := checkField(field); err != nil {
		return indexKey{}, err
	}
	if c.keys.isErased("") {
		return indexKey{}, erasedHere()
	}
	slot := indexSlot{c.region, field, version}
	if k, ok := c.keys.indexer(slot); ok {
		return k, nil
	}
	body := struct {
		Purpose string   `json:"purpose,omitempty"`
		Fields  []string `json:"fields"`
		Version uint32   `json:"version,omitempty"`
	}{c.purpose, []string{field}, version}
	var out struct {
		Items []struct {
			Field     string `json:"field"`
			Version   uint32 `json:"version"`
			Key       string `json:"key"`
			ExpiresAt string `json:"expires_at"`
		}
	}
	if err := c.do(ctx, request{method: "POST", path: "/v1/index-keys", body: body}, &out); err != nil {
		return indexKey{}, err
	}
	if len(out.Items) != 1 {
		return indexKey{}, errors.New("moitus: an answer with another number of index keys than asked")
	}
	it := out.Items[0]
	key, err := base64.RawURLEncoding.DecodeString(it.Key)
	expires, err2 := time.Parse(time.RFC3339Nano, it.ExpiresAt)
	if err != nil || err2 != nil || len(key) != 32 || it.Field != field || it.Version < 1 || (version != 0 && it.Version != version) {
		clear(key)
		return indexKey{}, errors.New("moitus: an index key not as the contract lends it")
	}
	k := &indexKey{key: key, version: it.Version, expires: minTime(expires, c.now().Add(maxLease))}
	c.keys.keepIndexer(slot, k)
	return indexKey{append([]byte(nil), key...), k.version, k.expires}, nil
}
