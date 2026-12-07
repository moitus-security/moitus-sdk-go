package moitustest

import (
	"encoding/base64"
	"errors"
	"net/http"
	"unicode/utf8"

	"github.com/moitus-security/moitus-sdk-go"
	"github.com/moitus-security/moitus-sdk-go/internal/format"
)

func (f *Fake) indexKeys(w http.ResponseWriter, body []byte) {
	var in struct {
		Purpose string   `json:"purpose"`
		Fields  []string `json:"fields"`
		Version *uint32  `json:"version"`
	}
	if strict(body, &in) != nil || len(in.Fields) < 1 || len(in.Fields) > 1000 || (in.Version != nil && *in.Version < 1) || !purpose(in.Purpose) {
		problem(w, 400, moitus.CodeInvalidRequest, "1 to 1,000 fields, a version from 1, a purpose of a-z, 0-9, _, . and -")
		return
	}
	version := uint32(len(f.secrets))
	if in.Version != nil {
		version = *in.Version
	}
	if version > uint32(len(f.secrets)) {
		problem(w, 404, moitus.CodeNotFound, "no such version of the index secret")
		return
	}
	type item struct {
		Field     string `json:"field"`
		Version   uint32 `json:"version"`
		Key       string `json:"key"`
		ExpiresAt string `json:"expires_at"`
	}
	var out struct {
		Items []item `json:"items"`
	}
	for _, field := range in.Fields {
		if format.CheckField(field) != nil {
			problem(w, 400, moitus.CodeInvalidRequest, "a field of A-Z, a-z, 0-9, ., _ and -, not moitus's own")
			return
		}
		key, err := format.IndexKey(f.secrets[version-1], f.owner(""), field, version)
		if err != nil {
			problem(w, 500, moitus.CodeServerError, "")
			return
		}
		out.Items = append(out.Items, item{field, version, b64(key), f.opts.Now().Add(f.opts.Lease).UTC().Format(timeFormat)})
		f.loan(w, Loan{Type: "index_key.lend", Field: field, Purpose: in.Purpose, Result: "ok"})
	}
	answer(w, 200, out)
}

// purpose says whether a loan's purpose is absent or of the contract's shape.
func purpose(p string) bool { return p == "" || purposePattern.MatchString(p) }

const timeFormat = "2006-01-02T15:04:05.000Z07:00"

func (f *Fake) sealValues(w http.ResponseWriter, body []byte) {
	var in struct {
		Purpose string `json:"purpose"`
		Items   []struct {
			Subject *string `json:"subject"`
			Field   string  `json:"field"`
			Text    *string `json:"text"`
			Bytes   *string `json:"bytes"`
		} `json:"items"`
	}
	if strict(body, &in) != nil || len(in.Items) < 1 || len(in.Items) > 1000 || !purpose(in.Purpose) {
		problem(w, 400, moitus.CodeInvalidRequest, "1 to 1,000 items, a purpose of a-z, 0-9, _, . and -")
		return
	}
	type item struct {
		Sealed string     `json:"sealed,omitempty"`
		Error  *itemError `json:"error,omitempty"`
	}
	var out struct {
		Items []item `json:"items"`
	}
	for _, it := range in.Items {
		s := ""
		if it.Subject != nil {
			s = *it.Subject
		}
		var value []byte
		switch {
		case it.Text != nil && it.Bytes == nil:
			value = []byte(*it.Text)
		case it.Bytes != nil && it.Text == nil:
			b, err := base64.RawURLEncoding.DecodeString(*it.Bytes)
			if err != nil {
				problem(w, 400, moitus.CodeInvalidRequest, "bytes in base64url without padding")
				return
			}
			value = b
		default:
			problem(w, 400, moitus.CodeInvalidRequest, "exactly one of text and bytes")
			return
		}
		if (s != "" && !format.SubjectID(s)) || format.CheckField(it.Field) != nil || len(value) > 1<<20 {
			problem(w, 400, moitus.CodeInvalidRequest, "a subject's id, a field not moitus's own, a value of at most 1 MiB")
			return
		}
		if e := f.subjectError(s); e != nil {
			out.Items = append(out.Items, item{Error: e})
			continue
		}
		k := f.newKey(s)
		sealed, err := format.Seal(k.key, k.id, k.owner, it.Field, value)
		if err != nil {
			problem(w, 500, moitus.CodeServerError, "")
			return
		}
		out.Items = append(out.Items, item{Sealed: format.Text(sealed)})
		f.loan(w, Loan{Type: "value.seal", Subject: s, Field: it.Field, Purpose: in.Purpose, Result: "ok"})
	}
	answer(w, 200, out)
}

func (f *Fake) openValues(w http.ResponseWriter, body []byte) {
	var in struct {
		Purpose string `json:"purpose"`
		Items   []struct {
			Sealed  string  `json:"sealed"`
			Field   string  `json:"field"`
			Subject *string `json:"subject"`
		} `json:"items"`
	}
	if strict(body, &in) != nil || len(in.Items) < 1 || len(in.Items) > 1000 || !purpose(in.Purpose) {
		problem(w, 400, moitus.CodeInvalidRequest, "1 to 1,000 items, a purpose of a-z, 0-9, _, . and -")
		return
	}
	type item struct {
		Text  *string    `json:"text,omitempty"`
		Bytes *string    `json:"bytes,omitempty"`
		Error *itemError `json:"error,omitempty"`
	}
	var out struct {
		Items []item `json:"items"`
	}
	for _, it := range in.Items {
		s := ""
		if it.Subject != nil {
			s = *it.Subject
		}
		if (s != "" && !format.SubjectID(s)) || format.CheckField(it.Field) != nil {
			problem(w, 400, moitus.CodeInvalidRequest, "a subject's id, a field not moitus's own")
			return
		}
		plain, code := f.openValue(it.Sealed, it.Field, s)
		result := "ok"
		if code != "" {
			result = string(code)
			out.Items = append(out.Items, item{Error: &itemError{Code: code}})
		} else if utf8.Valid(plain) {
			t := string(plain)
			out.Items = append(out.Items, item{Text: &t})
		} else {
			b := b64(plain)
			out.Items = append(out.Items, item{Bytes: &b})
		}
		f.loan(w, Loan{Type: "value.open", Subject: s, Field: it.Field, Purpose: in.Purpose, Result: result})
	}
	answer(w, 200, out)
}

// openValue opens a sealed value as moitus does (formats/value.md, "Opening"); mu held.
func (f *Fake) openValue(text, field, subjectID string) ([]byte, moitus.Code) {
	raw, err := format.FromText(text)
	if err != nil {
		return nil, moitus.CodeUnknownFormat
	}
	region, id, err := format.Header(raw)
	switch {
	case errors.Is(err, format.ErrUnknownFormat):
		return nil, moitus.CodeUnknownFormat
	case err != nil:
		return nil, moitus.CodeMalformed
	case region != f.opts.Region:
		return nil, moitus.CodeWrongRegion
	}
	k, ok := f.dataKeys[string(id)]
	switch {
	case !ok && f.gone[string(id)]:
		return nil, moitus.CodeErased
	case !ok:
		return nil, moitus.CodeDoesNotOpen
	case k.owner.Subject != subjectID:
		return nil, moitus.CodeWrongSubject
	}
	plain, err := format.Open(k.key, k.owner, field, raw)
	if err != nil {
		return nil, moitus.CodeDoesNotOpen
	}
	return plain, ""
}
