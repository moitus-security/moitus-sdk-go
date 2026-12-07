package moitus

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/moitus-security/moitus-sdk-go/internal/format"
)

// maxItems is the most items one request carries.
const maxItems = 1000

// apiKey is a data key as /v1/data-keys answers it, or why it was refused.
type apiKey struct {
	KeyID        string  `json:"key_id"`
	Key          string  `json:"key"`
	Region       string  `json:"region"`
	Environment  string  `json:"environment"`
	Account      string  `json:"account"`
	Organisation string  `json:"organisation"`
	Subject      *string `json:"subject"`
	ExpiresAt    string  `json:"expires_at"`
	MaxSeals     int64   `json:"max_seals"`
	Error        *Error  `json:"error"`
}

// Version 1 never lends a key for longer, nor to seal more (openapi/README.md, "Leases"): a key
// answered with more is kept no longer.
const (
	maxLease = time.Hour
	maxSeals = 16777216
)

// lent reads a lent key, refusing anything the contract does not allow, its lease no longer than
// the contract's from now.
func (a apiKey) lent(region string, now time.Time) (*lent, error) {
	id, err1 := base64.RawURLEncoding.DecodeString(a.KeyID)
	key, err2 := base64.RawURLEncoding.DecodeString(a.Key)
	expires, err3 := time.Parse(time.RFC3339Nano, a.ExpiresAt)
	l := &lent{id: id, key: key, expires: expires, maxSeals: a.MaxSeals,
		owner: format.Owner{Region: a.Region, Environment: a.Environment, Account: a.Account, Organisation: a.Organisation}}
	if a.Subject != nil {
		l.owner.Subject = *a.Subject
	}
	if err := errors.Join(err1, err2, err3, l.owner.Check()); err != nil || len(id) != 16 || len(key) != 32 || a.Region != region {
		clear(key)
		return nil, fmt.Errorf("moitus: a data key not as the contract lends it: %v", err)
	}
	l.expires = minTime(l.expires, now.Add(maxLease))
	l.maxSeals = min(l.maxSeals, maxSeals)
	return l, nil
}

func nullable(subject string) *string {
	if subject == "" {
		return nil
	}
	return &subject
}

// erasedHere is the refusal of a subject or organisation this process knows erased, or is erasing.
func erasedHere() *Error {
	return &Error{Code: CodeErased, Detail: "erased, or being erased, as this process knows"}
}

func checkSubject(subject string) error {
	if subject != "" && !format.SubjectID(subject) {
		return &Error{Code: CodeInvalidRequest, Detail: fmt.Sprintf("subject %q is not a subject's id (sub_ and 20 characters)", subject)}
	}
	return nil
}

func checkField(field string) error {
	if err := format.CheckField(field); err != nil {
		return &Error{Code: CodeInvalidRequest, Detail: err.Error()}
	}
	return nil
}

// Borrow borrows a data key to seal with for each subject ("" for the organisation's own values)
// that has none in memory, in requests of up to 1,000: so that a batch of Seal calls makes one
// request, not one per subject. Each subject's refusal is in the error, joined; an erased
// subject's keys are forgotten.
func (c *Client) Borrow(ctx context.Context, subjects ...string) error {
	return c.borrowAll(ctx, "", subjects)
}

// BorrowFor is Borrow with the caller's id of what the keys seal (a form, a case: 1 to 256 bytes),
// sealed in the audit entry of each loan it asks. A subject whose key is in memory is not asked
// again, and its loan keeps the object id it was borrowed for.
func (c *Client) BorrowFor(ctx context.Context, objectID string, subjects ...string) error {
	if objectID == "" || len(objectID) > 256 {
		return &Error{Code: CodeInvalidRequest, Detail: "an object id is 1 to 256 bytes"}
	}
	return c.borrowAll(ctx, objectID, subjects)
}

func (c *Client) borrowAll(ctx context.Context, objectID string, subjects []string) error {
	var need []string
	seen := map[string]bool{}
	for _, s := range subjects {
		if err := checkSubject(s); err != nil {
			return err
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		if !c.keys.has(c.region, s) {
			need = append(need, s)
		}
	}
	var errs []error
	for len(need) > 0 {
		n := min(len(need), maxItems)
		_, borrowErrs := c.borrow(ctx, need[:n], objectID, false)
		errs = append(errs, borrowErrs...)
		need = need[n:]
	}
	return errors.Join(errs...)
}

// borrow borrows a new key for each subject, for an object id when one is given, and keeps it;
// each refusal is returned. With reserve, each key's first seal is taken for the caller before any
// other goroutine can spend it, and a copy of the key answered.
func (c *Client) borrow(ctx context.Context, subjects []string, objectID string, reserve bool) ([]lent, []error) {
	type item struct {
		Subject  *string `json:"subject"`
		ObjectID string  `json:"object_id,omitempty"`
	}
	body := struct {
		Purpose string `json:"purpose,omitempty"`
		Items   []item `json:"items"`
	}{Purpose: c.purpose}
	for _, s := range subjects {
		body.Items = append(body.Items, item{nullable(s), objectID})
	}
	var out struct{ Items []apiKey }
	if err := c.do(ctx, request{method: "POST", path: "/v1/data-keys", body: body}, &out); err != nil {
		return nil, []error{err}
	}
	if len(out.Items) != len(subjects) {
		return nil, []error{errors.New("moitus: an answer with another number of keys than asked")}
	}
	var errs []error
	var reserved []lent
	for i, a := range out.Items {
		subject := subjects[i]
		if a.Error != nil {
			if a.Error.Code == CodeErased {
				c.keys.forgetSubject(subject)
			}
			errs = append(errs, fmt.Errorf("subject %q: %w", subject, a.Error))
			continue
		}
		l, err := a.lent(c.region, c.now())
		if err == nil && (l.owner.Subject != subject || l.maxSeals < 1) {
			err = errors.New("moitus: a data key for another subject than asked")
		}
		if err == nil && reserve {
			l.seals = 1
			reserved = append(reserved, l.copy())
		}
		if err == nil && !c.keys.keepSealer(c.region, l) {
			err = fmt.Errorf("subject %q: %w", subject, erasedHere())
			if reserve {
				clear(reserved[len(reserved)-1].key)
				reserved = reserved[:len(reserved)-1]
			}
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
	}
	return reserved, errs
}

// Seal seals a value for a subject ("" for the organisation's own) and a field, on this side,
// under a data key borrowed for the subject and kept in memory until its lease ends or it has
// sealed its count; moitus never sees the value. The answer is the sealed value's text form, to
// keep in the row beside the subject's id.
func (c *Client) Seal(ctx context.Context, subject, field string, value []byte) (string, error) {
	if err := errors.Join(checkSubject(subject), checkField(field)); err != nil {
		return "", err
	}
	if c.keys.isErased(subject) {
		return "", erasedHere()
	}
	l, ok := c.keys.sealer(c.region, subject)
	if !ok {
		keys, errs := c.borrow(ctx, []string{subject}, "", true)
		if len(errs) > 0 {
			return "", errs[0]
		}
		l = keys[0]
	}
	sealed, err := format.Seal(l.key, l.id, l.owner, field, value)
	clear(l.key)
	if err != nil {
		return "", err
	}
	return format.Text(sealed), nil
}

// Sealed is a sealed value to open: its text form, the subject the caller expects ("" for the
// organisation's own) and the field, both from the row it was read from.
type Sealed struct {
	Subject, Field, Value string
}

// Opened is one value opened, or why it was not.
type Opened struct {
	Value []byte
	Err   error
}

// Loan is what the audit entry of a key's loan records: why (a purpose such as `support`) and
// the caller's id of what it opens (sealed in the entry).
type Loan struct {
	Purpose, ObjectID string
}

// Open opens a sealed value for the subject and field the caller expects. Its data key is
// borrowed by its id at the value's region, kept in memory until its lease ends, and lent only
// with the binding it was made for: a value of another subject is refused (ErrWrongSubject), one
// that does not open with its field and subject is refused (ErrDoesNotOpen) and gives nothing of
// itself.
func (c *Client) Open(ctx context.Context, subject, field, sealed string) ([]byte, error) {
	out := c.open(ctx, []Sealed{{subject, field, sealed}}, nil)
	return out[0].Value, out[0].Err
}

// OpenOnce opens a sealed value with a loan of its own, recorded in the audit log with its
// purpose and object id; the key is not kept.
func (c *Client) OpenOnce(ctx context.Context, subject, field, sealed string, loan Loan) ([]byte, error) {
	out := c.open(ctx, []Sealed{{subject, field, sealed}}, &loan)
	return out[0].Value, out[0].Err
}

// OpenAll opens many sealed values, borrowing the keys it does not hold in one request per region
// for up to 1,000 keys. Each answer is in the order given.
func (c *Client) OpenAll(ctx context.Context, values []Sealed) []Opened {
	return c.open(ctx, values, nil)
}

type parsed struct {
	sealed []byte
	region string
	id     []byte
}

func (c *Client) open(ctx context.Context, values []Sealed, loan *Loan) []Opened {
	out := make([]Opened, len(values))
	items := make([]parsed, len(values))
	// What is missing, per region: the key ids, each once, and which values wait for each.
	missing := map[string][]string{}
	waiting := map[string][]int{}
	for i, v := range values {
		if err := errors.Join(checkSubject(v.Subject), checkField(v.Field)); err != nil {
			out[i].Err = err
			continue
		}
		if c.keys.isErased(v.Subject) {
			out[i].Err = erasedHere()
			continue
		}
		raw, err := format.FromText(v.Value)
		if err == nil {
			items[i].region, items[i].id, err = format.Header(raw)
		}
		if err != nil {
			out[i].Err = formatError(err)
			continue
		}
		items[i].sealed = raw
		if _, ok := c.addresses[items[i].region]; !ok {
			out[i].Err = &Error{Code: CodeWrongRegion, Region: items[i].region, Detail: "no address for the value's region " + items[i].region}
			continue
		}
		if loan == nil {
			if l, ok := c.keys.opener(items[i].id); ok {
				out[i] = openWith(l, v, raw)
				continue
			}
		}
		id := string(items[i].id)
		if waiting[id] == nil {
			missing[items[i].region] = append(missing[items[i].region], id)
		}
		waiting[id] = append(waiting[id], i)
	}
	for region, ids := range missing {
		for len(ids) > 0 {
			n := min(len(ids), maxItems)
			keys, err := c.openKeys(ctx, region, ids[:n], loan)
			for j, id := range ids[:n] {
				for _, i := range waiting[id] {
					switch {
					case err != nil:
						out[i].Err = err
					case keys[j].err != nil:
						if keys[j].err.Code == CodeErased {
							c.keys.forgetSubject(values[i].Subject)
						}
						out[i].Err = keys[j].err
					default:
						out[i] = openWith(keys[j].lent.copy(), values[i], items[i].sealed)
					}
				}
				if err == nil && keys[j].lent != nil {
					if loan == nil {
						c.keys.keepOpener(keys[j].lent)
					} else {
						clear(keys[j].lent.key)
					}
				}
			}
			ids = ids[n:]
		}
	}
	return out
}

// openWith opens a value with a key lent to open it, as formats/value.md says: a key of another
// subject opens nothing.
func openWith(l lent, v Sealed, sealed []byte) Opened {
	defer clear(l.key)
	if l.owner.Subject != v.Subject {
		return Opened{Err: &Error{Code: CodeWrongSubject, Detail: "the value was sealed for another subject"}}
	}
	plain, err := format.Open(l.key, l.owner, v.Field, sealed)
	if err != nil {
		return Opened{Err: formatError(err)}
	}
	return Opened{Value: plain}
}

func formatError(err error) error {
	switch {
	case errors.Is(err, format.ErrUnknownFormat):
		return &Error{Code: CodeUnknownFormat, Detail: "not a sealed value, or a version this library does not know"}
	case errors.Is(err, format.ErrMalformed):
		return &Error{Code: CodeMalformed, Detail: "a sealed value whose lengths are out of range"}
	}
	return &Error{Code: CodeDoesNotOpen, Detail: "it does not open with this field and subject"}
}

type opened struct {
	lent *lent
	err  *Error
}

// openKeys borrows the keys of these ids at their region; each is its key or its refusal.
func (c *Client) openKeys(ctx context.Context, region string, ids []string, loan *Loan) ([]opened, error) {
	type item struct {
		KeyID    string `json:"key_id"`
		ObjectID string `json:"object_id,omitempty"`
	}
	body := struct {
		Purpose string `json:"purpose,omitempty"`
		Items   []item `json:"items"`
	}{Purpose: c.purpose}
	if loan != nil {
		if loan.Purpose != "" {
			if !purposePattern.MatchString(loan.Purpose) {
				return nil, &Error{Code: CodeInvalidRequest, Detail: "a purpose is 1 to 64 of a-z, 0-9, _, . and -"}
			}
			body.Purpose = loan.Purpose
		}
		if len(loan.ObjectID) > 256 {
			return nil, &Error{Code: CodeInvalidRequest, Detail: "an object id is at most 256 bytes"}
		}
	}
	for _, id := range ids {
		it := item{KeyID: base64.RawURLEncoding.EncodeToString([]byte(id))}
		if loan != nil {
			it.ObjectID = loan.ObjectID
		}
		body.Items = append(body.Items, it)
	}
	var out struct{ Items []apiKey }
	if err := c.do(ctx, request{region: region, method: "POST", path: "/v1/data-keys/open", body: body}, &out); err != nil {
		return nil, err
	}
	if len(out.Items) != len(ids) {
		return nil, errors.New("moitus: an answer with another number of keys than asked")
	}
	keys := make([]opened, len(ids))
	for i, a := range out.Items {
		if a.Error != nil {
			keys[i].err = a.Error
			continue
		}
		l, err := a.lent(region, c.now())
		if err == nil && string(l.id) != ids[i] {
			err = errors.New("moitus: another key than asked")
		}
		if err != nil {
			return nil, err
		}
		keys[i].lent = l
	}
	return keys, nil
}

// ToSeal is a value moitus seals (SealValues): for a subject ("" for the organisation) and a
// field.
type ToSeal struct {
	Subject, Field string
	Value          []byte
}

// SealResult is one value sealed by moitus, in its text form, or why it was not.
type SealResult struct {
	Sealed string
	Err    error
}

// SealValues has moitus seal values (POST /v1/values/seal), for code that cannot hold a key even
// for minutes: the values travel to moitus, over TLS, and no key reaches this process. At most
// 1,000 values, each at most 1 MiB, the request at most 8 MiB. Each is in the audit log with the
// Client's purpose.
func (c *Client) SealValues(ctx context.Context, values []ToSeal) ([]SealResult, error) {
	type item struct {
		Subject *string `json:"subject"`
		Field   string  `json:"field"`
		Bytes   string  `json:"bytes"`
	}
	body := struct {
		Purpose string `json:"purpose,omitempty"`
		Items   []item `json:"items"`
	}{Purpose: c.purpose}
	if len(values) == 0 || len(values) > maxItems {
		return nil, &Error{Code: CodeInvalidRequest, Detail: "1 to 1,000 values"}
	}
	for _, v := range values {
		if err := errors.Join(checkSubject(v.Subject), checkField(v.Field)); err != nil {
			return nil, err
		}
		body.Items = append(body.Items, item{nullable(v.Subject), v.Field, base64.RawURLEncoding.EncodeToString(v.Value)})
	}
	var out struct {
		Items []struct {
			Sealed string `json:"sealed"`
			Error  *Error `json:"error"`
		}
	}
	if err := c.do(ctx, request{method: "POST", path: "/v1/values/seal", body: body}, &out); err != nil {
		return nil, err
	}
	if len(out.Items) != len(values) {
		return nil, errors.New("moitus: an answer with another number of values than asked")
	}
	results := make([]SealResult, len(values))
	for i, it := range out.Items {
		if it.Error != nil {
			results[i].Err = it.Error
			continue
		}
		results[i].Sealed = it.Sealed
	}
	return results, nil
}

// OpenValues has moitus open sealed values (POST /v1/values/open), at the Client's region: no key
// reaches this process. At most 1,000 values, each in the audit log with the Client's purpose.
func (c *Client) OpenValues(ctx context.Context, values []Sealed) ([]Opened, error) {
	type item struct {
		Sealed  string  `json:"sealed"`
		Field   string  `json:"field"`
		Subject *string `json:"subject"`
	}
	body := struct {
		Purpose string `json:"purpose,omitempty"`
		Items   []item `json:"items"`
	}{Purpose: c.purpose}
	if len(values) == 0 || len(values) > maxItems {
		return nil, &Error{Code: CodeInvalidRequest, Detail: "1 to 1,000 values"}
	}
	for _, v := range values {
		if err := errors.Join(checkSubject(v.Subject), checkField(v.Field)); err != nil {
			return nil, err
		}
		body.Items = append(body.Items, item{v.Value, v.Field, nullable(v.Subject)})
	}
	var out struct {
		Items []struct {
			Text  *string `json:"text"`
			Bytes *string `json:"bytes"`
			Error *Error  `json:"error"`
		}
	}
	if err := c.do(ctx, request{method: "POST", path: "/v1/values/open", body: body}, &out); err != nil {
		return nil, err
	}
	if len(out.Items) != len(values) {
		return nil, errors.New("moitus: an answer with another number of values than asked")
	}
	results := make([]Opened, len(values))
	for i, it := range out.Items {
		switch {
		case it.Error != nil:
			if it.Error.Code == CodeErased {
				c.keys.forgetSubject(values[i].Subject)
			}
			results[i].Err = it.Error
		case it.Text != nil:
			results[i].Value = []byte(*it.Text)
		case it.Bytes != nil:
			b, err := base64.RawURLEncoding.DecodeString(*it.Bytes)
			if err != nil {
				return nil, fmt.Errorf("moitus: a value's bytes: %w", err)
			}
			results[i].Value = b
		default:
			results[i].Value = []byte{}
		}
	}
	return results, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
