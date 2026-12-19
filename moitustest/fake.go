// Package moitustest is moitus in memory, for an account's tests: an HTTP server that answers the
// API's subjects, erasures, data keys, index keys and values as moitus does, with the real
// formats, signatures checked and the same refusals (an unsigned request, a missing scope,
// another organisation, a subject never registered or erased, a field of moitus's own, a value
// that does not open). Each request's id is the caller's own when it names one
// (Moitus-Request-Id), and every loan is recorded with it and its purpose (Loans).
//
// At the same address it answers a subset of the S3 API (moitus-api s3/), for any S3 library:
// path-style, signed for s3 with the region us-east-1, auto or the fake's, the body by its SHA-256,
// UNSIGNED-PAYLOAD or aws-chunked. CreateBucket; PutObject, its subject named in
// x-amz-meta-moitus-subject (a subject never registered is refused 400 NoSuchSubject, an erased
// one 410 SubjectErased), up to 64 MiB; GetObject, whole or one byte range; HeadObject, with the
// user metadata; DeleteObject. An erased subject's objects answer 410 SubjectErased. Refusals are
// S3's XML.
//
// It keeps nothing on disk, and every key it makes is a test key that seals nothing real. What it
// does not serve (the API's buckets and files, the audit log, the account's administration beyond
// its own account, every other S3 operation and option) answers 501, never a made-up answer.
package moitustest

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/moitus-security/moitus-sdk-go"
	"github.com/moitus-security/moitus-sdk-go/internal/format"
	"github.com/moitus-security/moitus-sdk-go/internal/sigv4"
)

// Options are the fake's region and leases; each has a default.
type Options struct {
	Region      string           // "us"
	Lease       time.Duration    // 5 minutes
	MaxSeals    int64            // 1,000,000
	Now         func() time.Time // time.Now
	Environment string           // "test"
}

// Fake is moitus in memory: one account, one organisation, in one region.
type Fake struct {
	server       *httptest.Server
	opts         Options
	Account      string
	Organisation string

	mu         sync.Mutex
	keys       map[string]accessKey // by id
	subjects   map[string]*subject
	order      []string
	erasures   []moitus.Erasure
	orgErased  bool
	dataKeys   map[string]*dataKey // by id
	secrets    [][]byte            // the index secret's versions, from 1
	loans      []Loan
	idempotent map[string][]byte
	gone       map[string]bool // the ids of keys destroyed by an erasure
	buckets    map[string]*bucket
}

type accessKey struct {
	secret       string
	scopes       map[moitus.Scope]bool
	organisation bool // an organisation's key, not the account's
}

type subject struct {
	record moitus.Subject
}

type dataKey struct {
	id, key []byte
	owner   format.Owner
}

// Loan is a key's loan, or its refusal, as the audit log records it: its type (data_key.lend,
// data_key.open, index_key.lend, value.seal, value.open), the subject, the purpose and object id
// given, the request's id (the caller's own when it named one), and its result.
type Loan struct {
	Type, Subject, Purpose, ObjectID, Field string
	RequestID                               string
	Result                                  string // ok, or the refusal's code
}

// New starts a fake; Close stops it.
func New(o Options) *Fake {
	if o.Region == "" {
		o.Region = "us"
	}
	if o.Lease == 0 {
		o.Lease = 5 * time.Minute
	}
	if o.MaxSeals == 0 {
		o.MaxSeals = 1000000
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Environment == "" {
		o.Environment = "test"
	}
	f := &Fake{opts: o, Account: "acc_" + id20(), Organisation: "org_" + id20(), keys: map[string]accessKey{},
		subjects: map[string]*subject{}, dataKeys: map[string]*dataKey{}, secrets: [][]byte{random(32)},
		idempotent: map[string][]byte{}, gone: map[string]bool{}, buckets: map[string]*bucket{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Close stops the fake.
func (f *Fake) Close() { f.server.Close() }

// URL is the fake's address.
func (f *Fake) URL() string { return f.server.URL }

// Config is a Client's configuration with a new access key of the organisation, with these
// scopes (every scope when none).
func (f *Fake) Config(scopes ...moitus.Scope) moitus.Config {
	return f.config(true, scopes)
}

// AccountConfig is a Client's configuration with a new access key of the account, acting as the
// fake's organisation.
func (f *Fake) AccountConfig(scopes ...moitus.Scope) moitus.Config {
	c := f.config(false, scopes)
	c.Organisation = f.Organisation
	return c
}

func (f *Fake) config(organisation bool, scopes []moitus.Scope) moitus.Config {
	if len(scopes) == 0 {
		scopes = []moitus.Scope{moitus.ScopeFiles, moitus.ScopeFields, moitus.ScopeAdmin, moitus.ScopeSubjects, moitus.ScopeAudit, moitus.ScopeErase}
	}
	k := accessKey{secret: base64.RawURLEncoding.EncodeToString(random(30)), scopes: map[moitus.Scope]bool{}, organisation: organisation}
	for _, s := range scopes {
		k.scopes[s] = true
	}
	const base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	id := []byte("MOT")
	if f.opts.Environment == "live" {
		id = []byte("MOL")
	}
	for _, b := range random(17) {
		id = append(id, base32[int(b)%32])
	}
	f.mu.Lock()
	f.keys[string(id)] = k
	f.mu.Unlock()
	return moitus.Config{Addresses: map[string]string{f.opts.Region: f.server.URL}, Region: f.opts.Region,
		AccessKeyID: string(id), SecretAccessKey: k.secret}
}

// Client is a Client of the fake with a new organisation's key with these scopes (every scope
// when none).
func (f *Fake) Client(scopes ...moitus.Scope) *moitus.Client {
	c, err := moitus.New(f.Config(scopes...))
	if err != nil {
		panic(err)
	}
	return c
}

// Erase erases a subject as another process would: its keys are destroyed, here, at once.
func (f *Fake) Erase(subjectID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.erase(subjectID, "test")
}

// RotateIndexSecret adds a version to the organisation's index secret; new index keys come from it.
func (f *Fake) RotateIndexSecret() uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets = append(f.secrets, random(32))
	return uint32(len(f.secrets))
}

// Loans are every key's loan and refusal so far, in order.
func (f *Fake) Loans() []Loan {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Loan(nil), f.loans...)
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func id20() string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	b := random(20)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// problem answers a refusal as the API does (RFC 9457).
func problem(w http.ResponseWriter, status int, code moitus.Code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(moitus.Error{Status: status, Code: code, Title: http.StatusText(status), Detail: detail,
		RequestID: w.Header().Get("Moitus-Request-Id")})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

var (
	subjectPath = regexp.MustCompile(`^/v1/subjects/(sub_[0-9a-z]{20})$`)
	erasurePath = regexp.MustCompile(`^/v1/erasures/(era_[0-9a-z]{20})$`)
)

// caller is who signed a request.
type caller struct {
	id  string
	key accessKey
}

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	// The caller's own request id, or one made: answered, and recorded with each loan.
	requestID := r.Header.Get("Moitus-Request-Id")
	if !requestIDPattern.MatchString(requestID) {
		requestID = "req_" + id20()
	}
	w.Header().Set("Moitus-Request-Id", requestID)
	if !strings.HasPrefix(r.URL.Path, "/v1/") {
		f.s3(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20+1))
	if err != nil || len(body) > 8<<20 {
		problem(w, http.StatusRequestEntityTooLarge, moitus.CodeInvalidRequest, "a request is at most 8 MiB")
		return
	}
	id, err := sigv4.Verify(r, body, f.opts.Region, "moitus", f.secret, f.opts.Now())
	if err != nil {
		problem(w, http.StatusUnauthorized, moitus.CodeUnauthorised, "a request signed with a valid access key")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := caller{id, f.keys[id]}
	if org := r.Header.Get("Moitus-Organisation"); org != "" && org != f.Organisation {
		problem(w, http.StatusForbidden, moitus.CodeForbidden, "another organisation")
		return
	}
	if f.orgErased {
		problem(w, http.StatusGone, moitus.CodeErased, "the organisation was erased")
		return
	}
	route := r.Method + " " + r.URL.Path
	switch {
	case route == "GET /v1/health":
		answer(w, 200, moitus.Health{Status: "ok", Region: f.opts.Region, Version: "moitustest"})
	case route == "GET /v1/account":
		f.account(w)
	case route == "POST /v1/subjects":
		f.need(w, c, func() { f.createSubjects(w, r, c, body) }, moitus.ScopeSubjects)
	case route == "GET /v1/subjects":
		f.need(w, c, func() { f.listSubjects(w) }, moitus.ScopeSubjects, moitus.ScopeAudit)
	case r.Method == "GET" && subjectPath.MatchString(r.URL.Path):
		f.need(w, c, func() { f.getSubject(w, subjectPath.FindStringSubmatch(r.URL.Path)[1]) }, moitus.ScopeSubjects, moitus.ScopeAudit)
	case route == "POST /v1/erasures":
		f.need(w, c, func() { f.eraseRequest(w, c, body) }, moitus.ScopeErase)
	case route == "GET /v1/erasures":
		f.need(w, c, func() { answer(w, 200, moitus.Page[moitus.Erasure]{Items: reversed(f.erasures)}) }, moitus.ScopeErase, moitus.ScopeAudit)
	case r.Method == "GET" && erasurePath.MatchString(r.URL.Path):
		f.need(w, c, func() { f.getErasure(w, erasurePath.FindStringSubmatch(r.URL.Path)[1]) }, moitus.ScopeErase, moitus.ScopeAudit)
	case route == "POST /v1/data-keys":
		f.need(w, c, func() { f.lend(w, body) }, moitus.ScopeFields)
	case route == "POST /v1/data-keys/open":
		f.need(w, c, func() { f.openKeys(w, body) }, moitus.ScopeFields)
	case route == "POST /v1/index-keys":
		f.need(w, c, func() { f.indexKeys(w, body) }, moitus.ScopeFields)
	case route == "POST /v1/values/seal":
		f.need(w, c, func() { f.sealValues(w, body) }, moitus.ScopeFields)
	case route == "POST /v1/values/open":
		f.need(w, c, func() { f.openValues(w, body) }, moitus.ScopeFields)
	default:
		problem(w, http.StatusNotImplemented, moitus.CodeServerError, "moitustest does not serve "+route)
	}
}

// secret is an access key's secret, by its id.
func (f *Fake) secret(id string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	return k.secret, ok
}

// need serves a request whose key holds one of these scopes, as moitus does: admin holds subjects.
func (f *Fake) need(w http.ResponseWriter, c caller, then func(), scopes ...moitus.Scope) {
	for _, scope := range scopes {
		if c.key.scopes[scope] || scope == moitus.ScopeSubjects && c.key.scopes[moitus.ScopeAdmin] {
			then()
			return
		}
	}
	problem(w, http.StatusForbidden, moitus.CodeForbidden, fmt.Sprintf("the %s scope", scopes[0]))
}

func reversed[T any](s []T) []T {
	out := make([]T, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

func (f *Fake) account(w http.ResponseWriter) {
	var a moitus.Account
	a.ID, a.Name = f.Account, "moitustest"
	a.Limits.DataKeyLeaseSeconds = int(f.opts.Lease / time.Second)
	a.Limits.DataKeyMaxSeals = int(f.opts.MaxSeals)
	a.Limits.PresignedURLMaxSeconds = 3600
	a.Limits.ErasureFinalDays = 35
	answer(w, 200, a)
}

func (f *Fake) createSubjects(w http.ResponseWriter, r *http.Request, c caller, body []byte) {
	idem := r.Header.Get("Idempotency-Key")
	if prior, ok := f.idempotent[c.id+"\x00"+idem]; ok && idem != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		w.Write(prior)
		return
	}
	in := struct {
		Count *int `json:"count"`
	}{}
	if strict(body, &in) != nil || (in.Count != nil && (*in.Count < 1 || *in.Count > 1000)) {
		problem(w, 400, moitus.CodeInvalidRequest, "count is 1 to 1,000")
		return
	}
	n := 1
	if in.Count != nil {
		n = *in.Count
	}
	var out moitus.Page[moitus.Subject]
	for range n {
		s := &subject{moitus.Subject{ID: "sub_" + id20(), CreatedAt: f.opts.Now().UTC(), Regions: []string{f.opts.Region}}}
		f.subjects[s.record.ID] = s
		f.order = append(f.order, s.record.ID)
		out.Items = append(out.Items, s.record)
	}
	raw, _ := json.Marshal(out)
	if idem != "" {
		f.idempotent[c.id+"\x00"+idem] = raw
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(201)
	w.Write(raw)
}

func (f *Fake) listSubjects(w http.ResponseWriter) {
	var out moitus.Page[moitus.Subject]
	for _, id := range f.order {
		out.Items = append(out.Items, f.subjects[id].record)
	}
	answer(w, 200, out)
}

func (f *Fake) getSubject(w http.ResponseWriter, id string) {
	s, ok := f.subjects[id]
	if !ok {
		problem(w, 404, moitus.CodeNotFound, "no such subject")
		return
	}
	answer(w, 200, s.record)
}

func (f *Fake) eraseRequest(w http.ResponseWriter, c caller, body []byte) {
	var in struct {
		Subject      string `json:"subject"`
		Organisation string `json:"organisation"`
		Confirm      string `json:"confirm"`
	}
	if strict(body, &in) != nil || (in.Subject == "") == (in.Organisation == "") || in.Confirm != in.Subject+in.Organisation {
		problem(w, 400, moitus.CodeInvalidRequest, "a subject or an organisation, and confirm repeating its id")
		return
	}
	if in.Organisation != "" {
		if c.key.organisation || in.Organisation != f.Organisation {
			problem(w, 403, moitus.CodeForbidden, "an organisation is erased only by its account's key")
			return
		}
		f.orgErased = true
		for id := range f.dataKeys {
			delete(f.dataKeys, id)
			f.gone[id] = true
		}
		f.secrets = nil
		answer(w, 201, f.record("", c.id))
		return
	}
	s, ok := f.subjects[in.Subject]
	if !ok {
		problem(w, 422, moitus.CodeNoSubject, "the subject was never registered")
		return
	}
	if s.record.Erasure != "" {
		for _, e := range f.erasures {
			if e.ID == s.record.Erasure {
				answer(w, 200, e)
			}
		}
		return
	}
	answer(w, 201, f.erase(in.Subject, c.id))
}

// erase destroys a subject's keys at once and records it; mu held.
func (f *Fake) erase(subjectID, by string) moitus.Erasure {
	s, ok := f.subjects[subjectID]
	if !ok || s.record.Erasure != "" {
		return moitus.Erasure{}
	}
	for id, k := range f.dataKeys {
		if k.owner.Subject == subjectID {
			delete(f.dataKeys, id)
			f.gone[id] = true
		}
	}
	e := f.record(subjectID, by)
	s.record.Erasure = e.ID
	return e
}

func (f *Fake) record(subjectID, by string) moitus.Erasure {
	now := f.opts.Now().UTC()
	final := now.AddDate(0, 0, 35)
	e := moitus.Erasure{ID: "era_" + id20(), Organisation: f.Organisation, Subject: subjectID, Status: "done", RequestedAt: now,
		RequestedBy: by, DoneAt: &now, FinalAt: &final, ErasureFinalDays: 35}
	f.erasures = append(f.erasures, e)
	return e
}

func (f *Fake) getErasure(w http.ResponseWriter, id string) {
	for _, e := range f.erasures {
		if e.ID == id {
			answer(w, 200, e)
			return
		}
	}
	problem(w, 404, moitus.CodeNotFound, "no such erasure")
}

// strict decodes a request's body, refusing a field the API does not know.
func strict(body []byte, v any) error {
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

var purposePattern = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)

type itemError struct {
	Code   moitus.Code `json:"code"`
	Detail string      `json:"detail,omitempty"`
}

func (f *Fake) owner(subjectID string) format.Owner {
	return format.Owner{Region: f.opts.Region, Environment: f.opts.Environment, Account: f.Account, Organisation: f.Organisation,
		Subject: subjectID}
}

// subjectError is why nothing is sealed for a subject: never registered, or erased; mu held.
func (f *Fake) subjectError(subjectID string) *itemError {
	if subjectID == "" {
		return nil
	}
	s, ok := f.subjects[subjectID]
	switch {
	case !ok:
		return &itemError{Code: moitus.CodeNoSubject, Detail: "the subject was never registered"}
	case s.record.Erasure != "":
		return &itemError{Code: moitus.CodeErased, Detail: "the subject was erased"}
	}
	return nil
}

type keyAnswer struct {
	KeyID        string     `json:"key_id"`
	Key          string     `json:"key,omitempty"`
	Region       string     `json:"region,omitempty"`
	Environment  string     `json:"environment,omitempty"`
	Account      string     `json:"account,omitempty"`
	Organisation string     `json:"organisation,omitempty"`
	Subject      *string    `json:"subject"`
	ExpiresAt    string     `json:"expires_at,omitempty"`
	MaxSeals     int64      `json:"max_seals,omitempty"`
	Error        *itemError `json:"error,omitempty"`
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (f *Fake) answerKey(k *dataKey, maxSeals int64) keyAnswer {
	a := keyAnswer{KeyID: b64(k.id), Key: b64(k.key), Region: k.owner.Region, Environment: k.owner.Environment,
		Account: k.owner.Account, Organisation: k.owner.Organisation,
		ExpiresAt: f.opts.Now().Add(f.opts.Lease).UTC().Format(time.RFC3339Nano), MaxSeals: maxSeals}
	if k.owner.Subject != "" {
		a.Subject = &k.owner.Subject
	}
	return a
}

func (f *Fake) newKey(subjectID string) *dataKey {
	k := &dataKey{id: random(16), key: random(32), owner: f.owner(subjectID)}
	f.dataKeys[string(k.id)] = k
	return k
}

func (f *Fake) lend(w http.ResponseWriter, body []byte) {
	var in struct {
		Purpose string `json:"purpose"`
		Items   []struct {
			Subject  *string `json:"subject"`
			ObjectID string  `json:"object_id"`
		} `json:"items"`
	}
	if strict(body, &in) != nil || len(in.Items) < 1 || len(in.Items) > 1000 || !purpose(in.Purpose) {
		problem(w, 400, moitus.CodeInvalidRequest, "1 to 1,000 items, a purpose of a-z, 0-9, _, . and -")
		return
	}
	var out struct {
		Items []keyAnswer `json:"items"`
	}
	for _, it := range in.Items {
		s := ""
		if it.Subject != nil {
			s = *it.Subject
		}
		if s != "" && !format.SubjectID(s) {
			problem(w, 400, moitus.CodeInvalidRequest, "a subject's id")
			return
		}
		if e := f.subjectError(s); e != nil {
			out.Items = append(out.Items, keyAnswer{Subject: it.Subject, Error: e})
			f.loan(w, Loan{Type: "data_key.lend", Subject: s, Purpose: in.Purpose, ObjectID: it.ObjectID, Result: string(e.Code)})
			continue
		}
		out.Items = append(out.Items, f.answerKey(f.newKey(s), f.opts.MaxSeals))
		f.loan(w, Loan{Type: "data_key.lend", Subject: s, Purpose: in.Purpose, ObjectID: it.ObjectID, Result: "ok"})
	}
	answer(w, 200, out)
}

func (f *Fake) openKeys(w http.ResponseWriter, body []byte) {
	var in struct {
		Purpose string `json:"purpose"`
		Items   []struct {
			KeyID    string `json:"key_id"`
			ObjectID string `json:"object_id"`
		} `json:"items"`
	}
	if strict(body, &in) != nil || len(in.Items) < 1 || len(in.Items) > 1000 || !purpose(in.Purpose) {
		problem(w, 400, moitus.CodeInvalidRequest, "1 to 1,000 items, a purpose of a-z, 0-9, _, . and -")
		return
	}
	var out struct {
		Items []keyAnswer `json:"items"`
	}
	for _, it := range in.Items {
		id, err := base64.RawURLEncoding.DecodeString(it.KeyID)
		if err != nil || len(id) != 16 {
			problem(w, 400, moitus.CodeInvalidRequest, "a key id is 16 bytes")
			return
		}
		k, ok := f.dataKeys[string(id)]
		if !ok {
			// A key destroyed by an erasure, or never made: an erased subject's says so.
			code := moitus.CodeNotFound
			if f.erasedKey(id) {
				code = moitus.CodeErased
			}
			out.Items = append(out.Items, keyAnswer{KeyID: it.KeyID, Error: &itemError{Code: code}})
			f.loan(w, Loan{Type: "data_key.open", Purpose: in.Purpose, ObjectID: it.ObjectID, Result: string(code)})
			continue
		}
		out.Items = append(out.Items, f.answerKey(k, 0))
		f.loan(w, Loan{Type: "data_key.open", Subject: k.owner.Subject, Purpose: in.Purpose, ObjectID: it.ObjectID, Result: "ok"})
	}
	answer(w, 200, out)
}

// loan records a loan under the request's id; mu held.
func (f *Fake) loan(w http.ResponseWriter, l Loan) {
	l.RequestID = w.Header().Get("Moitus-Request-Id")
	f.loans = append(f.loans, l)
}

// erasedKey says whether a key id was destroyed by an erasure: the fake keeps the ids.
func (f *Fake) erasedKey(id []byte) bool { return f.gone[string(id)] }
