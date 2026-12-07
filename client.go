// Package moitus is the Go library for moitus's API (moitus-api, openapi/): every request signed
// with an access key (AWS Signature Version 4, service moitus); values sealed and opened on the
// caller's side with a data key borrowed for minutes and kept in memory only (formats/value.md);
// blind indexes under borrowed index keys (formats/index.md); and the audit log, checked with
// pinned keys (package audit). Files go through any S3 library, to the S3 layer.
package moitus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"time"

	"github.com/moitus-security/moitus-sdk-go/internal/sigv4"
)

// Config is how a Client reaches moitus and who it is.
type Config struct {
	// Addresses is each region's address: "us" → "https://api.us.moitus.com", or the
	// installation's own. A value names the region it was sealed in, and is opened there.
	Addresses map[string]string
	// Region is the region the Client asks by default: the organisation's home region, where
	// subjects are registered and erased. It may be left empty when Addresses has one region.
	Region string
	// AccessKeyID and SecretAccessKey are the access key's. The secret never travels.
	AccessKeyID, SecretAccessKey string
	// Organisation is the organisation an account's key acts as (Moitus-Organisation). An
	// organisation's key may leave it empty.
	Organisation string
	// Purpose is written to the audit entry of every key the Client borrows and every value moitus
	// seals or opens for it (`support`), when a call gives none.
	Purpose string
	// HTTPClient sends the requests; http.DefaultClient when nil.
	HTTPClient *http.Client
}

// Client is moitus's API for one access key and organisation. It is safe for use by many
// goroutines at once, and keeps every key it borrows in its own memory only.
type Client struct {
	*shared
	region string
}

type shared struct {
	addresses    map[string]*url.URL
	id, secret   string
	organisation string
	purpose      string
	http         *http.Client
	now          func() time.Time
	keys         *keyring
}

var (
	accessKeyPattern = regexp.MustCompile(`^MO[LT][A-Z2-7]{17}$`)
	purposePattern   = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	regionPattern    = regexp.MustCompile(`^[a-z0-9-]{1,16}$`)
	orgPattern       = regexp.MustCompile(`^org_[0-9a-z]{20}$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)
)

type requestIDKey struct{}

// WithRequestID is ctx with the caller's own id for every request made with it
// (Moitus-Request-Id): moitus answers with it and records it as the request_id of each audit
// entry the request writes, so a loan is found by the caller's reference. 8 to 64 of A-Z, a-z,
// 0-9, ., _ and -, opaque: the caller's request id, never a name, an email or another personal
// value, as it is written plain in the audit log. A request with an id of another shape is refused
// before it is sent.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// New makes a Client. Every address is https, but for a loopback address (a test's).
func New(c Config) (*Client, error) {
	if !accessKeyPattern.MatchString(c.AccessKeyID) || c.SecretAccessKey == "" {
		return nil, errors.New("moitus: an access key's id (MOL… or MOT…) and its secret")
	}
	if c.Organisation != "" && !orgPattern.MatchString(c.Organisation) {
		return nil, fmt.Errorf("moitus: organisation %q is not an organisation's id", c.Organisation)
	}
	if c.Purpose != "" && !purposePattern.MatchString(c.Purpose) {
		return nil, fmt.Errorf("moitus: purpose %q is not 1 to 64 of a-z, 0-9, _, . and -", c.Purpose)
	}
	s := &shared{addresses: map[string]*url.URL{}, id: c.AccessKeyID, secret: c.SecretAccessKey,
		organisation: c.Organisation, purpose: c.Purpose, now: time.Now}
	if c.HTTPClient == nil {
		c.HTTPClient = http.DefaultClient
	}
	// A signed request goes only where it was signed for: never on to a redirect's address.
	h := *c.HTTPClient
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.http = &h
	s.keys = newKeyring(func() time.Time { return s.now() })
	for region, address := range c.Addresses {
		u, err := url.Parse(address)
		if !regionPattern.MatchString(region) || err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" ||
			!(u.Scheme == "https" || u.Scheme == "http" && loopback(u.Hostname())) {
			return nil, fmt.Errorf("moitus: region %q's address %q: https://host, with nothing after it", region, address)
		}
		u.Path = ""
		s.addresses[region] = u
	}
	region := c.Region
	if region == "" && len(s.addresses) == 1 {
		for r := range s.addresses {
			region = r
		}
	}
	if _, ok := s.addresses[region]; !ok {
		return nil, fmt.Errorf("moitus: region %q has no address", region)
	}
	return &Client{shared: s, region: region}, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// In is the same Client, with the same keys in memory, asking region by default: a bucket's
// region, or where values are sealed.
func (c *Client) In(region string) (*Client, error) {
	if _, ok := c.addresses[region]; !ok {
		return nil, fmt.Errorf("moitus: region %q has no address", region)
	}
	return &Client{shared: c.shared, region: region}, nil
}

// Region is the region the Client asks by default.
func (c *Client) Region() string { return c.region }

// Code is a refusal's stable name (openapi/README.md, "Errors").
type Code string

// Every code moitus answers.
const (
	CodeInvalidRequest             Code = "invalid_request"
	CodeUnauthorised               Code = "unauthorised"
	CodeForbidden                  Code = "forbidden"
	CodeNotFound                   Code = "not_found"
	CodeAlreadyExists              Code = "already_exists"
	CodeRegionConfirmationRequired Code = "region_confirmation_required"
	CodeBucketNotEmpty             Code = "bucket_not_empty"
	CodeLocked                     Code = "locked"
	CodeErased                     Code = "erased"
	CodeWrongRegion                Code = "wrong_region"
	CodeNoSubject                  Code = "no_subject"
	CodeUnknownFormat              Code = "unknown_format"
	CodeMalformed                  Code = "malformed"
	CodeDoesNotOpen                Code = "does_not_open"
	CodeWrongSubject               Code = "wrong_subject"
	CodeRateLimited                Code = "rate_limited"
	CodeServerError                Code = "server_error"
	CodeUnavailable                Code = "unavailable"
)

// Error is a refusal: a whole request's (an RFC 9457 problem, Status set) or one item's of a
// batch, or the library's own when it refuses before asking (a sealed value that does not open,
// one of another subject). errors.Is matches it against an Error with the same Code, as ErrErased.
type Error struct {
	Status    int            `json:"status,omitempty"`
	Code      Code           `json:"code"`
	Title     string         `json:"title,omitempty"`
	Detail    string         `json:"detail,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Errors    []FieldProblem `json:"errors,omitempty"`
	Reasons   []string       `json:"reasons,omitempty"`
	Region    string         `json:"region,omitempty"`  // with wrong_region, where it lives
	Address   string         `json:"address,omitempty"` // with wrong_region, where to ask
}

// FieldProblem is what is wrong with one field of an invalid request.
type FieldProblem struct {
	Field   string `json:"field"`
	Problem string `json:"problem"`
}

func (e *Error) Error() string {
	s := "moitus: " + string(e.Code)
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	if e.RequestID != "" {
		s += " (request " + e.RequestID + ")"
	}
	return s
}

// Is matches an Error with the same code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// Errors to match with errors.Is.
var (
	ErrInvalidRequest = &Error{Code: CodeInvalidRequest}
	ErrUnauthorised   = &Error{Code: CodeUnauthorised}
	ErrForbidden      = &Error{Code: CodeForbidden}
	ErrNotFound       = &Error{Code: CodeNotFound}
	ErrErased         = &Error{Code: CodeErased}
	ErrWrongRegion    = &Error{Code: CodeWrongRegion}
	ErrNoSubject      = &Error{Code: CodeNoSubject}
	ErrUnknownFormat  = &Error{Code: CodeUnknownFormat}
	ErrMalformed      = &Error{Code: CodeMalformed}
	ErrDoesNotOpen    = &Error{Code: CodeDoesNotOpen}
	ErrWrongSubject   = &Error{Code: CodeWrongSubject}
	ErrRateLimited    = &Error{Code: CodeRateLimited}
	ErrUnavailable    = &Error{Code: CodeUnavailable}
)

// request is one call: where, what, with which headers.
type request struct {
	region, method, path string
	query                url.Values
	body                 any
	header               map[string]string
	unsigned             bool
	noOrganisation       bool // the account's own (its chain, every erasure)
}

// do sends a request and decodes its answer into out; a refusal is an *Error. A whole request
// refused as erased (the organisation, or the subject the request was about) makes the Client
// forget every key it holds; each is borrowed again when needed, and moitus refuses an erased
// one's.
func (c *Client) do(ctx context.Context, r request, out any) error {
	resp, err := c.send(ctx, r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

func (c *Client) send(ctx context.Context, r request) (*http.Response, error) {
	requestID, named := ctx.Value(requestIDKey{}).(string)
	if named && !requestIDPattern.MatchString(requestID) {
		return nil, &Error{Code: CodeInvalidRequest, Detail: "a request id is 8 to 64 of A-Z, a-z, 0-9, ., _ and -"}
	}
	region := r.region
	if region == "" {
		region = c.region
	}
	base, ok := c.addresses[region]
	if !ok {
		return nil, &Error{Code: CodeWrongRegion, Region: region, Detail: "no address for region " + region}
	}
	var body []byte
	if r.body != nil {
		var err error
		if body, err = json.Marshal(r.body); err != nil {
			return nil, err
		}
	}
	u := *base
	u.Path = r.path
	u.RawQuery = r.query.Encode()
	req, err := http.NewRequestWithContext(ctx, r.method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if named {
		req.Header.Set("Moitus-Request-Id", requestID)
	}
	if c.organisation != "" && !r.noOrganisation {
		req.Header.Set("Moitus-Organisation", c.organisation)
	}
	for k, v := range r.header {
		req.Header.Set(k, v)
	}
	if !r.unsigned {
		sigv4.Sign(req, body, c.id, c.secret, region, "moitus", c.now())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 300 {
		return resp, nil
	}
	defer resp.Body.Close()
	problem := &Error{Status: resp.StatusCode}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if json.Unmarshal(raw, problem) != nil || problem.Code == "" {
		problem.Code = CodeServerError
		if resp.StatusCode == http.StatusServiceUnavailable {
			problem.Code = CodeUnavailable
		}
		problem.Detail = strings.TrimSpace(http.StatusText(resp.StatusCode))
	}
	problem.Status = resp.StatusCode
	if problem.Code == CodeErased {
		c.keys.clear()
	}
	return nil, problem
}

// Page is one page of a list, and the cursor of the next when there is one.
type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// List is which page of a list: at most Limit items (100 when 0, at most 1,000), after Cursor.
type List struct {
	Limit  int
	Cursor string
}

func (l List) query() url.Values {
	q := url.Values{}
	if l.Limit > 0 {
		q.Set("limit", fmt.Sprint(l.Limit))
	}
	if l.Cursor != "" {
		q.Set("cursor", l.Cursor)
	}
	return q
}
