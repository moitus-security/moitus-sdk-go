package moitus

import (
	"context"
	"errors"
	"net/url"
	"time"
)

// Health is whether a region's address answers; its release only to a signed request.
type Health struct {
	Status  string `json:"status"`
	Region  string `json:"region"`
	Version string `json:"version,omitempty"`
}

// Health asks the Client's region whether it answers (GET /v1/health), signed.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var h Health
	return h, c.do(ctx, request{method: "GET", path: "/v1/health"}, &h)
}

// Account is the access key's account and the installation's limits.
type Account struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Limits struct {
		DataKeyLeaseSeconds    int `json:"data_key_lease_seconds"`
		DataKeyMaxSeals        int `json:"data_key_max_seals"`
		PresignedURLMaxSeconds int `json:"presigned_url_max_seconds"`
		ErasureFinalDays       int `json:"erasure_final_days"`
	} `json:"limits"`
}

// Account is the access key's account (GET /v1/account).
func (c *Client) Account(ctx context.Context) (Account, error) {
	var a Account
	return a, c.do(ctx, request{method: "GET", path: "/v1/account", noOrganisation: true}, &a)
}

// Organisation is one of the account's organisations.
type Organisation struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	HomeRegion string    `json:"home_region"`
	Regions    []string  `json:"regions"`
	Serves     []string  `json:"serves"`
	CreatedAt  time.Time `json:"created_at"`
	Erasure    string    `json:"erasure,omitempty"`
}

// NewOrganisation is an organisation to create: its home region, and the countries (ISO 3166-1
// alpha-2) whose people its data is about.
type NewOrganisation struct {
	Name            string   `json:"name"`
	HomeRegion      string   `json:"home_region"`
	Serves          []string `json:"serves"`
	RegionConfirmed bool     `json:"region_confirmed,omitempty"`
}

// Organisations lists the account's organisations (an organisation's key sees only its own).
func (c *Client) Organisations(ctx context.Context, l List) (Page[Organisation], error) {
	var p Page[Organisation]
	return p, c.do(ctx, request{method: "GET", path: "/v1/organisations", query: l.query(), noOrganisation: true}, &p)
}

// CreateOrganisation creates an organisation, with its key in its home region (the admin scope).
// A home region that does not fit the countries served is refused with
// region_confirmation_required and its reasons, until RegionConfirmed.
func (c *Client) CreateOrganisation(ctx context.Context, o NewOrganisation) (Organisation, error) {
	var out Organisation
	return out, c.do(ctx, request{method: "POST", path: "/v1/organisations", body: o, noOrganisation: true}, &out)
}

// Organisation is one organisation.
func (c *Client) Organisation(ctx context.Context, id string) (Organisation, error) {
	var out Organisation
	return out, c.do(ctx, request{method: "GET", path: "/v1/organisations/" + url.PathEscape(id), noOrganisation: true}, &out)
}

// RenameOrganisation renames an organisation.
func (c *Client) RenameOrganisation(ctx context.Context, id, name string) (Organisation, error) {
	var out Organisation
	return out, c.do(ctx, request{method: "PATCH", path: "/v1/organisations/" + url.PathEscape(id),
		body: map[string]string{"name": name}, noOrganisation: true}, &out)
}

// Scope is what an access key may do.
type Scope string

// The scopes. ScopeSubjects registers, lists and reads subjects; besides, it reads only what every
// key reads (its account and its organisations), so a program that only registers subjects holds
// no ScopeAdmin. ScopeAdmin holds it too, and may give it.
const (
	ScopeFiles    Scope = "files"
	ScopeFields   Scope = "fields"
	ScopeAdmin    Scope = "admin"
	ScopeSubjects Scope = "subjects"
	ScopeAudit    Scope = "audit"
	ScopeErase    Scope = "erase"
)

// AccessKey is an access key, never with its secret but in the answer that creates it.
type AccessKey struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Environment  string     `json:"environment"`
	Scopes       []Scope    `json:"scopes"`
	Organisation string     `json:"organisation,omitempty"`
	Buckets      []string   `json:"buckets,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CreatedBy    string     `json:"created_by"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	Secret       string     `json:"secret,omitempty"`
}

// NewAccessKey is an access key to create: only scopes the creating key has, in its environment.
type NewAccessKey struct {
	Name         string     `json:"name"`
	Scopes       []Scope    `json:"scopes"`
	Organisation string     `json:"organisation,omitempty"`
	Buckets      []string   `json:"buckets,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
}

// AccessKeys lists the access keys this key may see.
func (c *Client) AccessKeys(ctx context.Context, l List) (Page[AccessKey], error) {
	var p Page[AccessKey]
	return p, c.do(ctx, request{method: "GET", path: "/v1/access-keys", query: l.query(), noOrganisation: true}, &p)
}

// CreateAccessKey creates an access key; its secret is in this answer only.
func (c *Client) CreateAccessKey(ctx context.Context, k NewAccessKey) (AccessKey, error) {
	var out AccessKey
	return out, c.do(ctx, request{method: "POST", path: "/v1/access-keys", body: k, noOrganisation: true}, &out)
}

// AccessKey is one access key, without its secret.
func (c *Client) AccessKey(ctx context.Context, id string) (AccessKey, error) {
	var out AccessKey
	return out, c.do(ctx, request{method: "GET", path: "/v1/access-keys/" + url.PathEscape(id), noOrganisation: true}, &out)
}

// RevokeAccessKey revokes an access key, at once and for good.
func (c *Client) RevokeAccessKey(ctx context.Context, id string) error {
	return c.do(ctx, request{method: "DELETE", path: "/v1/access-keys/" + url.PathEscape(id), noOrganisation: true}, nil)
}

// Subject is a subject moitus registered; Erasure is set once it is erased.
type Subject struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Regions   []string  `json:"regions,omitempty"`
	Erasure   string    `json:"erasure,omitempty"`
}

// CreateSubjects registers count subjects (1 to 1,000; the subjects scope) at the organisation's
// home region, and answers each one's id, to keep beside the organisation's own record.
// idempotencyKey, when given, makes a request retried after a lost answer register nobody twice.
func (c *Client) CreateSubjects(ctx context.Context, count int, idempotencyKey string) ([]Subject, error) {
	r := request{method: "POST", path: "/v1/subjects", body: map[string]int{"count": count}}
	if idempotencyKey != "" {
		r.header = map[string]string{"Idempotency-Key": idempotencyKey}
	}
	var out Page[Subject]
	return out.Items, c.do(ctx, r, &out)
}

// Subject is one subject; an erased one answers with its erasure, and the Client forgets its keys.
func (c *Client) Subject(ctx context.Context, id string) (Subject, error) {
	if err := checkSubject(id); err != nil || id == "" {
		return Subject{}, &Error{Code: CodeInvalidRequest, Detail: "a subject's id"}
	}
	var out Subject
	err := c.do(ctx, request{method: "GET", path: "/v1/subjects/" + id}, &out)
	if err == nil && out.Erasure != "" {
		c.keys.forgetSubject(id)
	}
	return out, err
}

// Subjects lists the organisation's subjects (the subjects or audit scope).
func (c *Client) Subjects(ctx context.Context, l List) (Page[Subject], error) {
	var p Page[Subject]
	return p, c.do(ctx, request{method: "GET", path: "/v1/subjects", query: l.query()}, &p)
}

// Erasure is an erasure's record, to show a regulator.
type Erasure struct {
	ID               string     `json:"id"`
	Organisation     string     `json:"organisation"`
	Subject          string     `json:"subject,omitempty"`
	Status           string     `json:"status"` // erasing, done or final
	RequestedAt      time.Time  `json:"requested_at"`
	RequestedBy      string     `json:"requested_by"`
	HeldObjects      int        `json:"held_objects"`
	HeldUntil        *time.Time `json:"held_until,omitempty"`
	DoneAt           *time.Time `json:"done_at,omitempty"`
	ReleasedAt       *time.Time `json:"released_at,omitempty"`
	FinalAt          *time.Time `json:"final_at,omitempty"`
	ErasureFinalDays int        `json:"erasure_final_days"`
	AuditSeq         uint64     `json:"audit_seq,omitempty"`
}

// EraseSubject erases a subject by destroying its keys in every region (the erase scope), for
// good: its sealed values and files never open again. confirm repeats the subject's id, as the
// caller's own check that it erases the one it means: take it from another source than subject
// (the person's own request, an operator's typing), and moitus refuses a mismatch. The Client forgets every key it holds for
// the subject before it asks, keeps none of its keys again (even one lent to another goroutine
// while the erasure runs), and refuses to seal or open for it from then on (ErrErased); if moitus
// does not erase it, that ends. Erasing an erased subject answers its record.
func (c *Client) EraseSubject(ctx context.Context, subject, confirm string) (Erasure, error) {
	if err := checkSubject(subject); err != nil || subject == "" {
		return Erasure{}, &Error{Code: CodeInvalidRequest, Detail: "a subject's id"}
	}
	c.keys.forgetSubject(subject)
	var out Erasure
	err := c.do(ctx, request{method: "POST", path: "/v1/erasures",
		body: map[string]string{"subject": subject, "confirm": confirm}}, &out)
	if err != nil && !errors.Is(err, ErrErased) {
		c.keys.unerase(subject)
	}
	return out, err
}

// EraseOrganisation erases a whole organisation, its subjects and its index secrets, by
// destroying its keys in every region; only an account's key may. confirm repeats its id, as for
// EraseSubject. The Client forgets every key
// it holds before it asks and keeps none again, as EraseSubject does for a subject.
func (c *Client) EraseOrganisation(ctx context.Context, organisation, confirm string) (Erasure, error) {
	if !orgPattern.MatchString(organisation) {
		return Erasure{}, &Error{Code: CodeInvalidRequest, Detail: "an organisation's id"}
	}
	c.keys.forgetAll()
	var out Erasure
	err := c.do(ctx, request{method: "POST", path: "/v1/erasures", noOrganisation: true,
		body: map[string]string{"organisation": organisation, "confirm": confirm}}, &out)
	if err != nil && !errors.Is(err, ErrErased) {
		c.keys.unerase("")
	}
	return out, err
}

// Erasures lists the organisation's erasures, the latest first; with an account's key and no
// organisation in its Config, every erasure of the account.
func (c *Client) Erasures(ctx context.Context, l List) (Page[Erasure], error) {
	var p Page[Erasure]
	return p, c.do(ctx, request{method: "GET", path: "/v1/erasures", query: l.query()}, &p)
}

// Erasure is one erasure's record.
func (c *Client) Erasure(ctx context.Context, id string) (Erasure, error) {
	var out Erasure
	return out, c.do(ctx, request{method: "GET", path: "/v1/erasures/" + url.PathEscape(id)}, &out)
}

// Retention is a default retention in COMPLIANCE mode: days or years.
type Retention struct {
	Days  int `json:"days,omitempty"`
	Years int `json:"years,omitempty"`
}

// LifecycleRule is a bucket's lifecycle rule, as S3's.
type LifecycleRule struct {
	ID                        string `json:"id"`
	Prefix                    string `json:"prefix,omitempty"`
	ExpireDays                int    `json:"expire_days,omitempty"`
	ExpireDate                string `json:"expire_date,omitempty"`
	ExpireDeleteMarkers       bool   `json:"expire_delete_markers,omitempty"`
	NoncurrentExpireDays      int    `json:"noncurrent_expire_days,omitempty"`
	AbortIncompleteUploadDays int    `json:"abort_incomplete_upload_days,omitempty"`
	Disabled                  bool   `json:"disabled,omitempty"`
}

// CORSRule is a bucket's CORS rule: exact origins, no *.
type CORSRule struct {
	ID            string   `json:"id,omitempty"`
	Origins       []string `json:"origins"`
	Methods       []string `json:"methods"`
	Headers       []string `json:"headers,omitempty"`
	ExposeHeaders []string `json:"expose_headers,omitempty"`
	MaxAgeSeconds int      `json:"max_age_seconds,omitempty"`
}

// Bucket is a bucket and its settings.
type Bucket struct {
	Name             string          `json:"name"`
	Organisation     string          `json:"organisation"`
	Region           string          `json:"region"`
	Environment      string          `json:"environment"`
	ObjectLock       bool            `json:"object_lock"`
	SubjectRule      string          `json:"subject_rule"` // metadata or prefix
	SubjectRequired  bool            `json:"subject_required"`
	DefaultRetention *Retention      `json:"default_retention,omitempty"`
	Lifecycle        []LifecycleRule `json:"lifecycle,omitempty"`
	CORS             []CORSRule      `json:"cors,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
}

// NewBucket is a bucket to create, in the Client's region.
type NewBucket struct {
	Name            string `json:"name"`
	RegionConfirmed bool   `json:"region_confirmed,omitempty"`
	ObjectLock      bool   `json:"object_lock,omitempty"`
	SubjectRule     string `json:"subject_rule,omitempty"`
	SubjectRequired bool   `json:"subject_required,omitempty"`
}

// BucketChange is what to change in a bucket; nil leaves a setting as it is. To remove the
// default retention, set RemoveDefaultRetention.
type BucketChange struct {
	SubjectRule            *string
	SubjectRequired        *bool
	DefaultRetention       *Retention
	RemoveDefaultRetention bool
	Lifecycle              *[]LifecycleRule
	CORS                   *[]CORSRule
}

func (b BucketChange) body() map[string]any {
	m := map[string]any{}
	if b.SubjectRule != nil {
		m["subject_rule"] = *b.SubjectRule
	}
	if b.SubjectRequired != nil {
		m["subject_required"] = *b.SubjectRequired
	}
	if b.DefaultRetention != nil {
		m["default_retention"] = b.DefaultRetention
	}
	if b.RemoveDefaultRetention {
		m["default_retention"] = nil
	}
	if b.Lifecycle != nil {
		m["lifecycle"] = *b.Lifecycle
	}
	if b.CORS != nil {
		m["cors"] = *b.CORS
	}
	return m
}

// Buckets lists the organisation's buckets in the Client's region.
func (c *Client) Buckets(ctx context.Context, l List) (Page[Bucket], error) {
	var p Page[Bucket]
	return p, c.do(ctx, request{method: "GET", path: "/v1/buckets", query: l.query()}, &p)
}

// CreateBucket creates a bucket in the Client's region (In picks another).
func (c *Client) CreateBucket(ctx context.Context, b NewBucket) (Bucket, error) {
	var out Bucket
	return out, c.do(ctx, request{method: "POST", path: "/v1/buckets", body: b}, &out)
}

// Bucket is one bucket.
func (c *Client) Bucket(ctx context.Context, name string) (Bucket, error) {
	var out Bucket
	return out, c.do(ctx, request{method: "GET", path: "/v1/buckets/" + url.PathEscape(name)}, &out)
}

// UpdateBucket changes a bucket's settings, for objects written afterwards.
func (c *Client) UpdateBucket(ctx context.Context, name string, change BucketChange) (Bucket, error) {
	var out Bucket
	return out, c.do(ctx, request{method: "PATCH", path: "/v1/buckets/" + url.PathEscape(name), body: change.body()}, &out)
}

// DeleteBucket deletes an empty bucket.
func (c *Client) DeleteBucket(ctx context.Context, name string) error {
	return c.do(ctx, request{method: "DELETE", path: "/v1/buckets/" + url.PathEscape(name)}, nil)
}

// ObjectRecord is an object version's record, never its bytes, which the S3 layer serves.
type ObjectRecord struct {
	Bucket      string     `json:"bucket"`
	Key         string     `json:"key"`
	VersionID   string     `json:"version_id,omitempty"`
	Subject     string     `json:"subject,omitempty"`
	Size        int64      `json:"size"`
	ETag        string     `json:"etag"`
	SHA256      string     `json:"sha256"`
	CreatedAt   time.Time  `json:"created_at"`
	RetainUntil *time.Time `json:"retain_until,omitempty"`
	LegalHold   bool       `json:"legal_hold"`
}

func objectQuery(key, versionID string) url.Values {
	q := url.Values{"key": {key}}
	if versionID != "" {
		q.Set("version_id", versionID)
	}
	return q
}

// Object is an object version's record; the current version when versionID is empty.
func (c *Client) Object(ctx context.Context, bucket, key, versionID string) (ObjectRecord, error) {
	var out ObjectRecord
	return out, c.do(ctx, request{method: "GET", path: "/v1/buckets/" + url.PathEscape(bucket) + "/object",
		query: objectQuery(key, versionID)}, &out)
}

// RetainObject keeps an object version unchanged until a date, which can only move later.
func (c *Client) RetainObject(ctx context.Context, bucket, key, versionID string, until time.Time) (ObjectRecord, error) {
	var out ObjectRecord
	return out, c.do(ctx, request{method: "PUT", path: "/v1/buckets/" + url.PathEscape(bucket) + "/object/retention",
		query: objectQuery(key, versionID), body: map[string]time.Time{"until": until.UTC()}}, &out)
}

// HoldObject puts an object version under a legal hold, or lifts it.
func (c *Client) HoldObject(ctx context.Context, bucket, key, versionID string, on bool) (ObjectRecord, error) {
	var out ObjectRecord
	return out, c.do(ctx, request{method: "PUT", path: "/v1/buckets/" + url.PathEscape(bucket) + "/object/legal-hold",
		query: objectQuery(key, versionID), body: map[string]bool{"on": on}}, &out)
}
