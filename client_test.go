package moitus_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moitus-security/moitus-sdk-go"
	"github.com/moitus-security/moitus-sdk-go/moitustest"
)

var ctx = context.Background()

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// world is a fake, a clock both go by, and a Client with every scope.
func world(t *testing.T, o moitustest.Options) (*moitustest.Fake, *clock, *moitus.Client) {
	t.Helper()
	clk := &clock{now: time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)}
	o.Now = clk.Now
	f := moitustest.New(o)
	t.Cleanup(f.Close)
	return f, clk, client(t, f, clk, f.Config())
}

func client(t *testing.T, f *moitustest.Fake, clk *clock, cfg moitus.Config) *moitus.Client {
	t.Helper()
	c, err := moitus.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	moitus.SetClock(c, clk.Now)
	return c
}

func subjects(t *testing.T, c *moitus.Client, n int) []string {
	t.Helper()
	got, err := c.CreateSubjects(ctx, n, "")
	if err != nil || len(got) != n {
		t.Fatalf("subjects: %v %v", got, err)
	}
	var ids []string
	for _, s := range got {
		ids = append(ids, s.ID)
	}
	return ids
}

func loans(f *moitustest.Fake, kind string) (n int) {
	for _, l := range f.Loans() {
		if l.Type == kind {
			n++
		}
	}
	return n
}

// A value sealed on this side opens here and through moitus's API, and one sealed by moitus opens
// here: one format. Many values of a subject cost one loan.
func TestAValueSealedHereOpensEverywhere(t *testing.T) {
	f, _, c := world(t, moitustest.Options{})
	ids := subjects(t, c, 2)
	ana := ids[0]
	var sealed []string
	for _, v := range []string{"+34 600 000 001", "+34 600 000 002", ""} {
		s, err := c.Seal(ctx, ana, "patients.phone", []byte(v))
		if err != nil || !strings.HasPrefix(s, "TVYB") {
			t.Fatalf("sealed %q: %v", s, err)
		}
		sealed = append(sealed, s)
	}
	org, err := c.Seal(ctx, "", "clinic.note", []byte("the organisation's own"))
	if err != nil {
		t.Fatal(err)
	}
	if n := loans(f, "data_key.lend"); n != 2 {
		t.Errorf("%d loans for two owners", n)
	}
	if v, err := c.Open(ctx, ana, "patients.phone", sealed[1]); err != nil || string(v) != "+34 600 000 002" {
		t.Errorf("opened %q %v", v, err)
	}
	if v, err := c.Open(ctx, "", "clinic.note", org); err != nil || string(v) != "the organisation's own" {
		t.Errorf("the organisation's own value: %q %v", v, err)
	}
	other := client(t, f, &clock{now: time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)}, f.Config())
	if v, err := other.Open(ctx, ana, "patients.phone", sealed[0]); err != nil || string(v) != "+34 600 000 001" {
		t.Errorf("opened in another process: %q %v", v, err)
	}
	server, err := c.OpenValues(ctx, []moitus.Sealed{{ana, "patients.phone", sealed[0]}, {ana, "patients.phone", sealed[2]}})
	if err != nil || string(server[0].Value) != "+34 600 000 001" || server[1].Err != nil || len(server[1].Value) != 0 {
		t.Errorf("opened by moitus: %+v %v", server, err)
	}
	byServer, err := c.SealValues(ctx, []moitus.ToSeal{{ana, "patients.name", []byte("Ana")}, {"sub_00000000000000000000", "patients.name", []byte("x")}})
	if err != nil || byServer[0].Err != nil || !errors.Is(byServer[1].Err, moitus.ErrNoSubject) {
		t.Fatalf("sealed by moitus: %+v %v", byServer, err)
	}
	if v, err := c.Open(ctx, ana, "patients.name", byServer[0].Sealed); err != nil || string(v) != "Ana" {
		t.Errorf("a value moitus sealed, opened here: %q %v", v, err)
	}
}

// A value moved to another subject's row or another column, cut, or not a sealed value, gives
// nothing of itself, and says why; a field of moitus's own is refused before any request.
func TestAValueOpensOnlyWhereItWasSealed(t *testing.T) {
	f, _, c := world(t, moitustest.Options{})
	ids := subjects(t, c, 2)
	ana, ben := ids[0], ids[1]
	sealed, err := c.Seal(ctx, ana, "patients.phone", []byte("+34 600 000 001"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, subject, field, value string
		want                        error
	}{
		{"in another subject's row", ben, "patients.phone", sealed, moitus.ErrWrongSubject},
		{"as the organisation's own", "", "patients.phone", sealed, moitus.ErrWrongSubject},
		{"in another column", ana, "patients.email", sealed, moitus.ErrDoesNotOpen},
		{"cut short", ana, "patients.phone", sealed[:len(sealed)-4], moitus.ErrDoesNotOpen},
		{"not a sealed value", ana, "patients.phone", "+34 600 000 001", moitus.ErrUnknownFormat},
		{"cut to its header", ana, "patients.phone", sealed[:20], moitus.ErrMalformed},
		{"a field of moitus's own", ana, "moitus.audit.object", sealed, moitus.ErrInvalidRequest},
		{"a subject of another shape", "ana", "patients.phone", sealed, moitus.ErrInvalidRequest},
	}
	for _, tc := range cases {
		for _, open := range []func() ([]byte, error){
			func() ([]byte, error) { return c.Open(ctx, tc.subject, tc.field, tc.value) },
			func() ([]byte, error) {
				return client(t, f, &clock{now: time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)}, f.Config()).Open(ctx, tc.subject, tc.field, tc.value)
			},
		} {
			if v, err := open(); !errors.Is(err, tc.want) || v != nil {
				t.Errorf("%s: %q %v, not %v", tc.name, v, err, tc.want)
			}
		}
	}
	before := len(f.Loans())
	if _, err := c.Seal(ctx, ana, "moitus.audit.object", []byte("x")); !errors.Is(err, moitus.ErrInvalidRequest) {
		t.Errorf("sealed under moitus's own field: %v", err)
	}
	if len(f.Loans()) != before {
		t.Error("a refused field reached moitus")
	}
}

// Erasing a subject forgets its keys at once, in this process: nothing more is sealed or opened
// for it. Erased by another process, the first answer that says so does the same.
func TestAnErasedSubjectsKeysAreForgottenAtOnce(t *testing.T) {
	f, _, c := world(t, moitustest.Options{})
	ids := subjects(t, c, 3)
	ana, ben, eva := ids[0], ids[1], ids[2]
	anas, _ := c.Seal(ctx, ana, "patients.phone", []byte("1"))
	bens, _ := c.Seal(ctx, ben, "patients.phone", []byte("2"))
	if _, err := c.Open(ctx, ana, "patients.phone", anas); err != nil {
		t.Fatal(err)
	}
	e, err := c.EraseSubject(ctx, ana, ana)
	if err != nil || e.Subject != ana || e.Status != "done" {
		t.Fatalf("erased: %+v %v", e, err)
	}
	if _, err := c.Seal(ctx, ana, "patients.phone", []byte("3")); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("sealed for an erased subject: %v", err)
	}
	if v, err := c.Open(ctx, ana, "patients.phone", anas); !errors.Is(err, moitus.ErrErased) || v != nil {
		t.Errorf("opened an erased subject's value with the key in memory: %q %v", v, err)
	}
	if _, err := c.Open(ctx, ben, "patients.phone", bens); err != nil {
		t.Errorf("another subject's value: %v", err)
	}
	if again, err := c.EraseSubject(ctx, ana, ana); err != nil || again.ID != e.ID {
		t.Errorf("erased twice: %+v %v", again, err)
	}
	if s, err := c.Subject(ctx, ana); err != nil || s.Erasure != e.ID {
		t.Errorf("the erased subject: %+v %v", s, err)
	}
	if _, err := c.EraseSubject(ctx, "sub_00000000000000000000", "sub_00000000000000000000"); !errors.Is(err, moitus.ErrNoSubject) {
		t.Errorf("a subject never registered: %v", err)
	}

	// Erased by another process: this one's keys work until moitus first says so.
	evas, _ := c.Seal(ctx, eva, "patients.phone", []byte("4"))
	f.Erase(eva)
	other := client(t, f, &clock{now: time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)}, f.Config())
	if _, err := other.Open(ctx, eva, "patients.phone", evas); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("opened after the erasure elsewhere: %v", err)
	}
	if _, err := c.OpenOnce(ctx, eva, "patients.phone", evas, moitus.Loan{Purpose: "support"}); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("a loan after the erasure: %v", err)
	}
	if v, err := c.Open(ctx, eva, "patients.phone", evas); !errors.Is(err, moitus.ErrErased) || v != nil {
		t.Errorf("the key kept in memory still opened after moitus said erased: %q %v", v, err)
	}
	if _, err := c.Seal(ctx, eva, "patients.phone", []byte("5")); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("the key kept in memory still sealed after moitus said erased: %v", err)
	}
}

// An erased organisation's keys are all forgotten, the index keys with them: at once by the
// process that erases it, and by any other at moitus's first answer that says so.
func TestAnErasedOrganisationsKeysAreAllForgotten(t *testing.T) {
	f, clk, c := world(t, moitustest.Options{})
	account := client(t, f, clk, f.AccountConfig())
	ana := subjects(t, c, 1)[0]
	sealed, _ := c.Seal(ctx, ana, "patients.phone", []byte("1"))
	if _, err := c.Index(ctx, "patients.phone", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if _, err := account.Seal(ctx, ana, "patients.phone", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if _, err := client(t, f, clk, f.Config()).EraseOrganisation(ctx, f.Organisation, f.Organisation); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("an organisation's key erased its organisation: %v", err)
	}
	if _, err := account.EraseOrganisation(ctx, f.Organisation, f.Organisation); err != nil {
		t.Fatal(err)
	}
	if _, err := account.Seal(ctx, ana, "patients.phone", []byte("2")); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("the erasing process sealed with the key it kept: %v", err)
	}
	// The other process's keys live until its lease ends, or moitus first answers erased.
	if _, err := c.Account(ctx); !errors.Is(err, moitus.ErrErased) {
		t.Fatalf("a request after the erasure: %v", err)
	}
	if _, err := c.Seal(ctx, ana, "patients.phone", []byte("2")); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("sealed with the key kept: %v", err)
	}
	if _, err := c.Index(ctx, "patients.phone", []byte("1")); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("indexed with the key kept: %v", err)
	}
	if _, err := c.Open(ctx, ana, "patients.phone", sealed); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("opened: %v", err)
	}
}

// A data key seals at most its count and lives no longer than its lease; then another is
// borrowed. A key lent to open is forgotten when its lease ends.
func TestAKeyIsKeptOnlyForItsLease(t *testing.T) {
	f, clk, c := world(t, moitustest.Options{MaxSeals: 3, Lease: 5 * time.Minute})
	ana := subjects(t, c, 1)[0]
	var last string
	for i := range 7 {
		s, err := c.Seal(ctx, ana, "patients.phone", []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		last = s
	}
	if n := loans(f, "data_key.lend"); n != 3 {
		t.Errorf("7 seals at 3 a key: %d loans", n)
	}
	clk.add(5 * time.Minute)
	if _, err := c.Seal(ctx, ana, "patients.phone", []byte("x")); err != nil || loans(f, "data_key.lend") != 4 {
		t.Errorf("a seal after the lease: %v, %d loans", err, loans(f, "data_key.lend"))
	}
	reader := client(t, f, clk, f.Config())
	for range 2 {
		if _, err := reader.Open(ctx, ana, "patients.phone", last); err != nil {
			t.Fatal(err)
		}
	}
	if n := loans(f, "data_key.open"); n != 1 {
		t.Errorf("two opens in a lease: %d loans", n)
	}
	clk.add(5 * time.Minute)
	if _, err := reader.Open(ctx, ana, "patients.phone", last); err != nil || loans(f, "data_key.open") != 2 {
		t.Errorf("an open after the lease: %v, %d loans", err, loans(f, "data_key.open"))
	}
}

// OpenOnce is a loan of its own each time, recorded with its purpose and object id; OpenAll
// borrows every key it lacks in one request.
func TestEachOpenCanBeALoanOfItsOwn(t *testing.T) {
	f, clk, c := world(t, moitustest.Options{})
	ids := subjects(t, c, 3)
	var values []moitus.Sealed
	for i, id := range ids {
		s, _ := c.Seal(ctx, id, "patients.phone", []byte{byte('0' + i)})
		values = append(values, moitus.Sealed{Subject: id, Field: "patients.phone", Value: s})
	}
	for range 2 {
		if v, err := c.OpenOnce(ctx, ids[0], "patients.phone", values[0].Value, moitus.Loan{Purpose: "support", ObjectID: "ticket-81"}); err != nil || string(v) != "0" {
			t.Fatalf("%q %v", v, err)
		}
	}
	var recorded int
	for _, l := range f.Loans() {
		if l.Type == "data_key.open" && l.Purpose == "support" && l.ObjectID == "ticket-81" && l.Subject == ids[0] {
			recorded++
		}
	}
	if recorded != 2 {
		t.Errorf("%d loans recorded with their purpose", recorded)
	}
	if _, err := c.OpenOnce(ctx, ids[0], "patients.phone", values[0].Value, moitus.Loan{Purpose: "Not a purpose"}); !errors.Is(err, moitus.ErrInvalidRequest) {
		t.Errorf("a purpose of another shape: %v", err)
	}

	var requests atomic.Int32
	cfg := f.Config()
	cfg.HTTPClient = &http.Client{Transport: counting{&requests}}
	reader := client(t, f, clk, cfg)
	values = append(values, values[1])
	out := reader.OpenAll(ctx, values)
	for i, o := range out {
		if o.Err != nil || len(o.Value) != 1 {
			t.Errorf("value %d: %+v", i, o)
		}
	}
	if requests.Load() != 1 {
		t.Errorf("%d requests for 4 values", requests.Load())
	}
}

type counting struct{ n *atomic.Int32 }

func (c counting) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}

// A value's index is the same for the same value and field, another in another field; parts have
// a field of their own; after the index secret rotates, new indexes carry the new version and the
// old version's are still found with IndexAt.
func TestTheBlindIndex(t *testing.T) {
	f, clk, c := world(t, moitustest.Options{})
	a, err := c.Index(ctx, "patients.phone", []byte("+34600000001"))
	b, _ := c.Index(ctx, "patients.phone", []byte("+34600000001"))
	other, _ := c.Index(ctx, "patients.mobile", []byte("+34600000001"))
	if err != nil || a != b || a == other || len(a) != 48 {
		t.Fatalf("indexes %q %q %q %v", a, b, other, err)
	}
	if n := loans(f, "index_key.lend"); n != 2 {
		t.Errorf("%d index key loans for two fields", n)
	}
	parts, err := c.IndexParts(ctx, "patients.name", "patients.name.trigrams", moitus.Trigrams("maria"))
	if err != nil || len(parts) != 3 {
		t.Fatalf("parts: %v %v", parts, err)
	}
	whole, _ := c.Index(ctx, "patients.name", []byte("mar"))
	if whole == parts[0] {
		t.Error("a short value's index equals a part's")
	}
	if _, err := c.IndexParts(ctx, "patients.name", "patients.name", nil); !errors.Is(err, moitus.ErrInvalidRequest) {
		t.Errorf("parts under the whole value's field: %v", err)
	}
	if _, err := c.IndexParts(ctx, "patients.surname", "patients.phone", nil); !errors.Is(err, moitus.ErrInvalidRequest) {
		t.Errorf("parts under a field of whole values: %v", err)
	}
	if _, err := c.Index(ctx, "patients.name.trigrams", []byte("x")); !errors.Is(err, moitus.ErrInvalidRequest) {
		t.Errorf("a whole value under a field of parts: %v", err)
	}
	if _, err := c.Index(ctx, "moitus.audit.object", []byte("x")); !errors.Is(err, moitus.ErrInvalidRequest) {
		t.Errorf("moitus's own field: %v", err)
	}

	f.RotateIndexSecret()
	clk.add(5 * time.Minute)
	rotated, _ := c.Index(ctx, "patients.phone", []byte("+34600000001"))
	old, err := c.IndexAt(ctx, "patients.phone", 1, []byte("+34600000001"))
	if rotated == a || old != a || err != nil {
		t.Errorf("after the rotation: %q, version 1 %q %v", rotated, old, err)
	}
	if got := moitus.Trigrams("añob"); len(got) != 2 || string(got[0]) != "año" {
		t.Errorf("trigrams of runes: %q", got)
	}
}

// A request signed with another secret, a key without the scope, another organisation, or an
// address that is not https, is refused; a redirect is never followed.
func TestEveryRequestIsSignedAndRefusedOutsideItsKey(t *testing.T) {
	f, clk, c := world(t, moitustest.Options{})
	cfg := f.Config()
	cfg.SecretAccessKey = "another secret"
	if _, err := client(t, f, clk, cfg).Account(ctx); !errors.Is(err, moitus.ErrUnauthorised) {
		t.Errorf("another secret: %v", err)
	}
	fields := client(t, f, clk, f.Config(moitus.ScopeFields))
	if _, err := fields.CreateSubjects(ctx, 1, ""); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("subjects without the subjects scope: %v", err)
	}
	admin := client(t, f, clk, f.Config(moitus.ScopeAdmin))
	if _, err := admin.Seal(ctx, "", "clinic.note", []byte("x")); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("a loan without the fields scope: %v", err)
	}
	cfg = f.Config()
	cfg.Organisation = "org_000000000000000000aa"
	if _, err := client(t, f, clk, cfg).Seal(ctx, "", "clinic.note", []byte("x")); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("another organisation: %v", err)
	}
	clk.add(16 * time.Minute)
	moitus.SetClock(c, func() time.Time { return clk.Now().Add(-16 * time.Minute) })
	if _, err := c.Account(ctx); !errors.Is(err, moitus.ErrUnauthorised) {
		t.Errorf("a request 16 minutes from the server's clock: %v", err)
	}

	for _, address := range []string{"http://api.us.example.com", "https://api.us.example.com/v1", "ftp://x", "https://"} {
		cfg := f.Config()
		cfg.Addresses = map[string]string{"us": address}
		if _, err := moitus.New(cfg); err == nil {
			t.Errorf("address %q taken", address)
		}
	}
	cfg = f.Config()
	cfg.AccessKeyID = "AKIAIOSFODNN7EXAMPLE"
	if _, err := moitus.New(cfg); err == nil {
		t.Error("an access key id of another shape taken")
	}

	var followed atomic.Bool
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Store(true) }))
	defer away.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, away.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	cfg = f.Config()
	cfg.Addresses = map[string]string{"us": redirect.URL}
	if _, err := client(t, f, clk, cfg).Account(ctx); err == nil || followed.Load() {
		t.Errorf("a redirect followed: %v", err)
	}
}

// A key of the subjects scope registers, lists and reads subjects, and is refused erasing and
// sealing; admin holds subjects, and audit lists and reads subjects and erasures.
func TestTheSubjectsScopeRegistersSubjectsAndNothingElse(t *testing.T) {
	f, clk, _ := world(t, moitustest.Options{})
	subjects := client(t, f, clk, f.Config(moitus.ScopeSubjects))
	made, err := subjects.CreateSubjects(ctx, 2, "")
	if err != nil || len(made) != 2 {
		t.Fatalf("registered: %v %v", made, err)
	}
	if p, err := subjects.Subjects(ctx, moitus.List{}); err != nil || len(p.Items) != 2 {
		t.Errorf("listed: %v %v", p, err)
	}
	if s, err := subjects.Subject(ctx, made[0].ID); err != nil || s.ID != made[0].ID {
		t.Errorf("read: %v %v", s, err)
	}
	if _, err := subjects.EraseSubject(ctx, made[0].ID, made[0].ID); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("an erasure: %v", err)
	}
	if _, err := subjects.Seal(ctx, made[0].ID, "clinic.note", []byte("x")); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("a seal: %v", err)
	}
	if _, err := client(t, f, clk, f.Config(moitus.ScopeAdmin)).CreateSubjects(ctx, 1, ""); err != nil {
		t.Errorf("admin: %v", err)
	}
	audit := client(t, f, clk, f.Config(moitus.ScopeAudit))
	if _, err := audit.Subject(ctx, made[1].ID); err != nil {
		t.Errorf("audit reads: %v", err)
	}
	if _, err := audit.CreateSubjects(ctx, 1, ""); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("audit registers: %v", err)
	}
	e, err := client(t, f, clk, f.Config(moitus.ScopeErase)).EraseSubject(ctx, made[0].ID, made[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := audit.Erasures(ctx, moitus.List{}); err != nil || len(p.Items) != 1 {
		t.Errorf("audit lists erasures: %v %v", p, err)
	}
	if got, err := audit.Erasure(ctx, e.ID); err != nil || got.ID != e.ID {
		t.Errorf("audit reads an erasure: %v %v", got, err)
	}
}

// Subjects are registered once for an idempotency key.
func TestSubjectsAreRegisteredOncePerIdempotencyKey(t *testing.T) {
	_, _, c := world(t, moitustest.Options{})
	a, err := c.CreateSubjects(ctx, 2, "import-7")
	b, _ := c.CreateSubjects(ctx, 2, "import-7")
	if err != nil || a[0].ID != b[0].ID || a[1].ID != b[1].ID {
		t.Errorf("retried: %v %v %v", a, b, err)
	}
	page, _ := c.Subjects(ctx, moitus.List{})
	if len(page.Items) != 2 {
		t.Errorf("%d subjects", len(page.Items))
	}
}

// Many goroutines seal and open with one Client.
func TestOneClientServesManyGoroutines(t *testing.T) {
	f, clk, _ := world(t, moitustest.Options{MaxSeals: 10})
	// Its connections kept below the test server's listen backlog (128 on macOS), which 200 dials
	// at once overflow.
	cfg := f.Config()
	cfg.HTTPClient = &http.Client{Transport: &http.Transport{MaxConnsPerHost: 32}}
	c := client(t, f, clk, cfg)
	ids := subjects(t, c, 4)
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := ids[i%4]
			s, err := c.Seal(ctx, id, "patients.phone", []byte{byte(i)})
			if err == nil {
				var v []byte
				v, err = c.Open(ctx, id, "patients.phone", s)
				if err == nil && (len(v) != 1 || v[0] != byte(i)) {
					err = errors.New("another value")
				}
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// held holds the answers to one path until released, after moitus has answered them.
type held struct {
	path     string
	answered chan struct{}
	release  chan struct{}
}

func (h held) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if r.URL.Path == h.path {
		close(h.answered)
		<-h.release
	}
	return resp, err
}

// A key lent to another goroutine while this process erases its subject is never kept, though its
// answer arrives after the erasure: nothing more is sealed or opened for the subject here.
func TestAKeyLentDuringAnErasureIsNotKept(t *testing.T) {
	f, clk, _ := world(t, moitustest.Options{})
	h := held{"/v1/data-keys", make(chan struct{}), make(chan struct{})}
	cfg := f.Config()
	cfg.HTTPClient = &http.Client{Transport: h}
	c := client(t, f, clk, cfg)
	ana := subjects(t, c, 1)[0]
	sealedBefore, err := client(t, f, clk, f.Config()).Seal(ctx, ana, "patients.phone", []byte("1"))
	if err != nil {
		t.Fatal(err)
	}
	inFlight := make(chan error, 1)
	go func() {
		_, err := c.Seal(ctx, ana, "patients.phone", []byte("2"))
		inFlight <- err
	}()
	<-h.answered // moitus lent the key; its answer is held
	if _, err := c.EraseSubject(ctx, ana, ana); err != nil {
		t.Fatal(err)
	}
	close(h.release)
	if err := <-inFlight; !errors.Is(err, moitus.ErrErased) {
		t.Errorf("the seal in flight across the erasure: %v", err)
	}
	if _, err := c.Seal(ctx, ana, "patients.phone", []byte("3")); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("sealed after: %v", err)
	}
	if _, err := c.Open(ctx, ana, "patients.phone", sealedBefore); !errors.Is(err, moitus.ErrErased) {
		t.Errorf("opened after: %v", err)
	}
}

// An erasure moitus refuses lifts nothing: the subject's values seal and open again.
func TestAnErasureRefusedLeavesTheSubject(t *testing.T) {
	f, clk, c := world(t, moitustest.Options{})
	ana := subjects(t, c, 1)[0]
	sealed, _ := c.Seal(ctx, ana, "patients.phone", []byte("1"))
	if _, err := c.EraseSubject(ctx, ana, "sub_00000000000000000000"); !errors.Is(err, moitus.ErrInvalidRequest) {
		t.Errorf("an erasure confirmed with another id: %v", err)
	}
	if v, err := c.Open(ctx, ana, "patients.phone", sealed); err != nil || string(v) != "1" {
		t.Errorf("opened after a refused erasure: %q %v", v, err)
	}
	if _, err := client(t, f, clk, f.Config()).EraseOrganisation(ctx, f.Organisation, f.Organisation); !errors.Is(err, moitus.ErrForbidden) {
		t.Errorf("an organisation's key erased its organisation: %v", err)
	}
	if _, err := c.Seal(ctx, ana, "patients.phone", []byte("2")); err != nil {
		t.Errorf("sealed after a refused erasure: %v", err)
	}
}

// erasedObject answers a held file's record of an erased subject as moitus does (410 erased), and
// passes everything else to the fake.
type erasedObject struct{}

func (erasedObject) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasPrefix(r.URL.Path, "/v1/buckets/") {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/problem+json")
		rec.WriteHeader(http.StatusGone)
		rec.WriteString(`{"type":"about:blank","title":"Gone","status":410,"code":"erased","request_id":"req_1"}`)
		return rec.Result(), nil
	}
	return http.DefaultTransport.RoundTrip(r)
}

// A whole request answered erased about one subject (a held file's record) makes the Client
// forget the keys it holds, and nothing more: every other subject's values seal and open again.
func TestOneSubjectsErasureNeverStopsTheClient(t *testing.T) {
	f, clk, _ := world(t, moitustest.Options{})
	cfg := f.Config()
	cfg.HTTPClient = &http.Client{Transport: erasedObject{}}
	c := client(t, f, clk, cfg)
	ids := subjects(t, c, 2)
	sealed, _ := c.Seal(ctx, ids[1], "patients.phone", []byte("1"))
	if _, err := c.Index(ctx, "patients.phone", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Object(ctx, "acme-calls", ids[0]+"/scan.pdf", ""); !errors.Is(err, moitus.ErrErased) {
		t.Fatalf("a held file of an erased subject: %v", err)
	}
	lends := loans(f, "data_key.lend")
	if _, err := c.Seal(ctx, ids[1], "patients.phone", []byte("2")); err != nil || loans(f, "data_key.lend") != lends+1 {
		t.Errorf("sealed for another subject: %v, the key kept: %v", err, loans(f, "data_key.lend") == lends)
	}
	if v, err := c.Open(ctx, ids[1], "patients.phone", sealed); err != nil || string(v) != "1" {
		t.Errorf("opened another subject's value: %q %v", v, err)
	}
	if _, err := c.Index(ctx, "patients.phone", []byte("1")); err != nil {
		t.Errorf("indexed: %v", err)
	}
}
