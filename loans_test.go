package moitus_test

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moitus-security/moitus-sdk-go"
	"github.com/moitus-security/moitus-sdk-go/moitustest"
)

// Every loan's audit entry carries the Client's purpose and the caller's own request id: a
// borrow's its object id too, the index key's, and those of the values moitus seals and opens. A
// loan already in memory is not asked again.
func TestEveryLoanCarriesItsPurposeAndTheCallersRequestID(t *testing.T) {
	f, clk, admin := world(t, moitustest.Options{})
	ids := subjects(t, admin, 2)
	cfg := f.Config()
	cfg.Purpose = "intake"
	c := client(t, f, clk, cfg)
	rctx := moitus.WithRequestID(ctx, "case-5521.req_1")

	if err := c.BorrowFor(rctx, "form-118", ids...); err != nil {
		t.Fatal(err)
	}
	if err := c.BorrowFor(rctx, "form-119", ids...); err != nil || loans(f, "data_key.lend") != 2 {
		t.Fatalf("keys in memory borrowed again: %v, %d loans", err, loans(f, "data_key.lend"))
	}
	if _, err := c.Index(rctx, "patients.phone", []byte("+34600000001")); err != nil {
		t.Fatal(err)
	}
	sealed, err := c.SealValues(rctx, []moitus.ToSeal{{Subject: ids[0], Field: "patients.name", Value: []byte("Ana")}})
	if err != nil || sealed[0].Err != nil {
		t.Fatalf("%+v %v", sealed, err)
	}
	opened, err := c.OpenValues(rctx, []moitus.Sealed{{Subject: ids[0], Field: "patients.name", Value: sealed[0].Sealed}})
	if err != nil || string(opened[0].Value) != "Ana" {
		t.Fatalf("%+v %v", opened, err)
	}
	want := map[string]int{"data_key.lend": 2, "index_key.lend": 1, "value.seal": 1, "value.open": 1}
	for _, l := range f.Loans() {
		if l.Purpose != "intake" || l.RequestID != "case-5521.req_1" || l.Type == "data_key.lend" && l.ObjectID != "form-118" {
			t.Errorf("%+v", l)
		}
		want[l.Type]--
	}
	for kind, n := range want {
		if n != 0 {
			t.Errorf("%s: %d loans more than recorded", kind, n)
		}
	}

	if _, err := c.Index(ctx, "patients.mobile", []byte("+34600000001")); err != nil {
		t.Fatal(err)
	}
	if l := f.Loans()[len(f.Loans())-1]; !strings.HasPrefix(l.RequestID, "req_") {
		t.Errorf("a request naming no id: %q", l.RequestID)
	}
}

// A request id of another shape, or an object id empty or too long, is refused before anything is
// sent; a refusal answers the caller's request id.
func TestARequestIDOrObjectIDOfAnotherShapeIsNeverSent(t *testing.T) {
	f, clk, admin := world(t, moitustest.Options{})
	ids := subjects(t, admin, 1)
	var requests atomic.Int32
	cfg := f.Config()
	cfg.HTTPClient = &http.Client{Transport: counting{&requests}}
	c := client(t, f, clk, cfg)
	for _, id := range []string{"short", "ana@example.com", strings.Repeat("a", 65), "two words"} {
		if _, err := c.Account(moitus.WithRequestID(ctx, id)); !errors.Is(err, moitus.ErrInvalidRequest) {
			t.Errorf("request id %q: %v", id, err)
		}
	}
	for _, object := range []string{"", strings.Repeat("o", 257)} {
		if err := c.BorrowFor(ctx, object, ids...); !errors.Is(err, moitus.ErrInvalidRequest) {
			t.Errorf("object id of %d: %v", len(object), err)
		}
	}
	if requests.Load() != 0 {
		t.Errorf("%d requests sent", requests.Load())
	}
	if _, err := c.Account(moitus.WithRequestID(ctx, strings.Repeat("a", 64))); err != nil {
		t.Errorf("64 characters: %v", err)
	}

	files := client(t, f, clk, f.Config(moitus.ScopeFiles))
	var refused *moitus.Error
	if err := files.Borrow(moitus.WithRequestID(ctx, "case-5521.req_2"), ids...); !errors.As(err, &refused) || refused.RequestID != "case-5521.req_2" {
		t.Errorf("a refusal: %v", err)
	}
}
