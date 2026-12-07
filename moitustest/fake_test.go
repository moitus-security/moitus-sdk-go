package moitustest

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/moitus-security/moitus-sdk-go/internal/sigv4"
)

// What is not signed, not known or not served is refused, never answered as something else.
func TestTheFakeRefusesWhatMoitusRefuses(t *testing.T) {
	f := New(Options{})
	defer f.Close()
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/v1/account", "", 401},
		{"POST", "/v1/data-keys", `{"items":[{"subject":null}]}`, 401},
	} {
		req, _ := http.NewRequest(tc.method, f.URL()+tc.path, strings.NewReader(tc.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != tc.status || resp.Header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s: %v %v", tc.method, tc.path, resp.StatusCode, err)
		}
	}
}

// A loan's purpose of another shape is refused whole, on every loan.
func TestAPurposeOfAnotherShapeIsRefused(t *testing.T) {
	f := New(Options{})
	defer f.Close()
	cfg := f.Config()
	for path, body := range map[string]string{
		"/v1/data-keys":      `{"purpose":"Not a purpose","items":[{"subject":null}]}`,
		"/v1/data-keys/open": `{"purpose":"Not a purpose","items":[{"key_id":"AAAAAAAAAAAAAAAAAAAAAA"}]}`,
		"/v1/index-keys":     `{"purpose":"Not a purpose","fields":["patients.phone"]}`,
		"/v1/values/seal":    `{"purpose":"Not a purpose","items":[{"subject":null,"field":"patients.phone","text":"1"}]}`,
		"/v1/values/open":    `{"purpose":"Not a purpose","items":[{"subject":null,"field":"patients.phone","sealed":"x"}]}`,
	} {
		req, _ := http.NewRequest("POST", f.URL()+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		sigv4.Sign(req, []byte(body), cfg.AccessKeyID, cfg.SecretAccessKey, "us", "moitus", time.Now())
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 400 {
			t.Errorf("%s: %v %v", path, resp.StatusCode, err)
		}
	}
	if n := len(f.Loans()); n != 0 {
		t.Errorf("%d loans", n)
	}
}
