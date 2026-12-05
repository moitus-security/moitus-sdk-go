package moitustest

import (
	"net/http"
	"strings"
	"testing"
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
