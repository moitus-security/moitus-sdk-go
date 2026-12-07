package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// AWS's own published example (the IAM ListUsers request of the Signature Version 4 guide)
// signs to AWS's signature.
func TestAWSsExampleSignsToItsSignature(t *testing.T) {
	r, _ := http.NewRequest("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	r.Header.Set("X-Amz-Date", "20150830T123600Z")
	got := sign(signingKey("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830", "us-east-1", "iam"), r, "20150830T123600Z", "us-east-1", "iam",
		[]string{"content-type", "host", "x-amz-date"}, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", false)
	if got != "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7" {
		t.Fatalf("signature %s", got)
	}
}

// A request signed checks; changed in its body, a header, its path or its date, or signed by
// another key, it does not.
func TestASignedRequestChecksAndNothingElse(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	secrets := func(id string) (string, bool) { return "secret-of-" + id, id == "MOLAAAAAAAAAAAAAAAAA" }
	request := func(body string) *http.Request {
		r, _ := http.NewRequest("POST", "https://api.us.example.test/v1/data-keys?x=a%20b", strings.NewReader(body))
		r.Header.Set("Moitus-Organisation", "org_5r8n2f6j1p9s4y7kc3ga")
		r.Header.Set("Content-Type", "application/json")
		Sign(r, []byte(body), "MOLAAAAAAAAAAAAAAAAA", "secret-of-MOLAAAAAAAAAAAAAAAAA", "us", "moitus", now)
		return r
	}
	if id, err := Verify(request("{}"), []byte("{}"), "us", "moitus", secrets, now.Add(time.Minute)); err != nil || id != "MOLAAAAAAAAAAAAAAAAA" {
		t.Fatalf("signed: %s %v", id, err)
	}
	if _, err := Verify(request("{}"), []byte(`{"a":1}`), "us", "moitus", secrets, now); err == nil {
		t.Error("another body")
	}
	r := request("{}")
	r.Header.Set("Moitus-Organisation", "org_000000000000000000aa")
	if _, err := Verify(r, []byte("{}"), "us", "moitus", secrets, now); err == nil {
		t.Error("another organisation")
	}
	r = request("{}")
	r.Header.Set("X-Amz-Meta-Extra", "1")
	if _, err := Verify(r, []byte("{}"), "us", "moitus", secrets, now); err == nil {
		t.Error("a header not signed")
	}
	r = request("{}")
	r.URL.Path = "/v1/data-keys/open"
	if _, err := Verify(r, []byte("{}"), "us", "moitus", secrets, now); err == nil {
		t.Error("another path")
	}
	if _, err := Verify(request("{}"), []byte("{}"), "us", "moitus", secrets, now.Add(16*time.Minute)); err == nil {
		t.Error("a request 16 minutes old")
	}
	if _, err := Verify(request("{}"), []byte("{}"), "eu", "moitus", secrets, now); err == nil {
		t.Error("another region")
	}
	r = request("{}")
	Sign(r, []byte("{}"), "MOLAAAAAAAAAAAAAAAAA", "another secret", "us", "moitus", now)
	if _, err := Verify(r, []byte("{}"), "us", "moitus", secrets, now); err == nil {
		t.Error("another secret")
	}
	r, _ = http.NewRequest("GET", "https://api.us.example.test/v1/account", nil)
	if _, err := Verify(r, nil, "us", "moitus", secrets, now); err != ErrUnsigned {
		t.Errorf("not signed: %v", err)
	}
}
