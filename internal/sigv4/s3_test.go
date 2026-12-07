package sigv4

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	exampleID     = "AKIAIOSFODNN7EXAMPLE"
	exampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

func exampleSecrets(id string) (string, bool) { return exampleSecret, id == exampleID }

// AWS's example of an upload in chunks (Signature Version 4, "Transferring Payload in Multiple
// Chunks"): its seed signature and each chunk's signature are AWS's published ones.
func chunkedExample(signatures []string) []byte {
	var body bytes.Buffer
	sizes := []int{65536, 1024, 0}
	for i, sig := range signatures {
		fmt.Fprintf(&body, "%x;chunk-signature=%s\r\n", sizes[i], sig)
		body.Write(bytes.Repeat([]byte{'a'}, sizes[i]))
		body.WriteString("\r\n")
	}
	return body.Bytes()
}

var awsChunks = []string{
	"ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
	"0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
	"b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
}

func verifyExample(body []byte, regions ...string) (string, []byte, error) {
	r := httptest.NewRequest("PUT", "https://s3.amazonaws.com/examplebucket/chunkObject.txt", bytes.NewReader(body))
	r.Host = "s3.amazonaws.com"
	r.Header.Set("X-Amz-Date", "20130524T000000Z")
	r.Header.Set("X-Amz-Storage-Class", "REDUCED_REDUNDANCY")
	r.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	r.Header.Set("Content-Encoding", "aws-chunked")
	r.Header.Set("X-Amz-Decoded-Content-Length", "66560")
	r.ContentLength = 66824
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+exampleID+"/20130524/us-east-1/s3/aws4_request, "+
		"SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class, "+
		"Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9")
	return VerifyS3(r, body, regions, exampleSecrets, time.Date(2013, 5, 24, 0, 5, 0, 0, time.UTC))
}

// AWS's chunked upload checks and decodes to its 66,560 bytes; a byte changed, a chunk cut, one
// chunk's signature put on another or a region not allowed is refused.
func TestAWSsChunkedUploadChecks(t *testing.T) {
	body := chunkedExample(awsChunks)
	id, got, err := verifyExample(body, "auto", "us-east-1")
	if err != nil || id != exampleID || len(got) != 66560 || strings.Trim(string(got), "a") != "" {
		t.Fatalf("%s: decoded %d bytes: %v", id, len(got), err)
	}
	changed := append([]byte{}, body...)
	changed[1000] ^= 1
	swapped := append([]string{}, awsChunks...)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	for name, bad := range map[string][]byte{
		"a byte changed":     changed,
		"cut":                body[:66000],
		"signatures swapped": chunkedExample(swapped),
		"no last chunk":      body[:len(body)-len("0;chunk-signature=")-64-4],
		"more after the end": append(append([]byte{}, body...), "x"...),
	} {
		if _, got, err := verifyExample(bad, "us-east-1"); !errors.Is(err, ErrSigned) || got != nil {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
	}
	if _, _, err := verifyExample(body, "us", "auto"); !errors.Is(err, ErrUnsigned) {
		t.Errorf("a region not allowed: %v", err)
	}
}

func s3Request(t *testing.T, method, target, payload string, body []byte, now time.Time) []byte {
	t.Helper()
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	r.Header.Set("X-Amz-Content-Sha256", payload)
	r.Header.Set("X-Amz-Meta-Moitus-Subject", "sub_8k2m5q9x3c7v1w4t6bzd")
	signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now)
	_, got, err := VerifyS3(r, body, []string{"auto"}, func(string) (string, bool) { return "secret", true }, now)
	if err != nil {
		t.Fatalf("%s: %v", payload, err)
	}
	return got
}

// The path is encoded once for S3, as AWS's libraries sign it; an unsigned payload is taken as it
// comes, and an unsigned body in chunks is decoded, its trailer read.
func TestS3sPayloadsAndPathsCheck(t *testing.T) {
	now := time.Now()
	if got := s3Request(t, "PUT", "http://127.0.0.1:9000/b/a%20file+x.txt", "UNSIGNED-PAYLOAD", []byte("hello"), now); string(got) != "hello" {
		t.Errorf("unsigned: %q", got)
	}
	chunked := "5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:DUoRhQ==\r\n\r\n"
	secrets := func(string) (string, bool) { return "secret", true }
	for name, bad := range map[string]string{
		"a chunk longer than said": "5\r\nhelloX\r\n0\r\n\r\n",
		"lines ended in LF":        "5\nhello\n0\n\n",
		"a size past the body":     "7fffffffffff\r\nhello\r\n0\r\n\r\n",
	} {
		r := httptest.NewRequest("PUT", "http://127.0.0.1:9000/b/k", nil)
		r.Header.Set("X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
		signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now)
		if _, got, err := VerifyS3(r, []byte(bad), []string{"auto"}, secrets, now); !errors.Is(err, ErrSigned) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	r := httptest.NewRequest("PUT", "http://127.0.0.1:9000/b/k", nil)
	signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now)
	if _, _, err := VerifyS3(r, []byte("another body"), []string{"auto"}, secrets, now); !errors.Is(err, ErrSigned) {
		t.Errorf("a body other than its SHA-256: %v", err)
	}
	if got := s3Request(t, "PUT", "http://127.0.0.1:9000/b/k", "STREAMING-UNSIGNED-PAYLOAD-TRAILER", []byte(chunked), now); string(got) != "hello world" {
		t.Errorf("chunked: %q", got)
	}
	r = httptest.NewRequest("PUT", "http://127.0.0.1:9000/b/k", strings.NewReader("5;chunk-signature="+strings.Repeat("0", 64)+"\r\nhello\r\n0\r\n\r\n"))
	r.Header.Set("X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
	signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now)
	if _, _, err := VerifyS3(r, []byte("5;chunk-signature="+strings.Repeat("0", 64)+"\r\nhello\r\n0\r\n\r\n"), []string{"auto"},
		func(string) (string, bool) { return "secret", true }, now); !errors.Is(err, ErrSigned) {
		t.Errorf("a signed chunk in an unsigned body: %v", err)
	}
	r = httptest.NewRequest("PUT", "http://127.0.0.1:9000/b/k", strings.NewReader("x"))
	r.Header.Set("X-Amz-Content-Sha256", "PLAIN")
	signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now)
	if _, _, err := VerifyS3(r, []byte("x"), []string{"auto"}, func(string) (string, bool) { return "secret", true }, now); !errors.Is(err, ErrSigned) {
		t.Errorf("a payload of no known form: %v", err)
	}
	r = httptest.NewRequest("GET", "http://127.0.0.1:9000/b/k", nil)
	date := now.UTC().Format(dateFormat)
	r.Header.Set("X-Amz-Date", date)
	r.Header.Set("X-Amz-Content-Sha256", sum(nil))
	headers := []string{"x-amz-content-sha256", "x-amz-date"}
	sig := sign(signingKey("secret", date[:8], "auto", "s3"), r, date, "auto", "s3", headers, sum(nil), true)
	r.Header.Set("Authorization", algorithm+" Credential=MOLAAAAAAAAAAAAAAAAA/"+date[:8]+"/auto/s3/aws4_request, SignedHeaders="+
		strings.Join(headers, ";")+", Signature="+sig)
	if _, _, err := VerifyS3(r, nil, []string{"auto"}, secrets, now); !errors.Is(err, ErrSigned) {
		t.Errorf("host not signed: %v", err)
	}
	r = httptest.NewRequest("GET", "http://127.0.0.1:9000/b/k", nil)
	signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now.Add(-16*time.Minute))
	if _, _, err := VerifyS3(r, nil, []string{"auto"}, func(string) (string, bool) { return "secret", true }, now); !errors.Is(err, ErrSkew) {
		t.Errorf("16 minutes old: %v", err)
	}
}

// signS3 signs as AWS's S3 libraries do: the path encoded once, the payload as the header names
// it, or the body's SHA-256.
func signS3(r *http.Request, id, secret, region string, now time.Time) {
	date := now.UTC().Format(dateFormat)
	r.Header.Set("X-Amz-Date", date)
	if r.Header.Get("X-Amz-Content-Sha256") == "" {
		r.Header.Set("X-Amz-Content-Sha256", sum(nil))
	}
	headers := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if r.Header.Get("X-Amz-Meta-Moitus-Subject") != "" {
		headers = append(headers, "x-amz-meta-moitus-subject")
	}
	sig := sign(signingKey(secret, date[:8], region, "s3"), r, date, region, "s3", headers, r.Header.Get("X-Amz-Content-Sha256"), true)
	r.Header.Set("Authorization", algorithm+" Credential="+id+"/"+date[:8]+"/"+region+"/s3/aws4_request, SignedHeaders="+
		strings.Join(headers, ";")+", Signature="+sig)
}

// A body in chunks signed with a signed trailer checks: each chunk's signature chains from the
// request's, the trailer's from the last chunk's; a trailer changed is refused.
func TestASignedTrailerChecks(t *testing.T) {
	now := time.Now()
	r := httptest.NewRequest("PUT", "http://127.0.0.1:9000/b/k", nil)
	r.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER")
	signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now)
	_, seed, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
	date := r.Header.Get("X-Amz-Date")
	key := signingKey("secret", date[:8], "auto", "s3")
	scope := date[:8] + "/auto/s3/aws4_request"
	body := func(trailer string) []byte {
		var b bytes.Buffer
		prev := seed
		for _, chunk := range []string{"hello", ""} {
			prev = hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256-PAYLOAD\n"+date+"\n"+scope+"\n"+prev+"\n"+sum(nil)+"\n"+sum([]byte(chunk))))
			fmt.Fprintf(&b, "%x;chunk-signature=%s\r\n%s", len(chunk), prev, chunk)
			if chunk != "" {
				b.WriteString("\r\n")
			}
		}
		sig := hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256-TRAILER\n"+date+"\n"+scope+"\n"+prev+"\n"+sum([]byte("x-amz-checksum-crc32:NhCmhg==\n"))))
		fmt.Fprintf(&b, "%s\r\nx-amz-trailer-signature:%s\r\n\r\n", trailer, sig)
		return b.Bytes()
	}
	secrets := func(string) (string, bool) { return "secret", true }
	if _, got, err := VerifyS3(r, body("x-amz-checksum-crc32:NhCmhg=="), []string{"auto"}, secrets, now); err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	if _, _, err := VerifyS3(r, body("x-amz-checksum-crc32:AAAAAA=="), []string{"auto"}, secrets, now); !errors.Is(err, ErrSigned) {
		t.Errorf("a trailer changed: %v", err)
	}
	r = httptest.NewRequest("PUT", "http://127.0.0.1:9000/b/k", nil)
	r.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	signS3(r, "MOLAAAAAAAAAAAAAAAAA", "secret", "auto", now)
	if _, _, err := VerifyS3(r, []byte("5\r\nhello\r\n0\r\n\r\n"), []string{"auto"}, secrets, now); !errors.Is(err, ErrSigned) {
		t.Errorf("chunks unsigned in a signed body: %v", err)
	}
}
