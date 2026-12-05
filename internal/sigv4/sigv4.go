// Package sigv4 is AWS Signature Version 4 as moitus's API takes it (moitus-api openapi/README.md,
// "Authentication"): signed in the Authorization header, the body's SHA-256 always in
// x-amz-content-sha256, host and every x-amz-* and moitus-* header signed. Verify is the same rule
// from the other side, for the in-memory fake.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	algorithm  = "AWS4-HMAC-SHA256"
	dateFormat = "20060102T150405Z"
	// Skew is how far a request's date may be from the clock that checks it.
	Skew = 15 * time.Minute
)

// Sign signs r, its body given, with an access key for a region and a service, dated now.
func Sign(r *http.Request, body []byte, id, secret, region, service string, now time.Time) {
	date := now.UTC().Format(dateFormat)
	sum := sha256.Sum256(body)
	r.Header.Set("X-Amz-Date", date)
	r.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	headers := []string{"host"}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") || strings.HasPrefix(lower, "moitus-") || lower == "content-type" {
			headers = append(headers, lower)
		}
	}
	sort.Strings(headers)
	signature := signature(secret, r, date, region, service, headers, hex.EncodeToString(sum[:]))
	r.Header.Set("Authorization", algorithm+" Credential="+id+"/"+date[:8]+"/"+region+"/"+service+"/aws4_request, SignedHeaders="+
		strings.Join(headers, ";")+", Signature="+signature)
}

// The ways a request's signature is refused.
var (
	ErrUnsigned = errors.New("not signed with Signature Version 4")
	ErrSigned   = errors.New("the signature does not check")
)

// Verify checks r's signature, its body given, and answers the access key's id. secret finds a
// key's secret by its id, and false when there is none.
func Verify(r *http.Request, body []byte, region, service string, secret func(id string) (string, bool), now time.Time) (string, error) {
	auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), algorithm+" ")
	if !ok {
		return "", ErrUnsigned
	}
	fields := map[string]string{}
	for _, part := range strings.Split(auth, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}
	scope := strings.Split(fields["Credential"], "/")
	date := r.Header.Get("X-Amz-Date")
	at, err := time.Parse(dateFormat, date)
	if len(scope) != 5 || err != nil || scope[1] != date[:8] || scope[2] != region || scope[3] != service || scope[4] != "aws4_request" {
		return "", ErrUnsigned
	}
	if at.Sub(now) > Skew || now.Sub(at) > Skew {
		return "", ErrSigned
	}
	headers := strings.Split(fields["SignedHeaders"], ";")
	signed := map[string]bool{}
	for _, h := range headers {
		signed[h] = true
	}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if (strings.HasPrefix(lower, "x-amz-") || strings.HasPrefix(lower, "moitus-")) && !signed[lower] {
			return "", ErrUnsigned
		}
	}
	sum := sha256.Sum256(body)
	if !signed["host"] || r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) {
		return "", ErrSigned
	}
	key, ok := secret(scope[0])
	if !ok {
		return "", ErrSigned
	}
	want := signature(key, r, date, region, service, headers, hex.EncodeToString(sum[:]))
	if !hmac.Equal([]byte(want), []byte(fields["Signature"])) {
		return "", ErrSigned
	}
	return scope[0], nil
}

func signature(secret string, r *http.Request, date, region, service string, headers []string, payload string) string {
	var canonicalHeaders strings.Builder
	for _, h := range headers {
		var values []string
		for _, v := range r.Header.Values(h) {
			values = append(values, strings.Join(strings.Fields(v), " "))
		}
		if h == "host" {
			values = []string{host(r)}
		}
		canonicalHeaders.WriteString(h + ":" + strings.Join(values, ",") + "\n")
	}
	canonical := strings.Join([]string{r.Method, canonicalURI(r.URL), canonicalQuery(r.URL), canonicalHeaders.String(),
		strings.Join(headers, ";"), payload}, "\n")
	hashed := sha256.Sum256([]byte(canonical))
	scope := date[:8] + "/" + region + "/" + service + "/aws4_request"
	toSign := algorithm + "\n" + date + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])
	key := mac([]byte("AWS4"+secret), date[:8])
	for _, part := range []string{region, service, "aws4_request"} {
		key = mac(key, part)
	}
	return hex.EncodeToString(mac(key, toSign))
}

func host(r *http.Request) string {
	if r.Host != "" {
		return r.Host
	}
	return r.URL.Host
}

func mac(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// canonicalURI is the path with each segment encoded twice, as AWS's signers write it for every
// service but S3.
func canonicalURI(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for i, s := range segments {
		segments[i] = encode(s)
	}
	return strings.Join(segments, "/")
}

func canonicalQuery(u *url.URL) string {
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		values := append([]string{}, q[k]...)
		sort.Strings(values)
		for _, v := range values {
			parts = append(parts, encode(k)+"="+encode(v))
		}
	}
	return strings.Join(parts, "&")
}

// encode is RFC 3986's percent-encoding of every byte but A-Z, a-z, 0-9, -, ., _ and ~.
func encode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
}
