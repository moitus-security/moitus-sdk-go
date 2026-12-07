// Package sigv4 is AWS Signature Version 4 as moitus's API takes it (moitus-api openapi/README.md,
// "Authentication"): signed in the Authorization header, the body's SHA-256 always in
// x-amz-content-sha256, host and every x-amz-* and moitus-* header signed. Verify is the same rule
// from the other side, for the in-memory fake, and VerifyS3 the S3 API's (s3/README.md, "Signing").
package sigv4

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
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
	payload := sum(body)
	r.Header.Set("X-Amz-Date", date)
	r.Header.Set("X-Amz-Content-Sha256", payload)
	headers := []string{"host"}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") || strings.HasPrefix(lower, "moitus-") || lower == "content-type" {
			headers = append(headers, lower)
		}
	}
	sort.Strings(headers)
	signature := sign(signingKey(secret, date[:8], region, service), r, date, region, service, headers, payload, false)
	r.Header.Set("Authorization", algorithm+" Credential="+id+"/"+date[:8]+"/"+region+"/"+service+"/aws4_request, SignedHeaders="+
		strings.Join(headers, ";")+", Signature="+signature)
}

// The ways a request's signature is refused.
var (
	ErrUnsigned = errors.New("not signed with Signature Version 4")
	ErrSigned   = errors.New("the signature does not check")
	ErrSkew     = errors.New("dated more than 15 minutes from now")
)

// Verify checks r's signature, its body given, and answers the access key's id. secret finds a
// key's secret by its id, and false when there is none.
func Verify(r *http.Request, body []byte, region, service string, secret func(id string) (string, bool), now time.Time) (string, error) {
	s, err := check(r, service, func(r string) bool { return r == region }, secret, now)
	if err != nil {
		return "", err
	}
	if s.payload != sum(body) {
		return "", ErrSigned
	}
	return s.id, nil
}

// VerifyS3 checks a request to the S3 API as AWS's libraries sign it (moitus-api s3/README.md,
// "Signing"): service s3, the path encoded once, the credential's region one of regions, the body
// by its SHA-256, UNSIGNED-PAYLOAD or in aws-chunked encoding. It answers the access key's id and
// the body as signed: a chunked one decoded, each chunk's signature and the trailer's checked.
func VerifyS3(r *http.Request, body []byte, regions []string, secret func(id string) (string, bool), now time.Time) (string, []byte, error) {
	s, err := check(r, "s3", func(r string) bool { return slices.Contains(regions, r) }, secret, now)
	if err != nil {
		return "", nil, err
	}
	switch s.payload {
	case unsignedPayload:
	case streamingSigned, streamingSignedTrailer, streamingUnsigned:
		body, err = s.unchunk(body)
	default:
		if s.payload != sum(body) {
			err = ErrSigned
		}
	}
	if err != nil {
		return "", nil, err
	}
	return s.id, body, nil
}

// The payload forms S3 signs a body with, besides its SHA-256.
const (
	unsignedPayload        = "UNSIGNED-PAYLOAD"
	streamingSigned        = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	streamingSignedTrailer = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	streamingUnsigned      = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
)

// signed is a request whose signature checked: its key, what its body must be, and what an
// aws-chunked body's chunks are signed with.
type signed struct {
	id, payload       string
	key               []byte
	seed, date, scope string
}

func check(r *http.Request, service string, region func(string) bool, secret func(id string) (string, bool), now time.Time) (signed, error) {
	auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), algorithm+" ")
	if !ok {
		return signed{}, ErrUnsigned
	}
	fields := map[string]string{}
	for _, part := range strings.Split(auth, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}
	scope := strings.Split(fields["Credential"], "/")
	date := r.Header.Get("X-Amz-Date")
	at, err := time.Parse(dateFormat, date)
	if len(scope) != 5 || err != nil || scope[1] != date[:8] || !region(scope[2]) || scope[3] != service || scope[4] != "aws4_request" {
		return signed{}, ErrUnsigned
	}
	if at.Sub(now) > Skew || now.Sub(at) > Skew {
		return signed{}, ErrSkew
	}
	headers := strings.Split(fields["SignedHeaders"], ";")
	signedHeaders := map[string]bool{}
	for _, h := range headers {
		signedHeaders[h] = true
	}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if (strings.HasPrefix(lower, "x-amz-") || strings.HasPrefix(lower, "moitus-")) && !signedHeaders[lower] {
			return signed{}, ErrUnsigned
		}
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	if !signedHeaders["host"] {
		return signed{}, ErrSigned
	}
	s, ok := secret(scope[0])
	if !ok {
		return signed{}, ErrSigned
	}
	key := signingKey(s, date[:8], scope[2], service)
	want := sign(key, r, date, scope[2], service, headers, payload, service == "s3")
	if !hmac.Equal([]byte(want), []byte(fields["Signature"])) {
		return signed{}, ErrSigned
	}
	return signed{id: scope[0], payload: payload, key: key, seed: want, date: date,
		scope: date[:8] + "/" + scope[2] + "/" + service + "/aws4_request"}, nil
}

func sum(body []byte) string {
	s := sha256.Sum256(body)
	return hex.EncodeToString(s[:])
}

// unchunk decodes an aws-chunked body, checking each chunk's signature before its bytes are taken
// and, at the end, the trailer's; anything after the end is refused.
func (s signed) unchunk(body []byte) ([]byte, error) {
	in := bufio.NewReader(bytes.NewReader(body))
	prev := s.seed
	var out []byte
	for {
		size, sig, isSigned, err := chunkHeader(in)
		if err != nil || isSigned != (s.payload != streamingUnsigned) {
			return nil, ErrSigned
		}
		// Read as its bytes arrive: a size past the body's end reads to it, and the line after fails.
		data, _ := io.ReadAll(io.LimitReader(in, size))
		if isSigned {
			toSign := "AWS4-HMAC-SHA256-PAYLOAD\n" + s.date + "\n" + s.scope + "\n" + prev + "\n" + sum(nil) + "\n" + sum(data)
			want := hex.EncodeToString(mac(s.key, toSign))
			if !hmac.Equal([]byte(want), []byte(sig)) {
				return nil, ErrSigned
			}
			prev = want
		}
		if size > 0 {
			if end, err := line(in); err != nil || end != "" {
				return nil, ErrSigned
			}
			out = append(out, data...)
			continue
		}
		if s.payload == streamingSigned {
			if end, err := line(in); err != nil || end != "" {
				return nil, ErrSigned
			}
		} else if err := s.trailer(in, prev); err != nil {
			return nil, err
		}
		if _, err := in.ReadByte(); err != io.EOF {
			return nil, ErrSigned
		}
		return out, nil
	}
}

// chunkHeader reads a chunk's size line: its size, and its signature when it has one.
func chunkHeader(in *bufio.Reader) (size int64, sig string, isSigned bool, err error) {
	l, err := line(in)
	if err != nil {
		return 0, "", false, err
	}
	hexSize, ext, isSigned := strings.Cut(l, ";")
	if isSigned {
		var ok bool
		if sig, ok = strings.CutPrefix(ext, "chunk-signature="); !ok || len(sig) != 64 {
			return 0, "", false, ErrSigned
		}
	}
	n, err := strconv.ParseInt(hexSize, 16, 64)
	if err != nil || n < 0 {
		return 0, "", false, ErrSigned
	}
	return n, sig, isSigned, nil
}

// trailer reads the trailer's headers to the empty line, and checks its signature when the
// payload is signed.
func (s signed) trailer(in *bufio.Reader, prev string) error {
	var canonical strings.Builder
	sig := ""
	for {
		l, err := line(in)
		if err != nil {
			return ErrSigned
		}
		if l == "" {
			break
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			return ErrSigned
		}
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		if name == "x-amz-trailer-signature" {
			sig = value
			continue
		}
		canonical.WriteString(name + ":" + value + "\n")
	}
	if s.payload == streamingUnsigned {
		return nil
	}
	toSign := "AWS4-HMAC-SHA256-TRAILER\n" + s.date + "\n" + s.scope + "\n" + prev + "\n" + sum([]byte(canonical.String()))
	if want := hex.EncodeToString(mac(s.key, toSign)); !hmac.Equal([]byte(want), []byte(sig)) {
		return ErrSigned
	}
	return nil
}

// line reads one line, without its CRLF: a line ended otherwise keeps its end, and is refused
// by what reads it.
func line(in *bufio.Reader) (string, error) {
	l, err := in.ReadString('\n')
	if err != nil {
		return "", ErrSigned
	}
	return strings.TrimSuffix(l, "\r\n"), nil
}

func signingKey(secret, day, region, service string) []byte {
	key := mac([]byte("AWS4"+secret), day)
	for _, part := range []string{region, service, "aws4_request"} {
		key = mac(key, part)
	}
	return key
}

func sign(key []byte, r *http.Request, date, region, service string, headers []string, payload string, s3 bool) string {
	var canonicalHeaders strings.Builder
	for _, h := range headers {
		var values []string
		for _, v := range r.Header.Values(h) {
			values = append(values, strings.Join(strings.Fields(v), " "))
		}
		switch {
		case h == "host":
			values = []string{host(r)}
		case h == "content-length" && len(values) == 0 && r.ContentLength >= 0:
			// A server takes Content-Length out of the headers.
			values = []string{strconv.FormatInt(r.ContentLength, 10)}
		}
		canonicalHeaders.WriteString(h + ":" + strings.Join(values, ",") + "\n")
	}
	canonical := strings.Join([]string{r.Method, canonicalURI(r.URL, s3), canonicalQuery(r.URL), canonicalHeaders.String(),
		strings.Join(headers, ";"), payload}, "\n")
	hashed := sha256.Sum256([]byte(canonical))
	scope := date[:8] + "/" + region + "/" + service + "/aws4_request"
	toSign := algorithm + "\n" + date + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])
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

// canonicalURI is the path, each segment encoded: once for S3, twice for every other service, as
// AWS's signers write it.
func canonicalURI(u *url.URL, s3 bool) string {
	path := u.EscapedPath()
	if s3 {
		path = u.Path
	}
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
