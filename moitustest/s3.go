package moitustest

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/moitus-security/moitus-sdk-go"
	"github.com/moitus-security/moitus-sdk-go/internal/sigv4"
)

// maxObject is the largest object the fake keeps: it holds every object in memory.
const maxObject = 64 << 20

type bucket struct {
	objects map[string]*object
}

type object struct {
	subject     string
	body        []byte
	contentType string
	meta        http.Header // x-amz-meta-*, but moitus-subject
	etag        string
	modified    time.Time
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

// s3Error is a refusal as S3 answers it (s3/README.md, "Errors").
type s3Error struct {
	status        int
	code, message string
}

func (f *Fake) s3Fail(w http.ResponseWriter, r *http.Request, e s3Error) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(e.status)
	io.WriteString(w, xml.Header)
	xml.NewEncoder(w).Encode(struct {
		XMLName   xml.Name `xml:"Error"`
		Code      string
		Message   string
		Resource  string
		RequestID string `xml:"RequestId"`
	}{Code: e.code, Message: e.message, Resource: r.URL.Path, RequestID: w.Header().Get("x-amz-request-id")})
}

var (
	accessDenied   = s3Error{403, "AccessDenied", "Access Denied"}
	noSuchBucket   = s3Error{404, "NoSuchBucket", "The specified bucket does not exist"}
	noSuchKey      = s3Error{404, "NoSuchKey", "The specified key does not exist."}
	subjectErased  = s3Error{410, "SubjectErased", "The subject, or its organisation, was erased"}
	notImplemented = s3Error{501, "NotImplemented", "moitustest does not serve this"}
)

// s3 answers the S3 subset: path-style, signed for s3 in a region the client names.
func (f *Fake) s3(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("x-amz-request-id", w.Header().Get("Moitus-Request-Id"))
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxObject+1))
	if err != nil || len(raw) > maxObject {
		f.s3Fail(w, r, s3Error{400, "EntityTooLarge", "moitustest keeps objects of up to 64 MiB"})
		return
	}
	id, body, err := sigv4.VerifyS3(r, raw, []string{"us-east-1", "auto", f.opts.Region}, f.secret, f.opts.Now())
	switch {
	case errors.Is(err, sigv4.ErrSkew):
		f.s3Fail(w, r, s3Error{403, "RequestTimeTooSkewed", "The difference between the request time and the current time is too large."})
		return
	case errors.Is(err, sigv4.ErrUnsigned):
		f.s3Fail(w, r, accessDenied)
		return
	case err != nil:
		f.s3Fail(w, r, s3Error{403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided."})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := f.keys[id]
	query := r.URL.Query()
	query.Del("x-id") // the operation's name, which AWS's libraries add
	name, objectKey, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case !key.scopes[moitus.ScopeFiles]:
		f.s3Fail(w, r, accessDenied)
	case f.orgErased:
		f.s3Fail(w, r, subjectErased)
	case len(query) > 0 || name == "":
		f.s3Fail(w, r, notImplemented)
	case objectKey == "" && r.Method == "PUT":
		f.createBucket(w, r, key, name, body)
	case objectKey == "":
		f.s3Fail(w, r, notImplemented)
	case f.buckets[name] == nil:
		f.s3Fail(w, r, noSuchBucket)
	case r.Method == "PUT":
		f.putObject(w, r, f.buckets[name], objectKey, body)
	case r.Method == "GET" || r.Method == "HEAD":
		f.getObject(w, r, f.buckets[name].objects[objectKey])
	case r.Method == "DELETE":
		delete(f.buckets[name].objects, objectKey)
		w.WriteHeader(http.StatusNoContent)
	default:
		f.s3Fail(w, r, notImplemented)
	}
}

func (f *Fake) createBucket(w http.ResponseWriter, r *http.Request, key accessKey, name string, body []byte) {
	var in struct {
		LocationConstraint string
	}
	switch {
	case !key.scopes[moitus.ScopeAdmin]:
		f.s3Fail(w, r, accessDenied)
	case !bucketName.MatchString(name):
		f.s3Fail(w, r, s3Error{400, "InvalidBucketName", "3 to 63 of a-z, 0-9 and -, starting and ending with a letter or digit"})
	case len(body) > 0 && xml.Unmarshal(body, &in) != nil:
		f.s3Fail(w, r, s3Error{400, "MalformedXML", "The XML you provided was not well-formed or did not validate"})
	case in.LocationConstraint != "" && in.LocationConstraint != f.opts.Region:
		f.s3Fail(w, r, s3Error{400, "InvalidLocationConstraint", "a bucket is created at its region's address"})
	case r.Header.Get("X-Amz-Bucket-Object-Lock-Enabled") != "":
		f.s3Fail(w, r, notImplemented)
	case f.buckets[name] != nil:
		f.s3Fail(w, r, s3Error{409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it."})
	default:
		f.buckets[name] = &bucket{objects: map[string]*object{}}
		w.Header().Set("Location", "/"+name)
		w.WriteHeader(http.StatusOK)
	}
}

func (f *Fake) putObject(w http.ResponseWriter, r *http.Request, b *bucket, key string, body []byte) {
	h := r.Header
	for name := range h {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-object-lock-") || lower == "x-amz-tagging" || lower == "if-match" || lower == "if-none-match" {
			f.s3Fail(w, r, notImplemented)
			return
		}
	}
	if sse := h.Get("X-Amz-Server-Side-Encryption"); sse != "" && sse != "AES256" || h.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm") != "" {
		f.s3Fail(w, r, s3Error{400, "InvalidArgument", "the keys are moitus's: only AES256, which moitus applies"})
		return
	}
	if class := h.Get("X-Amz-Storage-Class"); class != "" && class != "STANDARD" {
		f.s3Fail(w, r, s3Error{400, "InvalidStorageClass", "only STANDARD"})
		return
	}
	subject := h.Get("X-Amz-Meta-Moitus-Subject")
	if e := f.subjectError(subject); e != nil {
		if e.Code == moitus.CodeErased {
			f.s3Fail(w, r, subjectErased)
		} else {
			f.s3Fail(w, r, s3Error{400, "NoSuchSubject", "the subject was never registered in the organisation"})
		}
		return
	}
	sum := md5.Sum(body)
	o := &object{subject: subject, body: body, contentType: h.Get("Content-Type"), meta: http.Header{},
		etag: `"` + hex.EncodeToString(sum[:]) + `"`, modified: f.opts.Now().UTC().Truncate(time.Second)}
	for name, values := range h {
		if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-amz-meta-") && lower != "x-amz-meta-moitus-subject" {
			o.meta[name] = values
		}
	}
	b.objects[key] = o
	w.Header().Set("ETag", o.etag)
	w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
	w.WriteHeader(http.StatusOK)
}

func (f *Fake) getObject(w http.ResponseWriter, r *http.Request, o *object) {
	for _, name := range []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		if r.Header.Get(name) != "" {
			f.s3Fail(w, r, notImplemented)
			return
		}
	}
	if o == nil {
		f.s3Fail(w, r, noSuchKey)
		return
	}
	if s, ok := f.subjects[o.subject]; ok && s.record.Erasure != "" {
		f.s3Fail(w, r, subjectErased)
		return
	}
	size := int64(len(o.body))
	offset, length, partial, e := byteRange(r.Header.Get("Range"), size)
	if e != nil {
		if e.status == http.StatusRequestedRangeNotSatisfiable {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(size, 10))
		}
		f.s3Fail(w, r, *e)
		return
	}
	h := w.Header()
	for name, values := range o.meta {
		h[name] = values
	}
	if o.contentType != "" {
		h.Set("Content-Type", o.contentType)
	}
	h.Set("Content-Length", strconv.FormatInt(length, 10))
	h.Set("ETag", o.etag)
	h.Set("Last-Modified", o.modified.Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	h.Set("X-Amz-Server-Side-Encryption", "AES256")
	status := http.StatusOK
	if partial {
		h.Set("Content-Range", "bytes "+strconv.FormatInt(offset, 10)+"-"+strconv.FormatInt(offset+length-1, 10)+"/"+strconv.FormatInt(size, 10))
		status = http.StatusPartialContent
	}
	w.WriteHeader(status)
	w.Write(o.body[offset : offset+length]) // nothing, for a HEAD
}

// byteRange reads one byte range (bytes=a-b, bytes=a- or bytes=-n) of an object of size bytes:
// several are refused, and one past the end is not satisfiable.
func byteRange(header string, size int64) (offset, length int64, partial bool, e *s3Error) {
	if header == "" {
		return 0, size, false, nil
	}
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok || strings.Contains(spec, ",") {
		return 0, 0, false, &s3Error{400, "InvalidArgument", "one byte range: bytes=a-b, bytes=a- or bytes=-n"}
	}
	unsatisfiable := &s3Error{http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable"}
	first, last, _ := strings.Cut(spec, "-")
	if first == "" {
		n, err := strconv.ParseInt(last, 10, 64)
		if err != nil || n <= 0 || size == 0 {
			return 0, 0, false, unsatisfiable
		}
		n = min(n, size)
		return size - n, n, true, nil
	}
	a, err := strconv.ParseInt(first, 10, 64)
	if err != nil || a < 0 || a >= size {
		return 0, 0, false, unsatisfiable
	}
	b := size - 1
	if last != "" {
		if b, err = strconv.ParseInt(last, 10, 64); err != nil || b < a {
			return 0, 0, false, &s3Error{400, "InvalidArgument", "a byte range a-b with b at least a"}
		}
		b = min(b, size-1)
	}
	return a, b - a + 1, true, nil
}
