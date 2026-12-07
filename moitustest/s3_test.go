package moitustest_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/moitus-security/moitus-sdk-go"
	"github.com/moitus-security/moitus-sdk-go/moitustest"
)

var ctx = context.Background()

// s3Client is the AWS Go library as an application configures it for moitus: its region the
// client's choice, the fake's address, path-style, a checksum on every upload.
func s3Client(f *moitustest.Fake, region string, cfg moitus.Config) *awss3.Client {
	return awss3.New(awss3.Options{Region: region, BaseEndpoint: aws.String(f.URL()), UsePathStyle: true,
		Credentials:                credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenSupported, ResponseChecksumValidation: aws.ResponseChecksumValidationWhenSupported})
}

// refused is a refusal's S3 code and status.
func refused(err error) (string, int) {
	var api smithy.APIError
	var resp *smithyhttp.ResponseError
	if !errors.As(err, &resp) {
		return "", 0
	}
	if errors.As(err, &api) {
		return api.ErrorCode(), resp.HTTPStatusCode()
	}
	return "", resp.HTTPStatusCode()
}

func read(t *testing.T, c *awss3.Client, key, byteRange string) (string, error) {
	t.Helper()
	in := &awss3.GetObjectInput{Bucket: aws.String("acme-calls"), Key: aws.String(key)}
	if byteRange != "" {
		in.Range = aws.String(byteRange)
	}
	out, err := c.GetObject(ctx, in)
	if err != nil {
		return "", err
	}
	defer out.Body.Close()
	b, err := io.ReadAll(out.Body)
	return string(b), err
}

// The official AWS library keeps files in the fake as in moitus: a bucket created, an object put
// for its subject (named in its metadata), read whole or by one byte range, headed with its
// metadata, deleted; a subject never registered or erased is refused as moitus refuses it.
func TestTheAWSLibraryKeepsFilesInTheFake(t *testing.T) {
	f := moitustest.New(moitustest.Options{})
	defer f.Close()
	admin := f.Client()
	subjects, err := admin.CreateSubjects(ctx, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	ana, bea := subjects[0].ID, subjects[1].ID
	c := s3Client(f, "us-east-1", f.Config())

	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String("acme-calls")}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String("acme-calls")}); !has(err, "BucketAlreadyOwnedByYou", 409) {
		t.Errorf("a bucket twice: %v", err)
	}
	for name, refusal := range map[string]struct {
		in     *awss3.CreateBucketInput
		code   string
		status int
	}{
		"a name of another shape": {&awss3.CreateBucketInput{Bucket: aws.String("Acme_Calls")}, "InvalidBucketName", 400},
		"another region": {&awss3.CreateBucketInput{Bucket: aws.String("acme-eu"),
			CreateBucketConfiguration: &types.CreateBucketConfiguration{LocationConstraint: "eu-west-1"}}, "InvalidLocationConstraint", 400},
		"object lock": {&awss3.CreateBucketInput{Bucket: aws.String("acme-locked"), ObjectLockEnabledForBucket: aws.Bool(true)}, "NotImplemented", 501},
	} {
		if _, err := c.CreateBucket(ctx, refusal.in); !has(err, refusal.code, refusal.status) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String("acme-us"),
		CreateBucketConfiguration: &types.CreateBucketConfiguration{LocationConstraint: "us"}}); err != nil {
		t.Errorf("the fake's own region named: %v", err)
	}
	put := func(key, subject, body string) (*awss3.PutObjectOutput, error) {
		meta := map[string]string{"call": "c-7f3a"}
		if subject != "" {
			meta["moitus-subject"] = subject
		}
		return c.PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String("acme-calls"), Key: aws.String(key), Body: strings.NewReader(body),
			ContentType: aws.String("audio/wav"), Metadata: meta})
	}
	written, err := put("calls/ana.wav", ana, "hello world")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := put("calls/bea.wav", bea, "bea's call"); err != nil {
		t.Fatal(err)
	}
	if _, err := put("calls/a call (1)+ñ.wav", bea, "a key to encode"); err != nil {
		t.Errorf("a key with characters to encode: %v", err)
	}
	if got, err := read(t, c, "calls/a call (1)+ñ.wav", ""); err != nil || got != "a key to encode" {
		t.Errorf("a key with characters to encode: %q %v", got, err)
	}
	if _, err := put("policies/terms.txt", "", "the organisation's own"); err != nil {
		t.Errorf("the organisation's own: %v", err)
	}
	if _, err := put("calls/x.wav", "sub_00000000000000000000", "x"); !has(err, "NoSuchSubject", 400) {
		t.Errorf("a subject never registered: %v", err)
	}
	if _, err := put("calls/x.wav", "ana", "x"); !has(err, "NoSuchSubject", 400) {
		t.Errorf("not a subject's id: %v", err)
	}
	if _, err := c.PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String("nobody"), Key: aws.String("k"), Body: strings.NewReader("x")}); !has(err, "NoSuchBucket", 404) {
		t.Errorf("no such bucket: %v", err)
	}
	for name, refusal := range map[string]struct {
		in     *awss3.PutObjectInput
		code   string
		status int
	}{
		"a key of KMS":        {&awss3.PutObjectInput{ServerSideEncryption: types.ServerSideEncryptionAwsKms}, "InvalidArgument", 400},
		"a customer's key":    {&awss3.PutObjectInput{SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: aws.String("MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="), SSECustomerKeyMD5: aws.String("x")}, "InvalidArgument", 400},
		"another class":       {&awss3.PutObjectInput{StorageClass: types.StorageClassStandardIa}, "InvalidStorageClass", 400},
		"tags":                {&awss3.PutObjectInput{Tagging: aws.String("a=b")}, "NotImplemented", 501},
		"a legal hold":        {&awss3.PutObjectInput{ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn}, "NotImplemented", 501},
		"a conditional write": {&awss3.PutObjectInput{IfNoneMatch: aws.String("*")}, "NotImplemented", 501},
	} {
		in := refusal.in
		in.Bucket, in.Key, in.Body = aws.String("acme-calls"), aws.String("calls/refused.wav"), strings.NewReader("x")
		if _, err := c.PutObject(ctx, in); !has(err, refusal.code, refusal.status) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := c.PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String("acme-calls"), Key: aws.String("calls/plain.wav"), Body: strings.NewReader("x"),
		ServerSideEncryption: types.ServerSideEncryptionAes256, StorageClass: types.StorageClassStandard}); err != nil {
		t.Errorf("AES256 and STANDARD, as moitus does anyway: %v", err)
	}

	head, err := c.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: aws.String("acme-calls"), Key: aws.String("calls/ana.wav")})
	if err != nil || aws.ToInt64(head.ContentLength) != 11 || aws.ToString(head.ContentType) != "audio/wav" || head.Metadata["call"] != "c-7f3a" ||
		head.Metadata["moitus-subject"] != "" || aws.ToString(head.ETag) != aws.ToString(written.ETag) || head.ServerSideEncryption != "AES256" {
		t.Errorf("head: %+v %v", head, err)
	}
	for byteRange, want := range map[string]string{"": "hello world", "bytes=0-4": "hello", "bytes=6-": "world", "bytes=-5": "world", "bytes=6-99": "world"} {
		if got, err := read(t, c, "calls/ana.wav", byteRange); err != nil || got != want {
			t.Errorf("%q: %q %v", byteRange, got, err)
		}
	}
	for byteRange, want := range map[string]struct {
		code   string
		status int
	}{"bytes=0-1,3-4": {"InvalidArgument", 400}, "bytes=5-2": {"InvalidArgument", 400}, "bytes=11-": {"InvalidRange", 416}, "bytes=-0": {"InvalidRange", 416}} {
		_, err := read(t, c, "calls/ana.wav", byteRange)
		var resp *smithyhttp.ResponseError
		if !has(err, want.code, want.status) || want.status == 416 && (!errors.As(err, &resp) || resp.Response.Header.Get("Content-Range") != "bytes */11") {
			t.Errorf("%q: %v", byteRange, err)
		}
	}
	for name, in := range map[string]*awss3.GetObjectInput{
		"a version":    {VersionId: aws.String("v1")},
		"a condition":  {IfNoneMatch: written.ETag},
		"since a date": {IfModifiedSince: aws.Time(time.Unix(0, 0))},
	} {
		in.Bucket, in.Key = aws.String("acme-calls"), aws.String("calls/ana.wav")
		if _, err := c.GetObject(ctx, in); !has(err, "NotImplemented", 501) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := read(t, c, "calls/nobody.wav", ""); !has(err, "NoSuchKey", 404) {
		t.Errorf("no such key: %v", err)
	}

	f.Erase(ana)
	if _, err := read(t, c, "calls/ana.wav", ""); !has(err, "SubjectErased", 410) {
		t.Errorf("an erased subject's object: %v", err)
	}
	if _, err := c.HeadObject(ctx, &awss3.HeadObjectInput{Bucket: aws.String("acme-calls"), Key: aws.String("calls/ana.wav")}); !has(err, "", 410) {
		t.Errorf("head of an erased subject's object: %v", err)
	}
	if _, err := put("calls/ana-2.wav", ana, "x"); !has(err, "SubjectErased", 410) {
		t.Errorf("a new object for an erased subject: %v", err)
	}
	if got, err := read(t, c, "calls/bea.wav", ""); err != nil || got != "bea's call" {
		t.Errorf("another subject's object: %q %v", got, err)
	}

	if _, err := c.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: aws.String("acme-calls"), Key: aws.String("calls/bea.wav")}); err != nil {
		t.Fatal(err)
	}
	if _, err := read(t, c, "calls/bea.wav", ""); !has(err, "NoSuchKey", 404) {
		t.Errorf("a deleted object: %v", err)
	}
	if _, err := c.ListObjectsV2(ctx, &awss3.ListObjectsV2Input{Bucket: aws.String("acme-calls")}); !has(err, "NotImplemented", 501) {
		t.Errorf("what the fake does not serve: %v", err)
	}

	account, err := moitus.New(f.AccountConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := account.EraseOrganisation(ctx, f.Organisation, f.Organisation); err != nil {
		t.Fatal(err)
	}
	if _, err := read(t, c, "policies/terms.txt", ""); !has(err, "SubjectErased", 410) {
		t.Errorf("an erased organisation's object: %v", err)
	}
}

// has says whether err is the refusal of this code (any, when "": a HEAD's has no body) and status.
func has(err error, code string, status int) bool {
	c, s := refused(err)
	return (code == "" || c == code) && s == status
}

// The S3 API takes the region a client names (us-east-1, auto or the fake's) and the files scope;
// creating a bucket needs admin too. Another secret, region or scope is refused.
func TestTheS3APIIsSignedAndScoped(t *testing.T) {
	f := moitustest.New(moitustest.Options{})
	defer f.Close()
	for _, region := range []string{"us-east-1", "auto", "us"} {
		bucket := "calls-" + strings.ReplaceAll(region, "-", "")
		if _, err := s3Client(f, region, f.Config()).CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
			t.Errorf("signed for %s: %v", region, err)
		}
	}
	bad := f.Config()
	bad.SecretAccessKey = "another secret"
	for name, c := range map[string]*awss3.Client{
		"another secret": s3Client(f, "us", bad),
		"another region": s3Client(f, "eu", f.Config()),
		"no files scope": s3Client(f, "us", f.Config(moitus.ScopeFields)),
	} {
		if _, err := c.PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String("calls-us"), Key: aws.String("k"), Body: strings.NewReader("x")}); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	if _, err := s3Client(f, "us", f.Config(moitus.ScopeFiles)).CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String("calls-2")}); !has(err, "AccessDenied", 403) {
		t.Errorf("a bucket without admin: %v", err)
	}
	if _, err := s3Client(f, "us", f.Config(moitus.ScopeFiles)).PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String("calls-us"), Key: aws.String("k"),
		Body: strings.NewReader("x")}); err != nil {
		t.Errorf("an object with files: %v", err)
	}
}

// An S3 refusal is S3's XML, its RequestId the request's id: the caller's own when it named one
// of the contract's shape.
func TestAnS3RefusalNamesTheRequest(t *testing.T) {
	f := moitustest.New(moitustest.Options{})
	defer f.Close()
	req, _ := http.NewRequest("GET", f.URL()+"/acme-calls/k", nil)
	req.Header.Set("Moitus-Request-Id", "ana@example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || !strings.HasPrefix(resp.Header.Get("x-amz-request-id"), "req_") {
		t.Errorf("an id of another shape: %v %v", resp.Header, err)
	}
	resp.Body.Close()
	req, _ = http.NewRequest("GET", f.URL()+"/acme-calls/k", nil)
	req.Header.Set("Moitus-Request-Id", "case-5521.req_3")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || resp.Header.Get("Content-Type") != "application/xml" || resp.Header.Get("x-amz-request-id") != "case-5521.req_3" ||
		!strings.Contains(string(body), "<Code>AccessDenied</Code>") || !strings.Contains(string(body), "<RequestId>case-5521.req_3</RequestId>") ||
		!strings.Contains(string(body), "<Resource>/acme-calls/k</Resource>") {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, body)
	}
}

// Over TLS the AWS library sends a body in aws-chunked encoding, its checksum in a trailer: the
// fake decodes it (here behind a TLS proxy that keeps the address the client signed).
func TestAChunkedUploadOverTLSIsDecoded(t *testing.T) {
	f := moitustest.New(moitustest.Options{})
	defer f.Close()
	target, _ := url.Parse(f.URL())
	var chunked atomic.Bool
	proxy := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		chunked.Store(chunked.Load() || r.In.Header.Get("Content-Encoding") == "aws-chunked")
		r.SetURL(target)
		r.Out.Host = r.In.Host
	}})
	defer proxy.Close()
	cfg := f.Config()
	c := awss3.New(awss3.Options{Region: "us-east-1", BaseEndpoint: aws.String(proxy.URL), UsePathStyle: true, HTTPClient: proxy.Client(),
		Credentials:                credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenSupported, ResponseChecksumValidation: aws.ResponseChecksumValidationWhenSupported})
	if _, err := c.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String("acme-calls")}); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("a call's bytes ", 1000)
	if _, err := c.PutObject(ctx, &awss3.PutObjectInput{Bucket: aws.String("acme-calls"), Key: aws.String("calls/1.wav"), Body: strings.NewReader(body)}); err != nil {
		t.Fatal(err)
	}
	if got, err := read(t, c, "calls/1.wav", ""); err != nil || got != body || !chunked.Load() {
		t.Errorf("%d bytes, chunked %v: %v", len(got), chunked.Load(), err)
	}
}
