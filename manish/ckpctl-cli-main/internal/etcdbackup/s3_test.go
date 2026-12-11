package etcdbackup

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestSigV4SignAtKnownVector checks the signer against an independently
// computed value (Python hmac/hashlib, the same published AWS test
// credentials/bucket/date used in AWS's own SigV4 documentation, reduced to
// this signer's fixed 3-header signed set: host, x-amz-content-sha256,
// x-amz-date). This is real cross-implementation verification, not just
// checking the Go code agrees with itself.
func TestSigV4SignAtKnownVector(t *testing.T) {
	s := S3Target{
		Endpoint:  "s3.amazonaws.com",
		Bucket:    "examplebucket",
		Region:    "us-east-1",
		AccessKey: "AKIAIOSFODNN7EXAMPLE",
		SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		PathStyle: false,
	}
	fixedTime, err := time.Parse("20060102T150405Z", "20130524T000000Z")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, s.objectURL("test.txt"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sigV4SignAt(req, nil, s, fixedTime)

	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("Authorization mismatch:\n got:  %s\n want: %s", got, want)
	}
	if got := req.Header.Get("x-amz-date"); got != "20130524T000000Z" {
		t.Errorf("x-amz-date = %q", got)
	}
	if got := req.URL.String(); got != "https://examplebucket.s3.amazonaws.com/test.txt" {
		t.Errorf("virtual-hosted URL wrong: %s", got)
	}
}

// The signature must change if ANY signing input changes — a cheap but real
// guard against "forgot to include X in the canonical request/string-to-sign"
// bugs that a single fixed vector alone wouldn't catch for inputs the vector
// happens to hold constant (body, method, path style).
func TestSigV4SignSensitiveToInputs(t *testing.T) {
	base := S3Target{
		Endpoint: "s3.local:9000", Bucket: "backups", Region: "us-east-1",
		AccessKey: "AK", SecretKey: "SECRET", PathStyle: true,
	}
	fixedTime := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	sign := func(s S3Target, method, key string, body []byte) string {
		req, _ := http.NewRequest(method, s.objectURL(key), nil)
		sigV4SignAt(req, body, s, fixedTime)
		return req.Header.Get("Authorization")
	}
	baseSig := sign(base, http.MethodPut, "obj", []byte("hello"))

	variants := map[string]string{
		"different body":       sign(base, http.MethodPut, "obj", []byte("world")),
		"different method":     sign(base, http.MethodGet, "obj", []byte("hello")),
		"different key":        sign(base, http.MethodPut, "other", []byte("hello")),
		"different secret":     sign(func() S3Target { c := base; c.SecretKey = "OTHER"; return c }(), http.MethodPut, "obj", []byte("hello")),
		"different region":     sign(func() S3Target { c := base; c.Region = "eu-west-1"; return c }(), http.MethodPut, "obj", []byte("hello")),
		"different path style": sign(func() S3Target { c := base; c.PathStyle = false; return c }(), http.MethodPut, "obj", []byte("hello")),
	}
	for name, sig := range variants {
		if sig == baseSig {
			t.Errorf("%s produced an identical signature — that input isn't being signed", name)
		}
	}
}

func TestCanonicalQueryEmptyAndSorted(t *testing.T) {
	if got := canonicalQuery(url.Values{}); got != "" {
		t.Errorf("empty query should canonicalize to \"\", got %q", got)
	}
	// SigV4 requires space encoded as %20, never '+' — url.QueryEscape's
	// form-encoding convention ('+') is the wrong rule here and produces a
	// signature MinIO/S3 reject (hit live, see awsURIEncode's doc comment).
	q := url.Values{"list-type": {"2"}, "prefix": {"a b"}}
	got := canonicalQuery(q)
	want := "list-type=2&prefix=a%20b"
	if got != want {
		t.Errorf("canonicalQuery = %q, want %q", got, want)
	}
}

// A colon in an object key (ckpctl's backup keys are timestamp-prefixed,
// e.g. "2026-08-13T00:00:00Z-master1/payload.gpg") must be escaped in the
// canonical URI even though it's a byte Go's own url.PathEscape leaves
// unescaped — this exact case caused a live SignatureDoesNotMatch against a
// real MinIO server before awsURIEncode replaced url.PathEscape/QueryEscape.
func TestCanonicalURIEscapesColon(t *testing.T) {
	got := canonicalURI("/bucket/2026-08-13T00:00:00Z-master1/payload.gpg")
	want := "/bucket/2026-08-13T00%3A00%3A00Z-master1/payload.gpg"
	if got != want {
		t.Errorf("canonicalURI = %q, want %q", got, want)
	}
}

func TestObjectURLPathVsVirtualHosted(t *testing.T) {
	path := S3Target{Endpoint: "minio.local:9000", Bucket: "backups", PathStyle: true}
	if got, want := path.objectURL("a/b"), "https://minio.local:9000/backups/a/b"; got != want {
		t.Errorf("path-style URL = %q, want %q", got, want)
	}
	vhost := S3Target{Endpoint: "s3.amazonaws.com", Bucket: "backups", PathStyle: false}
	if got, want := vhost.objectURL("a/b"), "https://backups.s3.amazonaws.com/a/b"; got != want {
		t.Errorf("virtual-hosted URL = %q, want %q", got, want)
	}
	// Insecure=true controls ONLY TLS certificate verification now, never
	// scheme — a self-signed-cert HTTPS endpoint (Insecure's own documented
	// use case) must stay on https://. Pins the fix for a real bug where
	// Insecure used to force http:// unconditionally, making that exact
	// case impossible to configure. Caught by Copilot review.
	insecure := S3Target{Endpoint: "minio.local:9000", Bucket: "b", PathStyle: true, Insecure: true}
	if got, want := insecure.objectURL("k"), "https://minio.local:9000/b/k"; got != want {
		t.Errorf("Insecure=true must not change scheme: objectURL = %q, want %q", got, want)
	}
	// An explicit http:// prefix in Endpoint is the only way to select
	// plain HTTP now.
	plainHTTP := S3Target{Endpoint: "http://minio.local:9000", Bucket: "b", PathStyle: true}
	if got, want := plainHTTP.objectURL("k"), "http://minio.local:9000/b/k"; got != want {
		t.Errorf("explicit http:// endpoint = %q, want %q", got, want)
	}
	// A key containing reserved URL bytes must be escaped on the wire, not
	// misread as a query/fragment delimiter (or silently uploaded under a
	// different effective path). Caught by Copilot review.
	special := S3Target{Endpoint: "minio.local:9000", Bucket: "b", PathStyle: true}
	if got, want := special.objectURL("weird?a=1#frag key.gpg"), "https://minio.local:9000/b/weird%3Fa=1%23frag%20key.gpg"; got != want {
		t.Errorf("objectURL with reserved bytes in key = %q, want %q", got, want)
	}
}

// TestVerifyChecksum pins a real gap found in review: Meta.SHA256 says it's
// "of the ENCRYPTED payload, so status can be verified without the private
// key," but before this fix nothing in the tree ever actually compared it to
// anything — Push wrote it, and every reader (status, Fetch, Latest, every
// restore path) just trusted whatever bytes S3 handed back. A corrupted
// object then surfaced only as a confusing mid-decrypt GPG error, if at all.
func TestVerifyChecksum(t *testing.T) {
	payload := []byte("this is the encrypted backup payload")
	good := hex.EncodeToString(sha256Sum(payload))

	t.Run("matching checksum passes", func(t *testing.T) {
		m := Meta{Timestamp: "20260817-120000", SourceNode: "master-1", SHA256: good}
		if err := verifyChecksum(m, payload); err != nil {
			t.Errorf("verifyChecksum with a correct hash returned an error: %v", err)
		}
	})

	t.Run("mismatched checksum fails clearly", func(t *testing.T) {
		m := Meta{Timestamp: "20260817-120000", SourceNode: "master-1", SHA256: good}
		corrupted := append(append([]byte{}, payload...), 'X')
		err := verifyChecksum(m, corrupted)
		if err == nil {
			t.Fatal("verifyChecksum with tampered payload must fail, not silently pass")
		}
		if !strings.Contains(err.Error(), "checksum mismatch") {
			t.Errorf("error = %q, want it to name the problem as a checksum mismatch", err.Error())
		}
	})

	t.Run("empty SHA256 (pre-field backup) is not a failure", func(t *testing.T) {
		m := Meta{Timestamp: "20260101-000000", SourceNode: "master-1"} // no SHA256 — predates this field
		if err := verifyChecksum(m, payload); err != nil {
			t.Errorf("a backup pushed before Meta.SHA256 existed must not become unrestorable: %v", err)
		}
	})
}

func TestFullKeyPrefixHandling(t *testing.T) {
	s := S3Target{Prefix: "/cluster1/backups/"}
	if got, want := s.fullKey("obj"), "cluster1/backups/obj"; got != want {
		t.Errorf("fullKey = %q, want %q", got, want)
	}
	noPrefix := S3Target{}
	if got, want := noPrefix.fullKey("obj"), "obj"; got != want {
		t.Errorf("fullKey with no prefix = %q, want %q", got, want)
	}
}
