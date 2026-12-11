package etcdbackup

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// putObject must send a create-only write (If-None-Match: "*") and that
// header must be part of the signed request, not bolted on afterward — a
// proxy or the S3 target itself could otherwise strip an unsigned header
// without invalidating the signature. Found in review: unconditional PUTs
// let a compromised node's own credential overwrite a prior backup it
// recognizes by key, defeating the "nodes never delete backups" guarantee
// (see Push's and putObject's doc comments, and README's "Nodes never
// delete backups").
func TestPutObjectSetsAndSignsIfNoneMatch(t *testing.T) {
	var gotMatch, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMatch = r.Header.Get("If-None-Match")
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := S3Target{
		Endpoint: srv.URL, Bucket: "test-bucket",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true,
	}
	if err := putObject(s, "backup-1/payload.gpg", []byte("data"), &bytes.Buffer{}); err != nil {
		t.Fatalf("putObject: %v", err)
	}
	if gotMatch != "*" {
		t.Errorf("If-None-Match = %q, want \"*\"", gotMatch)
	}
	if !strings.Contains(gotAuth, "if-none-match") {
		t.Errorf("Authorization SignedHeaders doesn't include if-none-match, so the precondition itself isn't authenticated: %s", gotAuth)
	}
}

// A 412 from the create-only write means an object already exists at this
// key — the exact shape a compromised node's replay/overwrite attempt would
// take. putObject must report this distinctly, not fold it into the same
// generic error every other S3 failure gets, so callers/operators can tell
// "backup collision" apart from "network blip" or "bad credentials".
func TestPutObject412IsReportedDistinctly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPreconditionFailed)
		w.Write([]byte("PreconditionFailed"))
	}))
	defer srv.Close()

	s := S3Target{
		Endpoint: srv.URL, Bucket: "test-bucket",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true,
	}
	err := putObject(s, "backup-1/payload.gpg", []byte("data"), &bytes.Buffer{})
	if err == nil {
		t.Fatal("putObject: expected an error on 412, got nil")
	}
	if !strings.Contains(err.Error(), "412") || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("putObject error doesn't distinctly explain the 412 refusal: %v", err)
	}
}

// A normal 2xx PUT is unaffected by the new precondition header — this is
// the ordinary, non-colliding path every real backup push takes.
func TestPutObjectSucceedsOn2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := S3Target{
		Endpoint: srv.URL, Bucket: "test-bucket",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true,
	}
	if err := putObject(s, "backup-1/status.json", []byte("{}"), &bytes.Buffer{}); err != nil {
		t.Errorf("putObject: unexpected error: %v", err)
	}
}

// TestPutObjectFallsBackWhenConditionalWritesUnsupported pins the fix for a
// real gap (found in review): support for If-None-Match on PUT is uneven
// across S3-compatible endpoints, and without a fallback an endpoint that
// rejects the header outright turns the create-only hardening into a total
// outage — EVERY backup fails, including the very first one, not just an
// overwrite attempt. A 501 (or a 400 whose body names the precondition
// feature, e.g. real-world "Conditional object PUTs are not supported")
// must retry once as a plain PUT and succeed, with a WARN on the log.
func TestPutObjectFallsBackWhenConditionalWritesUnsupported(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"501 Not Implemented", http.StatusNotImplemented, ""},
		{"400 naming conditional writes", http.StatusBadRequest, "Conditional object PUTs are not supported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var attempts []string // If-None-Match header seen on each attempt
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts = append(attempts, r.Header.Get("If-None-Match"))
				if len(attempts) == 1 {
					w.WriteHeader(c.status)
					w.Write([]byte(c.body))
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			s := S3Target{
				Endpoint: srv.URL, Bucket: "test-bucket",
				Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true,
			}
			var log bytes.Buffer
			if err := putObject(s, "backup-1/payload.gpg", []byte("data"), &log); err != nil {
				t.Fatalf("putObject: expected the fallback retry to succeed, got: %v", err)
			}
			if len(attempts) != 2 {
				t.Fatalf("expected exactly 2 PUT attempts (conditional then fallback), got %d: %v", len(attempts), attempts)
			}
			if attempts[0] != "*" {
				t.Errorf("first attempt If-None-Match = %q, want \"*\"", attempts[0])
			}
			if attempts[1] != "" {
				t.Errorf("fallback attempt If-None-Match = %q, want empty (unconditional)", attempts[1])
			}
			if !strings.Contains(log.String(), "WARN") {
				t.Errorf("expected a WARN on the log for the fallback, got: %q", log.String())
			}
		})
	}
}

// TestPutObjectDoesNotFallBackOnUnrelated4xx proves the fallback detection
// is narrow: an ordinary 400/403 (bad credentials, malformed request — NOT
// the endpoint rejecting conditional writes as a feature) must still fail
// outright, not silently retry unconditionally and downgrade security for
// an unrelated problem.
func TestPutObjectDoesNotFallBackOnUnrelated4xx(t *testing.T) {
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("AccessDenied"))
	}))
	defer srv.Close()

	s := S3Target{
		Endpoint: srv.URL, Bucket: "test-bucket",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true,
	}
	var log bytes.Buffer
	if err := putObject(s, "backup-1/payload.gpg", []byte("data"), &log); err == nil {
		t.Fatal("expected an ordinary 403 to fail outright, got nil")
	}
	if attempts != 1 {
		t.Errorf("expected exactly 1 attempt (no fallback retry for an unrelated 403), got %d", attempts)
	}
}
