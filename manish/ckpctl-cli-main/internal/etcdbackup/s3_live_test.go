package etcdbackup

import (
	"os"
	"strings"
	"testing"
)

// liveS3Target builds an S3Target from CKPCTL_TEST_S3_* env vars, or skips —
// this is a real integration test against a real S3-compatible endpoint
// (e.g. a local MinIO container), not run by default in CI, but the
// permanent way to re-verify the client end-to-end (signature math alone,
// even matched against a known vector, doesn't prove the wire request is
// well-formed — this caught a real bug that TestSigV4SignAtKnownVector did
// not).
func liveS3Target(t *testing.T) S3Target {
	t.Helper()
	ep := os.Getenv("CKPCTL_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("CKPCTL_TEST_S3_ENDPOINT not set; skipping live S3 integration test")
	}
	// A local MinIO test container is virtually always plain HTTP with no
	// cert at all — Insecure alone no longer selects that (it now controls
	// TLS verification, not scheme; see S3Target's doc comment), so this
	// normalizes a bare host:port env var to http:// the same way the old
	// Insecure-forces-http behavior did, keeping existing CKPCTL_TEST_S3_*
	// setups working unchanged.
	if !strings.Contains(ep, "://") {
		ep = "http://" + ep
	}
	return S3Target{
		Endpoint:  ep,
		Bucket:    os.Getenv("CKPCTL_TEST_S3_BUCKET"),
		Region:    "us-east-1",
		AccessKey: os.Getenv("CKPCTL_TEST_S3_ACCESS_KEY"),
		SecretKey: os.Getenv("CKPCTL_TEST_S3_SECRET_KEY"),
		PathStyle: true,
		Insecure:  true,
	}
}

func TestS3LivePutObject(t *testing.T) {
	s := liveS3Target(t)
	if err := putObject(s, "live-test-put.txt", []byte("hello live minio"), os.Stderr); err != nil {
		t.Fatalf("putObject: %v", err)
	}
	got, err := getObject(s, "live-test-put.txt")
	if err != nil {
		t.Fatalf("getObject: %v", err)
	}
	if string(got) != "hello live minio" {
		t.Errorf("round-trip mismatch: got %q", got)
	}
}

func TestS3LivePushListLatest(t *testing.T) {
	s := liveS3Target(t)
	s.Prefix = "pushlisttest"

	m1 := Meta{Timestamp: "2026-08-13T00:00:00Z", SourceNode: "master1", Success: true, HasPKI: true}
	m2 := Meta{Timestamp: "2026-08-13T01:00:00Z", SourceNode: "master2", Success: false, FailReason: "etcd unreachable"}
	m3 := Meta{Timestamp: "2026-08-13T02:00:00Z", SourceNode: "master3", Success: true, HasPKI: true}

	if err := Push(s, []byte("payload-1"), m1, os.Stderr); err != nil {
		t.Fatalf("push m1: %v", err)
	}
	if err := Push(s, []byte("payload-2-failed"), m2, os.Stderr); err != nil {
		t.Fatalf("push m2: %v", err)
	}
	if err := Push(s, []byte("payload-3-newest"), m3, os.Stderr); err != nil {
		t.Fatalf("push m3: %v", err)
	}

	list, err := List(s)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 3 {
		t.Fatalf("List returned %d entries, want 3: %+v", len(list), list)
	}
	if list[0].Timestamp != m3.Timestamp {
		t.Errorf("List not sorted newest-first: %+v", list)
	}

	latestMeta, latestPayload, err := Latest(s)
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if latestMeta.SourceNode != "master3" {
		t.Errorf("Latest should skip the failed m2 and return m3, got %s", latestMeta.SourceNode)
	}
	if string(latestPayload) != "payload-3-newest" {
		t.Errorf("Latest returned wrong payload: %q", latestPayload)
	}
}
