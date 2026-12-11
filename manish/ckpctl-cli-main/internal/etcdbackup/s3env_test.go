package etcdbackup

import "testing"

func TestS3EnvRoundTrip(t *testing.T) {
	want := S3Target{
		Endpoint: "minio.local:9000", Bucket: "backups", Prefix: "cluster1",
		Region: "us-east-1", AccessKey: "ak", SecretKey: "sk", PathStyle: true, Insecure: false,
	}
	marshaled, err := MarshalS3Env(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseS3Env(marshaled)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("round-trip mismatch:\n got:  %+v\n want: %+v", got, want)
	}
}

// MarshalS3Env is the actual enforcement point for the newline-injection
// class of bug (see cmd/ckpctl's TestClusterBackupS3EnvNewlineWouldInjectAnotherKey
// for what happens if this check is bypassed) — checked here directly so it
// can't regress even for a caller that skips the CLI-level validate().
func TestMarshalS3EnvRejectsEmbeddedNewlines(t *testing.T) {
	for name, s := range map[string]S3Target{
		"endpoint":   {Endpoint: "e\ninjected", Bucket: "b"},
		"bucket":     {Endpoint: "e", Bucket: "b\ninjected"},
		"prefix":     {Endpoint: "e", Bucket: "b", Prefix: "p\ninjected"},
		"region":     {Endpoint: "e", Bucket: "b", Region: "r\ninjected"},
		"access key": {Endpoint: "e", Bucket: "b", AccessKey: "a\ninjected"},
		"secret key": {Endpoint: "e", Bucket: "b", SecretKey: "s\ninjected"},
	} {
		if _, err := MarshalS3Env(s); err == nil {
			t.Errorf("%s: expected an error for an embedded newline", name)
		}
	}
}

func TestParseS3EnvRejectsMissingRequiredFields(t *testing.T) {
	if _, err := ParseS3Env([]byte("S3_BUCKET=b\n")); err == nil {
		t.Error("expected an error for a missing S3_ENDPOINT")
	}
	if _, err := ParseS3Env([]byte("S3_ENDPOINT=e\n")); err == nil {
		t.Error("expected an error for a missing S3_BUCKET")
	}
}

func TestParseS3EnvIgnoresCommentsAndBlankLines(t *testing.T) {
	b := []byte("# a comment\n\nS3_ENDPOINT=e\nS3_BUCKET=b\n\n# trailing\n")
	got, err := ParseS3Env(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Endpoint != "e" || got.Bucket != "b" {
		t.Errorf("parsed wrong: %+v", got)
	}
}
