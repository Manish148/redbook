// Package etcdbackup is the bastion-local half of `ckpctl cluster-backup`:
// packing/unpacking a backup payload, GPG encryption, and the S3-compatible
// store it lives in. It depends only on internal/model, internal/runner, and
// stdlib — never on internal/deploy — so it can be unit-tested without SSH or
// a real cluster, and reused identically by both the manual (bastion-driven)
// and scheduled (node-side script) backup paths.
package etcdbackup

// Meta describes one backup: recorded alongside every push as an unencrypted
// S3 sidecar (status.json — no private key needed to read it), and reused as
// the shape `ckpctl cluster-backup status`/`verify` list against.
type Meta struct {
	Timestamp  string `json:"timestamp"`   // UTC, RFC3339 — when the snapshot was taken
	K8sVersion string `json:"k8s_version"` // best-effort, informational
	SourceNode string `json:"source_node"` // master the snapshot was taken on
	VIP        string `json:"vip,omitempty"`
	// The etcd image ref used to live here too, but that made a
	// restore-critical, RCE-relevant value (path C runs it as a
	// host-networked static pod with host paths mounted) trustable straight
	// off a plaintext, unauthenticated S3 object — anyone holding just the
	// node's write-only credential could redirect a bootstrap restore to an
	// arbitrary image without ever touching the encrypted payload next to
	// it. It now travels inside the encrypted payload itself (see
	// etcdbackup.Pack/Unpack's etcdImageEntry) and is only ever read after a
	// successful decrypt. Found in review.
	SHA256     string `json:"sha256"`     // of the ENCRYPTED payload, so status can be verified without the private key
	SizeBytes  int64  `json:"size_bytes"` // of the encrypted payload
	HasPKI     bool   `json:"has_pki"`
	Success    bool   `json:"success"`
	FailReason string `json:"fail_reason,omitempty"`
}
