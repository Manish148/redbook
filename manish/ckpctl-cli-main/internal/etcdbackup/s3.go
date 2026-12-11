package etcdbackup

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// S3Target is an S3-compatible backup-storage-location — covers AWS S3 and
// every common self-hosted target (MinIO, etc.), the same shape as
// cmd/ckpctl/velero.go's veleroS3Flags so an operator who's configured one
// already recognizes the other's flags.
type S3Target struct {
	// Endpoint is host[:port], defaulting to an https:// scheme; prefix with
	// http:// or https:// explicitly to override. Insecure (below) affects
	// ONLY TLS certificate verification, never the scheme — see scheme()'s
	// doc comment for why those two were bugged into the same flag.
	Endpoint  string
	Bucket    string
	Prefix    string // key prefix under the bucket, no leading/trailing slash
	Region    string // required by the SigV4 API even for non-AWS targets
	AccessKey string
	SecretKey string
	PathStyle bool // https://host/bucket/key (MinIO/self-hosted default) vs https://bucket.host/key
	Insecure  bool // skip TLS certificate verification (self-signed endpoint) — does NOT change scheme
}

// No delete/rotate function anywhere in this file — deliberate. Nodes get
// write-only S3 credentials in practice (the credential's own IAM/bucket
// policy enforces that, not this code), and retention is an S3 bucket
// lifecycle policy the operator configures once. See the cluster-backup plan,
// decision 5: this removes both "a compromised node wipes backup history"
// and "concurrent prune races" as risks in one move, rather than having
// ckpctl itself try to manage retention.

// scheme returns the explicit scheme in Endpoint if present, else https.
// Insecure must NEVER control this: it used to force http:// unconditionally,
// which meant a self-signed-cert HTTPS endpoint (Insecure's own documented
// use case — "skip TLS verification for a self-signed endpoint") had no way
// to stay on https:// while skipping verification, and credentials/backup
// payloads were silently sent in the clear whenever an operator set
// --s3-insecure for that reason instead. Caught by Copilot review.
func (s S3Target) scheme() string {
	if i := strings.Index(s.Endpoint, "://"); i >= 0 {
		return s.Endpoint[:i]
	}
	return "https"
}

// endpointHost strips any scheme prefix from Endpoint, returning the bare
// host[:port] every other use (Host header, URL host, SigV4 signing) needs.
func (s S3Target) endpointHost() string {
	if i := strings.Index(s.Endpoint, "://"); i >= 0 {
		return s.Endpoint[i+3:]
	}
	return s.Endpoint
}

// objectURL builds the URL for key, honouring PathStyle. Built via url.URL
// (not string concatenation) so a key containing reserved bytes — '?', '#',
// spaces, etc. (backup object keys are timestamp-prefixed and operator
// --s3-prefix values are not sanitized) — is escaped on the wire instead of
// being misread as a query/fragment delimiter, which would silently upload
// under the wrong key or make it unfindable on a later List(). Caught by
// Copilot review.
func (s S3Target) objectURL(key string) string {
	u := &url.URL{Scheme: s.scheme()}
	if s.PathStyle {
		u.Host = s.endpointHost()
		u.Path = "/" + s.Bucket + "/" + key
	} else {
		u.Host = s.Bucket + "." + s.endpointHost()
		u.Path = "/" + key
	}
	return u.String()
}

func (s S3Target) host() string {
	if s.PathStyle {
		return s.endpointHost()
	}
	return s.Bucket + "." + s.endpointHost()
}

func (s S3Target) fullKey(name string) string {
	p := strings.Trim(s.Prefix, "/")
	if p == "" {
		return name
	}
	return p + "/" + name
}

// s3ListHTTPClient is for LIST calls only — always small XML responses, so a
// short timeout fails fast on a genuinely unreachable/hung endpoint.
// s3PayloadHTTPClient is for PUT/GET calls, which move the actual encrypted
// etcd+PKI payload: a whole-request http.Client.Timeout covers reading the
// full response body too, not just connection setup, so a 60s cap (the
// previous single client's value for everything) killed an otherwise-valid
// multi-GB snapshot transfer deterministically on any ordinary link. Caught
// by Copilot review. Still a fixed ceiling, not true streaming (a bigger
// change than this pass), but generous enough that a real payload transfer
// completes; a genuinely dead endpoint still errors, just not instantly.
var (
	s3ListHTTPClient    = &http.Client{Timeout: 60 * time.Second}
	s3PayloadHTTPClient = &http.Client{Timeout: 2 * time.Hour}
)

// httpClient returns a client that skips TLS verification when the target is
// explicitly marked Insecure (a self-signed cert on a self-hosted target,
// e.g. MinIO in a lab) — never the default, only when the operator opted in.
// payload selects the timeout: true for PUT/GET object transfers, false for
// LIST metadata calls (see the client vars' doc comment above).
func (s S3Target) httpClient(payload bool) *http.Client {
	base := s3ListHTTPClient
	if payload {
		base = s3PayloadHTTPClient
	}
	if !s.Insecure {
		return base
	}
	return &http.Client{
		Timeout:   base.Timeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // operator-opted-in via --s3-insecure
	}
}

// sigV4Sign signs req in place (adds Authorization + x-amz-date +
// x-amz-content-sha256 headers) per AWS Signature Version 4. Minimal,
// hand-rolled: this repo is stdlib-only (go.mod has zero dependencies) so an
// AWS SDK is off the table; this implements exactly the subset SigV4 needs
// for PUT/GET/LIST against an S3-compatible endpoint.
func sigV4Sign(req *http.Request, body []byte, s S3Target) {
	sigV4SignAt(req, body, s, time.Now().UTC())
}

// sigV4SignAt is sigV4Sign with an injectable clock, so tests can pin the
// timestamp and check the signature against an independently-computed value
// instead of only checking internal self-consistency.
func sigV4SignAt(req *http.Request, body []byte, s S3Target, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := hex.EncodeToString(sha256Sum(body))

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Host = s.host()

	// Canonical headers: host, x-amz-content-sha256, x-amz-date — sorted,
	// lower-cased, exactly what's in SignedHeaders below. Any header added to
	// signing must be added to BOTH canonicalHeaders and signedHeaders, or
	// the signature silently signs the wrong thing.
	type kv struct{ k, v string }
	headers := []kv{
		{"host", req.Host},
		{"x-amz-content-sha256", payloadHash},
		{"x-amz-date", amzDate},
	}
	// If-None-Match is included in the signature whenever the caller (e.g.
	// putObject's create-only write) sets it, so the precondition itself is
	// authenticated, not just carried as an unsigned header a proxy could
	// strip without invalidating the request.
	if v := req.Header.Get("If-None-Match"); v != "" {
		headers = append(headers, kv{"if-none-match", v})
	}
	sort.Slice(headers, func(i, j int) bool { return headers[i].k < headers[j].k })
	var canonicalHeaders strings.Builder
	var signedHeadersList []string
	for _, h := range headers {
		fmt.Fprintf(&canonicalHeaders, "%s:%s\n", h.k, strings.TrimSpace(h.v))
		signedHeadersList = append(signedHeadersList, h.k)
	}
	signedHeaders := strings.Join(signedHeadersList, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL.Path),
		canonicalQuery(req.URL.Query()),
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.Region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(sha256Sum([]byte(canonicalRequest))),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.Region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.AccessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", auth)
}

// awsURIEncode implements SigV4's own URI-encoding rule exactly — RFC 3986
// unreserved characters only (A-Z a-z 0-9 - . _ ~), every other byte
// percent-encoded — which is stricter than Go's url.PathEscape/QueryEscape.
// Those leave ':' unescaped in a path segment and encode space as '+' rather
// than %20, both of which SigV4 canonicalization requires escaped regardless
// of what the literal wire request line looks like. Getting this wrong is a
// silent SignatureDoesNotMatch, not a decode error — hit live against a real
// MinIO server for exactly the ':' case (backup object keys are timestamp-
// prefixed, e.g. "2026-08-13T00:00:00Z-master1/payload.gpg") before this fix.
func awsURIEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// canonicalURI is the request path, escaped per SigV4 rules — each segment
// independently (so '/' itself is never escaped).
func canonicalURI(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = awsURIEncode(s)
	}
	return strings.Join(segs, "/")
}

func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string{}, q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsURIEncode(k)+"="+awsURIEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// putObject uploads data to key with a signed, CREATE-ONLY PUT: If-None-Match:
// "*" tells S3 to reject the write with 412 Precondition Failed if anything
// already exists at key, rather than silently overwriting it.
//
// This closes a real gap (found in review) against the "nodes never delete
// backups" guarantee this feature is built on (see README's "Nodes never
// delete backups"): every object key here is content-addressed by timestamp
// (Push's dir := meta.Timestamp+"-"+meta.SourceNode), so a NORMAL push never
// collides — but the node's own write-only credential can legitimately PUT
// to any key under its prefix, including one it used before. Without a
// create-only write, a compromised node could REPLACE a prior backup's
// payload/status with garbage — no DeleteObject permission needed, since
// overwrite achieves the same effective loss of that backup's validity.
//
// This closes the WELL-BEHAVED path (this code, or any other client
// correctly honoring the precondition) and authenticates the precondition
// itself (see sigV4SignAt). It is NOT a substitute for a bucket-side
// control: a genuinely compromised node holds valid credentials and could
// sign its own request without this header, bypassing a client-side check
// entirely. The actual tamper-resistance guarantee requires the BUCKET to
// enforce it — S3 Object Lock (WORM) in Compliance mode, or a bucket policy
// that denies s3:PutObject/CopyObject unless If-None-Match: "*" is present
// — configured once by the operator, the same way retention already is (see
// Push's own doc comment and README's "Nodes never delete backups").
func putObject(s S3Target, key string, data []byte, log io.Writer) error {
	failResp, err := putObjectOnce(s, key, data, true) //nolint:bodyclose // putObjectOnce closes the real response (defer, above); what it returns is a synthetic *http.Response whose Body is a NopCloser over an in-memory string, so there is nothing to close.
	if err == nil {
		return nil
	}
	// Conditional writes on PUT (If-None-Match) are a relatively recent S3
	// addition (2024), and support across S3-compatible endpoints is uneven
	// — some reject the header outright rather than honoring it, on every
	// single PUT. Without this fallback that turns a security hardening
	// into an outage: every future backup fails, including the very first
	// one, and the failure only surfaces the first time the timer fires
	// rather than at install (found in review). Detected narrowly (501, or
	// a 400 whose body actually names the precondition/conditional-write
	// feature as unsupported) so a genuine, unrelated 400/501 from the
	// endpoint still fails loudly rather than silently downgrading
	// security. README's "Nodes never delete backups" already says the
	// real tamper-resistance guarantee is bucket-side (Object Lock/policy),
	// not this header — an endpoint that can't honor it at all is simply
	// relying entirely on that bucket-side control, same as it always was
	// pre-fix.
	if !conditionalWriteUnsupported(failResp) {
		return err
	}
	fmt.Fprintf(log, "WARN: s3 put %s: this endpoint rejects conditional writes (If-None-Match) — retrying as a plain, unconditional PUT. Backups can now be silently overwritten by anything holding this node's S3 credential unless a bucket-side policy (Object Lock, or one requiring If-None-Match) enforces it instead: %v\n", key, err)
	_, err = putObjectOnce(s, key, data, false) //nolint:bodyclose // putObjectOnce closes the real response (defer, above); what it returns is a synthetic *http.Response whose Body is a NopCloser over an in-memory string, so there is nothing to close.
	return err
}

// putObjectOnce is one signed PUT attempt; conditional selects whether
// If-None-Match: "*" is sent. Returns the *http.Response only when it's
// worth inspecting for a conditional-write-unsupported signature (i.e. the
// request was conditional and failed) — nil otherwise, so a caller can't
// mistake a successful/unconditional attempt's leftover response for one.
func putObjectOnce(s S3Target, key string, data []byte, conditional bool) (failedConditionalResp *http.Response, err error) {
	req, err := http.NewRequest(http.MethodPut, s.objectURL(key), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(data))
	if conditional {
		req.Header.Set("If-None-Match", "*")
	}
	sigV4Sign(req, data, s)
	resp, err := s.httpClient(true).Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 put %s: %w", key, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPreconditionFailed {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("s3 put %s: refused (412 Precondition Failed) — an object already exists at this key, so the create-only write did not proceed. This should never happen for a normal timestamp-keyed backup push; it may mean a backup with this exact timestamp+node was already pushed, or a write is being replayed: %s", key, strings.TrimSpace(string(b)))
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		bodyErr := fmt.Errorf("s3 put %s: %s: %s", key, resp.Status, strings.TrimSpace(string(b)))
		if conditional {
			return &http.Response{StatusCode: resp.StatusCode, Body: io.NopCloser(strings.NewReader(string(b)))}, bodyErr
		}
		return nil, bodyErr
	}
	return nil, nil
}

// conditionalWriteUnsupported reports whether resp looks like the ENDPOINT
// itself rejecting the If-None-Match precondition as a feature, rather than
// an ordinary request failure — narrow on purpose (see putObject's doc
// comment for why): a 501 Not Implemented, or a 400 whose body explicitly
// names the conditional-write/precondition feature.
func conditionalWriteUnsupported(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusNotImplemented {
		return true
	}
	if resp.StatusCode != http.StatusBadRequest {
		return false
	}
	b, _ := io.ReadAll(resp.Body)
	body := strings.ToLower(string(b))
	return strings.Contains(body, "conditional") || strings.Contains(body, "notimplemented") || strings.Contains(body, "precondition")
}

// getObject downloads key with a signed GET.
func getObject(s S3Target, key string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, s.objectURL(key), nil)
	if err != nil {
		return nil, err
	}
	sigV4Sign(req, nil, s)
	resp, err := s.httpClient(true).Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 get %s: %w", key, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("s3 get %s: read body: %w", key, err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("s3 get %s: %s: %s", key, resp.Status, firstLine(string(b)))
	}
	return b, nil
}

type listBucketResult struct {
	Contents              []struct{ Key string } `xml:"Contents"`
	IsTruncated           bool                   `xml:"IsTruncated"`
	NextContinuationToken string                 `xml:"NextContinuationToken"`
}

// listKeys lists every object key under prefix (non-delimited — flat list,
// simplest correct thing for the small number of objects a backup schedule
// produces), paging via ListObjectsV2's continuation token.
func listKeys(s S3Target, prefix string) ([]string, error) {
	var keys []string
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		reqURL := fmt.Sprintf("%s://%s/", s.scheme(), s.host())
		if s.PathStyle {
			reqURL = fmt.Sprintf("%s://%s/%s/", s.scheme(), s.endpointHost(), s.Bucket)
		}
		req, err := http.NewRequest(http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, err
		}
		// canonicalQuery, not q.Encode(): url.Values.Encode() escapes a space
		// as '+', but SigV4 canonicalization (used for the signature below)
		// requires '%20' — for a prefix or continuation-token containing a
		// space, the wire query and the signed canonical query would
		// otherwise differ byte-for-byte and S3 rejects the request as
		// SignatureDoesNotMatch. Using the SAME function for both means they
		// can never drift apart. Caught by Copilot review.
		req.URL.RawQuery = canonicalQuery(q)
		sigV4Sign(req, nil, s)
		resp, err := s.httpClient(false).Do(req)
		if err != nil {
			return nil, fmt.Errorf("s3 list %s: %w", prefix, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("s3 list %s: read body: %w", prefix, err)
		}
		if resp.StatusCode/100 != 2 {
			return nil, fmt.Errorf("s3 list %s: %s: %s", prefix, resp.Status, strings.TrimSpace(string(b)))
		}
		var parsed listBucketResult
		if err := xml.Unmarshal(b, &parsed); err != nil {
			return nil, fmt.Errorf("s3 list %s: parse response: %w", prefix, err)
		}
		for _, c := range parsed.Contents {
			keys = append(keys, c.Key)
		}
		if !parsed.IsTruncated {
			break
		}
		// A real disaster-recovery deployment never prunes (decision 5: nodes
		// hold write-only S3 credentials, retention is a bucket lifecycle
		// policy, not something this code does) — so a long-lived cluster
		// WILL cross ListObjectsV2's ~1000-key page size eventually. S3 lists
		// in ascending key order, and keys are timestamp-prefixed, so page 1
		// holds the OLDEST backups: silently stopping at IsTruncated (as
		// this used to) makes List()/Latest() permanently blind to every
		// backup taken after that point — status/verify/restore would all
		// look right while quietly reaching for stale data. Must page
		// through every continuation token, not bail on the first one.
		if parsed.NextContinuationToken == "" {
			return nil, fmt.Errorf("s3 list %s: server reported IsTruncated but no NextContinuationToken", prefix)
		}
		token = parsed.NextContinuationToken
	}
	return keys, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Push encrypts nothing itself (the caller already has ciphertext, from
// Encrypt) — it uploads the encrypted payload plus its unencrypted Meta
// sidecar under a timestamp+node-keyed prefix, so concurrent pushes (e.g. the
// rare case of a lock handoff during an actual master failure) never collide.
//
// Both objects are written create-only (see putObject's If-None-Match: "*"):
// a normal push to a fresh timestamp+node key always succeeds, but a write
// that targets a key already occupied — the shape a compromised node's
// credential would take to overwrite/erase a prior backup it recognizes —
// is refused with 412 instead of silently replacing what was there. See
// putObject's doc comment for what this does and does not guarantee.
func Push(s S3Target, encrypted []byte, meta Meta, log io.Writer) error {
	dir := meta.Timestamp + "-" + meta.SourceNode
	meta.SHA256 = hex.EncodeToString(sha256Sum(encrypted))
	meta.SizeBytes = int64(len(encrypted))
	metaJSON, err := marshalMeta(meta)
	if err != nil {
		return err
	}
	if err := putObject(s, s.fullKey(dir+"/payload.gpg"), encrypted, log); err != nil {
		return err
	}
	if err := putObject(s, s.fullKey(dir+"/status.json"), metaJSON, log); err != nil {
		return err
	}
	return nil
}

// List returns every backup's Meta (from its unencrypted status.json
// sidecar), newest first. Read-only S3 credentials suffice — no private key
// needed, matching the least-privilege split in the cluster-backup plan.
func List(s S3Target) ([]Meta, error) {
	prefix := strings.Trim(s.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	keys, err := listKeys(s, prefix)
	if err != nil {
		return nil, err
	}
	var metas []Meta
	for _, k := range keys {
		if !strings.HasSuffix(k, "/status.json") {
			continue
		}
		b, err := getObject(s, k)
		if err != nil {
			return nil, err
		}
		m, err := unmarshalMeta(b)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", k, err)
		}
		metas = append(metas, m)
	}
	sort.Slice(metas, func(i, j int) bool { return metas[i].Timestamp > metas[j].Timestamp })
	return metas, nil
}

// Latest returns the most recent SUCCESSFUL backup's Meta plus its encrypted
// payload — restore should never default to a recorded failure just because
// it's the newest entry.
func Latest(s S3Target) (Meta, []byte, error) {
	metas, err := List(s)
	if err != nil {
		return Meta{}, nil, err
	}
	for _, m := range metas {
		if !m.Success {
			continue
		}
		dir := m.Timestamp + "-" + m.SourceNode
		payload, err := getObject(s, s.fullKey(dir+"/payload.gpg"))
		if err != nil {
			return Meta{}, nil, err
		}
		if err := verifyChecksum(m, payload); err != nil {
			return Meta{}, nil, err
		}
		return m, payload, nil
	}
	return Meta{}, nil, fmt.Errorf("no successful backup found under s3://%s/%s", s.Bucket, s.Prefix)
}

// Fetch downloads one specific backup's encrypted payload, identified by
// the Meta returned from List — used by `cluster-backup verify` to check
// several recent backups, not just the newest (Latest only ever returns
// one).
func Fetch(s S3Target, m Meta) ([]byte, error) {
	dir := m.Timestamp + "-" + m.SourceNode
	payload, err := getObject(s, s.fullKey(dir+"/payload.gpg"))
	if err != nil {
		return nil, err
	}
	if err := verifyChecksum(m, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// verifyChecksum is the no-private-key integrity check Meta.SHA256's own doc
// comment promises but that, before this, nothing in the tree ever actually
// performed — Push computed and stored it, but List/status/Fetch/Latest/every
// restore path just trusted whatever bytes S3 handed back. A corrupted or
// tampered object then surfaced only as a confusing mid-decrypt GPG error (if
// it surfaced at all — see `verify`'s own separate fix for reporting success
// with no tools present), potentially during an actual outage instead of
// during routine `status`/`verify`. Empty m.SHA256 is not a failure: it's a
// backup pushed before this field existed, and staying silent (not refusing)
// matches how every other addition to Meta has been treated so an old
// backup doesn't suddenly become unrestorable.
func verifyChecksum(m Meta, payload []byte) error {
	if m.SHA256 == "" {
		return nil
	}
	got := hex.EncodeToString(sha256Sum(payload))
	if got != m.SHA256 {
		return fmt.Errorf("checksum mismatch for backup %s-%s: recorded %s, got %s — the object in S3 does not match what Push actually uploaded (corruption or tampering)", m.Timestamp, m.SourceNode, m.SHA256, got)
	}
	return nil
}

func marshalMeta(m Meta) ([]byte, error) { return json.MarshalIndent(m, "", "  ") }
func unmarshalMeta(b []byte) (Meta, error) {
	var m Meta
	err := json.Unmarshal(b, &m)
	return m, err
}

// MarshalS3Env renders s as the KEY=VALUE file pushed to
// /etc/ckpctl/cluster-backup-s3.env on each master (root-only, 0600 — it
// carries the write-only S3 secret) — a plain env file rather than JSON so
// the node-side tick can source it directly if ever needed without a
// parser, and so it reads naturally next to systemd's own EnvironmentFile=
// convention.
//
// Rejects any field containing '\r'/'\n' rather than silently emitting a
// corrupt file: fields are written one-per-line in a FIXED order, and
// ParseS3Env's line-by-line KEY=VALUE parser lets a later line silently
// overwrite an earlier one with the same key — so an embedded newline in
// ANY field lets it inject a fake line that overrides an earlier-positioned
// field once re-parsed on a node (confirmed live: an unguarded --s3-region
// value can inject a fake S3_BUCKET= line that silently overrides the real
// bucket). The CLI layer (clusterBackupS3Flags.validate) already checks
// this before a flag-built S3Target reaches here, but enforcing it again at
// the actual serialization boundary means this can't regress if a future
// caller ever skips that check.
func MarshalS3Env(s S3Target) ([]byte, error) {
	for name, v := range map[string]string{
		"endpoint": s.Endpoint, "bucket": s.Bucket, "prefix": s.Prefix,
		"region": s.Region, "access key": s.AccessKey, "secret key": s.SecretKey,
	} {
		if strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("marshal S3 env: %s must not contain embedded newlines", name)
		}
	}
	return fmt.Appendf(nil, "S3_ENDPOINT=%s\nS3_BUCKET=%s\nS3_PREFIX=%s\nS3_REGION=%s\nS3_ACCESS_KEY=%s\nS3_SECRET_KEY=%s\nS3_PATH_STYLE=%t\nS3_INSECURE=%t\n",
		s.Endpoint, s.Bucket, s.Prefix, s.Region, s.AccessKey, s.SecretKey, s.PathStyle, s.Insecure), nil
}

// ParseS3Env reverses MarshalS3Env — used both by the node-local tick
// command (reading its own pushed file) and by AddNodes' cluster-backup
// hook (reading an EXISTING master's file to propagate the same S3 target
// to a newly-joined one, since the operator's credentials are deliberately
// never persisted in ckpctl-state.json).
func ParseS3Env(b []byte) (S3Target, error) {
	kv := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	if kv["S3_ENDPOINT"] == "" || kv["S3_BUCKET"] == "" {
		return S3Target{}, fmt.Errorf("parse S3 env: missing S3_ENDPOINT or S3_BUCKET")
	}
	pathStyle, _ := strconv.ParseBool(kv["S3_PATH_STYLE"])
	insecure, _ := strconv.ParseBool(kv["S3_INSECURE"])
	return S3Target{
		Endpoint:  kv["S3_ENDPOINT"],
		Bucket:    kv["S3_BUCKET"],
		Prefix:    kv["S3_PREFIX"],
		Region:    kv["S3_REGION"],
		AccessKey: kv["S3_ACCESS_KEY"],
		SecretKey: kv["S3_SECRET_KEY"],
		PathStyle: pathStyle,
		Insecure:  insecure,
	}, nil
}
