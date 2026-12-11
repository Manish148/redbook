// Package oci is a tiny, stdlib-only OCI/Docker registry client: enough to pull
// an image (or imgpkg bundle) and extract its layer contents — no imgpkg, no
// containerd, no external deps. This is what lets ckpctl OWN bundle acquisition:
// the bastion pulls once and fans the files out to nodes over SSH, so nodes need
// no registry access and no helper binaries.
//
// Supported: anonymous + basic-auth bearer-token flow (Docker Hub and generic
// v2 registries), manifest lists/indexes (linux/amd64 selected), and gzip or
// uncompressed tar layers. zstd layers are reported as an explicit error.
package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Ref is a parsed image reference.
type Ref struct {
	Registry string // e.g. docker.io, registry.local:5000
	Repo     string // e.g. coredgeio/byoh-bundle-...
	Tag      string // e.g. v1.34.3
	Digest   string // e.g. sha256:abc... — set only for "<repo>@<digest>" refs; wins over Tag
}

// ParseRef parses "<registry>/<repo...>:<tag>" or "<registry>/<repo...>@<digest>".
// A registry is recognised by a dot or colon in the first path segment (else
// docker.io is assumed). The digest form matters because the Cloud Orbiter
// PlatformVersion CRD rejects tags — a payload is only ever named by digest.
func ParseRef(s string) (Ref, error) {
	r := Ref{Tag: "latest"}
	// "@<digest>" binds tighter than ":<tag>": the digest itself contains a colon
	// ("sha256:..."), so the tag split below must never see it.
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		r.Digest = s[i+1:]
		s = s[:i]
		if !strings.Contains(r.Digest, ":") {
			return r, fmt.Errorf("invalid digest %q in image reference (want <algo>:<hex>)", r.Digest)
		}
	}
	// A tag may follow the name even when a digest is present:
	// "repo:tag@sha256:..." is a valid reference, and the digest wins. This used
	// to be an `else if`, so in that form the tag stayed glued to the name and
	// every request went to /v2/<repo>:<tag>/manifests/<digest> — a 404 from a
	// reference that is perfectly legal, on the exact form a CI pipeline
	// produces when it labels an artifact and pins it at the same time. Found in
	// review.
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, '/') {
		r.Tag = s[i+1:]
		s = s[:i]
	}
	parts := strings.SplitN(s, "/", 2)
	if len(parts) == 2 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		r.Registry = parts[0]
		r.Repo = parts[1]
	} else {
		r.Registry = "docker.io"
		r.Repo = s
	}
	if r.Repo == "" {
		return r, fmt.Errorf("invalid image reference %q", s)
	}
	return r, nil
}

func (r Ref) String() string {
	if r.Digest != "" {
		return fmt.Sprintf("%s/%s@%s", r.Registry, r.Repo, r.Digest)
	}
	return fmt.Sprintf("%s/%s:%s", r.Registry, r.Repo, r.Tag)
}

// reference is what goes in the /v2/<repo>/manifests/<reference> URL: a digest
// when the ref is digest-pinned, else the tag.
func (r Ref) reference() string {
	if r.Digest != "" {
		return r.Digest
	}
	return r.Tag
}

// apiHost maps docker.io to its registry endpoint.
func (r Ref) apiHost() string {
	if r.Registry == "docker.io" {
		return "registry-1.docker.io"
	}
	return r.Registry
}

// Creds are optional registry credentials (empty = anonymous).
type Creds struct{ User, Pass string }

// Client pulls from and pushes to a registry.
type Client struct {
	HTTP   *http.Client
	Creds  Creds
	scheme string // "https" (default) or "http"
}

// Options configure a Client (TLS posture for self-signed/plain local registries).
type Options struct {
	Creds     Creds
	Plain     bool   // use http instead of https (e.g. localhost:5000)
	Insecure  bool   // skip TLS verification (self-signed registry)
	CACertPEM []byte // optional CA to trust for TLS

	// ResolveHost/ResolveAddr override DNS at dial time: connections to
	// ResolveHost:<port> are TCP-dialed to ResolveAddr:<port> instead. This lets the
	// bastion pull from a registry referenced by a DNS name it can't resolve (no
	// /etc/hosts needed) while keeping the name for TLS SNI/cert + the Host header.
	ResolveHost string
	ResolveAddr string
}

// New builds an https, verifying client (the common upstream case).
func New(creds Creds) *Client { return NewWithOptions(Options{Creds: creds}) }

// NewWithOptions builds a client honouring plain-http / insecure / custom-CA.
func NewWithOptions(o Options) *Client {
	tr := &http.Transport{}
	switch {
	case o.Insecure:
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	case len(o.CACertPEM) > 0:
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(o.CACertPEM)
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	if o.ResolveHost != "" && o.ResolveAddr != "" {
		host, addr := o.ResolveHost, o.ResolveAddr
		base := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		tr.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
			if h, port, err := net.SplitHostPort(target); err == nil && h == host {
				target = net.JoinHostPort(addr, port)
			}
			return base.DialContext(ctx, network, target)
		}
	}
	scheme := "https"
	if o.Plain {
		scheme = "http"
	}
	return &Client{
		HTTP:   &http.Client{Timeout: 30 * time.Minute, Transport: tr},
		Creds:  o.Creds,
		scheme: scheme,
	}
}

const (
	mtDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	mtDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	mtOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	mtOCIIndex       = "application/vnd.oci.image.index.v1+json"
	acceptManifests  = mtOCIIndex + "," + mtOCIManifest + "," + mtDockerList + "," + mtDockerManifest
)

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  struct {
		OS   string `json:"os"`
		Arch string `json:"architecture"`
	} `json:"platform"`
	// Annotations carry the image name in OCI-layout archives ("docker save" /
	// "podman save --format oci-archive" index.json entries) — read by PushTar.
	Annotations map[string]string `json:"annotations"`
}

type manifest struct {
	MediaType string       `json:"mediaType"`
	Config    descriptor   `json:"config"`
	Layers    []descriptor `json:"layers"`    // image manifest
	Manifests []descriptor `json:"manifests"` // index/list
}

// metadataHosts are cloud instance-metadata endpoints. A registry must never be
// able to steer ckpctl at one: the bake box that runs `mirror`/`bundle create`
// typically has both internet egress and a cloud identity, so a request there
// hands back credentials for the whole account.
var metadataHosts = map[string]bool{
	"169.254.169.254":          true, // AWS / Azure / OpenStack / DigitalOcean
	"fd00:ec2::254":            true, // AWS IPv6
	"metadata.google.internal": true, // GCP
	"metadata.goog":            true,
	"100.100.100.100":          true, // Alibaba
}

// trustedAuthRealms are the only cross-host destinations ckpctl will send
// registry credentials to. Docker Hub is the one registry we use that
// legitimately delegates across hosts (registry-1.docker.io ->
// auth.docker.io); every other cross-host realm is refused.
//
// Every entry here must be VERIFIED against the registry's actual
// WWW-Authenticate response, not added speculatively — the value of an
// allowlist is that each entry has been justified. Checked 2026-08-13:
// registry.coredge.io (Harbor), quay.io and ghcr.io all delegate to
// themselves and so need no entry. Oracle OCIR was previously listed as
// "auth.ocir.io"; its realm is actually per-region and same-host
// (iad.ocir.io -> https://iad.ocir.io/20180419/docker/token), so the entry
// protected nothing and was removed.
var trustedAuthRealms = map[string]bool{
	"auth.docker.io": true, // Docker Hub token endpoint (verified)
}

// validateAuthRealm vets the realm URL taken from a WWW-Authenticate header
// BEFORE ckpctl sends registry credentials to it.
//
// The realm is chosen by the REMOTE registry, so an unvalidated one is a
// credential-exfiltration primitive: a hostile, compromised or (over
// --registry-plain-http) MITM'd registry answers with
// `Bearer realm="http://attacker/"` and receives the operator's --reg-user /
// --reg-pass verbatim. The same primitive reaches internal-only endpoints from
// the bake box.
//
// The policy is:
//   - must parse as an absolute http(s) URL with a host
//   - never a cloud metadata endpoint or link-local address
//   - same-host realms: allowed over http or https (a plain-http local
//     registry delegating to itself is the normal airgap case)
//   - cross-host realms: allowed ONLY over https AND only if the host is in
//     trustedAuthRealms (Docker Hub delegation). With --registry-insecure,
//     TLS verification is disabled, so an https realm to an arbitrary host
//     would still leak credentials — the allowlist is the outer fence.
func validateAuthRealm(realm, registryHost, registryScheme string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(realm))
	if err != nil {
		return "", fmt.Errorf("registry advertised an unparseable auth realm %q: %w", realm, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("registry advertised auth realm %q with scheme %q; only http/https are accepted", realm, u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("registry advertised auth realm %q with no host", realm)
	}
	host := u.Hostname()
	if metadataHosts[strings.ToLower(host)] {
		return "", fmt.Errorf("refusing auth realm %q: that is a cloud instance-metadata endpoint, not a registry", realm)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return "", fmt.Errorf("refusing auth realm %q: link-local addresses are not valid token endpoints", realm)
	}
	// Reject an HTTPS->HTTP downgrade even on the SAME host. The operator
	// configured TLS; credentials must not fall back to cleartext because the
	// registry asked. push.go's sameRegistryHost already applies this rule to
	// upload Locations — without it here, an https registry advertising
	// http://<itself>:<same-port>/token matched on host+port and was accepted.
	if registryScheme == "https" && u.Scheme == "http" {
		return "", fmt.Errorf("refusing auth realm %q: the registry (%s) is configured for https, so sending credentials to it over cleartext http is a downgrade", realm, registryHost)
	}
	// Compare host AND port — a realm on a different port is a different
	// authority. The scheme comes from the Client, which knows it; inferring it
	// from the host string scored every bare-host HTTPS registry as port 80
	// against its own :443 realm, so the registry failed to match ITSELF
	// (Rakesh review).
	sameOrigin := sameHostPort(u.Host, u.Scheme, registryHost, registryScheme)
	if sameOrigin {
		return u.String(), nil
	}
	// Cross-host: must be https and on the trusted allowlist.
	if u.Scheme != "https" {
		return "", fmt.Errorf("refusing auth realm %q: credentials would be sent in cleartext to %s, which is not the registry (%s)", realm, u.Host, registryHost)
	}
	if !trustedAuthRealms[strings.ToLower(host)] {
		return "", fmt.Errorf("refusing auth realm %q: %s is not the registry (%s) and is not a trusted token endpoint", realm, u.Host, registryHost)
	}
	return u.String(), nil
}

// sameHostPort reports whether two host[:port] strings refer to the same
// origin, normalising default ports (80 for http, 443 for https).
// schemeA and schemeB are the URL schemes for a and b respectively.
func sameHostPort(a, schemeA, b, schemeB string) bool {
	an, ap := splitHostPort(a)
	bn, bp := splitHostPort(b)
	if !strings.EqualFold(an, bn) {
		return false
	}
	return effectivePort(ap, schemeA) == effectivePort(bp, schemeB)
}

// splitHostPort returns the hostname and port from a host[:port] string,
// returning "" for the port if none is present.
func splitHostPort(hp string) (host, port string) {
	if h, p, err := net.SplitHostPort(hp); err == nil {
		return h, p
	}
	return hp, ""
}

// effectivePort returns the port, substituting the scheme default if empty.
func effectivePort(port, scheme string) string {
	if port != "" {
		return port
	}
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// token performs the bearer-token dance for repo:pull when a request 401s.
func (c *Client) token(ref Ref, wwwAuth, wantScope string) (string, error) {
	// Www-Authenticate: Bearer realm="...",service="...",scope="..."
	// wantScope, when set (e.g. "repository:<repo>:pull,push"), overrides the
	// server-advertised scope — needed for push, where GET /v2/ advertises no
	// repo scope.
	scope := wantScope
	if scope == "" {
		scope = fmt.Sprintf("repository:%s:pull", ref.Repo)
	}
	realm, service := "", ""
	for _, kv := range splitAuth(strings.TrimPrefix(wwwAuth, "Bearer ")) {
		k, v := kv[0], kv[1]
		switch k {
		case "realm":
			realm = v
		case "service":
			service = v
		case "scope":
			if wantScope == "" {
				scope = v
			}
		}
	}
	if realm == "" {
		return "", fmt.Errorf("no bearer realm in WWW-Authenticate %q", wwwAuth)
	}
	// Vet the server-supplied realm before any credential goes near it.
	safeRealm, err := validateAuthRealm(realm, ref.apiHost(), c.scheme)
	if err != nil {
		return "", err
	}
	u := safeRealm + "?service=" + urlq(service) + "&scope=" + urlq(scope)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("build token request for %s: %w", safeRealm, err)
	}
	if c.Creds.User != "" {
		req.SetBasicAuth(c.Creds.User, c.Creds.Pass)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("token request %s: HTTP %d: %s", realm, resp.StatusCode, b)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil {
		return "", err
	}
	if t.Token != "" {
		return t.Token, nil
	}
	return t.AccessToken, nil
}

// get issues a GET, transparently acquiring a bearer token on 401 and retrying.
func (c *Client) get(ref Ref, url, accept, bearer string) (*http.Response, string, error) {
	do := func(tok string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, fmt.Errorf("build GET request for %s: %w", url, err)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		} else if c.Creds.User != "" {
			req.SetBasicAuth(c.Creds.User, c.Creds.Pass)
		}
		return c.HTTP.Do(req)
	}
	resp, err := do(bearer)
	if err != nil {
		return nil, bearer, err
	}
	// Refresh the bearer token on ANY 401 with a Bearer challenge — including when a
	// (now-expired) token was already supplied. Registry tokens are short-lived (~5 min),
	// so copying a large multi-GB image with many blobs outlives a single token; without
	// re-auth here the later blobs 401. One retry with a fresh token suffices (the blob GET
	// only needs auth to start the stream; the body then streams from a signed CDN URL).
	if resp.StatusCode == 401 {
		wa := resp.Header.Get("Www-Authenticate")
		if strings.HasPrefix(wa, "Bearer ") {
			resp.Body.Close()
			tok, terr := c.token(ref, wa, "")
			if terr != nil {
				return nil, "", terr
			}
			resp, err = do(tok)
			return resp, tok, err
		}
	}
	return resp, bearer, nil
}

func (c *Client) manifestURL(ref Ref, reference string) string {
	return fmt.Sprintf("%s://%s/v2/%s/manifests/%s", c.scheme, ref.apiHost(), ref.Repo, reference)
}
func (c *Client) blobURL(ref Ref, digest string) string {
	return fmt.Sprintf("%s://%s/v2/%s/blobs/%s", c.scheme, ref.apiHost(), ref.Repo, digest)
}

// Caps on what an UNVERIFIED response may make us hold in memory. The digest
// check below is the thing that decides whether these bytes are genuine, and it
// cannot run until the body has been read — so without a bound, "we do not
// trust this registry" is contradicted by holding whatever it sends.
//
// Both are far above any real artifact: a CKP payload manifest is a few KB and
// its layers tens of MB. They exist to stop an answer that is not an artifact
// at all, not to constrain a large one.
const (
	maxManifestBytes = 32 << 20 // 32 MiB
	maxLayerBytes    = 2 << 30  // 2 GiB
)

// readCapped reads at most limit bytes and reports an error if there were more,
// rather than silently truncating — a truncated body would fail the digest
// check with a message about content mismatch, which points at the wrong cause.
func readCapped(r io.Reader, limit int64, what string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than the %d-byte limit ckpctl will hold in memory; "+
			"a registry answering with something this large is not serving the artifact that was asked for",
			what, limit)
	}
	return b, nil
}

// fetchManifest resolves indexes down to a single image manifest (linux/amd64).
// verifyDigest checks that body actually hashes to want ("sha256:<hex>").
//
// Requesting a blob or manifest BY digest proves nothing on its own: the digest
// only selects what to ask for, and a hostile or compromised registry — or
// anything on the path when --registry-plain-http is in use — can answer with
// different bytes. Since these bytes are the platform's CRDs, RBAC, the PVO
// Deployment and the cosign trust key, "digest-pinned" has to mean the content
// was checked, not merely that a digest appeared in the URL.
func verifyDigest(what, want string, body []byte) error {
	algo, hexWant, ok := strings.Cut(strings.TrimSpace(want), ":")
	if !ok || algo == "" || hexWant == "" {
		return fmt.Errorf("%s: malformed digest %q, want <algo>:<hex>", what, want)
	}
	if algo != "sha256" {
		return fmt.Errorf("%s: unsupported digest algorithm %q (only sha256)", what, algo)
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, hexWant) {
		return fmt.Errorf("%s: content does not match its digest — wanted %s, got sha256:%s "+
			"(the registry returned different bytes than were asked for)", what, want, got)
	}
	return nil
}

func (c *Client) fetchManifest(ref Ref) (manifest, string, error) {
	resp, bearer, err := c.get(ref, c.manifestURL(ref, ref.reference()), acceptManifests, "")
	if err != nil {
		return manifest{}, "", err
	}
	body, rerr := readCapped(resp.Body, maxManifestBytes, "manifest "+ref.String())
	resp.Body.Close()
	if rerr != nil {
		return manifest{}, "", rerr
	}
	if resp.StatusCode != 200 {
		return manifest{}, "", fmt.Errorf("manifest %s: HTTP %d: %s", ref, resp.StatusCode, firstBytes(body))
	}
	// A digest-pinned ref is the whole basis of the "digest-pinned" claim, so
	// check the bytes before they are parsed or trusted.
	if d := strings.TrimSpace(ref.Digest); d != "" {
		if err := verifyDigest("manifest "+ref.String(), d, body); err != nil {
			return manifest{}, "", err
		}
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return manifest{}, "", fmt.Errorf("parse manifest: %w", err)
	}
	if len(m.Manifests) > 0 { // index/list: pick linux/amd64
		var digest string
		for _, d := range m.Manifests {
			if d.Platform.OS == "linux" && d.Platform.Arch == "amd64" {
				digest = d.Digest
				break
			}
		}
		if digest == "" {
			return manifest{}, "", fmt.Errorf("no linux/amd64 manifest in index for %s", ref)
		}
		resp2, _, err := c.get(ref, c.manifestURL(ref, digest), acceptManifests, bearer)
		if err != nil {
			return manifest{}, bearer, err
		}
		body2, _ := readCapped(resp2.Body, maxManifestBytes, "child manifest "+digest)
		resp2.Body.Close()
		if resp2.StatusCode != 200 {
			return manifest{}, bearer, fmt.Errorf("manifest %s@%s: HTTP %d", ref, digest, resp2.StatusCode)
		}
		if err := verifyDigest("child manifest "+digest, digest, body2); err != nil {
			return manifest{}, bearer, err
		}
		if err := json.Unmarshal(body2, &m); err != nil {
			return manifest{}, bearer, err
		}
	}
	return m, bearer, nil
}

// ExtractTo pulls ref and writes the layer file contents into destDir. If
// wantBasenames is non-empty, only files whose base name is in the set are
// written (e.g. kubeadm.deb, containerd.tar). Returns the basenames written.
func (c *Client) ExtractTo(ref Ref, destDir string, wantBasenames map[string]bool) ([]string, error) {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}
	m, bearer, err := c.fetchManifest(ref)
	if err != nil {
		return nil, err
	}
	if len(m.Layers) == 0 {
		return nil, fmt.Errorf("no layers in manifest for %s", ref)
	}
	written := map[string]bool{}
	for _, layer := range m.Layers {
		if strings.Contains(layer.MediaType, "zstd") {
			return nil, fmt.Errorf("layer %s is zstd-compressed; not supported (use gzip layers)", layer.Digest)
		}
		resp, _, err := c.get(ref, c.blobURL(ref, layer.Digest), "", bearer)
		if err != nil {
			return nil, fmt.Errorf("pull blob %s: %w", layer.Digest, err)
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return nil, fmt.Errorf("blob %s: HTTP %d", layer.Digest, resp.StatusCode)
		}
		// Read the layer fully and check it against the digest the (already
		// verified) manifest names BEFORE unpacking. Streaming straight into the
		// untar would write attacker-chosen files to disk and only notice
		// afterwards — by which point the payload has been extracted.
		//
		// Bounded, because the whole point of the digest check is that the
		// registry is not trusted: an unbounded read let a hostile or on-path
		// registry answer with an arbitrarily large body and exhaust memory on
		// the installer BEFORE the digest could reject it. Refusing to write
		// unverified bytes to disk had simply moved the same unbounded input
		// into RAM. Found in review.
		raw, rerr := readCapped(resp.Body, maxLayerBytes, "layer "+layer.Digest)
		resp.Body.Close()
		if rerr != nil {
			return nil, fmt.Errorf("read blob %s: %w", layer.Digest, rerr)
		}
		if err := verifyDigest("layer "+layer.Digest, layer.Digest, raw); err != nil {
			return nil, err
		}
		if err := extractTarStream(bytes.NewReader(raw), layer.MediaType, destDir, wantBasenames, written); err != nil {
			return nil, fmt.Errorf("extract layer %s: %w", layer.Digest, err)
		}
	}
	out := make([]string, 0, len(written))
	for k := range written {
		out = append(out, k)
	}
	return out, nil
}

// extractTarStream untars a (possibly gzipped) layer into destDir, optionally
// filtering by base name. Directory traversal in entry names is rejected.
func extractTarStream(r io.Reader, mediaType, destDir string, want, written map[string]bool) error {
	var tr *tar.Reader
	if strings.Contains(mediaType, "gzip") || mediaType == "" {
		// gzip if it looks gzipped; otherwise fall back to raw tar.
		br := newPeekReader(r)
		if br.isGzip() {
			gz, err := gzip.NewReader(br)
			if err != nil {
				return err
			}
			defer gz.Close()
			tr = tar.NewReader(gz)
		} else {
			tr = tar.NewReader(br)
		}
	} else {
		tr = tar.NewReader(r)
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(h.Name)
		if strings.HasPrefix(base, ".wh.") { // OCI whiteout; ignore for additive bundles
			continue
		}
		if len(want) > 0 && !want[base] {
			continue
		}
		if strings.Contains(h.Name, "..") {
			return fmt.Errorf("refusing path with .. : %q", h.Name)
		}
		dst := filepath.Join(destDir, base)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, tr); err != nil {
			f.Close()
			return err
		}
		f.Close()
		written[base] = true
	}
}

// --- small helpers ---

// peekReader lets us sniff the gzip magic without consuming the stream.
type peekReader struct {
	r   io.Reader
	buf []byte
	off int
}

func newPeekReader(r io.Reader) *peekReader {
	pr := &peekReader{r: r}
	pr.buf = make([]byte, 2)
	n, _ := io.ReadFull(r, pr.buf)
	pr.buf = pr.buf[:n]
	return pr
}
func (p *peekReader) isGzip() bool { return len(p.buf) >= 2 && p.buf[0] == 0x1f && p.buf[1] == 0x8b }
func (p *peekReader) Read(b []byte) (int, error) {
	if p.off < len(p.buf) {
		n := copy(b, p.buf[p.off:])
		p.off += n
		return n, nil
	}
	return p.r.Read(b)
}

func splitAuth(s string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(s, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			out = append(out, [2]string{strings.TrimSpace(kv[0]), strings.Trim(kv[1], `"`)})
		}
	}
	return out
}

func urlq(s string) string {
	return strings.NewReplacer(" ", "%20", ":", "%3A", "/", "%2F", ",", "%2C").Replace(s)
}

func firstBytes(b []byte) string {
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}
