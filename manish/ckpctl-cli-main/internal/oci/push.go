package oci

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Copy mirrors the image at src (pulled via sc) into dst (pushed via dc). src
// and dst use SEPARATE clients because they typically differ in TLS posture —
// upstream is https+token, the local registry may be plain-http or self-signed.
// It copies the (linux/amd64) manifest's config + every layer blob (skipping
// blobs already on dst), then PUTs the manifest under dst's tag. Pure-stdlib
// equivalent of `skopeo copy` — what `ckpctl mirror` uses to seed a customer's
// local registry from the CKP upstream.
func Copy(sc *Client, src Ref, dc *Client, dst Ref) error {
	raw, mediaType, m, srcBearer, err := sc.fetchManifestRaw(src)
	if err != nil {
		return fmt.Errorf("read src manifest %s: %w", src, err)
	}
	dstBearer, err := dc.pushAuth(dst)
	if err != nil {
		return fmt.Errorf("auth to dst %s: %w", dst.Registry, err)
	}

	blobs := append([]descriptor{m.Config}, m.Layers...)
	for _, b := range blobs {
		if b.Digest == "" {
			continue
		}
		if err := copyBlob(sc, src, srcBearer, dc, dst, dstBearer, b); err != nil {
			return fmt.Errorf("copy blob %s: %w", b.Digest, err)
		}
	}
	if err := dc.putManifest(dst, mediaType, raw, dstBearer); err != nil {
		return fmt.Errorf("put manifest %s: %w", dst, err)
	}
	return nil
}

// fetchManifestRaw returns the raw manifest bytes (for re-PUT) plus its media
// type and parsed form, resolving an index to its linux/amd64 image manifest.
func (c *Client) fetchManifestRaw(ref Ref) ([]byte, string, manifest, string, error) {
	resp, bearer, err := c.get(ref, c.manifestURL(ref, ref.reference()), acceptManifests, "")
	if err != nil {
		return nil, "", manifest{}, "", err
	}
	ctHeader := resp.Header.Get("Content-Type") // registry's authoritative media type
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, "", manifest{}, "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, firstBytes(body))
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, "", manifest{}, "", err
	}
	if len(m.Manifests) > 0 { // index: select linux/amd64 and re-fetch
		var digest string
		for _, d := range m.Manifests {
			if d.Platform.OS == "linux" && d.Platform.Arch == "amd64" {
				digest = d.Digest
				break
			}
		}
		if digest == "" {
			return nil, "", manifest{}, "", fmt.Errorf("no linux/amd64 manifest in index")
		}
		resp2, _, err := c.get(ref, c.manifestURL(ref, digest), acceptManifests, bearer)
		if err != nil {
			return nil, "", manifest{}, "", err
		}
		ctHeader = resp2.Header.Get("Content-Type")
		body, _ = io.ReadAll(resp2.Body)
		resp2.Body.Close()
		if resp2.StatusCode != 200 {
			return nil, "", manifest{}, "", fmt.Errorf("image manifest HTTP %d", resp2.StatusCode)
		}
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, "", manifest{}, "", err
		}
	}
	return body, resolveManifestMediaType(m, ctHeader), m, bearer, nil
}

// resolveManifestMediaType decides the Content-Type to re-PUT a manifest under.
// Order: (1) the manifest's own embedded mediaType, (2) the registry's response
// Content-Type header, (3) inference from the config mediaType. This matters for
// OCI artifacts like Helm charts, whose stored manifest has NO embedded mediaType
// and a non-image config (application/vnd.cncf.helm.config.v1+json) — without this
// they'd be defaulted to the Docker schema2 type and rejected as MANIFEST_INVALID.
func resolveManifestMediaType(m manifest, ctHeader string) string {
	clean := func(s string) string { return strings.TrimSpace(strings.SplitN(s, ";", 2)[0]) }
	mt := clean(m.MediaType)
	if mt == "" {
		mt = clean(ctHeader)
	}
	if strings.Contains(mt, "manifest") {
		return mt // a real manifest media type (docker schema2 or OCI image manifest)
	}
	// Header was unhelpful (e.g. application/json). Infer: OCI artifacts (helm
	// charts, etc.) carry a vnd.cncf.* / vnd.oci.* config; everything else is a
	// classic Docker image.
	if c := m.Config.MediaType; strings.HasPrefix(c, "application/vnd.cncf.") || strings.HasPrefix(c, "application/vnd.oci.") {
		return mtOCIManifest
	}
	return mtDockerManifest
}

// copyBlob streams one blob from src (via sc) to dst (via dc), skipping if dst
// already has it.
func copyBlob(sc *Client, src Ref, srcBearer string, dc *Client, dst Ref, dstBearer string, d descriptor) error {
	exists, err := dc.blobExists(dst, d.Digest, dstBearer)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	resp, _, err := sc.get(src, sc.blobURL(src, d.Digest), "", srcBearer)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GET src blob HTTP %d", resp.StatusCode)
	}
	return dc.pushBlob(dst, d.Digest, d.Size, resp.Body, dstBearer)
}

// blobExists HEADs dst for the blob digest.
func (c *Client) blobExists(ref Ref, digest, bearer string) (bool, error) {
	req, err := http.NewRequest(http.MethodHead, c.blobURL(ref, digest), nil)
	if err != nil {
		return false, fmt.Errorf("build blob HEAD request: %w", err)
	}
	c.applyAuth(req, bearer)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	return resp.StatusCode == 200, nil
}

// pushBlob does a two-step monolithic upload (POST to start, PUT with ?digest).
func (c *Client) pushBlob(dst Ref, digest string, size int64, body io.Reader, bearer string) error {
	start := fmt.Sprintf("%s://%s/v2/%s/blobs/uploads/", c.scheme, dst.apiHost(), dst.Repo)
	req, err := http.NewRequest(http.MethodPost, start, nil)
	if err != nil {
		return fmt.Errorf("build upload-start request: %w", err)
	}
	c.applyAuth(req, bearer)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	loc := resp.Header.Get("Location")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || loc == "" {
		return fmt.Errorf("start upload HTTP %d", resp.StatusCode)
	}
	// Location may be relative (e.g. "/v2/<repo>/blobs/uploads/<uuid>"); resolve
	// it against the registry base.
	if strings.HasPrefix(loc, "/") {
		loc = fmt.Sprintf("%s://%s%s", c.scheme, dst.apiHost(), loc)
	}
	// An ABSOLUTE Location is chosen by the remote registry, so it may name any
	// host. Some registries legitimately hand the upload off to object storage,
	// so this is not refused outright — but the credential must not follow it,
	// or a hostile registry harvests the bearer token by pointing Location at
	// itself. Same rule Go applies to cross-domain redirects.
	//
	// sameRegistryHost also rejects an HTTPS-to-HTTP downgrade: if the registry
	// is HTTPS and the Location is HTTP on the same host, credentials would be
	// sent in cleartext — the bearer token would be intercepted.
	sendCreds, err := sameRegistryHost(loc, dst.apiHost(), c.scheme)
	if err != nil {
		return fmt.Errorf("registry returned an unusable upload Location %q: %w", loc, err)
	}
	sep := "?"
	if strings.Contains(loc, "?") {
		sep = "&"
	}
	put := loc + sep + "digest=" + url.QueryEscape(digest)
	preq, err := http.NewRequest(http.MethodPut, put, body)
	if err != nil {
		return fmt.Errorf("build blob upload request for %s: %w", put, err)
	}
	preq.ContentLength = size
	preq.Header.Set("Content-Type", "application/octet-stream")
	if sendCreds {
		c.applyAuth(preq, bearer)
	}
	presp, err := c.HTTP.Do(preq)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, presp.Body)
	presp.Body.Close()
	if presp.StatusCode != http.StatusCreated {
		return fmt.Errorf("PUT blob HTTP %d", presp.StatusCode)
	}
	return nil
}

// sameRegistryHost reports whether an absolute URL points at the same origin
// as the registry, so the caller can decide whether credentials may ride along.
// It also rejects an HTTPS-to-HTTP downgrade: if the registry uses HTTPS and
// the Location URL uses HTTP, credentials would be sent in cleartext even
// though the operator configured TLS.
//
// registryScheme is the scheme the Client is configured with ("https" or "http").
func sameRegistryHost(rawURL, registryHost, registryScheme string) (bool, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, err
	}
	if u.Host == "" {
		return false, fmt.Errorf("no host in %q", rawURL)
	}
	// Reject HTTPS-to-HTTP downgrade: credentials over cleartext to the same
	// host are still a downgrade attack.
	if registryScheme == "https" && u.Scheme == "http" {
		return false, nil
	}
	// Compare host AND port with default-port normalisation. The registry host
	// is a plain host[:port] string (no scheme), so we use registryScheme to
	// resolve the default port.
	if !sameHostPort(u.Host, u.Scheme, registryHost, registryScheme) {
		return false, nil
	}
	return true, nil
}

// putManifest uploads the manifest bytes under dst's tag.
func (c *Client) putManifest(dst Ref, mediaType string, raw []byte, bearer string) error {
	u := c.manifestURL(dst, dst.Tag)
	req, err := http.NewRequest(http.MethodPut, u, strings.NewReader(string(raw)))
	if err != nil {
		return fmt.Errorf("build manifest PUT request: %w", err)
	}
	req.Header.Set("Content-Type", mediaType)
	req.ContentLength = int64(len(raw))
	c.applyAuth(req, bearer)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, firstBytes(b))
	}
	return nil
}

// pushAuth probes dst /v2/ and, if challenged, gets a pull,push bearer token.
// Returns "" when the registry needs no token (anonymous or basic-auth only).
func (c *Client) pushAuth(dst Ref) (string, error) {
	u := fmt.Sprintf("%s://%s/v2/", c.scheme, dst.apiHost())
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("build auth probe request: %w", err)
	}
	if c.Creds.User != "" {
		req.SetBasicAuth(c.Creds.User, c.Creds.Pass)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	wa := resp.Header.Get("Www-Authenticate")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode == 200 || !strings.HasPrefix(wa, "Bearer ") {
		return "", nil // no token needed (basic auth via applyAuth covers the rest)
	}
	return c.token(dst, wa, fmt.Sprintf("repository:%s:pull,push", dst.Repo))
}

// applyAuth attaches a bearer token if present, else basic-auth credentials.
func (c *Client) applyAuth(req *http.Request, bearer string) {
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else if c.Creds.User != "" {
		req.SetBasicAuth(c.Creds.User, c.Creds.Pass)
	}
}
