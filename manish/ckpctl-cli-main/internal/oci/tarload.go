package oci

// Push a `docker save` / `podman save` image tarball into a registry — how an
// image that exists ONLY as a tar file (e.g. a site-patched virt-controller
// built on a lab box) gets into a bundle's registry-data without docker,
// podman or skopeo on the bake host.
//
// Both on-disk formats docker produces are handled:
//   - OCI layout (index.json + blobs/sha256/…, docker ≥25 and
//     `podman save --format oci-archive`): the original manifest bytes are
//     re-PUT as-is, so the pushed image keeps the digest it was built with;
//   - legacy layout (manifest.json + <id>/layer.tar): no pushable manifest
//     exists in the tar, so an OCI image manifest is synthesized from the
//     config + layer files (layer compression detected per file).

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// savedManifestEntry is one entry of the tarball's manifest.json (docker writes
// it in BOTH formats; pure-OCI podman archives omit it).
type savedManifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

// pushDescriptor / pushManifest are the marshal-side counterparts of
// descriptor/manifest (those carry unmarshal-only fields like platform that
// must not appear in a synthesized manifest).
type pushDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type pushManifest struct {
	SchemaVersion int              `json:"schemaVersion"`
	MediaType     string           `json:"mediaType"`
	Config        pushDescriptor   `json:"config"`
	Layers        []pushDescriptor `json:"layers"`
}

// PushTar pushes the image inside tarPath into dst via dc. When dst.Repo is
// empty, the repo:tag recorded in the tarball names the image (any registry
// host in it is dropped — dst.Registry says where it goes). Returns the ref
// the image landed under.
func PushTar(tarPath string, dc *Client, dst Ref) (Ref, error) {
	dir, err := os.MkdirTemp("", "ckp-image-tar-")
	if err != nil {
		return dst, err
	}
	defer os.RemoveAll(dir)
	if err := extractArchive(tarPath, dir); err != nil {
		return dst, fmt.Errorf("read %s: %w", tarPath, err)
	}

	var entries []savedManifestEntry
	if b, err := os.ReadFile(filepath.Join(dir, "manifest.json")); err == nil {
		if err := json.Unmarshal(b, &entries); err != nil {
			return dst, fmt.Errorf("%s: parse manifest.json: %w", tarPath, err)
		}
	}
	hasIndex := false
	if _, err := os.Stat(filepath.Join(dir, "index.json")); err == nil {
		hasIndex = true
	}
	if !hasIndex && len(entries) == 0 {
		return dst, fmt.Errorf("%s is not a docker/podman image tarball (no index.json or manifest.json inside)", tarPath)
	}
	if len(entries) > 1 {
		return dst, fmt.Errorf("%s holds %d images — save one image per tar", tarPath, len(entries))
	}

	if dst.Repo == "" {
		if dst, err = refFromArchive(dir, entries, dst); err != nil {
			return dst, fmt.Errorf("%s: %w — pass an explicit <path>=<repo>:<tag>", tarPath, err)
		}
	}
	bearer, err := dc.pushAuth(dst)
	if err != nil {
		return dst, fmt.Errorf("auth to %s: %w", dst.Registry, err)
	}
	if hasIndex {
		return dst, pushOCILayout(dir, dc, dst, bearer)
	}
	return dst, pushLegacySave(dir, entries[0], dc, dst, bearer)
}

// refFromArchive names the image from what the tarball records: manifest.json
// RepoTags first, then the OCI index ref annotations (podman oci-archive).
func refFromArchive(dir string, entries []savedManifestEntry, dst Ref) (Ref, error) {
	name := ""
	if len(entries) == 1 && len(entries[0].RepoTags) > 0 {
		name = entries[0].RepoTags[0]
	}
	if name == "" {
		if b, err := os.ReadFile(filepath.Join(dir, "index.json")); err == nil {
			var idx manifest
			_ = json.Unmarshal(b, &idx)
			for _, d := range idx.Manifests {
				for _, key := range []string{"io.containerd.image.name", "org.opencontainers.image.ref.name"} {
					if v := d.Annotations[key]; strings.Contains(v, "/") {
						name = v
						break
					}
				}
				if name != "" {
					break
				}
			}
		}
	}
	if name == "" {
		return dst, fmt.Errorf("no repo:tag recorded in the tarball")
	}
	r, err := ParseRef(name)
	if err != nil {
		return dst, fmt.Errorf("recorded repo tag %q: %w", name, err)
	}
	dst.Repo, dst.Tag = r.Repo, r.Tag
	return dst, nil
}

// pushOCILayout pushes an OCI-layout archive: walk index.json to the
// linux/amd64 image manifest, push its config+layer blobs from blobs/…, then
// re-PUT the original manifest bytes (digest-preserving).
func pushOCILayout(dir string, dc *Client, dst Ref, bearer string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return err
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("parse index.json: %w", err)
	}
	mediaType := ""
	// index.json may point at a nested index (multi-arch save) before the image
	// manifest; two hops covers every layout docker/podman produce.
	for hop := 0; len(m.Manifests) > 0; hop++ {
		if hop == 2 {
			return fmt.Errorf("index nesting too deep")
		}
		d, err := selectManifestDescriptor(m.Manifests)
		if err != nil {
			return err
		}
		if raw, err = os.ReadFile(blobPath(dir, d.Digest)); err != nil {
			return fmt.Errorf("manifest blob %s: %w", d.Digest, err)
		}
		mediaType = d.MediaType
		m = manifest{}
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("parse manifest %s: %w", d.Digest, err)
		}
	}
	if m.Config.Digest == "" {
		return fmt.Errorf("no image manifest found under index.json")
	}
	if m.MediaType != "" {
		mediaType = m.MediaType
	}
	if mediaType == "" {
		mediaType = mtOCIManifest
	}
	for _, b := range append([]descriptor{m.Config}, m.Layers...) {
		if err := pushBlobFile(dc, dst, bearer, blobPath(dir, b.Digest), b.Digest); err != nil {
			return err
		}
	}
	return dc.putManifest(dst, mediaType, raw, bearer)
}

// selectManifestDescriptor picks the linux/amd64 entry, tolerating single-entry
// saves (no platform recorded) and skipping buildx attestations (os "unknown").
func selectManifestDescriptor(ds []descriptor) (descriptor, error) {
	var fallback *descriptor
	for i, d := range ds {
		switch {
		case d.Platform.OS == "linux" && d.Platform.Arch == "amd64":
			return d, nil
		case d.Platform.OS == "unknown":
			// buildx provenance/SBOM attestation, not an image
		case fallback == nil:
			fallback = &ds[i]
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	return descriptor{}, fmt.Errorf("no linux/amd64 image in the archive index")
}

// pushLegacySave pushes a legacy `docker save` archive: config + layer files
// exist but no registry manifest does, so one is synthesized (OCI form; layer
// compression detected per file — legacy saves are uncompressed tars).
func pushLegacySave(dir string, e savedManifestEntry, dc *Client, dst Ref, bearer string) error {
	cfgPath, err := memberPath(dir, e.Config)
	if err != nil {
		return err
	}
	cfgDigest, cfgSize, err := hashFile(cfgPath)
	if err != nil {
		return fmt.Errorf("config %s: %w", e.Config, err)
	}
	if err := pushBlobFile(dc, dst, bearer, cfgPath, cfgDigest); err != nil {
		return err
	}
	man := pushManifest{
		SchemaVersion: 2,
		MediaType:     mtOCIManifest,
		Config:        pushDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: cfgDigest, Size: cfgSize},
	}
	for _, l := range e.Layers {
		lp, err := memberPath(dir, l)
		if err != nil {
			return err
		}
		digest, size, err := hashFile(lp)
		if err != nil {
			return fmt.Errorf("layer %s: %w", l, err)
		}
		mt := "application/vnd.oci.image.layer.v1.tar"
		if gz, err := fileIsGzip(lp); err != nil {
			return err
		} else if gz {
			mt += "+gzip"
		}
		if err := pushBlobFile(dc, dst, bearer, lp, digest); err != nil {
			return err
		}
		man.Layers = append(man.Layers, pushDescriptor{MediaType: mt, Digest: digest, Size: size})
	}
	raw, err := json.Marshal(man)
	if err != nil {
		return err
	}
	return dc.putManifest(dst, mtOCIManifest, raw, bearer)
}

// pushBlobFile uploads one file as a blob (skipping if dst already has the
// digest), verifying the file's sha256 against the digest it claims first —
// this catches a truncated scp before a corrupt blob lands in the bundle.
func pushBlobFile(dc *Client, dst Ref, bearer, path, digest string) error {
	exists, err := dc.blobExists(dst, digest, bearer)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	got, size, err := hashFile(path)
	if err != nil {
		return err
	}
	if got != digest {
		return fmt.Errorf("blob %s: content hashes to %s (corrupt or truncated archive)", digest, got)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := dc.pushBlob(dst, digest, size, f, bearer); err != nil {
		return fmt.Errorf("push blob %s: %w", digest, err)
	}
	return nil
}

// blobPath maps an "algo:hex" digest to its OCI-layout file.
func blobPath(dir, digest string) string {
	algo, hex, ok := strings.Cut(digest, ":")
	if !ok {
		return filepath.Join(dir, "blobs", "sha256", digest)
	}
	return filepath.Join(dir, "blobs", algo, hex)
}

// memberPath resolves an archive-relative member name, refusing anything that
// would escape the extract dir.
func memberPath(dir, name string) (string, error) {
	name = filepath.FromSlash(name)
	if name == "" || !filepath.IsLocal(name) {
		return "", fmt.Errorf("archive member %q escapes the archive", name)
	}
	return filepath.Join(dir, name), nil
}

func hashFile(path string) (digest string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), n, nil
}

func fileIsGzip(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false, nil // shorter than 2 bytes: not gzip
	}
	return magic[0] == 0x1f && magic[1] == 0x8b, nil
}

// extractArchive unpacks a (possibly gzipped) tar file into dir, extracting
// regular files only and refusing members that would escape dir.
func extractArchive(tarPath, dir string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader
	pr := newPeekReader(f)
	r = pr
	if pr.isGzip() {
		gz, err := gzip.NewReader(pr)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(hdr.Name)
		if name == "" || !filepath.IsLocal(name) {
			return fmt.Errorf("archive member %q escapes the archive", hdr.Name)
		}
		out := filepath.Join(dir, name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(out, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				return err
			}
			w, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.Copy(w, tr); err != nil {
				w.Close()
				return fmt.Errorf("extract %s: %w", hdr.Name, err)
			}
			if err := w.Close(); err != nil {
				return err
			}
		default:
			// symlinks/hardlinks/devices never appear in image archives; skip.
		}
	}
}
