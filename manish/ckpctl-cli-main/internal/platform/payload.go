// Package platform starts the Cloud Orbiter platform on a cluster ckpctl built.
//
// The split of duties (see docs/platform.md): ckpctl builds the
// cluster and the substrate (CNI, CSI, load balancing, virtualisation,
// cert-manager); the Platform Version Operator (PVO) — which runs *inside* the
// cluster — installs Cloud Orbiter itself, walking the payload's runlevels in
// order. ckpctl only performs the day-0 handover and then watches.
//
// It deliberately does NOT reimplement the staged install: the Cloud Orbiter
// engineering rules forbid a command-line install path for the platform
// (ARCH-005), because a staged install has to watch, wait and resume from
// inside the cluster.
//
// Everything here is driven from the payload OCI artifact — never from a git
// checkout of cloud-orbiter — so the same flow works at an airgapped customer
// site where only the artifact was carried in.
package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coredgeio/ckpctl/internal/oci"
)

// Artifact layout, produced by cloud-orbiter's hack/payload-build.sh:
//
//	manifest.yaml                 the runlevel index + payload version
//	runlevels/<NN-name>.yaml      each runlevel, ALREADY rendered by kustomize
//	trust/cosign.pub              the public key this payload was signed with
//	sbom/*.spdx.json              per-image SBOMs (not needed here)
//
// The runlevels arrive pre-rendered, so ckpctl needs no kustomize: a runlevel is
// a plain multi-document YAML file. oci.ExtractTo flattens to base names, which
// is safe here because every base name above is unique.
const (
	manifestFile = "manifest.yaml"
	crdsFile     = "00-crds.yaml"
	mgmtFile     = "70-management-plane.yaml"
	trustFile    = "cosign.pub"
)

// pvoLabel marks every object that makes up the PVO bootstrap (ServiceAccount,
// ClusterRole, ClusterRoleBinding, Deployment, trust ConfigMap). The namespace
// carries no label, so it is selected by name — see selectBootstrap.
const (
	pvoLabel     = "app.kubernetes.io/name: platform-version-operator"
	ckpNamespace = "ckp-system"
)

// Payload is a fetched, unpacked release payload on local disk.
type Payload struct {
	Ref     oci.Ref // digest-pinned reference the cluster will also pull from
	Dir     string  // where the artifact was unpacked
	Version string  // e.g. "ckp-0.1.0", read from manifest.yaml
}

// FetchOptions mirror the registry posture flags the rest of ckpctl uses: a
// locally-built payload usually lives in a plain-HTTP registry on the build host.
type FetchOptions struct {
	Creds     oci.Creds
	Plain     bool // plain HTTP (e.g. a build-host registry on :5000)
	Insecure  bool // skip TLS verification (self-signed)
	CACertPEM []byte

	// DryRun writes a stub artifact instead of pulling one, so `--dry-run` needs
	// no reachable registry (invariant 2). Everything downstream — reading the
	// manifest, splitting documents, selecting the bootstrap set, staging and
	// applying — then runs for real against the stub.
	DryRun bool
}

// Fetch pulls the payload artifact and unpacks the parts the handover needs.
// The reference MUST be digest-pinned: the PlatformVersion CRD rejects tags, so
// accepting one here would only fail later, in the cluster, with a worse message.
func Fetch(ref string, destDir string, o FetchOptions) (*Payload, error) {
	r, err := oci.ParseRef(ref)
	if err != nil {
		return nil, fmt.Errorf("payload reference: %w", err)
	}
	if r.Digest == "" {
		return nil, fmt.Errorf("payload %q must be digest-pinned (…/ckp-payload@sha256:…); "+
			"the PlatformVersion CRD rejects tags", ref)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}
	if o.DryRun {
		return stubPayload(r, destDir)
	}
	c := oci.NewWithOptions(oci.Options{
		Creds: o.Creds, Plain: o.Plain, Insecure: o.Insecure, CACertPEM: o.CACertPEM,
	})
	want := map[string]bool{manifestFile: true, crdsFile: true, mgmtFile: true, trustFile: true}
	got, err := c.ExtractTo(r, destDir, want)
	if err != nil {
		return nil, fmt.Errorf("pull payload %s: %w", r, err)
	}
	have := map[string]bool{}
	for _, g := range got {
		have[g] = true
	}
	for _, need := range []string{manifestFile, crdsFile, mgmtFile, trustFile} {
		if !have[need] {
			return nil, fmt.Errorf("payload %s is missing %s — not a Cloud Orbiter release payload "+
				"(got: %s)", r, need, strings.Join(got, ", "))
		}
	}
	p := &Payload{Ref: r, Dir: destDir}
	if p.Version, err = readVersion(filepath.Join(destDir, manifestFile)); err != nil {
		return nil, err
	}
	return p, nil
}

// Path returns the on-disk path of an unpacked artifact file.
func (p *Payload) Path(name string) string { return filepath.Join(p.Dir, name) }

// TrustRoot is the cosign public key this payload was signed with. It ships
// inside the artifact, which is what makes a DEV_SIGN build usable: those builds
// mint a fresh keypair every time, so the cluster's trust ConfigMap has to be
// refreshed from the payload on every bootstrap rather than set once.
func (p *Payload) TrustRoot() ([]byte, error) { return os.ReadFile(p.Path(trustFile)) }

// readVersion pulls `version: ckp-X.Y.Z` off the manifest. A hand-rolled scan
// rather than a YAML parse: ckpctl is stdlib-only by design (invariant 1), and
// this is a single top-level scalar.
func readVersion(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "version:"); ok {
			v = strings.TrimSpace(v)
			v = strings.Trim(v, `"'`)
			if v == "" {
				break
			}
			// Validate at the boundary, not only where it is used. This value is
			// read from an artifact fetched over the network that nothing
			// currently authenticates (see trust.go), and it goes on to be
			// spliced into a root shell command and into a YAML document. Every
			// consumer validates too; catching it here means a NEW consumer
			// cannot inherit the hole by forgetting to. Found in review.
			if err := validateVersion(v); err != nil {
				return "", fmt.Errorf("%s: %w", filepath.Base(path), err)
			}
			return v, nil
		}
	}
	return "", fmt.Errorf("no top-level `version:` in %s", filepath.Base(path))
}

// splitDocs splits a multi-document YAML stream. kustomize emits `---` on its
// own line between documents; a `---` indented or inside a block scalar is not a
// separator, so only a bare line counts.
func splitDocs(b []byte) []string {
	var docs []string
	var cur []string
	flush := func() {
		d := strings.TrimSpace(strings.Join(cur, "\n"))
		if d != "" {
			docs = append(docs, d)
		}
		cur = cur[:0]
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimRight(line, "\r") == "---" {
			flush()
			continue
		}
		cur = append(cur, line)
	}
	flush()
	return docs
}

// selectBootstrap returns just the PVO bootstrap objects out of the rendered
// runlevel-70 document: everything labelled as the platform-version-operator,
// plus the ckp-system Namespace (which carries no such label).
//
// Taking these from the payload rather than embedding a copy in ckpctl keeps the
// payload the single source of truth — if Cloud Orbiter changes PVO's RBAC, a
// bootstrap done by ckpctl picks the change up automatically.
func selectBootstrap(rendered []byte) ([]string, error) {
	var out []string
	var sawDeployment bool
	for _, d := range splitDocs(rendered) {
		isPVO := strings.Contains(d, pvoLabel)
		isNS := docKind(d) == "Namespace" && docName(d) == ckpNamespace
		if !isPVO && !isNS {
			continue
		}
		if isPVO && docKind(d) == "Deployment" {
			sawDeployment = true
		}
		out = append(out, d)
	}
	if !sawDeployment {
		return nil, fmt.Errorf("no platform-version-operator Deployment found in the payload's " +
			"runlevel 70 — the payload layout changed, refusing to bootstrap a half-set")
	}
	return out, nil
}

// docKind/docName read the two top-level fields we select on. Both look only at
// column-0 `kind:` and the first `name:` two spaces in under `metadata:`, which
// is what kustomize emits.
func docKind(doc string) string {
	for _, line := range strings.Split(doc, "\n") {
		if v, ok := strings.CutPrefix(line, "kind:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func docName(doc string) string {
	inMeta := false
	for _, line := range strings.Split(doc, "\n") {
		switch {
		case strings.HasPrefix(line, "metadata:"):
			inMeta = true
		case inMeta && strings.HasPrefix(line, "  name:"):
			return strings.TrimSpace(strings.TrimPrefix(line, "  name:"))
		case inMeta && len(line) > 0 && line[0] != ' ':
			return "" // left the metadata block without a name
		}
	}
	return ""
}

// readFile is a thin wrapper so callers get a payload-scoped error.
func readFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read payload file: %w", err)
	}
	return b, nil
}

// stubPayload writes a minimal but structurally real artifact for --dry-run:
// enough that the manifest parses, selectBootstrap finds a PVO Deployment, and
// every later step operates on genuine files. It is never written by a real run.
func stubPayload(r oci.Ref, destDir string) (*Payload, error) {
	const stubVersion = "ckp-0.0.0-dryrun"
	files := map[string]string{
		manifestFile: "# dry-run stub — no registry was contacted\nversion: " + stubVersion + "\n",
		crdsFile:     "# dry-run stub: runlevel 00-crds\n",
		trustFile:    "# dry-run stub: no signing key was fetched\n",
		mgmtFile: `apiVersion: v1
kind: Namespace
metadata:
  name: ` + ckpNamespace + `
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: platform-version-operator
  namespace: ` + ckpNamespace + `
  labels:
    ` + pvoLabel + `
`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(destDir, name), []byte(body), 0o644); err != nil {
			return nil, err
		}
	}
	return &Payload{Ref: r, Dir: destDir, Version: stubVersion}, nil
}
