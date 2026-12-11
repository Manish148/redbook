// Package bundle owns the CKP artifact supply chain: the binary embeds the
// coredge signing key and a versioned manifest mapping each Kubernetes version
// to its signed BYOH bundle image+tag (RKE kontainer-driver-metadata style).
// The operator never supplies imgpkg, a GPG key, or a bundle reference — the
// tool knows them.
package bundle

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

//go:embed coredge-public-pgp.key
var gpgKey []byte

//go:embed manifest.json
var manifestJSON []byte

// The three tigera-operator manifests are embedded gzip-compressed, not raw
// YAML: each is a multi-MB single-file CRD+operator manifest, and the binary
// carries all three regardless of which Calico version a deploy actually
// uses (the linker only drops an embed if NOTHING calls the function
// returning it — CalicoOperatorManifest always has a caller). Raw, that's
// ~6.5MB of this statically-linked binary; gzipped it's ~0.5MB, decompressed
// once per call at essentially free CPU cost. This binary is carried into
// airgapped sites by hand and (per the cluster-backup feature) pushed onto
// every master, so the size difference is worth the one extra
// decompression step. Regenerate with: gzip -9 -k tigera-operator-<ver>.yaml
//
//go:embed tigera-operator-3.29.1.yaml.gz
var tigeraOperator329Gz []byte

//go:embed tigera-operator-3.30.5.yaml.gz
var tigeraOperator3305Gz []byte

//go:embed tigera-operator-3.30.6.yaml.gz
var tigeraOperator3306Gz []byte

// GPGKey returns the embedded coredge public signing key (ASCII-armored).
func GPGKey() []byte { return gpgKey }

// CalicoOperatorManifest returns the embedded tigera-operator install YAML for a
// Calico version, so the operator can be applied offline (no GitHub fetch).
func CalicoOperatorManifest(calicoVersion string) ([]byte, bool) {
	var gz []byte
	switch calicoVersion {
	case "v3.29.1":
		gz = tigeraOperator329Gz
	case "v3.30.5":
		gz = tigeraOperator3305Gz
	case "v3.30.6":
		gz = tigeraOperator3306Gz
	default:
		return nil, false
	}
	manifest, err := gunzip(gz)
	if err != nil {
		// A corrupt embed is a build-time packaging bug, not something a
		// caller can meaningfully react to differently per version — treat
		// it the same as "not embedded" (caller falls back to the GitHub
		// fetch) rather than panicking a whole deploy over it.
		return nil, false
	}
	return manifest, true
}

// gunzip decompresses a gzip-compressed embed produced by `gzip -9 -k`.
func gunzip(gz []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("gunzip: %w", err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("gunzip: %w", err)
	}
	return data, nil
}

// OS identifiers used to select the per-OS BYOH bundle and on-node install path.
// Kept as plain strings (not a model import) to avoid a dependency cycle; the
// model package normalizes operator input (rocky/redhat -> rhel) before
// it reaches here.
const (
	OSUbuntu = "ubuntu"
	OSRHEL   = "rhel"
)

type entry struct {
	Image       string `json:"image"`        // Ubuntu (.deb) bundle repo
	ImageRedhat string `json:"image_redhat"` // RedHat/Rocky (.rpm) bundle repo
	Tag         string `json:"tag"`
	Etcd        string `json:"etcd"`
	CoreDNS     string `json:"coredns"`
	Pause       string `json:"pause"`
}

type calicoEntry struct {
	Operator string   `json:"operator"`
	Images   []string `json:"images"`
}

type manifestFile struct {
	DefaultImage       string                 `json:"default_image"`
	DefaultImageRedhat string                 `json:"default_image_redhat"`
	Versions           map[string]entry       `json:"versions"`
	Calico             map[string]calicoEntry `json:"calico"`
}

// UbuntuArtifacts / RedHatArtifacts are the basenames ckpctl extracts from the
// BYOH bundle and fans out to nodes, per OS. Ubuntu flattens CNI plugins + crictl
// into containerd.tar, so it only needs 3 debs; RedHat ships them as separate rpms.
var (
	UbuntuArtifacts = []string{"kubeadm.deb", "kubelet.deb", "kubectl.deb", "containerd.tar"}
	RedHatArtifacts = []string{"cri-tools.rpm", "kubernetes-cni.rpm", "kubeadm.rpm", "kubelet.rpm", "kubectl.rpm", "containerd.tar"}
)

// Artifacts returns the bundle artifact basenames for an OS (defaults to Ubuntu).
func Artifacts(os string) []string {
	if os == OSRHEL {
		return RedHatArtifacts
	}
	return UbuntuArtifacts
}

var parsed manifestFile

func init() {
	if err := json.Unmarshal(manifestJSON, &parsed); err != nil {
		panic("bundle: bad embedded manifest.json: " + err.Error())
	}
}

// Lookup returns the BYOH bundle image repo (without registry) and tag for an OS
// + k8s version. Pinned versions come from the manifest; unknown ones fall back
// to the default per-OS image with tag "v<version>" (pinned=false).
func Lookup(os, k8sVersion string) (image, tag string, pinned bool) {
	v := normalize(k8sVersion)
	if e, ok := parsed.Versions[v]; ok {
		return imageForOS(os, e.Image, e.ImageRedhat), e.Tag, true
	}
	return defaultImageForOS(os), "v" + v, false
}

// imageForOS picks the Ubuntu or RedHat bundle repo, falling back to the per-OS
// default when a version entry doesn't pin one.
func imageForOS(os, ubuntu, redhat string) string {
	if os == OSRHEL {
		if redhat != "" {
			return redhat
		}
		return parsed.DefaultImageRedhat
	}
	if ubuntu != "" {
		return ubuntu
	}
	return parsed.DefaultImage
}

func defaultImageForOS(os string) string {
	if os == OSRHEL {
		return parsed.DefaultImageRedhat
	}
	return parsed.DefaultImage
}

// ControlPlaneImages returns the full upstream refs for the kube control-plane
// image set at k8sVersion, sourced from the CKP registry (e.g. docker.io/coredgeio):
// apiserver/controller-manager/scheduler/proxy (= k8s version) + pause/etcd/coredns
// (pinned per version) + the BYOH bundle itself. ok=false if aux versions for this
// k8s version aren't pinned (can't mirror offline without them).
func ControlPlaneImages(os, k8sVersion, ckpRegistry string) (refs []string, ok bool) {
	v := normalize(k8sVersion)
	e, found := parsed.Versions[v]
	if !found || e.Etcd == "" || e.CoreDNS == "" || e.Pause == "" {
		return nil, false
	}
	reg := strings.TrimRight(ckpRegistry, "/")
	// The control-plane component images share the release tag pinned in the
	// manifest (e.Tag) — NOT a bare "v<version>". For a normal release those are
	// identical (e.g. v1.35.1); for a pre-release build (e.g. tag "v1.35.6-rc1")
	// the components are published under the SAME rc tag, so use e.Tag.
	kv := e.Tag
	if kv == "" {
		kv = "v" + v
	}
	for _, comp := range []string{"kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy"} {
		refs = append(refs, reg+"/"+comp+":"+kv)
	}
	refs = append(refs,
		reg+"/pause:"+e.Pause,
		reg+"/etcd:"+e.Etcd,
		reg+"/coredns:"+e.CoreDNS,
	)
	img, tag, _ := Lookup(os, v)
	refs = append(refs, reg+"/"+img+":"+tag) // the signed BYOH bundle (per-OS)
	return refs, true
}

// CalicoImages returns the upstream refs (operand images + tigera-operator) for a
// pinned Calico version, for mirroring into a local registry.
func CalicoImages(calicoVersion string) (refs []string, ok bool) {
	c, found := parsed.Calico[calicoVersion]
	if !found {
		return nil, false
	}
	refs = append(refs, c.Images...)
	if c.Operator != "" {
		refs = append(refs, c.Operator)
	}
	return refs, true
}

// CalicoOperatorImage returns the tigera-operator upstream ref for a Calico version.
func CalicoOperatorImage(calicoVersion string) string {
	return parsed.Calico[calicoVersion].Operator
}

// Versions lists the pinned versions in the embedded manifest, sorted.
func Versions() []string {
	out := make([]string, 0, len(parsed.Versions))
	for k := range parsed.Versions {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// DefaultImage is the Ubuntu bundle repo used when a version isn't explicitly pinned.
func DefaultImage() string { return parsed.DefaultImage }

// DefaultImageRedhat is the RedHat/Rocky bundle repo used when a version isn't pinned.
func DefaultImageRedhat() string { return parsed.DefaultImageRedhat }

// normalize strips a leading "v" and any apt-style "-NN" suffix.
func normalize(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '-'); i >= 0 {
		s = s[:i]
	}
	return s
}
