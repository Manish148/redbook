// Package mirror seeds a customer's local OCI registry from the CKP upstream so
// an airgapped cluster (nodes with no internet) can pull everything privately.
// It copies, registry-to-registry, the signed BYOH bundle + the kube
// control-plane image set + (optionally) the Calico images — preserving each
// repository path and just swapping the registry host. Pure stdlib via
// internal/oci; no skopeo/crane/docker.
package mirror

import (
	"fmt"
	"io"
	"strings"

	"github.com/coredgeio/ckpctl/internal/bundle"
	"github.com/coredgeio/ckpctl/internal/oci"
)

// Options configure a mirror run.
type Options struct {
	K8sVersion  string // e.g. 1.34.3
	OS          string // node OS family: "ubuntu" (default) or "rhel" — selects the BYOH bundle image
	Source      string // CKP upstream registry+repo, default docker.io/coredgeio
	To          string // target local registry host[:port], e.g. 10.20.1.4:5000
	WithCalico  bool
	CalicoVer   string // e.g. v3.29.1
	WithKubeVIP bool   // also mirror the kube-vip control-plane VIP image
	KubeVIPVer  string // e.g. v1.1.1 (auto-selected from k8s version by the caller)

	// WithMetricsServer mirrors the metrics-server chart + image so an offline
	// `bundle install` can satisfy the same install-by-default that `ckpctl
	// deploy` does online (see cmd/ckpctl installAddonsPostDeploy). Off by
	// default here (unlike deploy) since Options.Run callers opt in explicitly;
	// pack.Create defaults it on to match deploy's "on unless disabled" contract.
	WithMetricsServer bool
	MetricsServerVer  string // coredgehelm/metrics-server chart version
	MetricsServerTag  string // coredgeio/metrics-server image tag

	// WithVelero mirrors the velero Helm chart (coredgehelm/velero) so an
	// offline `bundle install` can find it, matching how WithMetricsServer's
	// chart handling works above. The velero/velero-plugin-for-aws/kubectl
	// IMAGES internal/addon's veleroValues also needs locally are NOT
	// mirrored here — they're upstream Docker Hub images unrelated to the
	// coredgeio flattened dest naming this function's refs use, so
	// internal/pack.Create mirrors them separately, path-preserving, the
	// same way it already handles Kube-OVN's images. Unlike metrics-server
	// this is a hard failure when requested: an operator who explicitly
	// asked for --with-velero needs the resulting bundle to actually work.
	// Caught by Copilot review — a fresh airgapped `ckpctl velero install`
	// used to fail outright despite --with-velero having been requested at
	// bake time, since neither the chart nor its images were ever mirrored.
	WithVelero     bool
	VeleroChartVer string // coredgehelm/velero chart version

	// From, when set, pulls the CKP (coredgeio) images from your CKP registry instead
	// of docker.io/coredgeio — e.g. registry.coredge.io/cdc/coredgeio, where each is
	// at <From>/<name> (kube-apiserver, pause, byoh-bundle-…, kube-vip). Upstream OSS
	// images (Calico, tigera-operator) are NOT redirected — they come from their own
	// public homes (quay.io), which aren't rate-limited. DESTINATION repos stay
	// canonical (coredgeio/*, calico/*, tigera/*), so deploy is unaffected. Authenticate
	// to the CKP registry with SrcCreds. Avoids Docker Hub anonymous rate limits.
	From string

	// target (dst) registry TLS posture + creds
	ToPlain    bool
	ToInsecure bool
	ToCAPEM    []byte
	SrcCreds   oci.Creds
	DstCreds   oci.Creds

	Log io.Writer
}

// Run mirrors all required artifacts into o.To. The destination refs preserve
// the source repository path (host swap only), so deploy uses
// imageRepository=<to>/coredgeio, Calico spec.registry=<to>, etc.
func Run(o Options) error {
	if strings.TrimSpace(o.To) == "" {
		return fmt.Errorf("--to <registry> is required")
	}
	if o.Source == "" {
		o.Source = "docker.io/coredgeio"
	}
	toHost := registryHost(o.To)

	cp, ok := bundle.ControlPlaneImages(o.OS, o.K8sVersion, o.Source)
	if !ok {
		return fmt.Errorf("control-plane aux image versions (etcd/coredns/pause) not pinned for k8s %s in the embedded manifest; add them to internal/bundle/manifest.json", o.K8sVersion)
	}
	refs := cp
	if o.WithCalico {
		cal, ok := bundle.CalicoImages(o.CalicoVer)
		if !ok {
			return fmt.Errorf("calico %s not pinned in the embedded manifest; add it to internal/bundle/manifest.json", o.CalicoVer)
		}
		refs = append(refs, cal...)
	}
	// kube-vip serves the control-plane VIP. deploy enables it by default when a
	// VIP is set, so an airgap mirror must seed it too (host swap preserves the
	// coredgeio/kube-vip repo path so deploy resolves <to>/coredgeio/kube-vip).
	if o.WithKubeVIP {
		if strings.TrimSpace(o.KubeVIPVer) == "" {
			return fmt.Errorf("kube-vip mirror requested but --kube-vip-version is empty")
		}
		refs = append(refs, o.Source+"/kube-vip:"+o.KubeVIPVer)
	}
	// metrics-server's image is part of the coredgeio flattened set (mirrored from
	// registry.k8s.io like the other CKP images), so it host-swaps the same way as
	// the control-plane images above — just not part of the fixed ControlPlaneImages
	// list since it's opt-out, not core. metricsServerImageRef is saved so the copy
	// loop below can spot THIS specific entry and make its failure best-effort
	// (WARN) while every other entry in refs stays a hard failure.
	var metricsServerImageRef string
	if o.WithMetricsServer {
		if strings.TrimSpace(o.MetricsServerTag) == "" {
			return fmt.Errorf("metrics-server mirror requested but MetricsServerTag is empty")
		}
		metricsServerImageRef = o.Source + "/metrics-server:" + o.MetricsServerTag
		refs = append(refs, metricsServerImageRef)
	}

	// Pre-parse every chart ref NOW, before spending any time on the (potentially
	// slow) image loop below — a malformed --calico-version/etc must fail fast,
	// not after minutes of mirroring. The actual copy happens later (needs the
	// registry-data still up), driven off this pre-validated job list.
	chartBase := coredgeHelmBase(o.Source)
	if o.From != "" {
		chartBase = coredgeHelmBase(o.From)
	}
	var chartJobs []chartJob
	if o.WithCalico {
		cj, err := newChartJob(chartBase, toHost, "tigera-operator", o.CalicoVer)
		if err != nil {
			return err
		}
		chartJobs = append(chartJobs, cj)
	}
	var metricsServerChartRef string
	if o.WithMetricsServer {
		if strings.TrimSpace(o.MetricsServerVer) == "" {
			return fmt.Errorf("metrics-server mirror requested but MetricsServerVer is empty")
		}
		cj, err := newChartJob(chartBase, toHost, "metrics-server", o.MetricsServerVer)
		if err != nil {
			return err
		}
		chartJobs = append(chartJobs, cj)
		metricsServerChartRef = cj.src.String()
	}
	if o.WithVelero {
		if strings.TrimSpace(o.VeleroChartVer) == "" {
			return fmt.Errorf("velero mirror requested but VeleroChartVer is empty")
		}
		cj, err := newChartJob(chartBase, toHost, "velero", o.VeleroChartVer)
		if err != nil {
			return err
		}
		chartJobs = append(chartJobs, cj)
	}

	// Two source clients. SrcCreds authenticate to the CKP registry that holds the
	// coredgeio images — docker.io/coredgeio by default, or your --from registry
	// (e.g. registry.coredge.io). The upstream OSS images (calico/*, tigera/*) live
	// on quay.io and are public, so they pull ANONYMOUSLY — sending the CKP creds to
	// quay.io would be rejected (401). We pick per-image below.
	srcCKP := oci.New(o.SrcCreds)  // CKP registry (docker.io/coredgeio or --from), authenticated
	srcPub := oci.New(oci.Creds{}) // public OSS (quay.io), anonymous
	dst := oci.NewWithOptions(oci.Options{Creds: o.DstCreds, Plain: o.ToPlain, Insecure: o.ToInsecure, CACertPEM: o.ToCAPEM})

	fmt.Fprintf(o.Log, "=== MIRROR: %d artifacts -> %s ===\n", len(refs), toHost)
	var failed []string
	for i, r := range refs {
		sref, err := oci.ParseRef(r) // canonical ref — defines the flattened DEST name
		if err != nil {
			return fmt.Errorf("parse source %q: %w", r, err)
		}
		// DEST: consolidate everything under one project (coredgeio) with FLATTENED
		// names, matching the Coredge registry layout (registry.coredge.io/cdc/coredgeio):
		// coredgeio/kube-apiserver, calico/cni -> calico-cni, tigera/operator -> tigera-operator.
		// So an offline deploy uses the SAME paths + Coredge helm chart as online.
		dref, err := oci.ParseRef(toHost + "/coredgeio/" + flatName(sref.Repo) + ":" + sref.Tag)
		if err != nil {
			return fmt.Errorf("build dest for %q: %w", r, err)
		}
		// SOURCE: with --from (CKP), pull EVERYTHING (kube + calico + tigera) from the
		// consolidated Coredge registry, authenticated — honoring "Coredge, never public".
		// Without --from, coredgeio images come from Source (authenticated) and the OSS
		// images (calico/*, tigera/*) from their public home (quay.io, anonymous).
		pull := sref
		useSrc := srcPub
		if o.From != "" {
			p, perr := oci.ParseRef(consolidatedSource(o.From, sref.Repo, sref.Tag))
			if perr != nil {
				return fmt.Errorf("build --from source for %q: %w", r, perr)
			}
			pull, useSrc = p, srcCKP
		} else if strings.HasPrefix(sref.Repo, "coredgeio/") {
			useSrc = srcCKP
		}
		fmt.Fprintf(o.Log, "  [%d/%d] %s -> %s\n", i+1, len(refs), pull, dref)
		// Continue on per-image failure so a single wrong tag doesn't abort the
		// whole mirror; report all failures at the end.
		if err := oci.Copy(useSrc, pull, dst, dref); err != nil {
			// metrics-server is opt-out, not core (unlike the control-plane/Calico
			// images above it in refs) — a 404/401 on it (e.g. --from a
			// consolidated CKP registry that doesn't carry it) must not abort a
			// mirror where every OTHER artifact copied fine and produce nothing at
			// all. bundle install's own metrics-server step already treats this
			// the same way: best-effort, warn-and-continue, never a hard failure.
			if r == metricsServerImageRef {
				fmt.Fprintf(o.Log, "       WARN (metrics-server, best-effort): %v — continuing without it; opt out of mirroring it with --no-metrics-server\n", err)
			} else {
				fmt.Fprintf(o.Log, "       FAILED: %v\n", err)
				failed = append(failed, pull.String())
			}
		}
	}

	// Calico is installed via the Coredge `tigera-operator` HELM CHART (the CKP way),
	// so an airgapped deploy needs the CHART in the local registry too. It lives in the
	// Coredge helm repo that is the sibling of the image registry (…/coredgeio ->
	// …/coredgehelm): the private registry.coredge.io/cdc/coredgehelm with --from, or the
	// public docker.io/coredgehelm by default (the oci client maps docker.io ->
	// registry-1.docker.io). Copy it into <to>/coredgehelm regardless of source — a plain
	// `bundle create --cni calico` (no --from) MUST be enough, otherwise the airgapped
	// deploy dies at the cni phase with "coredgehelm/tigera-operator: not found". Same
	// deal for metrics-server (also a coredgehelm chart, not upstream OCI) — its
	// post-deploy install (on by default) would otherwise fail offline with
	// "coredgehelm/metrics-server: not found".
	chartsCopied := 0
	for _, cj := range chartJobs {
		fmt.Fprintf(o.Log, "  [chart] %s -> %s\n", cj.src, cj.dst)
		if err := oci.Copy(srcCKP, cj.src, dst, cj.dst); err != nil {
			// Same best-effort treatment as the metrics-server IMAGE above, for
			// the same reason — the tigera-operator (Calico) chart job right
			// before it in chartJobs stays a hard failure either way.
			if cj.src.String() == metricsServerChartRef {
				fmt.Fprintf(o.Log, "       WARN (metrics-server, best-effort): %v — continuing without it; opt out of mirroring it with --no-metrics-server\n", err)
			} else {
				fmt.Fprintf(o.Log, "       FAILED: %v\n", err)
				failed = append(failed, cj.src.String())
			}
		} else {
			chartsCopied++
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf("%d artifact(s) failed to mirror: %s", len(failed), strings.Join(failed, ", "))
	}
	fmt.Fprintf(o.Log, "=== MIRROR COMPLETE: %d images + %d chart(s) in %s ===\n", len(refs), chartsCopied, toHost)
	fmt.Fprintf(o.Log, "deploy with: --byoh --registry %s/coredgeio %s\n", toHost,
		ternary(o.WithCalico, "--cni calico --calico-version "+o.CalicoVer, ""))
	return nil
}

// ImagesOptions configure an arbitrary-image (delta) mirror: copy an explicit list
// of images into a hosted local registry, preserving each repository path (host swap
// only). This seeds application images BEYOND the fixed CKP set (e.g. an add-on chart's
// images) into the already-running airgap registry, after which the chart is installed
// with `ckpctl addon install --chart …`. Group the list by SOURCE registry/credentials
// and run once per group (one set of SrcCreds applies to every image in a run).
type ImagesOptions struct {
	Images     []string // source image refs (any registry)
	To         string   // target local registry host[:port]
	ToPlain    bool
	ToInsecure bool
	ToCAPEM    []byte
	SrcCreds   oci.Creds // creds for the SOURCE registry (one set per run)
	DstCreds   oci.Creds // creds for the target (usually empty: the local registry is anonymous)
	Log        io.Writer
}

// Images mirrors an explicit list of images into o.To. Each destination preserves the
// source repository path — a bare Docker Hub official name is normalized to library/*
// (postgres -> library/postgres) so the v2 API resolves — yielding <toHost>/<repo>:<tag>.
// Continues past per-image failures and reports them all at the end.
func Images(o ImagesOptions) error {
	if strings.TrimSpace(o.To) == "" {
		return fmt.Errorf("--to <registry> is required")
	}
	if len(o.Images) == 0 {
		return fmt.Errorf("no images to mirror")
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	toHost := registryHost(o.To)
	// Source clients chosen PER IMAGE: a local staging registry (localhost/127.0.0.1)
	// is plain HTTP and anonymous; everything else is HTTPS with SrcCreds. This lets a
	// single delta-bundle run pull app images from a local registry (where they were
	// docker-pushed) AND dependency images from docker.io/ghcr in one pass.
	httpsSrc := oci.New(o.SrcCreds)
	localSrc := oci.NewWithOptions(oci.Options{Plain: true})
	dst := oci.NewWithOptions(oci.Options{Creds: o.DstCreds, Plain: o.ToPlain, Insecure: o.ToInsecure, CACertPEM: o.ToCAPEM})

	fmt.Fprintf(o.Log, "=== MIRROR (images): %d artifact(s) -> %s ===\n", len(o.Images), toHost)
	var failed []string
	for i, ref := range o.Images {
		sref, err := oci.ParseRef(ref)
		if err != nil {
			return fmt.Errorf("parse image %q: %w", ref, err)
		}
		sref = normalizeDockerLibrary(sref)
		src := httpsSrc
		if isLocalRegistry(sref.Registry) {
			src = localSrc
		}
		dref := oci.Ref{Registry: toHost, Repo: sref.Repo, Tag: sref.Tag}
		fmt.Fprintf(o.Log, "  [%d/%d] %s -> %s\n", i+1, len(o.Images), sref, dref)
		if err := oci.Copy(src, sref, dst, dref); err != nil {
			fmt.Fprintf(o.Log, "       FAILED: %v\n", err)
			failed = append(failed, sref.String())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d image(s) failed to mirror: %s", len(failed), strings.Join(failed, ", "))
	}
	fmt.Fprintf(o.Log, "=== MIRROR COMPLETE: %d image(s) in %s ===\n", len(o.Images), toHost)
	return nil
}

// normalizeDockerLibrary expands a bare Docker Hub official name (no namespace) to its
// canonical library/* repo, which the registry v2 API requires (postgres ->
// library/postgres). Two-segment Docker repos (minio/minio) and other registries are
// left untouched.
func normalizeDockerLibrary(r oci.Ref) oci.Ref {
	if r.Registry == "docker.io" && !strings.Contains(r.Repo, "/") {
		r.Repo = "library/" + r.Repo
	}
	return r
}

// isLocalRegistry reports whether a registry host is a local staging registry
// (plain HTTP, anonymous) — localhost or 127.0.0.1, with or without a port.
func isLocalRegistry(host string) bool {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return host == "localhost" || host == "127.0.0.1"
}

// consolidatedSource maps a canonical repo to one consolidated CKP registry that
// stores everything under a single project with flattened names: coredgeio images
// keep their name (<base>/<name>), others fold the namespace in with a dash
// (<base>/<ns>-<name>). Matches e.g. registry.coredge.io/cdc/coredgeio:
//
//	coredgeio/kube-apiserver -> <base>/kube-apiserver
//	calico/cni               -> <base>/calico-cni
//	tigera/operator          -> <base>/tigera-operator
func consolidatedSource(base, repo, tag string) string {
	return strings.TrimRight(base, "/") + "/" + flatName(repo) + ":" + tag
}

// flatName collapses a canonical repo to its single-segment Coredge name:
// coredgeio/X -> X; ns/X -> ns-X (calico/cni -> calico-cni, tigera/operator -> tigera-operator).
func flatName(repo string) string {
	ns, name := repo, ""
	if i := strings.IndexByte(repo, '/'); i >= 0 {
		ns, name = repo[:i], repo[i+1:]
	}
	if name == "" {
		return ns
	}
	if ns == "coredgeio" {
		return name
	}
	return ns + "-" + name
}

// chartJob is one pre-validated Coredge coredgehelm chart copy (tigera-operator,
// metrics-server, …): source and destination refs already parsed, so the actual
// copy (in Run, once the registry-data store is up) can't fail on a bad ref.
type chartJob struct {
	src, dst oci.Ref
}

// newChartJob builds + validates the source/dest refs for one coredgehelm chart
// (chartBase/<name>:<ver> -> <toHost>/coredgehelm/<name>:<ver>). Called BEFORE
// any network I/O so a malformed version string fails immediately.
func newChartJob(chartBase, toHost, name, ver string) (chartJob, error) {
	csrc, e1 := oci.ParseRef(chartBase + "/" + name + ":" + ver)
	cdst, e2 := oci.ParseRef(toHost + "/coredgehelm/" + name + ":" + ver)
	if e1 != nil || e2 != nil {
		return chartJob{}, fmt.Errorf("build %s chart ref: %v / %v", name, e1, e2)
	}
	return chartJob{src: csrc, dst: cdst}, nil
}

// coredgeHelmBase maps the Coredge image registry (…/coredgeio) to its helm-chart
// sibling (…/coredgehelm), preserving any project prefix:
// registry.coredge.io/cdc/coredgeio -> registry.coredge.io/cdc/coredgehelm.
func coredgeHelmBase(imageReg string) string {
	imageReg = strings.TrimRight(imageReg, "/")
	if i := strings.LastIndex(imageReg, "/"); i >= 0 {
		return imageReg[:i] + "/coredgehelm"
	}
	return imageReg + "/coredgehelm"
}

// registryHost strips any scheme and path, leaving host[:port].
func registryHost(s string) string {
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return s
}

func ternary(b bool, a, c string) string {
	if b {
		return a
	}
	return c
}
