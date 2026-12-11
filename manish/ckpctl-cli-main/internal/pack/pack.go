// Package pack bakes and lays down the PORTABLE airgap bundle — the one-command
// replacement for the dozen manual shell steps the README used to spell out
// (start a registry, mirror images, gather packages, copy binaries, tar; then on
// the target untar, install, serve, deploy).
//
//	Create() runs on a CONNECTED Linux box: it stands up a throwaway local
//	registry, mirrors every CKP/Calico image into it, gathers the OS packages +
//	their dependency closure, and tars registry-data + pkgs + the `registry` and
//	`ckpctl` binaries + a manifest into one ckp-bundle.tgz.
//
//	Stage() runs on the AIRGAPPED target: it untars the bundle, installs the two
//	binaries, brings the local image registry (registry:2 on :5000) and the OS
//	package repo (:8080) up as systemd units fed from the carried data, and
//	returns the manifest. The caller (cmd/ckpctl) then runs the normal deploy
//	pointed at those local endpoints — nothing is fetched from the internet.
//
// pack deliberately does NOT import deploy/validate: baking and staging are
// self-contained; the deploy wiring lives in cmd/ckpctl alongside `deploy`.
package pack

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/coredgeio/ckpctl/internal/gather"
	"github.com/coredgeio/ckpctl/internal/mirror"
	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/oci"
)

// registryVersion is the standalone distribution/distribution registry pinned for
// both baking (Create) and serving on the node (Stage) — the same binary as the
// deploy stores phase and the README used.
const registryVersion = "3.1.1"

// Manifest records what a bundle contains so `bundle install` can drive deploy
// without the operator re-specifying versions.
type Manifest struct {
	Kind       string `json:"kind,omitempty"` // "" / "ckp" = full CKP bundle; "delta" = app delta bundle
	K8sVersion string `json:"k8s_version,omitempty"`
	OS         string `json:"os"`
	CNI        string `json:"cni,omitempty"`
	CalicoVer  string `json:"calico_version,omitempty"`
	KubeOVNVer string `json:"kube_ovn_version,omitempty"`
	// MetricsServer records whether this bundle actually carries the
	// metrics-server chart+image (bundle create's default; false if baked with
	// --no-metrics-server). bundle install reads this so the operator doesn't
	// have to remember to pass --no-metrics-server AGAIN at install time to
	// match what they baked with — and, just as importantly, so a bundle baked
	// by an OLDER ckpctl (before this field existed, unmarshals to the zero
	// value false) is correctly treated as "doesn't have it" instead of
	// attempting the install and warning "not found" every time.
	MetricsServer bool `json:"metrics_server,omitempty"`
	// WithVelero records whether this bundle carries the velero CLI binary
	// (bundle create --with-velero) — same rationale as MetricsServer above:
	// bundle install reads this to know whether `ckpctl velero` commands can
	// work offline without the operator having to remember the flag again,
	// and an OLDER bundle (before this field existed) correctly unmarshals
	// to false rather than falsely claiming it has the binary.
	WithVelero    bool     `json:"with_velero,omitempty"`
	WithKubeBench bool     `json:"with_kube_bench,omitempty"`
	AptPackages   []string `json:"apt_packages,omitempty"`
	Images        []string `json:"images,omitempty"` // delta: source image refs included
	Charts        []string `json:"charts,omitempty"` // delta: chart filenames carried under charts/
	ImageCount    int      `json:"image_count,omitempty"`
	CreatedWith   string   `json:"created_with,omitempty"`
	// BundleVersion is the operator-assigned bundle version (--bundle-version,
	// e.g. "v4") so a bundle identifies itself even after the file is renamed.
	BundleVersion string `json:"bundle_version,omitempty"`
	// PkgsTrimmed records that the RPM closure was trimmed against a node-image
	// baseline (--pkg-baseline): nodes MUST run an image with those packages.
	PkgsTrimmed bool `json:"pkgs_trimmed,omitempty"`
}

// LoadedImages reports how many images the bundle actually carries. A full CKP
// bundle records the count in ImageCount and leaves Images for the EXTRA refs a
// delta carries, so reporting len(Images) alone claims "0 image(s)" right after
// merging a CKP bundle's whole registry-data (hit live during a dark-site
// upgrade load — the operator sees "0 images" and reasonably concludes the load
// did nothing, at the worst possible moment).
func (m Manifest) LoadedImages() int {
	if m.ImageCount > 0 {
		return m.ImageCount
	}
	return len(m.Images)
}

const manifestName = "bundle.json"

// ---------------------------------------------------------------------------
// Create — bake the portable bundle on a connected box.
// ---------------------------------------------------------------------------

// CreateOptions configure baking a bundle.
type CreateOptions struct {
	OutDir     string // staging dir (registry-data, pkgs, binaries, manifest); created if absent
	TarPath    string // final tarball, e.g. ./ckp-bundle.tgz
	K8sVersion string
	OS         string // ubuntu | rhel
	CNI        string // calico | cilium | kubeovn | none
	CalicoVer  string
	KubeVIPVer string
	// KubeOVNVer pins the Kube-OVN chart version fetched from its upstream Helm
	// repo when CNI is "kubeovn" (default model.DefaultKubeOVNVersion). Unused for
	// any other CNI.
	KubeOVNVer string
	// SkipKubeOVNFetch disables the automatic chart+image fetch for --cni
	// kubeovn (see fetchKubeOVNChart). Set this when the bake box has no
	// network access to kubeovn.github.io — supply the chart/images yourself
	// via --charts/--images instead (examples/images/kube-ovn.txt documents
	// the exact commands). NOT needed to carry your OWN Kube-OVN chart (e.g.
	// a site-patched fork) via --charts: findKubeOVNChart detects it's
	// already staged and skips the auto-fetch on its own, at bake time —
	// your chart wins outright, there's no "whichever bundle install pushes
	// last" race to avoid.
	SkipKubeOVNFetch bool
	// NoMetricsServer skips mirroring the metrics-server chart+image into the
	// bundle. Metrics-server installs by default post-deploy (see cmd/ckpctl
	// installAddonsPostDeploy) both online and via `bundle install`; leaving
	// this false (the default) keeps that promise offline too.
	NoMetricsServer bool
	From            string    // consolidated CKP source registry (e.g. registry.coredge.io/cdc/coredgeio)
	SrcCreds        oci.Creds // creds for the CKP source registry
	AptPackages     []string  // OS packages to gather (defaulted by the caller per OS)
	RegistryBin     string    // path to a `registry` binary; "" => find on PATH, else download
	HelmBin         string    // path to a `helm` binary; "" => find on PATH, else download
	CKPCtlBin       string    // path to the ckpctl binary to pack; "" => os.Executable()
	// WithVelero carries the velero CLI binary into the bundle for `ckpctl
	// velero` day-2 commands, offline. Opt-in (unlike registry/helm/ckpctl,
	// which every bundle needs): most bakes have no use for it, and it's an
	// extra ~50MB nothing else in the bundle depends on.
	WithVelero bool

	// WithKubeBench carries the kube-bench images so `ckpctl cis-scan` works on
	// a disconnected site. Opt-in: most bundles never run a CIS scan, and the
	// images are pure overhead for them.
	WithKubeBench bool
	VeleroBin     string // path to a `velero` binary; "" => find on PATH, else download. Ignored unless WithVelero.
	Version       string // ckpctl version string, recorded in the manifest

	// BundleVersion is an operator-assigned version label (e.g. "v4") recorded in
	// the manifest so the bundle stays identifiable after renames.
	BundleVersion string
	// PkgBaseline is an optional file of rpm NAMES already present on the target
	// node image (`rpm -qa --qf '%{NAME}\n'` on a fresh node); matching rpms are
	// trimmed from pkgs/ so the bundle doesn't re-ship (and re-scan as) the base
	// OS. RHEL-family only.
	PkgBaseline string

	// Add-ons embedded in the SAME bundle (single-tarball flow): Images are extra
	// image refs mirrored into registry-data alongside the CKP set; Charts are local
	// chart .tgz paths carried under charts/ and helm-pushed to the local registry by
	// `bundle install`. Lets one ckp-all.tgz carry CKP + Kube-OVN + Rook + KubeVirt +
	// etc. — no separate delta bundle / `bundle load`.
	Images []string
	Charts []string
	// ImageTars are docker/podman `save` tarballs pushed into registry-data as
	// images — how an image that exists only as a tar file (e.g. a site-patched
	// virt-controller) gets into the bundle without docker on the bake host.
	// Each entry is "<path>" (named by the repo:tag recorded in the tar) or
	// "<path>=<repo>:<tag>".
	ImageTars []string

	Log io.Writer
}

// Create bakes a portable bundle into o.TarPath. Must run on a Linux host that
// matches the target nodes' OS/arch (gather-debs/rpms resolves versioned
// dependencies against this host's package manager).
func Create(o CreateOptions) (err error) {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("bundle create must run on a Linux host matching your target nodes (this is %s); it bakes OS packages with the host package manager", runtime.GOOS)
	}
	log := o.Log
	if log == nil {
		log = io.Discard
	}
	o.OS = model.NormalizeOS(o.OS)
	cni := strings.ToLower(strings.TrimSpace(o.CNI))
	dataDir := filepath.Join(o.OutDir, "registry-data")
	pkgDir := filepath.Join(o.OutDir, "pkgs")
	chartDir := filepath.Join(o.OutDir, "charts")
	dirs := []string{dataDir, pkgDir}
	if len(o.Charts) > 0 || shouldFetchKubeOVN(cni, o.SkipKubeOVNFetch) {
		dirs = append(dirs, chartDir)
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}

	// 1) Resolve the registry + helm binaries (flag -> PATH -> download). Helm is
	// resolved this early (not just before it's bundled, step 5 below) because the
	// Kube-OVN step (3d) also shells out to it — the SAME binary that ends up in
	// the tarball, so bake-time behavior matches what runs on the airgapped node.
	regBin, err := resolveRegistryBin(o.RegistryBin, log)
	if err != nil {
		return err
	}
	helmBin, err := resolveHelmBin(o.HelmBin, log)
	if err != nil {
		return fmt.Errorf("obtain helm for bundle: %w", err)
	}
	var veleroBin string
	if o.WithVelero {
		veleroBin, err = resolveVeleroBin(o.VeleroBin, log)
		if err != nil {
			return fmt.Errorf("obtain velero for bundle: %w", err)
		}
	}

	// 2) Stand up a throwaway local registry backed by registry-data.
	port, err := freePort()
	if err != nil {
		return fmt.Errorf("pick a local port: %w", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	stop, err := startRegistry(regBin, dataDir, addr, log)
	if err != nil {
		return err
	}
	defer stop()

	// 3) Mirror every image into the local registry (registry-data).
	fmt.Fprintf(log, "=== bundle: mirroring images into %s ===\n", dataDir)
	calVer := o.CalicoVer
	if calVer == "" {
		calVer = model.DefaultCalicoVersion
	}
	kubeVIPVer := o.KubeVIPVer
	if kubeVIPVer == "" {
		kubeVIPVer = model.DefaultKubeVIPVersion(o.K8sVersion)
	}
	src := model.DefaultCKPRegistry
	imgCount, metricsServerOK, err := mirrorWithCount(mirror.Options{
		K8sVersion:        o.K8sVersion,
		OS:                o.OS,
		Source:            src,
		To:                addr,
		ToPlain:           true,
		WithCalico:        cni == model.CNICalico, // only the Calico CNI needs Calico images (kubeovn/cilium/none don't)
		CalicoVer:         calVer,
		WithKubeVIP:       true,
		KubeVIPVer:        kubeVIPVer,
		WithMetricsServer: !o.NoMetricsServer,
		MetricsServerVer:  model.DefaultMetricsServerChartVersion,
		MetricsServerTag:  model.DefaultMetricsServerImageTag,
		WithVelero:        o.WithVelero,
		VeleroChartVer:    model.DefaultVeleroChartVersion,
		From:              o.From,
		SrcCreds:          o.SrcCreds,
		Log:               log,
	})
	if err != nil {
		return fmt.Errorf("mirror images: %w", err)
	}

	// 3b) Add-on images (single-tarball flow) — mirrored into the SAME registry-data
	// while the throwaway registry is still up, so one bundle carries CKP + add-ons.
	if len(o.Images) > 0 {
		fmt.Fprintf(log, "=== bundle: mirroring %d add-on image(s) into %s ===\n", len(o.Images), dataDir)
		if err := mirror.Images(mirror.ImagesOptions{
			Images: o.Images, To: addr, ToPlain: true, SrcCreds: o.SrcCreds, Log: log,
		}); err != nil {
			return fmt.Errorf("mirror add-on images: %w", err)
		}
		imgCount += len(o.Images)
	}

	// 3b-2) Velero images (opt-in via --with-velero): internal/addon's
	// veleroValues needs three upstream images present locally, not just the
	// chart mirrored above — the server/node-agent image, the AWS plugin,
	// and the kubectl CRD-install hook (a FIXED tag — see
	// model.DefaultVeleroKubectlTag's doc comment for why this isn't
	// derived from o.K8sVersion). Mirrored path-preserving (NOT the
	// flattened coredgeio dest naming), same as the Kube-OVN images below
	// and for the identical reason: these are public Docker Hub images
	// unrelated to the CKP registry. Caught by Copilot review — WithVelero
	// used to stage only the CLI binary, leaving a fresh airgapped `ckpctl
	// velero install` unable to pull anything the server chart itself
	// needs.
	if o.WithVelero {
		veleroImages := []string{
			"docker.io/velero/velero:" + model.DefaultVeleroImageTag,
			"docker.io/velero/velero-plugin-for-aws:" + model.DefaultVeleroPluginTag,
			"docker.io/bitnamilegacy/kubectl:" + model.DefaultVeleroKubectlTag,
		}
		fmt.Fprintf(log, "=== bundle: mirroring %d velero image(s) into %s ===\n", len(veleroImages), dataDir)
		if err := mirror.Images(mirror.ImagesOptions{
			Images: veleroImages, To: addr, ToPlain: true, Log: log,
		}); err != nil {
			return fmt.Errorf("mirror velero images: %w", err)
		}
		imgCount += len(veleroImages)
	}

	// kube-bench, for `ckpctl cis-scan`. Path-preserving for the same reason as
	// the velero images above: it is a public Docker Hub image under its own org,
	// and cis.DefaultImage resolves it as <registry>/aquasec/kube-bench.
	//
	// Until this existed cis-scan could not run offline AT ALL — the image was in
	// no image list and the Job had nothing to pull, while the README presented
	// the command as an ordinary verification step (NGCO-337/342).
	//
	// Two tags, deliberately: with only one in the registry the --image escape
	// hatch on cis-scan is dead on an air-gapped site, because the alternative
	// the operator names is not there to pull.
	if o.WithKubeBench {
		kubeBenchImages := kubeBenchImages()
		fmt.Fprintf(log, "=== bundle: mirroring %d kube-bench image(s) into %s ===\n", len(kubeBenchImages), dataDir)
		if err := mirror.Images(mirror.ImagesOptions{
			Images: kubeBenchImages, To: addr, ToPlain: true, Log: log,
		}); err != nil {
			return fmt.Errorf("mirror kube-bench images: %w", err)
		}
		imgCount += len(kubeBenchImages)
	}

	// 3b') Image tarballs (docker/podman save) — pushed straight into the SAME
	// registry-data; from `bundle install` on they are ordinary registry images.
	tarRefs, err := pushImageTars(o.ImageTars, addr, log)
	if err != nil {
		return err
	}
	imgCount += len(tarRefs)

	// 3c) Add-on charts (single-tarball flow) — carried under charts/ and helm-pushed
	// to the local registry by `bundle install` (see stageScript).
	var chartNames []string
	for _, c := range o.Charts {
		base := filepath.Base(c)
		if err := copyFile(c, filepath.Join(chartDir, base), 0o644); err != nil {
			return fmt.Errorf("copy chart %s: %w", c, err)
		}
		chartNames = append(chartNames, base)
		fmt.Fprintf(log, "=== bundle: add-on chart %s ===\n", base)
	}

	// 3d) Kube-OVN (opt-in via --cni kubeovn): unlike Calico, it has NO
	// Coredge-mirrored chart — it's pulled from its own upstream Helm repo (see
	// docs/addon-sources.md). Fetch the pinned chart + discover its exact image set
	// HERE (bake time) so a plain `bundle create --cni kubeovn` is enough offline;
	// previously this needed --charts/--images supplied by hand (still works, but
	// no longer required). The chart lands in charts/ (installed exactly like any
	// --charts entry — bundle install already helm-pushes everything there) and the
	// images are mirrored path-preserving (NOT the flattened coredgeio set), which
	// is what cniKubeOVN's offline install already expects
	// (oci://<registry>/charts/kube-ovn, <registry>/kubeovn/<image>).
	kubeOVNVer := o.KubeOVNVer
	if kubeOVNVer == "" {
		kubeOVNVer = model.DefaultKubeOVNVersion
	}
	// existingName/existingVer/alreadyHaveChart: is a Kube-OVN chart ALREADY
	// staged via --charts, specifically (detected by CONTENT — each .tgz's
	// own Chart.yaml — not by filename, so a renamed/repackaged chart is
	// still recognized). Checked up front so it can both gate the auto-fetch
	// (an operator-supplied chart must win, never be silently overwritten or
	// duplicated at bake time — the decision is made HERE, not "whichever
	// bundle install pushes last", which was never actually true) and drive
	// which branch below records the manifest's kube_ovn_version (that
	// chart's OWN declared version, not one parsed back out of a filename
	// that may not even reflect what's actually packaged inside).
	existingName, existingVer, alreadyHaveChart := findKubeOVNChart(chartDir, chartNames)
	switch decideKubeOVNAction(cni, o.SkipKubeOVNFetch, alreadyHaveChart) {
	case kubeOVNSkipUseExisting:
		fmt.Fprintf(log, "=== bundle: --charts already carries a Kube-OVN chart (%s) — skipping the automatic fetch ===\n", existingName)
		kubeOVNVer = existingVer
	case kubeOVNFetch:
		fmt.Fprintf(log, "=== bundle: fetching Kube-OVN %s chart + images from %s ===\n", kubeOVNVer, kubeOVNChartRepo)
		chartFile, kubeOVNImages, err := fetchKubeOVNChart(helmBin, kubeOVNVer, o.K8sVersion, chartDir, log)
		if err != nil {
			return fmt.Errorf("kube-ovn %s: %w", kubeOVNVer, err)
		}
		chartNames = append(chartNames, filepath.Base(chartFile))
		// No SrcCreds here, deliberately: docker.io/kubeovn/* is a public Docker
		// Hub namespace unrelated to the CKP registry, unlike o.Images just above
		// (operator-supplied refs that plausibly DO live in the CKP registry).
		// With --from set, o.SrcCreds authenticates to the CKP source
		// (registry.coredge.io/...) — sending those creds to Docker Hub gets a
		// 401 and aborts the bake (mirror.Run keeps this same split for Calico,
		// via its separate srcCKP/srcPub clients, for the identical reason).
		if err := mirror.Images(mirror.ImagesOptions{
			Images: kubeOVNImages, To: addr, ToPlain: true, Log: log,
		}); err != nil {
			return fmt.Errorf("mirror kube-ovn images: %w", err)
		}
		imgCount += len(kubeOVNImages)
	case kubeOVNUseExisting:
		// --no-kubeovn-fetch with a manually-supplied chart: trust it, and
		// record its ACTUAL version instead of always claiming the default —
		// otherwise `bundle install` runs `helm --version <default>` against
		// a registry that only has the operator's real version, reproducing
		// the exact chart-not-found bug this PR exists to fix, just via the
		// manual path instead of the automatic one.
		kubeOVNVer = existingVer
	case kubeOVNWarnMissing:
		fmt.Fprintf(log, "WARN: --cni kubeovn with --no-kubeovn-fetch and no Kube-OVN chart in --charts — this bundle will NOT carry a Kube-OVN chart; bundle install will fail at the cni phase unless you add one via --charts (and its images via --images; see examples/images/kube-ovn.txt)\n")
		kubeOVNVer = ""
	}

	// 4) Gather the OS packages + dependency closure into pkgs/.
	fmt.Fprintf(log, "=== bundle: gathering OS packages into %s ===\n", pkgDir)
	pkgs := o.AptPackages
	if len(pkgs) == 0 {
		pkgs = defaultPackages(o.OS)
	}
	if o.OS == model.OSRHEL {
		if err := gather.Rpms(pkgs, pkgDir, o.PkgBaseline, log); err != nil {
			return fmt.Errorf("gather rpms: %w", err)
		}
	} else {
		if err := gather.Debs(pkgs, pkgDir, log); err != nil {
			return fmt.Errorf("gather debs: %w", err)
		}
	}

	// 5) Copy the two binaries the target needs into the bundle.
	self := o.CKPCtlBin
	if self == "" {
		if self, err = os.Executable(); err != nil {
			return fmt.Errorf("locate ckpctl binary (pass --ckpctl-bin): %w", err)
		}
	}
	if err := copyFile(regBin, filepath.Join(o.OutDir, "registry"), 0o755); err != nil {
		return fmt.Errorf("copy registry into bundle: %w", err)
	}
	if err := copyFile(self, filepath.Join(o.OutDir, "ckpctl"), 0o755); err != nil {
		return fmt.Errorf("copy ckpctl into bundle: %w", err)
	}
	// helm CLI — always bundled. Needed offline for helm-based CNI (Calico via the
	// Coredge tigera-operator chart, Cilium, Kube-OVN) AND for every helm addon
	// (Rook, etc.) AND for `bundle load`'s chart push. Even a `--cni none` core
	// bundle needs it: an offline Kube-OVN deploy or an offline addon install runs
	// helm on the bootstrap master, and without a bundled helm the node falls back
	// to get.helm.sh and fails on the airgap. ~50MB — cheap insurance. (Resolved
	// early, at step 1 — reused by the Kube-OVN step above.)
	if err := copyFile(helmBin, filepath.Join(o.OutDir, "helm"), 0o755); err != nil {
		return fmt.Errorf("copy helm into bundle: %w", err)
	}
	// velero CLI — opt-in (--with-velero / WithVelero), unlike helm above:
	// only bundles that actually plan to use `ckpctl velero` day-2 commands
	// offline need it.
	if o.WithVelero {
		if err := copyFile(veleroBin, filepath.Join(o.OutDir, "velero"), 0o755); err != nil {
			return fmt.Errorf("copy velero into bundle: %w", err)
		}
	}

	// 6) Write the manifest.
	man := Manifest{
		K8sVersion: o.K8sVersion, OS: o.OS, CNI: cni, AptPackages: pkgs,
		Images: append(append([]string{}, o.Images...), tarRefs...), Charts: chartNames,
		ImageCount: imgCount, CreatedWith: o.Version,
		BundleVersion: o.BundleVersion, PkgsTrimmed: o.PkgBaseline != "",
		WithVelero:    o.WithVelero,
		WithKubeBench: o.WithKubeBench,
		MetricsServer: metricsServerOK,
	}
	if man.CNI == model.CNICalico {
		man.CalicoVer = calVer
	}
	if man.CNI == model.CNIKubeOVN {
		man.KubeOVNVer = kubeOVNVer
	}
	if err := writeManifest(filepath.Join(o.OutDir, manifestName), man); err != nil {
		return err
	}

	// 7) Stop the registry, then tar the staging dir.
	stop()
	fmt.Fprintf(log, "=== bundle: packing %s -> %s ===\n", o.OutDir, o.TarPath)
	if err := tarDir(o.OutDir, o.TarPath); err != nil {
		return fmt.Errorf("pack bundle: %w", err)
	}
	if fi, err := os.Stat(o.TarPath); err == nil {
		fmt.Fprintf(log, "=== bundle ready: %s (%s, %d images) ===\n", o.TarPath, humanSize(fi.Size()), imgCount)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Stage — lay the bundle down + bring up the local stores on the target.
// ---------------------------------------------------------------------------

// StageOptions configure unpacking + serving a bundle on the target node.
type StageOptions struct {
	Tar          string // bundle tarball to install
	Dir          string // extract dir (default ~/ckp-bundle)
	NodeIP       string // this node's reachable IP ("" => auto-detect)
	RegistryPort int    // default 5000
	RepoPort     int    // default 8080
	Log          io.Writer
}

// Staged is what the caller needs to drive deploy against the local stores.
type Staged struct {
	Manifest     Manifest
	Dir          string // where the bundle was extracted (o.Dir, defaulted)
	NodeIP       string // this node's reachable IP (for registry/apt refs + ssh-to-self)
	RegistryRef  string // <ip>:<port>/coredgeio
	AptRepoURL   string // http://<ip>:<port>
	RegistryPort int
	RepoPort     int
}

// Stage untars the bundle, installs the binaries, and brings the local image
// registry + OS package repo up as systemd units fed from the carried data. It
// runs ON the target node and uses local sudo (not ssh). Returns the endpoints
// + manifest for the caller to deploy against.
func Stage(o StageOptions) (*Staged, error) {
	log := o.Log
	if log == nil {
		log = io.Discard
	}
	if o.RegistryPort == 0 {
		o.RegistryPort = 5000
	}
	if o.RepoPort == 0 {
		o.RepoPort = 8080
	}
	if strings.TrimSpace(o.Dir) == "" {
		home, _ := os.UserHomeDir()
		o.Dir = filepath.Join(home, "ckp-bundle")
	}
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("create %s: %w", o.Dir, err)
	}

	// 1) Untar (shell `tar` — present everywhere, handles big trees fast). Use an
	//    absolute archive path: tar opens -f relative to the original cwd, which
	//    interacts badly with -C when the path is relative.
	absTar, err := filepath.Abs(o.Tar)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(absTar); err != nil {
		return nil, fmt.Errorf("bundle tarball %s: %w", o.Tar, err)
	}
	fmt.Fprintf(log, "=== bundle install: extracting %s -> %s ===\n", o.Tar, o.Dir)
	if err := run(log, "tar", "-C", o.Dir, "-xzf", absTar); err != nil {
		return nil, fmt.Errorf("extract %s: %w", o.Tar, err)
	}

	man, err := readManifest(filepath.Join(o.Dir, manifestName))
	if err != nil {
		return nil, err
	}

	ip := o.NodeIP
	if strings.TrimSpace(ip) == "" {
		if ip, err = primaryIP(); err != nil {
			return nil, err
		}
	}

	// 2) Install binaries + bring up the two local stores as systemd units, all
	//    in one root script (idempotent). Registry serves the carried
	//    registry-data; serve-repo serves the carried pkgs.
	regData := filepath.Join(o.Dir, "registry-data")
	pkgs := filepath.Join(o.Dir, "pkgs")
	script := stageScript(o.Dir, regData, pkgs, o.RegistryPort, o.RepoPort)
	fmt.Fprintf(log, "=== bundle install: installing binaries + starting registry(:%d) and repo(:%d) ===\n", o.RegistryPort, o.RepoPort)
	if err := runSudo(log, script); err != nil {
		return nil, fmt.Errorf("stage local stores: %w", err)
	}

	// 3) Wait for both endpoints before handing off to deploy.
	if err := waitHTTP(fmt.Sprintf("http://127.0.0.1:%d/v2/", o.RegistryPort), 20*time.Second); err != nil {
		return nil, fmt.Errorf("local registry not ready on :%d: %w", o.RegistryPort, err)
	}
	if err := waitHTTP(fmt.Sprintf("http://127.0.0.1:%d/", o.RepoPort), 20*time.Second); err != nil {
		return nil, fmt.Errorf("local package repo not ready on :%d: %w", o.RepoPort, err)
	}

	return &Staged{
		Manifest:     *man,
		Dir:          o.Dir, // defaulted above; the caller records it for day-2 commands
		NodeIP:       ip,
		RegistryRef:  fmt.Sprintf("%s:%d/coredgeio", ip, o.RegistryPort),
		AptRepoURL:   fmt.Sprintf("http://%s:%d", ip, o.RepoPort),
		RegistryPort: o.RegistryPort,
		RepoPort:     o.RepoPort,
	}, nil
}

// ckpctlInstallBlock emits the shell that installs the bundle's ckpctl without
// downgrading a newer one already on disk. The version guard compares the FULL
// version strings: ckpctl stamps git-describe versions ("v1.3.6-13-gabc1234"),
// and the previous guard matched only MAJOR.MINOR.PATCH — so two builds off the
// SAME tag, which is exactly what a field hotfix is, compared equal and the
// bundle's older binary silently won. That bit us live: `bundle install` reverted
// a binary carrying `upgrade restore`, and the command simply stopped existing.
// The decision is always announced, so a replaced binary is never a surprise.
func ckpctlInstallBlock(newPath, curPath string) string {
	return fmt.Sprintf(`ckpctl_ver() { "$1" version 2>/dev/null | awk '{print $2}'; }
NEWC=%[1]s
CURC=%[2]s
nv=$(ckpctl_ver "$NEWC")
if [ -x "$CURC" ]; then
  cv=$(ckpctl_ver "$CURC")
  if [ -n "$cv" ] && [ -n "$nv" ] && [ "$cv" != "$nv" ] && \
     [ "$(printf '%%s\n%%s\n' "$cv" "$nv" | sort -V | tail -n1)" = "$cv" ]; then
    echo "keeping on-disk ckpctl $cv (newer than the bundle's $nv); not downgrading"
  else
    install -m 0755 "$NEWC" "$CURC"
    echo "installed the bundle's ckpctl $nv (replacing ${cv:-unversioned})"
  fi
else
  install -m 0755 "$NEWC" "$CURC"
  echo "installed the bundle's ckpctl $nv"
fi`, shq(newPath), shq(curPath))
}

// stageScript installs the bundle's registry + ckpctl binaries, copies the
// carried registry-data into /var/lib/registry, and writes+starts systemd units
// for the registry and the OS-package repo. Idempotent (safe to re-run).
func stageScript(dir, regData, pkgs string, regPort, repoPort int) string {
	return fmt.Sprintf(`set -e
install -m 0755 %[1]s/registry /usr/local/bin/registry
%[4]s
[ -f %[1]s/helm ] && install -m 0755 %[1]s/helm /usr/local/bin/helm || true
[ -f %[1]s/velero ] && install -m 0755 %[1]s/velero /usr/local/bin/velero || true
mkdir -p /var/lib/registry
cp -a %[2]s/. /var/lib/registry/ 2>/dev/null || true
# Serve the OS packages from a system copy, like the registry data above — serving
# them straight out of the extract dir means an operator tidying up ~/ckp-bundle
# silently 404s the repo (bit us live: a later node-add would have failed).
mkdir -p /var/lib/ckp-repo
[ -d %[3]s ] && cp -a %[3]s/. /var/lib/ckp-repo/ 2>/dev/null || true
cat > /etc/ckp-registry-config.yml <<CFG
version: 0.1
log: { level: warn }
storage: { filesystem: { rootdirectory: /var/lib/registry } }
http: { addr: 0.0.0.0:%[5]d }
CFG
cat > /etc/systemd/system/ckp-registry.service <<UNIT
[Unit]
Description=CKP local image registry
After=network.target
[Service]
ExecStart=/usr/local/bin/registry serve /etc/ckp-registry-config.yml
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/ckp-apt-repo.service <<UNIT
[Unit]
Description=CKP local OS-package repo
After=network.target
[Service]
ExecStart=/usr/local/bin/ckpctl serve-repo --dir /var/lib/ckp-repo --addr :%[6]d
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now ckp-registry ckp-apt-repo
sleep 2
curl -fsS http://localhost:%[5]d/v2/ >/dev/null && echo "registry up on :%[5]d"
# push any carried add-on charts into the local registry (single-tarball flow); the
# registry is up now. Idempotent + a no-op when no charts/ were bundled.
if [ -d %[1]s/charts ] && ls %[1]s/charts/*.tgz >/dev/null 2>&1; then
  HELM=$(command -v helm || echo /usr/local/bin/helm)
  for c in %[1]s/charts/*.tgz; do [ -e "$c" ] || continue
    if "$HELM" push "$c" oci://localhost:%[5]d/charts --plain-http; then echo "pushed chart $(basename "$c")";
    else echo "ERROR: helm push failed for $(basename "$c")" >&2; fi
  done
fi
curl -fsS http://localhost:%[6]d/ >/dev/null && echo "package repo up on :%[6]d"`,
		shq(dir), shq(regData), shq(pkgs), ckpctlInstallBlock(dir+"/ckpctl", "/usr/local/bin/ckpctl"), regPort, repoPort)
}

// ---------------------------------------------------------------------------
// Delta bundles — add arbitrary app images + charts + OS packages to an
// ALREADY-RUNNING airgapped cluster. Same portable-file model as the CKP bundle:
// CreateDelta() bakes on a connected box; carry the one tarball across (scp/USB);
// Load() merges it into the live registry + package repo, fully offline.
// ---------------------------------------------------------------------------

// DeltaCreateOptions configure baking an application delta bundle.
type DeltaCreateOptions struct {
	OutDir      string    // staging dir (registry-data, charts, pkgs, manifest)
	TarPath     string    // output tarball, e.g. ./delta.tgz
	Images      []string  // image refs to mirror in (localhost/127.0.0.1 sources are pulled plain-http+anon; others HTTPS+SrcCreds)
	ImageTars   []string  // docker/podman `save` tarballs to carry as images: "<path>" or "<path>=<repo>:<tag>"
	Charts      []string  // local chart .tgz paths to carry (helm-pushed to the registry on Load)
	Packages    []string  // optional OS packages to gather (deb/rpm dependency closure)
	OS          string    // ubuntu | rhel — required when Packages is set
	SrcCreds    oci.Creds // creds for non-local image sources
	RegistryBin string    // path to a `registry` binary ("" => PATH, else download)
	Version     string    // ckpctl version, recorded in the manifest
	Log         io.Writer
}

// pushImageTars pushes each docker/podman `save` tarball into the throwaway
// local registry at addr and returns the repo:tag each image landed under.
// Spec form: "<path>" (repo:tag read from the tar) or "<path>=<repo>:<tag>".
func pushImageTars(specs []string, addr string, log io.Writer) ([]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	dst := oci.NewWithOptions(oci.Options{Plain: true})
	var refs []string
	fmt.Fprintf(log, "=== bundle: pushing %d image tarball(s) ===\n", len(specs))
	for i, spec := range specs {
		path, override, hasOverride := strings.Cut(spec, "=")
		ref := oci.Ref{Registry: addr}
		if hasOverride {
			parsed, err := oci.ParseRef(override)
			if err != nil {
				return nil, fmt.Errorf("image tar %q: bad <repo>:<tag> after '=': %w", spec, err)
			}
			ref.Repo, ref.Tag = parsed.Repo, parsed.Tag
		}
		fmt.Fprintf(log, "  [tar %d/%d] %s\n", i+1, len(specs), path)
		got, err := oci.PushTar(path, dst, ref)
		if err != nil {
			return nil, fmt.Errorf("image tar %s: %w", path, err)
		}
		fmt.Fprintf(log, "       -> %s:%s\n", got.Repo, got.Tag)
		refs = append(refs, got.Repo+":"+got.Tag)
	}
	return refs, nil
}

// CreateDelta bakes a portable delta bundle (images + charts + OS packages) into
// o.TarPath. Run on a connected box; needs Linux only when Packages is set (gather
// resolves the dependency closure with the host package manager).
func CreateDelta(o DeltaCreateOptions) (err error) {
	log := o.Log
	if log == nil {
		log = io.Discard
	}
	if len(o.Images) == 0 && len(o.ImageTars) == 0 && len(o.Charts) == 0 && len(o.Packages) == 0 {
		return fmt.Errorf("delta bundle is empty: pass at least one of --images / --image-tars / --charts / --packages")
	}
	if len(o.Packages) > 0 && runtime.GOOS != "linux" {
		return fmt.Errorf("--packages needs a Linux bake host matching the target OS (this is %s)", runtime.GOOS)
	}
	o.OS = model.NormalizeOS(o.OS)
	dataDir := filepath.Join(o.OutDir, "registry-data")
	chartDir := filepath.Join(o.OutDir, "charts")
	pkgDir := filepath.Join(o.OutDir, "pkgs")
	// Start from a CLEAN staging dir so a bundle is deterministic — never inherits stale
	// images/charts/pkgs from a previous `bundle create` in the same dir (which would
	// silently bloat the bundle or carry the wrong app's chart). The token-refresh in
	// internal/oci makes a from-scratch mirror reliable, so we no longer rely on resume.
	for _, d := range []string{dataDir, chartDir, pkgDir} {
		if err := os.RemoveAll(d); err != nil {
			return fmt.Errorf("clean %s: %w", d, err)
		}
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}

	// images + image tarballs -> throwaway local registry -> registry-data
	var tarRefs []string
	if len(o.Images) > 0 || len(o.ImageTars) > 0 {
		regBin, err := resolveRegistryBin(o.RegistryBin, log)
		if err != nil {
			return err
		}
		port, err := freePort()
		if err != nil {
			return fmt.Errorf("pick a local port: %w", err)
		}
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		stop, err := startRegistry(regBin, dataDir, addr, log)
		if err != nil {
			return err
		}
		var mErr error
		if len(o.Images) > 0 {
			fmt.Fprintf(log, "=== delta: mirroring %d image(s) into %s ===\n", len(o.Images), dataDir)
			mErr = mirror.Images(mirror.ImagesOptions{
				Images: o.Images, To: addr, ToPlain: true, SrcCreds: o.SrcCreds, Log: log,
			})
		}
		if mErr == nil {
			tarRefs, mErr = pushImageTars(o.ImageTars, addr, log)
		}
		stop()
		if mErr != nil {
			return fmt.Errorf("mirror delta images: %w", mErr)
		}
	}

	// charts -> charts/ (carried as-is; helm-pushed to the registry on Load)
	var chartNames []string
	for _, c := range o.Charts {
		base := filepath.Base(c)
		if err := copyFile(c, filepath.Join(chartDir, base), 0o644); err != nil {
			return fmt.Errorf("copy chart %s: %w", c, err)
		}
		chartNames = append(chartNames, base)
		fmt.Fprintf(log, "=== delta: chart %s ===\n", base)
	}

	// packages -> pkgs/ (deb/rpm + index)
	if len(o.Packages) > 0 {
		fmt.Fprintf(log, "=== delta: gathering %d OS package(s) into %s ===\n", len(o.Packages), pkgDir)
		if o.OS == model.OSRHEL {
			// deltas re-ship exactly what's asked; baseline trim is a full-bundle concern
			if err := gather.Rpms(o.Packages, pkgDir, "", log); err != nil {
				return fmt.Errorf("gather rpms: %w", err)
			}
		} else {
			if err := gather.Debs(o.Packages, pkgDir, log); err != nil {
				return fmt.Errorf("gather debs: %w", err)
			}
		}
	}

	allImages := append(append([]string{}, o.Images...), tarRefs...)
	man := Manifest{
		Kind: "delta", OS: o.OS, Images: allImages, Charts: chartNames,
		AptPackages: o.Packages, ImageCount: len(allImages), CreatedWith: o.Version,
	}
	if err := writeManifest(filepath.Join(o.OutDir, manifestName), man); err != nil {
		return err
	}
	fmt.Fprintf(log, "=== delta: packing %s -> %s ===\n", o.OutDir, o.TarPath)
	if err := tarDir(o.OutDir, o.TarPath); err != nil {
		return fmt.Errorf("pack delta: %w", err)
	}
	if fi, err := os.Stat(o.TarPath); err == nil {
		fmt.Fprintf(log, "=== delta bundle ready: %s (%s; %d images, %d charts, %d pkgs) ===\n",
			o.TarPath, humanSize(fi.Size()), len(o.Images), len(chartNames), len(o.Packages))
	}
	return nil
}

// LoadOptions configure merging a delta bundle into the running stores.
type LoadOptions struct {
	Tar          string // delta tarball to load
	Dir          string // extract dir (default ~/ckp-delta)
	RegistryPort int    // hosted registry port for chart push (default 5000)
	Log          io.Writer
}

// Load merges a delta bundle into the ALREADY-RUNNING hosted registry + OS-package
// repo on an airgapped node, fully offline (local sudo, no ssh, no internet):
//   - registry-data is merged into /var/lib/registry (content-addressed; existing
//     repos untouched), then ckp-registry is refreshed;
//   - each carried chart is `helm push`ed to oci://localhost:<port>/charts;
//   - any carried debs/rpms are merged into the served repo dir and re-indexed.
func Load(o LoadOptions) (*Manifest, error) {
	log := o.Log
	if log == nil {
		log = io.Discard
	}
	if strings.TrimSpace(o.Tar) == "" {
		return nil, fmt.Errorf("--bundle <delta tarball> is required")
	}
	if o.RegistryPort == 0 {
		o.RegistryPort = 5000
	}
	if strings.TrimSpace(o.Dir) == "" {
		home, _ := os.UserHomeDir()
		o.Dir = filepath.Join(home, "ckp-delta")
	}
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("create %s: %w", o.Dir, err)
	}
	absTar, err := filepath.Abs(o.Tar)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(absTar); err != nil {
		return nil, fmt.Errorf("delta tarball %s: %w", o.Tar, err)
	}
	fmt.Fprintf(log, "=== delta load: extracting %s -> %s ===\n", o.Tar, o.Dir)
	if err := run(log, "tar", "-C", o.Dir, "-xzf", absTar); err != nil {
		return nil, fmt.Errorf("extract %s: %w", o.Tar, err)
	}
	man, err := readManifest(filepath.Join(o.Dir, manifestName))
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(log, "=== delta load: merging into the hosted registry + repo (offline) ===\n")
	if err := runSudo(log, loadScript(o.Dir, o.RegistryPort)); err != nil {
		return nil, fmt.Errorf("merge delta: %w", err)
	}
	what := "delta"
	if strings.TrimSpace(man.K8sVersion) != "" {
		what = "CKP bundle (k8s " + man.K8sVersion + ")"
	}
	fmt.Fprintf(log, "=== loaded %s: %d image(s), %d chart(s), %d package(s) ===\n",
		what, man.LoadedImages(), len(man.Charts), len(man.AptPackages))
	return man, nil
}

// loadScript merges the extracted delta into the live stores (run as root on the
// registry node). Idempotent.
func loadScript(dir string, regPort int) string {
	return fmt.Sprintf(`set -e
# sudo strips /usr/local/bin from PATH, where the bundle installs helm — without this
# `+"`command -v helm`"+` fails and the chart push below is silently skipped (the delta
# then loads images but no charts, and addon install can't find them).
export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}
DIR=%[1]s
# 1) merge image blobs into the live registry (content-addressed; existing repos untouched)
if [ -d "$DIR/registry-data" ] && [ -n "$(ls -A "$DIR/registry-data" 2>/dev/null)" ]; then
  mkdir -p /var/lib/registry
  cp -a "$DIR/registry-data/." /var/lib/registry/
  systemctl restart ckp-registry 2>/dev/null || true
  sleep 2
  curl -fsS http://localhost:%[2]d/v2/ >/dev/null && echo "registry refreshed on :%[2]d"
fi
# 2) push carried charts into the local registry (oci, plain-http)
if [ -d "$DIR/charts" ] && ls "$DIR"/charts/*.tgz >/dev/null 2>&1; then
  HELM=$(command -v helm || true); [ -z "$HELM" ] && [ -x /usr/local/bin/helm ] && HELM=/usr/local/bin/helm
  if [ -n "$HELM" ]; then
    for c in "$DIR"/charts/*.tgz; do [ -e "$c" ] || continue
      if "$HELM" push "$c" oci://localhost:%[2]d/charts --plain-http; then echo "pushed chart $(basename "$c")";
      else echo "ERROR: helm push failed for $(basename "$c")" >&2; fi
    done
  else
    echo "ERROR: helm not found on this node; charts staged at $DIR/charts were NOT pushed." >&2
    echo "       install helm, or push manually: helm push $DIR/charts/<name>.tgz oci://localhost:%[2]d/charts --plain-http" >&2
  fi
fi
# 3) merge OS packages into the served repo + re-index
if [ -d "$DIR/pkgs" ] && [ -n "$(ls -A "$DIR/pkgs" 2>/dev/null)" ]; then
  REPODIR=$(systemctl cat ckp-apt-repo 2>/dev/null | sed -n 's/.*--dir \([^ ]*\).*/\1/p' | head -1)
  if [ -n "$REPODIR" ]; then
    cp -a "$DIR"/pkgs/. "$REPODIR"/ 2>/dev/null || true
    if ls "$REPODIR"/*.deb >/dev/null 2>&1; then ( cd "$REPODIR" && dpkg-scanpackages -m . 2>/dev/null | gzip -9 > Packages.gz ) && echo "apt repo re-indexed";
    elif ls "$REPODIR"/*.rpm >/dev/null 2>&1; then ( cd "$REPODIR" && (createrepo_c . || createrepo .) >/dev/null 2>&1 ) && echo "yum repo re-indexed"; fi
    systemctl restart ckp-apt-repo 2>/dev/null || true
  else
    echo "WARN: ckp-apt-repo not found; packages staged at $DIR/pkgs but not merged"
  fi
fi
echo "delta load complete"`, shq(dir), regPort)
}

// ---------------------------------------------------------------------------
// registry binary resolution + subprocess management (Create).
// ---------------------------------------------------------------------------

// resolveRegistryBin returns a path to a runnable `registry` binary: the
// explicit flag, else one on PATH, else a freshly downloaded pinned release
// (the connected bake box has internet by definition).
func resolveRegistryBin(flagPath string, log io.Writer) (string, error) {
	if flagPath != "" {
		if _, err := os.Stat(flagPath); err != nil {
			return "", fmt.Errorf("--registry-bin %s: %w", flagPath, err)
		}
		return flagPath, nil
	}
	if p, err := exec.LookPath("registry"); err == nil {
		fmt.Fprintf(log, "using registry binary on PATH: %s\n", p)
		return p, nil
	}
	return downloadRegistry(log)
}

// downloadRegistry fetches the pinned distribution/distribution release for this
// host's arch and extracts the `registry` binary into a temp dir.
func downloadRegistry(log io.Writer) (string, error) {
	arch := runtime.GOARCH // amd64 | arm64
	url := fmt.Sprintf("https://github.com/distribution/distribution/releases/download/v%s/registry_%s_linux_%s.tar.gz", registryVersion, registryVersion, arch)
	fmt.Fprintf(log, "downloading registry binary: %s\n", url)
	resp, err := http.Get(url)
	if err != nil {
		return "", fmt.Errorf("download registry: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download registry: HTTP %d from %s", resp.StatusCode, url)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("gunzip registry: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	dir, err := os.MkdirTemp("", "ckp-registry-")
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, "registry")
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read registry tar: %w", err)
		}
		if filepath.Base(hdr.Name) == "registry" && hdr.Typeflag == tar.TypeReg {
			f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(f, tr); err != nil { //nolint:gosec // pinned release asset
				f.Close()
				return "", err
			}
			f.Close()
			return out, nil
		}
	}
	return "", fmt.Errorf("`registry` binary not found inside %s", url)
}

// resolveHelmBin returns a path to a runnable `helm` binary: the explicit flag
// (used to carry a CVE-patched from-source build — see docs/vendored-binaries.md),
// else one already on PATH, else the pinned release downloaded for this host's arch
// (the connected bake box has internet by definition).
func resolveHelmBin(flagPath string, log io.Writer) (string, error) {
	if flagPath != "" {
		if _, err := os.Stat(flagPath); err != nil {
			return "", fmt.Errorf("--helm-bin %s: %w", flagPath, err)
		}
		fmt.Fprintf(log, "using helm binary: %s\n", flagPath)
		return flagPath, nil
	}
	if p, err := exec.LookPath("helm"); err == nil {
		fmt.Fprintf(log, "using helm binary on PATH: %s\n", p)
		return p, nil
	}
	return downloadHelm(log)
}

// downloadHelm fetches the pinned helm release for this host's arch and extracts
// the `helm` binary (tarball lays it under linux-<arch>/helm) into a temp dir.
func downloadHelm(log io.Writer) (string, error) {
	arch := runtime.GOARCH // amd64 | arm64
	url := fmt.Sprintf("https://get.helm.sh/helm-%s-linux-%s.tar.gz", model.DefaultHelmVersion, arch)
	fmt.Fprintf(log, "downloading helm binary: %s\n", url)
	resp, err := http.Get(url)
	if err != nil {
		return "", fmt.Errorf("download helm: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download helm: HTTP %d from %s", resp.StatusCode, url)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("gunzip helm: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	dir, err := os.MkdirTemp("", "ckp-helm-")
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, "helm")
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read helm tar: %w", err)
		}
		if filepath.Base(hdr.Name) == "helm" && hdr.Typeflag == tar.TypeReg {
			f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(f, tr); err != nil { //nolint:gosec // pinned release asset
				f.Close()
				return "", err
			}
			f.Close()
			return out, nil
		}
	}
	return "", fmt.Errorf("`helm` binary not found inside %s", url)
}

// resolveVeleroBin returns a path to a runnable `velero` CLI binary: the
// explicit flag, else one already on PATH, else the pinned release downloaded
// for this host's arch (the connected bake box has internet by definition) —
// same precedence as resolveHelmBin/resolveRegistryBin above. Only needed
// when the bundle carries `ckpctl velero` day-2 commands (--velero-bin, or
// implicitly when velero is requested); most bakes never call this.
func resolveVeleroBin(flagPath string, log io.Writer) (string, error) {
	if flagPath != "" {
		if _, err := os.Stat(flagPath); err != nil {
			return "", fmt.Errorf("--velero-bin %s: %w", flagPath, err)
		}
		fmt.Fprintf(log, "using velero binary: %s\n", flagPath)
		return flagPath, nil
	}
	if p, err := exec.LookPath("velero"); err == nil {
		fmt.Fprintf(log, "using velero binary on PATH: %s\n", p)
		return p, nil
	}
	return downloadVelero(log)
}

// downloadVelero fetches the pinned velero CLI release for this host's arch
// and extracts the `velero` binary (the tarball lays it under
// velero-<version>-linux-<arch>/velero) into a temp dir.
func downloadVelero(log io.Writer) (string, error) {
	arch := runtime.GOARCH // amd64 | arm64
	url := fmt.Sprintf("https://github.com/vmware-tanzu/velero/releases/download/%[1]s/velero-%[1]s-linux-%[2]s.tar.gz", model.DefaultVeleroCLIVersion, arch)
	fmt.Fprintf(log, "downloading velero binary: %s\n", url)
	resp, err := http.Get(url)
	if err != nil {
		return "", fmt.Errorf("download velero: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download velero: HTTP %d from %s", resp.StatusCode, url)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("gunzip velero: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	dir, err := os.MkdirTemp("", "ckp-velero-")
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, "velero")
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read velero tar: %w", err)
		}
		if filepath.Base(hdr.Name) == "velero" && hdr.Typeflag == tar.TypeReg {
			f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(f, tr); err != nil { //nolint:gosec // pinned release asset
				f.Close()
				return "", err
			}
			f.Close()
			return out, nil
		}
	}
	return "", fmt.Errorf("`velero` binary not found inside %s", url)
}

// startRegistry starts `registry serve` backed by dataDir on addr, waits until it
// answers /v2/, and returns a stop func (safe to call >1x). Its config + log live
// in a throwaway temp dir (NOT in the bundle staging dir, which gets tarred) that
// stop() removes.
func startRegistry(bin, dataDir, addr string, log io.Writer) (func(), error) {
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp("", "ckp-bake-")
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(scratch, "registry.yml")
	logPath := filepath.Join(scratch, "registry.log")
	cfg := fmt.Sprintf("version: 0.1\nlog: { level: warn }\nstorage: { filesystem: { rootdirectory: %s } }\nhttp: { addr: %s }\n", absData, addr)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		os.RemoveAll(scratch)
		return nil, fmt.Errorf("write bake registry config: %w", err)
	}
	logf, _ := os.Create(logPath)
	cmd := exec.Command(bin, "serve", cfgPath)
	if logf != nil {
		cmd.Stdout, cmd.Stderr = logf, logf
	}
	if err := cmd.Start(); err != nil {
		if logf != nil {
			logf.Close()
		}
		os.RemoveAll(scratch)
		return nil, fmt.Errorf("start bake registry: %w", err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if logf != nil {
			logf.Close()
		}
		os.RemoveAll(scratch)
	}
	if err := waitHTTP("http://"+addr+"/v2/", 20*time.Second); err != nil {
		stop()
		return nil, fmt.Errorf("bake registry not ready on %s: %w", addr, err)
	}
	fmt.Fprintf(log, "bake registry up on %s\n", addr)
	return stop, nil
}

// mirrorWithCount runs mirror.Run and reports how many image repos the registry
// holds afterward (for the manifest / a sanity number in the log), plus whether
// the metrics-server chart+image actually landed.
//
// That second part matters because mirror.Run treats metrics-server as
// best-effort — it warns and continues rather than aborting the whole bake on
// a 404/401 (e.g. --from a consolidated registry that doesn't carry it). So
// o.WithMetricsServer (what was REQUESTED) is not the same as it having
// actually succeeded, and Manifest.MetricsServer must reflect the latter —
// otherwise a best-effort failure here silently becomes a manifest that
// claims the bundle carries it, and `bundle install` attempts the helm
// install against a chart that was never staged, straight back to the "not
// found" warn-spam that field exists specifically to prevent. Re-querying the
// registry's own catalog after the fact is the only way to know for sure.
func mirrorWithCount(o mirror.Options) (imageCount int, metricsServerOK bool, err error) {
	if err := mirror.Run(o); err != nil {
		return 0, false, err
	}
	log := o.Log
	if log == nil {
		log = io.Discard
	}
	repos := fetchCatalogRepos(o.To, log)
	metricsServerOK = metricsServerLanded(repos, o.WithMetricsServer)
	return len(repos), metricsServerOK, nil
}

// fetchCatalogRepos queries a registry's catalog and returns the FULL repo
// list, walking every page via the standard Link-header pagination (RFC
// 5988, `rel="next"`) the registry API uses. Pulled out of mirrorWithCount
// so the failure/parse-error paths are independently testable (via
// httptest) without a live bake registry.
//
// "Couldn't check" must not read as "didn't land": a query, status, or
// decode failure logs a WARN rather than silently returning an empty list
// that metricsServerLanded would then read as a genuine best-effort miss —
// exactly the false mismatch Manifest.MetricsServer exists to prevent, just
// moved one step earlier.
//
// Real bug, live 2026-08-18: this used to request a single page with a flat
// ?n=10000, reasoning "generous headroom, not exhaustive pagination" — but
// distribution/distribution v3.1.1 (the registry `bundle create` downloads
// today) HARD-CAPS n at 1000 and returns HTTP 400 (a JSON `errors` body, no
// `repositories` key) for anything above it. http.Get does not treat a 400
// as a Go error, and decoding that error body into a struct with only a
// Repositories field succeeds silently with an empty slice — so every bake
// against a v3.1.1 registry (i.e. every bake, since that's the release
// downloaded) read the catalog as empty, and Manifest.MetricsServer came out
// false EVERY TIME regardless of whether the mirror actually succeeded.
// Reproduced directly against a real registry:3.1.1 container. Real
// pagination (not a bigger single-page guess, which just moves the same bug
// to a different registry implementation's cap) plus an explicit status
// check closes both the immediate bug and the class of bug.
// catalogHTTPClient bounds each page request — the bare http.Get the
// original single-shot version of this function used has no deadline at
// all, and a hang there (a wedged local bake registry, a container in a
// bad state) previously meant one stuck request; now that this function
// makes up to maxCatalogPages of them, the same hang risk multiplies with
// no client-side timeout to bound it. 15s is generous for a query against
// ckpctl's own freshly-started local registry, on localhost.
var catalogHTTPClient = &http.Client{Timeout: 15 * time.Second}

// maxCatalogPages bounds the pagination walk itself — a registry (or a
// registry bug) that never stops sending a Link: rel="next" header would
// otherwise hang bundle create indefinitely with no way out, the same class
// of silent-forever failure this whole function exists to avoid. At 1000
// repos/page (see the ?n=1000 below) this allows up to 1,000,000 repos —
// far beyond any real bundle — before refusing to keep paginating.
const maxCatalogPages = 1000

// maxCatalogPageBytes bounds a single 200-OK page's body before it's handed
// to the JSON decoder — the 400 error-body path already limits its read (see
// io.LimitReader below); the success path didn't, so a page whose declared
// size (the ?n=1000 cap) is a few hundred KB at most had nothing capping an
// actually-oversized or malformed response from ballooning memory use
// (CWE-400, uncontrolled resource consumption). 8 MiB is generous headroom
// over any real 1000-repo page, not a realistic legitimate size.
const maxCatalogPageBytes = 8 << 20

func fetchCatalogRepos(to string, log io.Writer) []string {
	var all []string
	next := "http://" + to + "/v2/_catalog?n=1000"
	for page := 0; next != ""; page++ {
		if page >= maxCatalogPages {
			fmt.Fprintf(log, "WARN: bake registry's catalog at %s is still paginating after %d pages — refusing to follow it further (a registry bug, or something serving an endless Link header); cannot confirm whether metrics-server landed\n", to, maxCatalogPages)
			return nil
		}
		resp, herr := catalogHTTPClient.Get(next)
		if herr != nil {
			fmt.Fprintf(log, "WARN: could not query %s for the bake registry's catalog after mirroring (%v) — cannot confirm whether metrics-server landed; the manifest may understate what this bundle actually carries\n", to, herr)
			return nil
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			fmt.Fprintf(log, "WARN: bake registry's catalog query to %s returned HTTP %d (%s) — cannot confirm whether metrics-server landed; the manifest may understate what this bundle actually carries\n", to, resp.StatusCode, firstLine(string(body)))
			return nil
		}
		var cat struct {
			Repositories []string `json:"repositories"`
		}
		derr := json.NewDecoder(io.LimitReader(resp.Body, maxCatalogPageBytes)).Decode(&cat)
		link := resp.Header.Get("Link")
		resp.Body.Close()
		if derr != nil {
			fmt.Fprintf(log, "WARN: could not parse the bake registry's catalog response from %s (%v) — cannot confirm whether metrics-server landed; the manifest may understate what this bundle actually carries\n", to, derr)
			return nil
		}
		all = append(all, cat.Repositories...)
		var nerr error
		next, nerr = nextCatalogPage(to, link)
		if nerr != nil {
			fmt.Fprintf(log, "WARN: could not parse the bake registry's Link header from %s (%v) — cannot confirm whether metrics-server landed; the manifest may understate what this bundle actually carries\n", to, nerr)
			return nil
		}
	}
	return all
}

// nextCatalogPage resolves the registry API's Link response header (e.g.
// `</v2/_catalog?last=coredgeio%2Fkube-vip&n=1000>; rel="next"`) to the next
// page's full URL, or ("", nil) once the registry stops sending a rel="next"
// link-value at all (genuine last page).
//
// A Link header can carry several comma-separated link-values, each with its
// own rel (RFC 5988) — this walks all of them and uses only the one marked
// rel="next", rather than whichever link-value happens to appear first. A
// real distribution/distribution registry only ever emits a bare "next"
// (there's no earlier page concept to link "prev" to), so this doesn't
// change behavior against one; it just stops relying on that being true.
//
// A rel="next" link-value whose URL fails to parse is NOT the same as no
// rel="next" being present at all — treating both as ("", nil) silently
// truncated the catalog walk (indistinguishable from a genuine last page),
// which can make a repo that's actually on a later page look absent. The
// caller treats a non-nil error as a hard WARN + abort, matching every other
// failure mode in fetchCatalogRepos. Found in review.
func nextCatalogPage(to, link string) (string, error) {
	for _, part := range strings.Split(link, ",") {
		start := strings.IndexByte(part, '<')
		end := strings.IndexByte(part, '>')
		if start < 0 || end < 0 || end <= start {
			continue
		}
		if !strings.Contains(part[end:], `rel="next"`) {
			continue
		}
		u, err := url.Parse(part[start+1 : end])
		if err != nil {
			return "", fmt.Errorf("parse rel=%q next-page target %q: %w", "next", part[start+1:end], err)
		}
		return (&url.URL{Scheme: "http", Host: to, Path: u.Path, RawQuery: u.RawQuery}).String(), nil
	}
	return "", nil
}

// metricsServerLanded reports whether both the metrics-server image and chart
// repos are actually present in a registry catalog listing. Pulled out as a
// pure function (matching this package's existing style, e.g. defaultPackages
// / humanSize) so this specific piece of logic is unit-testable without a
// real registry — mirrorWithCount's own HTTP round trip is the untestable
// part, this membership check isn't.
func metricsServerLanded(repos []string, requested bool) bool {
	return requested && slices.Contains(repos, "coredgeio/metrics-server") && slices.Contains(repos, "coredgehelm/metrics-server")
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// defaultPackages are the OS deps gathered into the bundle so an airgapped node can
// satisfy the kube packages + kubeadm preflight from the local repo. iptables is a
// HARD dependency of the kubelet rpm/deb (`iptables >= 1.4.21`) and is NOT on a
// minimal RHEL/Ubuntu cloud image — without it the offline baseline install fails
// with "nothing provides iptables". conntrack(-tools) + socat cover kubeadm preflight.
// `dnf download --resolve` maps the `iptables` name to iptables-nft on RHEL 9.
//
// openssl is here for the CIS profile: the kubelet-serving CSR approver decodes
// each request and checks its SANs against the Node before approving, and it
// fails closed when openssl is absent — so a minimal image without the CLI
// would fail every CIS deploy and node add. Bundling it costs almost nothing
// and is the only way an airgapped node can get it (Copilot review).
//
// Exported as DefaultPackages so `bundle create --help` can render the real
// list instead of a second copy of it: the help text still advertised
// "socat,conntrack" long after iptables and openssl were added here, which told
// the operator the bundle carried less than it does (Copilot review).
func defaultPackages(os string) []string {
	if os == model.OSRHEL {
		return []string{"socat", "conntrack-tools", "iptables", "openssl"}
	}
	return []string{"socat", "conntrack", "iptables", "openssl"}
}

// primaryIP returns this host's primary non-loopback IPv4 — the address the node
// advertises to the cluster and serves its registry/repo on. Works offline (the
// UDP "connect" only consults the routing table; no packets are sent).
func primaryIP() (string, error) {
	if c, err := net.Dial("udp", "10.255.255.255:9"); err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.IP != nil && !a.IP.IsLoopback() {
			if v4 := a.IP.To4(); v4 != nil {
				return v4.String(), nil
			}
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() {
				return v4.String(), nil
			}
		}
	}
	return "", fmt.Errorf("could not auto-detect this node's IP; pass --node <ip>")
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// waitHTTP polls url until it returns any HTTP response or the timeout elapses.
func waitHTTP(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			resp.Body.Close()
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s", timeout)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func writeManifest(path string, m Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func readManifest(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read bundle manifest %s (is this a ckpctl bundle?): %w", path, err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse bundle manifest %s: %w", path, err)
	}
	return &m, nil
}

// tarDir gzip-tars the contents of dir into tarPath, shelling out to `tar`
// (universally present, fast on the ~GB registry tree).
func tarDir(dir, tarPath string) error {
	abs, err := filepath.Abs(tarPath)
	if err != nil {
		return err
	}
	return run(io.Discard, "tar", "-C", dir, "-czf", abs, ".")
}

func run(log io.Writer, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = log, log
	return cmd.Run()
}

// shq single-quotes s safely for POSIX shells. Prevents command injection when
// user-supplied values (e.g. --dir) are interpolated into bash scripts.
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runSudo runs a root shell script locally (sudo if not already root).
func runSudo(log io.Writer, script string) error {
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.Command("bash", "-c", script)
	} else {
		cmd = exec.Command("sudo", "bash", "-c", script)
	}
	cmd.Stdout, cmd.Stderr = log, log
	return cmd.Run()
}

func humanSize(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(u), 0
	for x := n / u; x >= u; x /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f%cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// firstLine trims s and returns just its first line, for a compact WARN
// alongside a potentially multi-line HTTP error body.
//
// s can be attacker-controlled (a registry's HTTP error body, verbatim from
// the wire) — stripping on '\n' alone isn't enough: a bare '\r' with no '\n'
// would sail through as part of "the first line" and, printed to a terminal
// that's tailing the log, overwrite/forge the line it's on; an embedded ANSI
// escape sequence could do worse. stripControlChars closes that (CWE-117,
// log/terminal injection).
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return stripControlChars(s)
}

// stripControlChars removes ASCII control characters (CR, ESC and other
// non-printable bytes below 0x20, plus DEL) from s.
func stripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// kubeBenchImages are the images `ckpctl cis-scan` needs present in the local
// registry to run on a disconnected site.
//
// Path-preserving (aquasec/kube-bench, not the flattened coredgeio naming)
// because cis.DefaultImage resolves the image as <registry>/aquasec/kube-bench,
// the same reason the velero images above are mirrored path-preserving.
//
// TWO tags on purpose. cis-scan has an --image escape hatch for naming a
// different kube-bench, and with only one tag in the registry that hatch is
// dead offline: the alternative the operator names is not there to pull.
func kubeBenchImages() []string {
	return []string{
		"docker.io/aquasec/kube-bench:" + model.DefaultKubeBenchTag,
		"docker.io/aquasec/kube-bench:" + model.DefaultKubeBenchAltTag,
	}
}

// StagedManifestPath is where `bundle install` leaves the manifest of the
// bundle it staged. Day-2 commands read it to answer "does this site actually
// carry X?" without re-deriving it from the registry.
func StagedManifestPath(dir string) string {
	if strings.TrimSpace(dir) == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, "ckp-bundle")
	}
	return filepath.Join(dir, manifestName)
}

// ManifestFromDir reads a staged bundle's manifest. A missing file is not an
// error the caller has to distinguish: dir may simply not be a staged bundle
// (an online cluster, or one deployed without one), so it returns nil, nil.
func ManifestFromDir(dir string) (*Manifest, error) {
	p := StagedManifestPath(dir)
	if _, err := os.Stat(p); err != nil {
		return nil, nil
	}
	return readManifest(p)
}

// DefaultPackages is defaultPackages for callers outside this package.
func DefaultPackages(os string) []string { return defaultPackages(os) }
