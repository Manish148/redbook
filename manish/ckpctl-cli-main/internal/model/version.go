package model

import (
	"fmt"
	"strconv"
	"strings"
)

// K8sVer is a parsed Kubernetes version (major.minor.patch).
type K8sVer struct {
	Major, Minor, Patch int
}

// ParseK8sVersion accepts forms like "1.34.3", "v1.34.3", "1.34.3-00",
// "1.34" and extracts major/minor/patch. Patch defaults to 0 when absent.
func ParseK8sVersion(s string) (K8sVer, error) {
	v := K8sVer{}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	// strip an apt-style "-00" suffix or any "+build" metadata.
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return v, fmt.Errorf("empty kubernetes version")
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return v, fmt.Errorf("invalid kubernetes version %q: need at least major.minor", s)
	}
	var err error
	if v.Major, err = strconv.Atoi(parts[0]); err != nil {
		return v, fmt.Errorf("invalid major in %q: %w", s, err)
	}
	if v.Minor, err = strconv.Atoi(parts[1]); err != nil {
		return v, fmt.Errorf("invalid minor in %q: %w", s, err)
	}
	if len(parts) >= 3 {
		// patch may carry trailing junk in odd inputs; take the leading int.
		if v.Patch, err = atoiLeading(parts[2]); err != nil {
			return v, fmt.Errorf("invalid patch in %q: %w", s, err)
		}
	}
	return v, nil
}

func atoiLeading(s string) (int, error) {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, fmt.Errorf("no leading digits in %q", s)
	}
	return strconv.Atoi(s[:end])
}

// String renders the canonical "vMAJOR.MINOR.PATCH" form kubeadm expects.
func (v K8sVer) String() string {
	return fmt.Sprintf("v%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// AtLeast reports whether v >= major.minor.
func (v K8sVer) AtLeast(major, minor int) bool {
	if v.Major != major {
		return v.Major > major
	}
	return v.Minor >= minor
}

// KubeadmAPIVersion follows the CKP auto-default: k8s minor >= 32 uses
// v1beta4, otherwise v1beta3.
func (v K8sVer) KubeadmAPIVersion() string {
	if v.AtLeast(1, 32) {
		return "v1beta4"
	}
	return "v1beta3"
}

// PauseVersion returns the pause image tag kubeadm expects, so the containerd
// sandbox_image matches (avoids the "inconsistent sandbox image" warning and a
// potential missing-tag sandbox failure): k8s >= 1.34 -> 3.10.1, >= 1.30 -> 3.10,
// else 3.9.
func (v K8sVer) PauseVersion() string {
	switch {
	case v.AtLeast(1, 34):
		return "3.10.1"
	case v.AtLeast(1, 30):
		return "3.10"
	default:
		return "3.9"
	}
}

// DefaultKubeVIPVersion is the kube-vip auto-default:
// k8s minor >= 34 -> v1.1.1, else v0.6.2. Falls back to v0.6.2 on parse error.
func DefaultKubeVIPVersion(k8sVersion string) string {
	v, err := ParseK8sVersion(k8sVersion)
	if err != nil {
		return "v0.6.2"
	}
	if v.AtLeast(1, 34) {
		return "v1.1.1"
	}
	return "v0.6.2"
}
