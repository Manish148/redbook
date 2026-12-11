package platform

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// allVMBackendCRDs is everything ckp-vm-operator, ckp-snapshot-operator and ckp-image-operator watch (NGCO-650).
var allVMBackendCRDs = []string{
	"virtualmachines.kubevirt.io",
	"virtualmachineinstances.kubevirt.io",
	"datavolumes.cdi.kubevirt.io",
	"virtualmachinesnapshots.snapshot.kubevirt.io",
	"virtualmachinerestores.snapshot.kubevirt.io",
	"virtualmachinesnapshotcontents.snapshot.kubevirt.io",
}

// stubKubectl puts a fake kubectl on PATH; only local (kubeconfig) mode runs commands through a shell that sees it.
func stubKubectl(t *testing.T, presentCRDs ...string) string {
	t.Helper()
	bin := t.TempDir()
	var arms strings.Builder
	for _, crd := range presentCRDs {
		arms.WriteString("    " + crd + ") echo customresourcedefinition.apiextensions.k8s.io/" + crd + " ;;\n")
	}
	script := "#!/bin/sh\n" +
		"case \"$1 $2\" in\n" +
		"  'get crd') case \"$3\" in\n" + arms.String() + "    *) exit 0 ;;\n    esac ;;\n" +
		"  'get deploy') echo deployment.apps/cert-manager ;;\n" +
		"  'get sc') echo standard ;;\n" +
		"  'get nodes') printf 'worker-1\\t\\tTrue\\t\\n' ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return bin
}

func runPreflight(t *testing.T) (string, error) {
	t.Helper()
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	run := runner.New(cfg)
	var out bytes.Buffer
	run.Log = &out
	err := Preflight(cfg, run, kubeconfig, &out)
	return out.String(), err
}

// Pins the fix, not the bug: before this check existed, this exact cluster shape passed preflight clean.
func TestPreflightRefusesWithoutKubeVirtOrCDI(t *testing.T) {
	stubKubectl(t) // no CRDs present at all
	out, err := runPreflight(t)
	if err == nil {
		t.Fatal("preflight passed on a cluster with neither KubeVirt nor CDI installed")
	}
	for _, want := range allVMBackendCRDs {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not name %s:\n%v", want, err)
		}
	}
	if !strings.Contains(err.Error(), "ckpctl addon install kubevirt") {
		t.Errorf("refusal does not point at `ckpctl addon install kubevirt`:\n%v", err)
	}
	if !strings.Contains(err.Error(), "ckpctl addon install cdi") {
		t.Errorf("refusal does not point at `ckpctl addon install cdi`:\n%v", err)
	}
	_ = out
}

// vm-operator watches VirtualMachine and VirtualMachineInstance separately — both must be checked, not just one.
func TestPreflightRefusesOnMissingVMInstanceAlone(t *testing.T) {
	present := []string{
		"virtualmachines.kubevirt.io", "datavolumes.cdi.kubevirt.io",
		"virtualmachinesnapshots.snapshot.kubevirt.io", "virtualmachinerestores.snapshot.kubevirt.io",
		"virtualmachinesnapshotcontents.snapshot.kubevirt.io",
	} // everything except VirtualMachineInstance
	stubKubectl(t, present...)
	_, err := runPreflight(t)
	if err == nil {
		t.Fatal("preflight passed with virtualmachineinstances.kubevirt.io still missing")
	}
	if !strings.Contains(err.Error(), "virtualmachineinstances.kubevirt.io") {
		t.Errorf("refusal does not name virtualmachineinstances.kubevirt.io:\n%v", err)
	}
}

// ckp-snapshot-operator watches snapshot.kubevirt.io, not virtualmachines.kubevirt.io — installing only KubeVirt's VM CRDs must still refuse.
func TestPreflightRefusesWithoutSnapshotCRDs(t *testing.T) {
	stubKubectl(t, "virtualmachines.kubevirt.io", "virtualmachineinstances.kubevirt.io", "datavolumes.cdi.kubevirt.io")
	_, err := runPreflight(t)
	if err == nil {
		t.Fatal("preflight passed with the snapshot.kubevirt.io CRDs still missing")
	}
	for _, want := range []string{
		"virtualmachinesnapshots.snapshot.kubevirt.io",
		"virtualmachinerestores.snapshot.kubevirt.io",
		"virtualmachinesnapshotcontents.snapshot.kubevirt.io",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not name %s:\n%v", want, err)
		}
	}
}

// vm-operator and image-operator both watch DataVolume — the rest present is not enough on its own.
func TestPreflightRefusesWithoutDataVolume(t *testing.T) {
	stubKubectl(t, "virtualmachines.kubevirt.io", "virtualmachineinstances.kubevirt.io",
		"virtualmachinesnapshots.snapshot.kubevirt.io", "virtualmachinerestores.snapshot.kubevirt.io",
		"virtualmachinesnapshotcontents.snapshot.kubevirt.io")
	_, err := runPreflight(t)
	if err == nil {
		t.Fatal("preflight passed with datavolumes.cdi.kubevirt.io still missing")
	}
	if !strings.Contains(err.Error(), "datavolumes.cdi.kubevirt.io") {
		t.Errorf("refusal does not name the still-missing CRD:\n%v", err)
	}
}

// cdis.cdi.kubevirt.io is CDI's own resource and can exist before DataVolume does — checking it would pass a still-broken cluster.
func TestPreflightChecksDataVolumeNotItsLookalike(t *testing.T) {
	stubKubectl(t, "virtualmachines.kubevirt.io", "virtualmachineinstances.kubevirt.io", "cdis.cdi.kubevirt.io")
	_, err := runPreflight(t)
	if err == nil {
		t.Fatal("preflight passed when only CDI's own CRD (not DataVolume) is present")
	}
	if !strings.Contains(err.Error(), "datavolumes.cdi.kubevirt.io") {
		t.Errorf("refusal does not name datavolumes.cdi.kubevirt.io:\n%v", err)
	}
}

func TestPreflightPassesWithEverythingInstalled(t *testing.T) {
	// The measured entries of platformPrereqs as well: preflight refuses on
	// those too, and a stub carrying only the six here would fail this test for
	// a reason that has nothing to do with KubeVirt or CDI. Derived from the
	// table rather than listed, so an entry added there does not break this.
	present := append([]string(nil), allVMBackendCRDs...)
	for _, pr := range platformPrereqs {
		if pr.fatal {
			present = append(present, pr.crd)
		}
	}
	stubKubectl(t, present...)
	out, err := runPreflight(t)
	if err != nil {
		t.Fatalf("preflight refused with every CRD present: %v\n%s", err, out)
	}
	if strings.Contains(out, "FAIL") {
		t.Errorf("a clean cluster produced a FAIL line:\n%s", out)
	}
}
