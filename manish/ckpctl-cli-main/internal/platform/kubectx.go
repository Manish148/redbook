package platform

import (
	"fmt"
	"os"
	"strings"

	"github.com/coredgeio/ckpctl/internal/model"
	"github.com/coredgeio/ckpctl/internal/runner"
)

// kubectx is the one place that decides WHERE kubectl runs.
//
// Everything `ckpctl platform` does is an ordinary Kubernetes call: read the
// status, apply a document, restart a Deployment. Until now all of it went
// through ssh to a control-plane node, so that the node's own
// /etc/kubernetes/admin.conf could be used. That is a sensible default for the
// rest of ckpctl, which installs Kubernetes onto bare machines and has no API to
// talk to yet — but for this command set it is only a habit, and it costs three
// things:
//
//   - It needs a route to the NODES, not just to the API. A runner that can
//     reach a cluster's public endpoint perfectly well cannot deploy to it. That
//     is not hypothetical: the runners available to us reach the dev cluster's
//     API and cannot reach its machines at all.
//   - It needs an ssh key for every machine in order to run read-only calls. A
//     kubeconfig can be scoped to a namespace and a verb set and revoked in one
//     command; a key to every control-plane node is the cluster, its data and
//     its certificates.
//   - It is attributable to nobody. Acting through a node's built-in
//     administrator credential looks identical in the audit log to any other
//     administrative action.
//
// So: pass a kubeconfig and the calls happen here, against the API. Pass none
// and the old ssh path is used unchanged — which still matters, because it is
// the only path that works when the API is unreachable or the cluster is broken.
type kubectx struct {
	run        *runner.Runner
	master     model.Node
	kubeconfig string // non-empty selects local mode

	// staged collects the local files stage() wrote, so cleanupStaged can remove
	// them from Go rather than trusting a shell command to run. A pointer
	// because kubectx is passed by value everywhere.
	staged *[]string
}

// newKubectx resolves how to talk to the cluster. A kubeconfig makes the master
// optional, which is the point: a cluster config that lists no machines is
// perfectly usable when nothing needs to be run on one.
func newKubectx(cfg *model.Config, run *runner.Runner, kubeconfig string) (kubectx, error) {
	if kubeconfig != "" {
		if _, err := os.Stat(kubeconfig); err != nil {
			return kubectx{}, fmt.Errorf("--kubeconfig %s: %w", kubeconfig, err)
		}
		return kubectx{run: run, kubeconfig: kubeconfig, staged: &[]string{}}, nil
	}
	master, err := controlPlane(cfg)
	if err != nil {
		return kubectx{}, err
	}
	return kubectx{run: run, master: master, staged: &[]string{}}, nil
}

func (k kubectx) isLocal() bool { return k.kubeconfig != "" }

// where names the connection in messages, so a log always says which cluster
// was touched and how.
func (k kubectx) where() string {
	if k.isLocal() {
		return "the API, using " + k.kubeconfig
	}
	return k.master.Name + " over ssh"
}

// do runs a kubectl command and returns its result.
func (k kubectx) do(cmd string) (runner.Result, error) {
	if k.isLocal() {
		// Exported rather than passed as --kubeconfig on each call: these
		// commands contain pipelines of two kubectl invocations, and a flag
		// would have to be threaded onto both. An env var covers whatever the
		// command happens to run.
		return k.run.Local("export KUBECONFIG=" + shellQuote(k.kubeconfig) + "\n" + cmd)
	}
	return k.run.Sudo(k.master, nodePrelude+"\n"+cmd)
}

// stage puts a document where the kubectl from do() can read it, and returns
// that path.
//
// Removal is belt AND braces: the commands themselves end with `rm -f`, and
// every local file is also recorded for cleanupStaged. Relying on the shell
// alone was wrong in the case that matters most — under --dry-run the command is
// printed and never executed, so the `rm` never ran, and a dry run (the one mode
// that promises to change nothing) left six real files behind, including the
// registry credential with the password in plain text and the admin seed.
// Found in review.
func (k kubectx) stage(doc []byte, name string) (string, error) {
	if k.isLocal() {
		f, err := os.CreateTemp("", "ckp-platform-"+name+"-*.yaml")
		if err != nil {
			return "", err
		}
		defer f.Close()
		if k.staged != nil {
			*k.staged = append(*k.staged, f.Name())
		}
		// 0600, not the 0644 the remote path uses: on a shared runner /tmp is
		// readable by every other job on the machine, and one of these
		// documents is a registry credential.
		if err := f.Chmod(0o600); err != nil {
			return "", err
		}
		if _, err := f.Write(doc); err != nil {
			return "", err
		}
		return f.Name(), nil
	}
	remote := "/tmp/ckp-platform-" + name + ".yaml"
	// 0600, matching the local branch above and for the same reason: the
	// documents staged here include a dockerconfigjson registry credential and
	// the bootstrap admin password, and /tmp on a control-plane node is readable
	// by every local user and every privileged container. The local path was
	// already 0600 with a comment explaining why; the remote path used 0644 and
	// contradicted it. Found in review.
	if _, err := k.run.UploadBytes(k.master, doc, remote, "0600", true); err != nil {
		return "", err
	}
	return remote, nil
}

// safeName turns a description into something usable in a filename.
func safeName(what string) string {
	return strings.NewReplacer(" ", "-", "/", "-").Replace(strings.ToLower(what))
}

// cleanupStaged removes every local file stage() created. Callers defer it, so
// it runs on success, on error and under --dry-run alike.
//
// Only the local branch is tracked: the remote branch writes to the node, where
// the command's own `rm -f` is the only thing that can reach it.
func (k kubectx) cleanupStaged() {
	if k.staged == nil {
		return
	}
	for _, p := range *k.staged {
		_ = os.Remove(p)
	}
	*k.staged = nil
}
