package gather

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// TrimRPMs removes from dir every downloaded rpm whose package NAME appears in
// baselineFile (packages the target node image already has), then restores the
// minimal set the remaining rpms still need: same-source sibling packages pin
// EXACT versions (e.g. device-mapper-event requires `device-mapper =
// 9:1.02.206-2.el9_7.2`), so if a kept rpm requires a trimmed name at a version
// the image's installed copy cannot satisfy, that rpm must ship after all.
//
// baselineFile format, one package per line, either:
//
//	NAME                          (name-only — legacy; restores conservatively)
//	NAME EPOCH:VERSION-RELEASE    (from: rpm -qa --qf '%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}\n',
//	                               "(none)" epochs are normalized to 0)
//
// With name-only lines the installed version is unknown, so any versioned
// require on a trimmed name restores it (correct but keeps more than needed).
func TrimRPMs(dir, baselineFile string, log io.Writer) error {
	base, err := parseBaseline(baselineFile)
	if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.rpm"))
	if err != nil {
		return err
	}

	type rpmPkg struct {
		file string
		name string
		reqs []versionedReq
	}
	var kept, trimmed []*rpmPkg
	for _, f := range files {
		name, reqs, err := readRPMHeader(f)
		if err != nil {
			fmt.Fprintf(log, "trim: skip unreadable %s: %v\n", filepath.Base(f), err)
			continue
		}
		p := &rpmPkg{file: f, name: name, reqs: reqs}
		if _, onImage := base[name]; onImage {
			trimmed = append(trimmed, p)
		} else {
			kept = append(kept, p)
		}
	}

	// Restore loop: a restored rpm brings its own requires, so iterate to a fixpoint.
	var restored []string
	for changed := true; changed; {
		changed = false
		for _, k := range kept {
			for _, rq := range k.reqs {
				imgEVR, onImage := base[rq.name]
				if !onImage {
					continue // requirement on something we ship or the resolver handles
				}
				if imgEVR != "" && evrSatisfies(imgEVR, rq.op, rq.evr) {
					continue // the image's installed copy satisfies it
				}
				for i := 0; i < len(trimmed); i++ {
					if trimmed[i].name != rq.name {
						continue
					}
					p := trimmed[i]
					trimmed = append(trimmed[:i], trimmed[i+1:]...)
					kept = append(kept, p)
					restored = append(restored, fmt.Sprintf("%s (needed by %s: %s %s %s)",
						filepath.Base(p.file), k.name, rq.name, rq.op, rq.evr))
					changed = true
					i--
				}
			}
		}
	}

	for _, p := range trimmed {
		if err := os.Remove(p.file); err != nil {
			return fmt.Errorf("trim %s: %w", p.file, err)
		}
	}
	fmt.Fprintf(log, "trimmed %d rpm(s) already present on the target image (baseline: %s)\n", len(trimmed), baselineFile)
	for _, r := range restored {
		fmt.Fprintf(log, "  restored %s\n", r)
	}
	if len(restored) > 0 {
		fmt.Fprintf(log, "restored %d rpm(s) whose required version the image cannot satisfy\n", len(restored))
	}
	return nil
}

// versionedReq is an explicit versioned dependency (`name op epoch:ver-rel`)
// from an rpm header. Unversioned and library/file requires don't constrain the
// trim and are not represented.
type versionedReq struct {
	name string
	op   string // = >= > <= <
	evr  string
}

// readRPMHeader shells out to rpm (present on any dnf/yum gather host) for the
// package name and its versioned requires.
func readRPMHeader(file string) (string, []versionedReq, error) {
	out, err := exec.Command("rpm", "-qp", "--qf", "%{NAME}", file).Output()
	if err != nil {
		return "", nil, fmt.Errorf("rpm -qp %s: %w", file, err)
	}
	name := strings.TrimSpace(string(out))
	req, err := exec.Command("rpm", "-qp", "--requires", file).Output()
	if err != nil {
		return "", nil, fmt.Errorf("rpm -qp --requires %s: %w", file, err)
	}
	return name, parseRequires(string(req)), nil
}

// parseRequires extracts `name op version` triples; anything else (library
// sonames, rpmlib(), rich deps) is ignored.
func parseRequires(s string) []versionedReq {
	var reqs []versionedReq
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 {
			continue
		}
		switch f[1] {
		case "=", ">=", ">", "<=", "<":
			reqs = append(reqs, versionedReq{name: f[0], op: f[1], evr: f[2]})
		}
	}
	return reqs
}

// parseBaseline reads the baseline file into name -> EVR ("" when name-only).
func parseBaseline(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("pkg baseline: %w", err)
	}
	defer f.Close()
	m := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		name := fields[0]
		if name == "gpg-pubkey" {
			continue // rpm -qa pseudo-packages
		}
		evr := ""
		if len(fields) > 1 {
			evr = strings.Replace(fields[1], "(none):", "0:", 1)
		}
		m[name] = evr
	}
	return m, sc.Err()
}

// ---- RPM EVR comparison (stdlib-only rpmvercmp) --------------------------------

// evrSatisfies reports whether an installed EVR satisfies `op wantEVR` under RPM
// dependency-matching rules (release ignored when the constraint omits it).
func evrSatisfies(have, op, want string) bool {
	he, hv, hr := splitEVR(have)
	we, wv, wr := splitEVR(want)
	c := compareInt(he, we)
	if c == 0 {
		c = rpmVerCmp(hv, wv)
	}
	if c == 0 && wr != "" { // constraint without a release matches any release
		c = rpmVerCmp(hr, wr)
	}
	switch op {
	case "=":
		return c == 0
	case ">=":
		return c >= 0
	case ">":
		return c > 0
	case "<=":
		return c <= 0
	case "<":
		return c < 0
	}
	return false
}

// splitEVR splits "epoch:version-release" (epoch and release optional).
func splitEVR(s string) (epoch int, ver, rel string) {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		epoch, _ = strconv.Atoi(s[:i])
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// rpmVerCmp implements rpm's version segment comparison (numeric segments as
// numbers, alpha segments lexically, numeric > alpha, `~` sorts lowest, `^`
// sorts above an ended string but below any further segment).
func rpmVerCmp(a, b string) int {
	ai, bi := 0, 0
	for ai < len(a) || bi < len(b) {
		for ai < len(a) && !isAlnum(a[ai]) && a[ai] != '~' && a[ai] != '^' {
			ai++
		}
		for bi < len(b) && !isAlnum(b[bi]) && b[bi] != '~' && b[bi] != '^' {
			bi++
		}
		aTilde := ai < len(a) && a[ai] == '~'
		bTilde := bi < len(b) && b[bi] == '~'
		if aTilde || bTilde {
			if !bTilde {
				return -1
			}
			if !aTilde {
				return 1
			}
			ai++
			bi++
			continue
		}
		aCaret := ai < len(a) && a[ai] == '^'
		bCaret := bi < len(b) && b[bi] == '^'
		if aCaret || bCaret {
			switch {
			case aCaret && bCaret:
				ai++
				bi++
				continue
			case aCaret: // a continues past b's end -> newer; but older than a real segment
				if bi == len(b) {
					return 1
				}
				return -1
			default:
				if ai == len(a) {
					return -1
				}
				return 1
			}
		}
		if ai == len(a) || bi == len(b) {
			switch {
			case ai == len(a) && bi == len(b):
				return 0
			case ai == len(a):
				return -1
			}
			return 1
		}
		// grab the next all-digit or all-alpha segment from each
		aStart, bStart := ai, bi
		digits := isDigit(a[ai])
		if digits {
			for ai < len(a) && isDigit(a[ai]) {
				ai++
			}
			for bi < len(b) && isDigit(b[bi]) {
				bi++
			}
		} else {
			for ai < len(a) && isAlpha(a[ai]) {
				ai++
			}
			for bi < len(b) && isAlpha(b[bi]) {
				bi++
			}
		}
		as, bs := a[aStart:ai], b[bStart:bi]
		if bs == "" { // segment types differ: numeric beats alpha
			if digits {
				return 1
			}
			return -1
		}
		if digits {
			as, bs = strings.TrimLeft(as, "0"), strings.TrimLeft(bs, "0")
			if len(as) != len(bs) {
				if len(as) > len(bs) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(as, bs); c != 0 {
			return c
		}
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }
