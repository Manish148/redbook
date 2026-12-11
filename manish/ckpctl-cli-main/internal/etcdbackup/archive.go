package etcdbackup

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
)

// snapshotEntry / pkiEntry / etcdImageEntry are the files a backup payload
// carries. Only three, not four: the old design also carried the etcd
// static-pod manifest verbatim for the bootstrap-from-backup restore path,
// but that path now templates a fresh manifest from the target node's own
// identity instead of replaying stale peer URLs from a different node/IP —
// see internal/deploy/clusterbackup.go's renderEtcdManifest.
//
// etcdImageEntry carries the same string Meta.EtcdImage used to (that field
// is gone — see meta.go). Found in review: the etcd image ref drove path C's
// bootstrap, which runs it as a host-networked static pod with host paths
// mounted, yet it was read from status.json — plaintext, unauthenticated,
// sitting right next to the encrypted payload it described. A principal with
// nothing more than the node's write-only S3 credential (no GPG key of any
// kind needed) could leave an existing, legitimate payload.gpg in place and
// simply write a status.json naming an attacker-controlled image, which
// path C would then run without ever having decrypted anything with that
// image's real backup. Sealing the image ref inside the tar this function
// packs — so it only exists post-decrypt, and is always the exact image the
// snapshot alongside it was actually taken with — closes exactly that gap:
// forging it now requires producing a whole new validly-encrypted payload,
// not just an S3 PUT of a text file.
const (
	snapshotEntry  = "snapshot.db"
	pkiEntry       = "pki.tar.gz"
	etcdImageEntry = "etcd-image.txt"
)

// Pack combines the etcd snapshot, the PKI tarball, and the etcd image ref
// into one payload, BEFORE encryption — a plain, uncompressed tar (the
// snapshot is already binary and the PKI tarball already gzip-compressed, so
// a second compression pass buys nothing and only costs CPU on every
// scheduled tick).
func Pack(snapshotDB, pkiTarball []byte, etcdImage string) ([]byte, error) {
	if len(snapshotDB) == 0 {
		return nil, fmt.Errorf("pack: empty etcd snapshot")
	}
	if len(pkiTarball) == 0 {
		return nil, fmt.Errorf("pack: empty PKI tarball")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct {
		name string
		data []byte
	}{
		{snapshotEntry, snapshotDB},
		{pkiEntry, pkiTarball},
		{etcdImageEntry, []byte(etcdImage)},
	} {
		if len(f.data) == 0 {
			continue // etcdImage is the only ever-optional entry (backup taken by a build that couldn't discover it)
		}
		hdr := &tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data))}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("pack: write %s header: %w", f.name, err)
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, fmt.Errorf("pack: write %s: %w", f.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("pack: close: %w", err)
	}
	return buf.Bytes(), nil
}

// Unpack reverses Pack. Errors if either the snapshot or the PKI tarball is
// missing — a partial payload (e.g. corruption, or a caller that packed
// something else) must never be silently treated as a valid backup.
// etcdImage is returned empty, not an error, when absent — true for any
// backup packed before this field existed, or by a caller that genuinely
// couldn't discover the image (e.g. --backup-file's local, metadata-free
// path); callers needing it (path C bootstrap) already reject an empty value
// themselves, with a message pointing at --etcd-image.
func Unpack(payload []byte) (snapshotDB, pkiTarball []byte, etcdImage string, err error) {
	tr := tar.NewReader(bytes.NewReader(payload))
	for {
		hdr, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return nil, nil, "", fmt.Errorf("unpack: %w", terr)
		}
		data, rerr := io.ReadAll(tr)
		if rerr != nil {
			return nil, nil, "", fmt.Errorf("unpack: read %s: %w", hdr.Name, rerr)
		}
		switch hdr.Name {
		case snapshotEntry:
			snapshotDB = data
		case pkiEntry:
			pkiTarball = data
		case etcdImageEntry:
			etcdImage = string(data)
		}
	}
	if len(snapshotDB) == 0 {
		return nil, nil, "", fmt.Errorf("unpack: payload has no %s entry", snapshotEntry)
	}
	if len(pkiTarball) == 0 {
		return nil, nil, "", fmt.Errorf("unpack: payload has no %s entry", pkiEntry)
	}
	return snapshotDB, pkiTarball, etcdImage, nil
}
