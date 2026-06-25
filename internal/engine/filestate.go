// Package engine evaluates observed node file state against compliance rules.
//
// The engine is deliberately standard-agnostic: it knows how to probe a file's
// existence, permissions, ownership, content hash, semantic content keys, and a
// directory's children, and how to compare those against a policy.Rule. The mapping
// from a compliance standard (e.g. CIS) to concrete files lives entirely in the
// policy, not here.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sort"
	"strconv"
	"syscall"
)

// FileState is the observed state of a target on the node filesystem.
type FileState struct {
	Path   string
	Exists bool
	IsDir  bool
	Mode   os.FileMode // permission bits only
	UID    uint32
	GID    uint32
	Owner  string // resolved username, or "" if unresolved
	Group  string // resolved group name, or "" if unresolved
	SHA256 string // hex content hash for regular files
	Size   int64  // file size in bytes
	// HashSkipped is set when the file was too large to hash (see maxHashBytes).
	HashSkipped bool
	Children    []string
	// ChildrenTruncated is set when a directory had more entries than maxDirEntries,
	// so Children holds only a bounded prefix.
	ChildrenTruncated bool
}

// Resource caps bound the work an attacker can induce by manipulating watched files.
const (
	// maxHashBytes is the largest file the prober will SHA-256; larger files are
	// flagged rather than hashed.
	maxHashBytes = 50 << 20 // 50 MiB
	// maxDirEntries bounds how many directory entries the prober reads.
	maxDirEntries = 10000
)

// Prober reads file state from a filesystem. It is an interface so the evaluator can
// be tested without touching the real filesystem.
type Prober interface {
	Probe(path string) (FileState, error)
}

// FSProber probes the real filesystem and resolves uid/gid to names.
type FSProber struct {
	resolver *idResolver
}

// NewFSProber returns a Prober backed by the OS filesystem.
func NewFSProber() *FSProber {
	return &FSProber{resolver: newIDResolver()}
}

// Probe stats path and, for regular files, computes its SHA-256 (up to a size cap).
// For directories it records sorted child basenames (up to a count cap). A
// non-existent path yields FileState{Exists:false} and a nil error; only unexpected
// I/O errors are returned.
func (p *FSProber) Probe(path string) (FileState, error) {
	st := FileState{Path: path}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	st.Exists = true
	st.Mode = info.Mode().Perm()
	st.IsDir = info.IsDir()
	st.Size = info.Size()

	if sys, ok := info.Sys().(*syscall.Stat_t); ok {
		st.UID = sys.Uid
		st.GID = sys.Gid
		st.Owner = p.resolver.user(sys.Uid)
		st.Group = p.resolver.group(sys.Gid)
	}

	switch {
	case st.IsDir:
		children, truncated, err := readChildren(path)
		if err != nil {
			return st, err
		}
		st.Children = children
		st.ChildrenTruncated = truncated
	case info.Mode().IsRegular():
		if st.Size > maxHashBytes {
			st.HashSkipped = true
			break
		}
		sum, oversize, err := hashFile(path)
		if err != nil {
			return st, err
		}
		if oversize {
			// The file grew past the cap between the stat above and the read (TOCTOU);
			// treat it as oversized rather than hashing an unbounded amount.
			st.HashSkipped = true
			break
		}
		st.SHA256 = sum
	}
	return st, nil
}

// readChildren returns up to maxDirEntries+1 sorted child names. The boolean is true
// when the directory had more entries than the cap (so the result is a bounded
// prefix), letting the engine flag an anomalously large directory without scanning it
// in full.
func readChildren(path string) ([]string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	names, err := f.Readdirnames(maxDirEntries + 1)
	if err != nil && err != io.EOF {
		return nil, false, err
	}
	truncated := false
	if len(names) > maxDirEntries {
		names = names[:maxDirEntries]
		truncated = true
	}
	sort.Strings(names)
	return names, truncated, nil
}

// hashFile streams the file through SHA-256, bounded by maxHashBytes so a file that
// grew past the cap after it was stat'd cannot drive an unbounded read. It returns
// oversize=true (and no hash) when the file exceeds the cap.
func hashFile(path string) (sum string, oversize bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxHashBytes+1))
	if err != nil {
		return "", false, err
	}
	if n > maxHashBytes {
		return "", true, nil
	}
	return hex.EncodeToString(h.Sum(nil)), false, nil
}

// numericOrName returns the value formatted for display: the resolved name if known,
// otherwise the numeric id.
func numericOrName(name string, id uint32) string {
	if name != "" {
		return name
	}
	return strconv.FormatUint(uint64(id), 10)
}
