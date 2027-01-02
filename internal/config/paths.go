package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Directories that may hold a file the daemon writes as root on behalf of the
// configuration. Tests replace them with a temporary directory.
var (
	FRRConfigDirs = []string{"/etc/frr"}
	TraceFileDirs = []string{"/var/log/arca-firewall"}
)

// PathStat is what the path checks read from one file system entry.
type PathStat struct {
	Mode fs.FileMode
	UID  uint32
}

// The file system is reached only through these, so tests can describe
// ownership and modes that an unprivileged test process cannot create.
var (
	pathLstat    = func(path string) (PathStat, error) { return pathStat(os.Lstat(path)) }
	pathStatDir  = func(path string) (PathStat, error) { return pathStat(os.Stat(path)) }
	pathResolve  = filepath.EvalSymlinks
	pathOwnerUID = func() uint32 { return uint32(os.Geteuid()) }
)

func pathStat(info fs.FileInfo, err error) (PathStat, error) {
	if err != nil {
		return PathStat{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return PathStat{}, fmt.Errorf("cannot read the owner of %s", info.Name())
	}
	return PathStat{Mode: info.Mode(), UID: st.Uid}, nil
}

// trustedOwner accepts root, and the daemon's own user when the daemon does
// not run as root: a file that user owns cannot give it more privilege.
func trustedOwner(uid uint32) bool {
	return uid == 0 || uid == pathOwnerUID()
}

// untrustedWriteBits are the permission bits that let somebody other than the
// owner replace a file. A root daemon refuses group and other write access. An
// unprivileged daemon (development, tests) refuses only write access by
// others, because its user usually has a private group and a umask of 002.
func untrustedWriteBits() fs.FileMode {
	if pathOwnerUID() == 0 {
		return 0022
	}
	return 0002
}

func cleanAbsolutePath(path string) error {
	switch {
	case !filepath.IsAbs(path):
		return errors.New("must be an absolute path")
	case strings.ContainsAny(path, " \t\r\n"):
		return errors.New("must not contain whitespace")
	case filepath.Clean(path) != path:
		return errors.New(`must be a clean path without "..", "." or repeated slashes`)
	}
	return nil
}

// CheckCommandFile reports why the daemon must not execute path as root. The
// file has to be a regular executable that only root can replace: owned by
// root, not writable by group or others, not a symbolic link, and reached
// through directories with the same property. A missing file is reported with
// an error matching fs.ErrNotExist.
func CheckCommandFile(path string) error {
	if err := cleanAbsolutePath(path); err != nil {
		return err
	}
	st, err := pathLstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("does not exist: %w", fs.ErrNotExist)
		}
		return err
	}
	switch {
	case st.Mode&fs.ModeSymlink != 0:
		return errors.New("is a symbolic link; configure the file it points to")
	case !st.Mode.IsRegular():
		return errors.New("is not a regular file")
	case st.Mode.Perm()&0111 == 0:
		return errors.New("is not executable")
	case !trustedOwner(st.UID):
		return fmt.Errorf("is owned by uid %d, not by root", st.UID)
	case st.Mode.Perm()&untrustedWriteBits() != 0:
		return fmt.Errorf("is writable by group or others (mode %04o)", st.Mode.Perm())
	}
	dir, err := pathResolve(filepath.Dir(path))
	if err != nil {
		return err
	}
	return checkTrustedDirs(dir)
}

// checkTrustedDirs walks from dir up to the root. A sticky directory may be
// writable by others because only the owner of an entry can replace it there,
// and the entry below it is checked for its owner as well.
func checkTrustedDirs(dir string) error {
	for {
		st, err := pathStatDir(dir)
		if err != nil {
			return err
		}
		switch {
		case !st.Mode.IsDir():
			return fmt.Errorf("%s is not a directory", dir)
		case !trustedOwner(st.UID):
			return fmt.Errorf("directory %s is owned by uid %d, not by root", dir, st.UID)
		case st.Mode.Perm()&untrustedWriteBits() != 0 && st.Mode&fs.ModeSticky == 0:
			return fmt.Errorf("directory %s is writable by group or others (mode %04o)", dir, st.Mode.Perm())
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

// CheckOutputFile reports why the daemon must not write path as root. The file
// has to sit directly in one of dirs and, when it already exists, be a regular
// file rather than a symbolic link or a directory.
func CheckOutputFile(path string, dirs []string) error {
	if err := cleanAbsolutePath(path); err != nil {
		return err
	}
	allowed := false
	for _, dir := range dirs {
		allowed = allowed || filepath.Dir(path) == filepath.Clean(dir)
	}
	if !allowed {
		return fmt.Errorf("must be a file directly in %s", strings.Join(dirs, " or "))
	}
	st, err := pathLstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case st.Mode&fs.ModeSymlink != 0:
		return errors.New("is a symbolic link")
	case !st.Mode.IsRegular():
		return errors.New("is not a regular file")
	}
	return nil
}
