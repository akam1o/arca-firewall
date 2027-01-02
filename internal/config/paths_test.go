package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakePaths replaces the file system seen by the path checks. The daemon is
// taken to run as root, so only uid 0 is trusted.
func fakePaths(t *testing.T, files map[string]PathStat, links map[string]string) {
	t.Helper()
	lstat, stat, resolve, owner := pathLstat, pathStatDir, pathResolve, pathOwnerUID
	t.Cleanup(func() { pathLstat, pathStatDir, pathResolve, pathOwnerUID = lstat, stat, resolve, owner })
	look := func(path string) (PathStat, error) {
		st, ok := files[path]
		if !ok {
			return PathStat{}, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
		}
		return st, nil
	}
	pathLstat, pathStatDir = look, look
	pathResolve = func(path string) (string, error) {
		if target, ok := links[path]; ok {
			return target, nil
		}
		return path, nil
	}
	pathOwnerUID = func() uint32 { return 0 }
}

func rootDir() PathStat { return PathStat{Mode: fs.ModeDir | 0755} }

func frrTree() map[string]PathStat {
	return map[string]PathStat{
		"/":                           rootDir(),
		"/usr":                        rootDir(),
		"/usr/lib":                    rootDir(),
		"/usr/lib/frr":                rootDir(),
		"/usr/lib/frr/frr-reload.py":  {Mode: 0755},
		"/usr/lib/frr/frr-reload":     {Mode: fs.ModeSymlink | 0777},
		"/usr/lib/frr/notes.txt":      {Mode: 0644},
		"/usr/lib/frr/user-owned":     {Mode: 0755, UID: 1000},
		"/usr/lib/frr/group-writable": {Mode: 0775},
		"/usr/lib/frr/world-writable": {Mode: 0757},
		"/usr/lib/frr/fifo":           {Mode: fs.ModeNamedPipe | 0755},
	}
}

func TestCheckCommandFileAcceptsRootOwnedExecutable(t *testing.T) {
	fakePaths(t, frrTree(), nil)
	if err := CheckCommandFile("/usr/lib/frr/frr-reload.py"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckCommandFileRejections(t *testing.T) {
	for _, tc := range []struct {
		name, path, want string
		edit             func(files map[string]PathStat)
	}{
		{name: "relative path", path: "frr-reload.py", want: "absolute path"},
		{name: "parent reference", path: "/usr/lib/frr/../frr/frr-reload.py", want: `".."`},
		{name: "whitespace", path: "/usr/lib/frr/frr reload.py", want: "whitespace"},
		{name: "missing file", path: "/usr/lib/frr/absent", want: "does not exist"},
		{name: "symbolic link", path: "/usr/lib/frr/frr-reload", want: "symbolic link"},
		{name: "directory", path: "/usr/lib/frr", want: "not a regular file"},
		{name: "special file", path: "/usr/lib/frr/fifo", want: "not a regular file"},
		{name: "not executable", path: "/usr/lib/frr/notes.txt", want: "not executable"},
		{name: "owned by another user", path: "/usr/lib/frr/user-owned", want: "owned by uid 1000"},
		{name: "group writable", path: "/usr/lib/frr/group-writable", want: "writable by group or others"},
		{name: "world writable", path: "/usr/lib/frr/world-writable", want: "writable by group or others"},
		{name: "directory owned by another user", path: "/usr/lib/frr/frr-reload.py", want: "directory /usr/lib/frr is owned by uid 1000",
			edit: func(files map[string]PathStat) { files["/usr/lib/frr"] = PathStat{Mode: fs.ModeDir | 0755, UID: 1000} }},
		{name: "directory writable by group", path: "/usr/lib/frr/frr-reload.py", want: "directory /usr/lib is writable by group or others",
			edit: func(files map[string]PathStat) { files["/usr/lib"] = PathStat{Mode: fs.ModeDir | 0775} }},
		{name: "directory writable by others", path: "/usr/lib/frr/frr-reload.py", want: "directory /usr is writable by group or others",
			edit: func(files map[string]PathStat) { files["/usr"] = PathStat{Mode: fs.ModeDir | 0777} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := frrTree()
			if tc.edit != nil {
				tc.edit(files)
			}
			fakePaths(t, files, nil)
			err := CheckCommandFile(tc.path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CheckCommandFile(%q) = %v, want %q", tc.path, err, tc.want)
			}
		})
	}
}

func TestCheckCommandFileReportsMissingFileAsNotExist(t *testing.T) {
	fakePaths(t, frrTree(), nil)
	if err := CheckCommandFile("/usr/lib/frr/absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing command: %v", err)
	}
	if err := CheckCommandFile("/usr/lib/frr/notes.txt"); errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("existing command reported as missing: %v", err)
	}
}

func TestCheckCommandFileFollowsSymlinkedDirectoryToItsRealOwner(t *testing.T) {
	files := frrTree()
	files["/opt"] = rootDir()
	files["/opt/helper"] = rootDir()
	files["/opt/helper/verdict"] = PathStat{Mode: 0755}
	files["/home"] = rootDir()
	files["/home/alice"] = PathStat{Mode: fs.ModeDir | 0755, UID: 1000}
	files["/home/alice/helper"] = rootDir()
	// /opt/helper is a link into a home directory whose owner can swap the
	// target directory for another one.
	fakePaths(t, files, map[string]string{"/opt/helper": "/home/alice/helper"})
	err := CheckCommandFile("/opt/helper/verdict")
	if err == nil || !strings.Contains(err.Error(), "directory /home/alice is owned by uid 1000") {
		t.Fatalf("symlinked directory: %v", err)
	}
}

func TestCheckCommandFileStickyDirectoryNeedsTrustedEntryBelow(t *testing.T) {
	files := map[string]PathStat{
		"/":                  rootDir(),
		"/tmp":               {Mode: fs.ModeDir | fs.ModeSticky | 0777},
		"/tmp/root":          rootDir(),
		"/tmp/root/verdict":  {Mode: 0755},
		"/tmp/alice":         {Mode: fs.ModeDir | 0755, UID: 1000},
		"/tmp/alice/verdict": {Mode: 0755},
		"/tmp/verdict":       {Mode: 0755, UID: 1000},
	}
	fakePaths(t, files, nil)
	if err := CheckCommandFile("/tmp/root/verdict"); err != nil {
		t.Fatalf("root-owned directory below a sticky directory: %v", err)
	}
	if err := CheckCommandFile("/tmp/alice/verdict"); err == nil || !strings.Contains(err.Error(), "directory /tmp/alice is owned by uid 1000") {
		t.Fatalf("user-owned directory below a sticky directory: %v", err)
	}
	if err := CheckCommandFile("/tmp/verdict"); err == nil || !strings.Contains(err.Error(), "owned by uid 1000") {
		t.Fatalf("user-owned file in a sticky directory: %v", err)
	}
}

func TestCheckCommandFileTrustsTheDaemonUserOnlyWhenNotRoot(t *testing.T) {
	files := frrTree()
	fakePaths(t, files, nil)
	if err := CheckCommandFile("/usr/lib/frr/user-owned"); err == nil {
		t.Fatal("root daemon accepted a file owned by uid 1000")
	}
	pathOwnerUID = func() uint32 { return 1000 }
	if err := CheckCommandFile("/usr/lib/frr/user-owned"); err != nil {
		t.Fatalf("daemon running as uid 1000 rejected its own file: %v", err)
	}
	files["/usr/lib/frr/other"] = PathStat{Mode: 0755, UID: 1001}
	if err := CheckCommandFile("/usr/lib/frr/other"); err == nil {
		t.Fatal("daemon running as uid 1000 accepted a file owned by uid 1001")
	}
	// A private group with umask 002 is tolerated for an unprivileged daemon,
	// write access by others is not.
	if err := CheckCommandFile("/usr/lib/frr/group-writable"); err != nil {
		t.Fatalf("daemon running as uid 1000 rejected a group-writable file: %v", err)
	}
	if err := CheckCommandFile("/usr/lib/frr/world-writable"); err == nil {
		t.Fatal("daemon running as uid 1000 accepted a world-writable file")
	}
}

func TestCheckCommandFileOnRealFiles(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "helper")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := CheckCommandFile(script); err != nil {
		t.Fatalf("own executable in a private directory: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(script, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckCommandFile(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink: %v", err)
	}
	if err := os.Chmod(script, 0777); err != nil {
		t.Fatal(err)
	}
	if err := CheckCommandFile(script); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("world-writable file: %v", err)
	}
	if err := os.Chmod(script, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if err := CheckCommandFile(script); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("file in a world-writable directory: %v", err)
	}
	if err := CheckCommandFile(filepath.Join(dir, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestCheckOutputFile(t *testing.T) {
	files := map[string]PathStat{
		"/etc/frr/frr.conf": {Mode: 0640},
		"/etc/frr/link":     {Mode: fs.ModeSymlink | 0777},
		"/etc/frr/sub":      rootDir(),
	}
	fakePaths(t, files, nil)
	dirs := []string{"/etc/frr"}
	for _, path := range []string{"/etc/frr/frr.conf", "/etc/frr/new.conf"} {
		if err := CheckOutputFile(path, dirs); err != nil {
			t.Errorf("CheckOutputFile(%q): %v", path, err)
		}
	}
	for _, tc := range []struct{ path, want string }{
		{"frr.conf", "absolute path"},
		{"/etc/shadow", "directly in /etc/frr"},
		{"/etc/frr/../shadow", `".."`},
		{"/etc/frr/nested/frr.conf", "directly in /etc/frr"},
		{"/etc/frr", "directly in /etc/frr"},
		{"/etc/frr/link", "symbolic link"},
		{"/etc/frr/sub", "not a regular file"},
		{"/etc/frr/frr conf", "whitespace"},
	} {
		if err := CheckOutputFile(tc.path, dirs); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("CheckOutputFile(%q) = %v, want %q", tc.path, err, tc.want)
		}
	}
}

func TestCheckOutputFileOnRealFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "trace.log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckOutputFile(link, []string{dir}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink to another file: %v", err)
	}
	if err := CheckOutputFile(filepath.Join(dir, "new.log"), []string{dir}); err != nil {
		t.Fatalf("new file: %v", err)
	}
	if err := CheckOutputFile(target, []string{dir}); err == nil {
		t.Fatal("file outside the allowed directory accepted")
	}
}
