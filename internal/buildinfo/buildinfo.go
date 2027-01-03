// Package buildinfo reports what a binary was built from.
package buildinfo

import (
	"runtime"
	"runtime/debug"
)

// Commit returns the commit a binary was built from. linked is the value the
// linker was given (-X main.commit=...); without it the revision that the Go
// toolchain recorded is used. The result is empty when neither is known.
func Commit(linked string) string {
	if linked != "" {
		return linked
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return commitFromSettings(info.Settings)
}

func commitFromSettings(settings []debug.BuildSetting) string {
	var revision string
	var modified bool
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return ""
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	if modified {
		revision += "-modified"
	}
	return revision
}

// Toolchain returns the Go version and the platform of the running binary.
func Toolchain() string {
	return runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH
}
