package buildinfo

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func TestCommitPrefersTheLinkedValue(t *testing.T) {
	if got := Commit("0123456789ab"); got != "0123456789ab" {
		t.Fatalf("Commit = %q", got)
	}
}

func TestCommitFromTheRevisionTheToolchainRecorded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings []debug.BuildSetting
		want     string
	}{
		{"no revision", []debug.BuildSetting{{Key: "GOOS", Value: "linux"}}, ""},
		{"revision", []debug.BuildSetting{{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"}, {Key: "vcs.modified", Value: "false"}}, "0123456789ab"},
		{"modified tree", []debug.BuildSetting{{Key: "vcs.revision", Value: "0123456789abcdef0123456789abcdef01234567"}, {Key: "vcs.modified", Value: "true"}}, "0123456789ab-modified"},
		{"short revision", []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}, "abc"},
	} {
		if got := commitFromSettings(tc.settings); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestToolchainNamesTheRunningGoAndPlatform(t *testing.T) {
	got := Toolchain()
	if !strings.HasPrefix(got, runtime.Version()+" ") || !strings.HasSuffix(got, runtime.GOOS+"/"+runtime.GOARCH) {
		t.Fatalf("Toolchain = %q", got)
	}
}
