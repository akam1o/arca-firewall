package daemon

import (
	"os"
	"strings"
	"testing"
)

func TestReleaseAutomationWorkflowScriptsAndDocs(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
		return string(data)
	}
	validation := read("../../.github/workflows/validation.yml")
	for _, want := range []string{
		"go test -race ./...", "bookworm", "trixie", "vppapigen",
		"build-vpp-probe.sh", "make deb", "vpp-api-smoke.sh", "license-review.sh",
		"generate-sbom.sh", "sha256sum",
	} {
		if !strings.Contains(validation, want) {
			t.Errorf("validation workflow missing %q", want)
		}
	}
	release := read("../../.github/workflows/release.yml")
	for _, want := range []string{
		"tags:", "'v*'", "id-token: write", "contents: write", "bookworm", "trixie",
		"uses: ./.github/workflows/validation.yml", "needs: validate", "checks_passed",
		"release-artifacts.sh", "--sign", "cosign",
		"gh release edit", "candidate-bookworm", "candidate-trixie",
		"make release-validation PROFILE=release", "lab-evidence.json", ".release_ready == true",
	} {
		if !strings.Contains(release, want) {
			t.Errorf("release workflow missing %q", want)
		}
	}
	artifacts := read("../../scripts/release-artifacts.sh")
	if strings.Contains(release, ".release_ready = true") {
		t.Fatal("workflow must not override the profile decision")
	}
	for _, want := range []string{
		"SHA256SUMS", "release-manifest.json", "sbom.cdx.json",
		"sbom-terraform-provider.cdx.json", "license-review.md",
		"validation-report.json", "cosign sign-blob", ".sigstore.json", "--sign",
	} {
		if !strings.Contains(artifacts, want) {
			t.Errorf("release-artifacts script missing %q", want)
		}
	}
	license := read("../../scripts/license-review.sh")
	for _, want := range []string{"Apache-2.0", "MPL-2.0", "BSD-3-Clause", "AGPL-3.0-only", "terraform-provider-arca-firewall"} {
		if !strings.Contains(license, want) {
			t.Errorf("license review script missing %q", want)
		}
	}
	for _, path := range []string{"../../docs/license-review.md", "../../docs/license-review.ja.md"} {
		text := read(path)
		for _, want := range []string{"v0.49.0", "Apache-2.0", "MPL-2.0", "GPL-2.0", "VPP", "SBOM", "CycloneDX", "NOT_RUN"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}
	for _, path := range []string{"../../docs/release-automation.md", "../../docs/release-automation.ja.md"} {
		text := read(path)
		for _, want := range []string{"v0.49.0", "validation.yml", "release.yml", "bookworm", "trixie", "cosign", "SHA256SUMS", "SBOM", "NOT_RUN"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}
	makefile := read("../../Makefile")
	for _, want := range []string{"VERSION ?=", "license-review:", "sbom:", "release-artifacts:"} {
		if !strings.Contains(makefile, want) {
			t.Errorf("Makefile missing %q", want)
		}
	}
}
