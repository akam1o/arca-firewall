# License review (v0.49.0)

English | [日本語](license-review.ja.md)

v0.49.0 reviews the licenses of build dependencies and runtime components
before automated distribution. `scripts/license-review.sh` inventories Go
build dependencies for the main binaries and the Terraform provider, detects
their license files and fails on unknown or disallowed licenses.

## Summary

- Main Go binaries: `openconfig/gnmi`, `grpc`, `protobuf`, `golang.org/x/*`
  and related transitive dependencies are Apache-2.0, BSD-3-Clause or MIT.
- Terraform provider: HashiCorp Terraform plugin SDK dependencies are MPL-2.0
  (file-level weak copyleft) or MIT/Apache-2.0/BSD-3-Clause. The provider is
  distributed separately from the Debian package.
- VPP 26.10 and `vpp-dev` are Apache-2.0. The `arca_fw` plugin is built against
  VPP headers and loaded into VPP at runtime.
- Debian runtime dependencies (`nftables`, `conntrack`, `iproute2`) and optional
  processes (`Suricata`, `FRR`) are GPL-2.0 and remain separate packages or
  processes; they are not linked into arca-firewall binaries.
- The Go toolchain is BSD-3-Clause; built binaries are statically linked.
- **Project license:** the repository does not currently contain a license file
  for arca-firewall itself. A project license decision is required before public
  distribution; this review does not choose one.

## Commands and reports

```
make license-review   # writes build/release/license-review.md
make sbom             # writes build/release/sbom.cdx.json
```

`scripts/generate-sbom.sh` writes CycloneDX 1.5 JSON for Go build dependencies,
VPP, the Go toolchain and (optionally) the Terraform provider. The release
workflow includes both the SBOM and license review report as release assets.
The generated detailed report is authoritative for exact module versions and
detected licenses.

## Verification

- Local `scripts/license-review.sh` passed for main binaries and the Terraform
  provider; `scripts/generate-sbom.sh` produced valid CycloneDX JSON.
- License detection is based on LICENSE/COPYING files in the Go module cache.
  CI regenerates both reports from a clean checkout; if a new dependency uses
  an unknown license the check fails until reviewed and documented.
- Local CI signing/packaging execution is NOT_RUN on this host; see
  [release-automation.md](release-automation.md).
