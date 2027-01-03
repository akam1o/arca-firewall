# Third-party licence review

English | [日本語](license-review.ja.md)

This guide describes how the licences of third-party dependencies are reviewed and how the software bill of materials (SBOM) is generated. The review covers the Go modules that are compiled into the binaries and the runtime components that arca-firewall is used with. arca-firewall itself is licensed under the Apache License 2.0; the text is the top-level [`LICENSE`](../LICENSE) file.

## Commands

```sh
make license-review   # writes build/release/license-review.md
make sbom             # writes build/release/sbom.cdx.json
```

The `make` targets run these scripts:

```text
scripts/license-review.sh [--report <file>]
scripts/generate-sbom.sh [--output <file>] [--version <version>] [--module-dir <dir>] [--component <name>]
```

Both scripts need `go` and `python3`; the environment variables `GO` and `PYTHON` select other commands. `go` downloads the modules when they are not in the module cache.

| Script | On success | On failure |
|---|---|---|
| `scripts/license-review.sh` | Prints `PASS: license review (<file>)`, exit status 0 | When a licence needs review: prints `FAIL: <n> dependency license(s) require review:` and one line per module, exit status 1. The report is written in both cases. |
| `scripts/generate-sbom.sh` | Prints `SBOM: <file> (<n> components)`, exit status 0 | Fails only when the modules cannot be listed or the file cannot be written. It does not judge licences. |

## What is reviewed

`scripts/license-review.sh` lists the Go modules that are compiled into the binaries, with `go list -deps ./...`:

- in the repository root, for `arca-firewalld`, `arcafwctl` and `arcafw-witness`;
- in `integrations/terraform-provider-arca-firewall`, for the Terraform provider. The provider is not part of the Debian package.

Modules that are used only by tests, and the Go standard library, are not listed.

For each module the script reads the first file named `LICENSE*`, `COPYING*` or `LICENCE*` in the module directory and recognises the licence from its text: `Apache-2.0`, `MPL-2.0`, `AGPL-3.0-only`, `LGPL-3.0-or-later`, `GPL-3.0-or-later`, `GPL-2.0-only`, `MIT`, `ISC`, `BSD-3-Clause`, `BSD-2-Clause` or `Unlicense`. A module without such a file, or with a text that is not recognised, is reported as `NOASSERTION`.

The review passes when every module has one of these licences:

```text
Apache-2.0  MIT  BSD-2-Clause  BSD-3-Clause  ISC  MPL-2.0  Zlib  CC0-1.0  Unlicense
```

Any other result, including `NOASSERTION` and every GPL, LGPL or AGPL licence, fails the review. To accept a module, a maintainer has to review its licence and change the script.

The report has these sections:

| Section | Content |
|---|---|
| `## arca-firewall binaries` | Module, version and detected licence for the three packaged binaries |
| `## terraform-provider-arca-firewall` | The same for the Terraform provider |
| `## Runtime and external components` | A fixed table; see [Runtime components](#runtime-components) |
| `## Project license` | A fixed note that arca-firewall itself is licensed under Apache-2.0 |
| `## Disallowed or unknown licenses` | Present only when the review fails: one line per module that needs review |

## Licences found

| Build | Licences | Examples |
|---|---|---|
| `arca-firewalld`, `arcafwctl`, `arcafw-witness` | Apache-2.0, BSD-3-Clause, MIT | Apache-2.0: `go.fd.io/govpp`, `google.golang.org/grpc`, `github.com/openconfig/gnmi`. BSD-3-Clause: `golang.org/x/*`, `google.golang.org/protobuf`, `github.com/fsnotify/fsnotify`. MIT: `github.com/sirupsen/logrus`. |
| Terraform provider | Apache-2.0, BSD-2-Clause, BSD-3-Clause, MIT, MPL-2.0 | MPL-2.0: HashiCorp modules such as `github.com/hashicorp/terraform-plugin-sdk/v2` and `github.com/hashicorp/go-plugin`. |

MPL-2.0 applies per source file. It occurs only in the Terraform provider, not in the binaries of the Debian package.

The table is a summary. The `license-review.md` file of a release lists every module with its exact version and is the authoritative result for that release.

## Runtime components

The `## Runtime and external components` section of the report is fixed text in the script. It is not derived from the installed packages.

| Component | Licence in the report | Relation to arca-firewall |
|---|---|---|
| VPP 26.10, `vpp-dev` | Apache-2.0 | The package depends on `vpp`. The plugin `arca_fw_plugin.so` is compiled against the VPP headers and loaded by VPP. |
| `nftables`, `conntrack`, `iproute2` | GPL-2.0 | Separate Debian packages that the package depends on. arca-firewall runs their commands; nothing of them is linked into the binaries. |
| Suricata, FRR | GPL-2.0 | Optional, separate processes from their own Debian packages. Not linked into the binaries. |
| Go toolchain | BSD-3-Clause | Compiler and standard library. The binaries are statically linked and contain the Go runtime and standard library. |

## SBOM

`scripts/generate-sbom.sh` writes a CycloneDX 1.5 JSON document.

| Part | Content |
|---|---|
| `metadata.component` | The application: `arca-firewall`, or the name given with `--component`, the version given with `--version` and the licence `Apache-2.0`. Without `--version`, the version is the content of the top-level `VERSION` file. |
| `components`, type `library` | One entry per Go module from `go list -deps ./...` in the module directory: name, version, `purl` in the form `pkg:golang/<module>@<version>`, the property `arca:scope` with the value `go-build-dependency`, and the licence identifier when one is recognised. |
| `components`, fixed entries | `VPP` 26.10 (`pkg:deb/debian/vpp@26.10`, Apache-2.0) and `Go toolchain` 1.27 (`pkg:generic/go@1.27`, BSD-3-Clause). |
| `dependencies` | One entry: the application depends on every component. |
| `serialNumber` | Derived from the component name and version, so it is the same for every run of the same version. |
| `metadata.timestamp` | The time of generation. |

A release carries two SBOMs: `sbom.cdx.json` for the packaged binaries and `sbom-terraform-provider.cdx.json` for the Terraform provider. The second is generated with `--component terraform-provider-arca-firewall --module-dir integrations/terraform-provider-arca-firewall`.

## In CI and releases

- `license-review` and `sbom-generate` are mandatory checks of the `development` validation profile, and therefore of the `ci` and `release` profiles. A dependency with a licence outside the allowed list blocks the release gate.
- The `go` job of `.github/workflows/validation.yml` runs both scripts on every push and pull request and uploads the results as the artifact `release-metadata`.
- `scripts/release-artifacts.sh` generates `license-review.md`, `sbom.cdx.json` and `sbom-terraform-provider.cdx.json` again for the release. They are listed in `SHA256SUMS` and signed; see [release automation](release-automation.md). [Installation](install.md) describes how to verify them.

## Limitations

- The review is an automated check, not a legal review. The licence is recognised by matching text in one file per module. A module with several licences, a licence file in a subdirectory, or third-party code copied into a module is not detected.
- The labels for GPL, LGPL and AGPL texts do not distinguish all versions. This does not change the result, because all of them fail the review.
- `Zlib` and `CC0-1.0` are in the allowed list, but the script does not recognise their texts. Such a module is reported as `NOASSERTION` and fails.
- Only Go modules are inspected. The C code of the VPP plugin and the Ansible collection in `integrations/ansible` are not inspected.
- `go list` reports the modules for the operating system on which the script runs. The reports of a release are generated on Linux; a run on another system can list different modules.
- The runtime component table and the two fixed SBOM entries are text in the scripts. They are not checked against the installed packages. The SBOM gives the Go toolchain as `1.27`, not the exact toolchain version in `go.mod`.
- The SBOM does not list `nftables`, `conntrack`, `iproute2`, Suricata, FRR or any other Debian package, contains no file hashes, and does not list build tools other than the Go toolchain. `sbom-terraform-provider.cdx.json` contains the fixed `VPP` entry although the provider does not use VPP.
- `license-review.md` lists licence identifiers only and is a release asset, not a file in the package. The licence texts of the Go modules that are compiled into the binaries are in `/usr/share/doc/arca-firewall/THIRD-PARTY-NOTICES` of the Debian package, written by `scripts/third-party-notices.sh`.
