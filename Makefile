GO ?= go
BIN_DIR ?= bin
VPP_BUILD_DIR ?= build/vpp-plugin
VERSION ?= $(shell cat VERSION)
COMMIT ?= $(shell ./scripts/build-commit.sh)
PROFILE ?= development
EVIDENCE_DIR ?= build/evidence

.PHONY: build vpp-plugin deb test fmt vet clean release-validation release-validation-selftest license-review sbom release-artifacts

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)" -o $(BIN_DIR)/arca-firewalld ./cmd/arca-firewalld
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)" -o $(BIN_DIR)/arcafwctl ./cmd/arcafwctl
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)" -o $(BIN_DIR)/arcafw-witness ./cmd/arcafw-witness

vpp-plugin:
	VPP_BUILD_DIR="$(abspath $(VPP_BUILD_DIR))" ./scripts/build-plugin.sh

deb:
	./scripts/build-deb.sh $(VERSION)

test:
	$(GO) test ./...

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

REPORT_DIR ?= build/validation-report
release-validation:
	./scripts/release-validation.sh --version $(VERSION) --report-dir "$(REPORT_DIR)" --profile "$(PROFILE)" --evidence-dir "$(EVIDENCE_DIR)"

release-validation-selftest:
	./scripts/release-validation-selftest.sh

license-review:
	./scripts/license-review.sh

sbom:
	./scripts/generate-sbom.sh --version $(VERSION)

release-artifacts:
	./scripts/release-artifacts.sh --artifacts-dir dist --version $(VERSION) --report-dir $(REPORT_DIR) --output-dir release-assets

clean:
	rm -rf $(BIN_DIR) $(VPP_BUILD_DIR) build/arca_fw_plugin.so dist build/deb
