GO ?= go
BIN_DIR ?= bin
VPP_BUILD_DIR ?= build/vpp-plugin
VERSION ?= $(shell cat VERSION)
PROFILE ?= development
EVIDENCE_DIR ?= build/evidence

.PHONY: build vpp-plugin deb test fmt vet clean release-validation release-validation-selftest license-review sbom release-artifacts

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN_DIR)/arca-firewalld ./cmd/arca-firewalld
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN_DIR)/arcafwctl ./cmd/arcafwctl
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN_DIR)/arcafw-witness ./cmd/arcafw-witness

vpp-plugin:
	cmake -S vpp-plugin -B $(VPP_BUILD_DIR) -DCMAKE_BUILD_TYPE=Release
	cmake --build $(VPP_BUILD_DIR) -j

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
	rm -rf $(BIN_DIR) $(VPP_BUILD_DIR) dist build/deb
