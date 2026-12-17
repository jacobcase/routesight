# routesight Go-service Makefile.
# Run from go/. All build/lint/proto tools are version-pinned in tools.mod
# (never `go install ...@latest`; see docs/security-spec.md §Build and supply chain).

GO_MODULE := github.com/jacobcase/routesight/go
PROTO_DIR := ../proto
GENPROTO_DIR := internal/proto/v1

BUF := $(shell command -v buf 2>/dev/null || echo "$(shell go env GOPATH)/bin/buf")
GOLANGCI_LINT := $(shell command -v golangci-lint 2>/dev/null || echo "$(shell go env GOPATH)/bin/golangci-lint")
GOFUMPT := $(shell command -v gofumpt 2>/dev/null || echo "$(shell go env GOPATH)/bin/gofumpt")
STATICCHECK := $(shell command -v staticcheck 2>/dev/null || echo "$(shell go env GOPATH)/bin/staticcheck")
GOVULNCHECK := $(shell command -v govulncheck 2>/dev/null || echo "$(shell go env GOPATH)/bin/govulncheck")

VERSION ?= dev
REVISION ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DIRTY ?= $(shell git status --porcelain 2>/dev/null | grep -q . && echo true || echo false)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X github.com/jacobcase/routesight/go/internal/cli.BuildVersion=$(VERSION) \
           -X github.com/jacobcase/routesight/go/internal/cli.BuildRevision=$(REVISION) \
           -X github.com/jacobcase/routesight/go/internal/cli.BuildDirty=$(DIRTY) \
           -X github.com/jacobcase/routesight/go/internal/cli.BuildTime=$(BUILD_TIME)

.PHONY: proto proto-lint build test test-integ fuzz lint fmt vuln clean

proto:
	@rm -rf $(GENPROTO_DIR)
	@mkdir -p $(GENPROTO_DIR)
	cd $(PROTO_DIR) && $(BUF) generate
	@echo "Regenerated $$(find $(GENPROTO_DIR) -name '*.go' | wc -l | tr -d ' ') Go file(s) under $(GENPROTO_DIR)/"

proto-lint:
	cd $(PROTO_DIR) && $(BUF) lint

build:
	mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/routesight ./cmd/routesight

test:
	go test -race ./...

test-integ:
	go test -race -tags=integration ./...

fuzz:
	go test -fuzz=FuzzICMPBody -fuzztime=5s ./internal/wire
	go test -fuzz=FuzzUDPProbe2Frame -fuzztime=5s ./internal/wire
	go test -fuzz=FuzzTCPAppPing -fuzztime=5s ./internal/wire
	go test -fuzz=FuzzPathAnalysisICMP -fuzztime=5s ./internal/wire
	go test -fuzz=FuzzPathAnalysisUDPParis -fuzztime=5s ./internal/wire
	go test -fuzz=FuzzPathAnalysisTCPSYN -fuzztime=5s ./internal/wire

lint:
	go vet ./...
	$(GOLANGCI_LINT) run ./...
	$(STATICCHECK) ./...
	@out=$$($(GOFUMPT) -l .); if [ -n "$$out" ]; then echo "gofumpt: unformatted files (run \`make fmt\`):"; echo "$$out"; $(GOFUMPT) -d .; exit 1; fi

fmt:
	$(GOFUMPT) -w .

vuln:
	$(GOVULNCHECK) ./...

clean:
	rm -rf bin/
