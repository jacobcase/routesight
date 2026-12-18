# routesight Go-service Makefile.
# Run from go/. All build/lint/proto tools are version-pinned in tools.mod
# (never unpinned `go install`; see docs/security-spec.md §Build and supply chain).

GO_MODULE := github.com/jacobcase/routesight/go
PROTO_DIR := ../proto
GENPROTO_DIR := internal/proto/v1

BUF := go tool -modfile=tools.mod buf
GOLANGCI_LINT := go tool -modfile=tools.mod golangci-lint
GOFUMPT := go tool -modfile=tools.mod gofumpt
STATICCHECK := go tool -modfile=tools.mod staticcheck
GOVULNCHECK := go tool -modfile=tools.mod govulncheck

VERSION ?= dev
REVISION ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X github.com/jacobcase/routesight/go/internal/cp.VersionString=$(VERSION) \
           -X github.com/jacobcase/routesight/go/internal/cp.GitCommit=$(REVISION) \
           -X github.com/jacobcase/routesight/go/internal/agent.VersionString=$(VERSION) \
           -X github.com/jacobcase/routesight/go/internal/agent.GitCommit=$(REVISION)

.PHONY: proto proto-lint build build-ui run-ui-demo test test-zero-alloc test-integ live-smoke fuzz lint fmt vuln clean

proto:
	@rm -rf $(GENPROTO_DIR)
	@mkdir -p $(GENPROTO_DIR)
	$(BUF) generate --template $(PROTO_DIR)/buf.gen.yaml $(PROTO_DIR)
	@echo "Regenerated $$(find $(GENPROTO_DIR) -name '*.go' | wc -l | tr -d ' ') Go file(s) under $(GENPROTO_DIR)/"

proto-lint:
	$(BUF) lint $(PROTO_DIR)

build:
	mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/routesight ./cmd/routesight

build-ui:
	cd ../ui && npm run build:embed
	mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/routesight-ui ./cmd/routesight-ui

run-ui-demo: build-ui
	./bin/routesight-ui --demo

test:
	go test -race ./...

test-zero-alloc:
	go test -v -count=1 ./internal/wire -run TestHotPathZeroAllocs
	go test -v -count=1 ./internal/listeners -run TestListenerHotPathZeroAllocs
	go test -v -count=1 ./internal/probes -run TestProbe1AndProbe2HotPathZeroAllocs

test-integ:
	go test -race -tags=integration ./...

live-smoke:
	../deploy/compose/live-smoke.sh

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
