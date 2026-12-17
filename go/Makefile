# routesight Go-service Makefile.
# Run from go/. Targets here cover protobuf regeneration, build, lint, and test.

GO_MODULE := github.com/jacobcase/routesight/go
PROTO_DIR := ../proto
PROTO_FILES := $(shell find $(PROTO_DIR) -name '*.proto' -type f)
GENPROTO_DIR := internal/proto/v1

# Resolve plugin binaries via `go env GOPATH` so `make proto` works in
# environments where ~/go/bin is not on PATH.
GOBIN := $(shell go env GOPATH)/bin
PROTOC_GEN_GO := $(GOBIN)/protoc-gen-go
PROTOC_GEN_GO_GRPC := $(GOBIN)/protoc-gen-go-grpc
GOLANGCI_LINT := $(GOBIN)/golangci-lint
GOFUMPT := $(GOBIN)/gofumpt

# Pinned versions for the install hints below. PROTOC_GEN_GO_VERSION must
# match google.golang.org/protobuf in go.mod.
PROTOC_GEN_GO_VERSION := v1.36.11
PROTOC_GEN_GO_GRPC_VERSION := v1.6.2
GOLANGCI_LINT_VERSION := v2.14.0
GOFUMPT_VERSION := v0.12.0

.PHONY: proto build test lint fmt clean tools-check

proto: tools-check
	@rm -rf $(GENPROTO_DIR)
	@mkdir -p $(GENPROTO_DIR)
	PATH="$(GOBIN):$$PATH" protoc \
		--proto_path=$(PROTO_DIR) \
		--go_out=. --go_opt=module=$(GO_MODULE) \
		--go-grpc_out=. --go-grpc_opt=module=$(GO_MODULE) \
		$(PROTO_FILES)
	@echo "Regenerated $$(find $(GENPROTO_DIR) -name '*.go' | wc -l | tr -d ' ') Go file(s) under $(GENPROTO_DIR)/"

tools-check:
	@command -v protoc >/dev/null 2>&1 || { echo "protoc not found — see README for install instructions"; exit 1; }
	@test -x $(PROTOC_GEN_GO) || { echo "$(PROTOC_GEN_GO) not found — run: go install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)"; exit 1; }
	@test -x $(PROTOC_GEN_GO_GRPC) || { echo "$(PROTOC_GEN_GO_GRPC) not found — run: go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)"; exit 1; }

build:
	go build ./...

test:
	go test -race ./...

lint:
	@test -x $(GOLANGCI_LINT) || { echo "$(GOLANGCI_LINT) not found — run: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)"; exit 1; }
	@test -x $(GOFUMPT) || { echo "$(GOFUMPT) not found — run: go install mvdan.cc/gofumpt@$(GOFUMPT_VERSION)"; exit 1; }
	$(GOLANGCI_LINT) run ./...
	@out=$$($(GOFUMPT) -l .); if [ -n "$$out" ]; then echo "gofumpt: unformatted files (run \`make fmt\`):"; echo "$$out"; $(GOFUMPT) -d .; exit 1; fi

fmt:
	$(GOFUMPT) -w .

clean:
	rm -rf bin/
