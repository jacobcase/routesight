module github.com/jacobcase/routesight/go/tools

go 1.26.0

tool (
	github.com/bufbuild/buf/cmd/buf
	github.com/golangci/golangci-lint/v2/cmd/golangci-lint
	golang.org/x/vuln/cmd/govulncheck
	google.golang.org/grpc/cmd/protoc-gen-go-grpc
	google.golang.org/protobuf/cmd/protoc-gen-go
	honnef.co/go/tools/cmd/staticcheck
	mvdan.cc/gofumpt
)

require (
	github.com/bufbuild/buf v1.70.0
	github.com/golangci/golangci-lint/v2 v2.12.1
	golang.org/x/vuln v1.1.4
	google.golang.org/grpc/cmd/protoc-gen-go-grpc v1.6.1
	google.golang.org/protobuf v1.36.12
	honnef.co/go/tools v0.7.0
	mvdan.cc/gofumpt v0.9.1
)
