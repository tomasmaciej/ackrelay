#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v protoc >/dev/null || { echo 'Install protoc (Fedora: sudo dnf install protobuf-compiler)' >&2; exit 1; }
TOOLS=$(mktemp -d)
trap 'rm -rf "$TOOLS"' EXIT
GOBIN="$TOOLS" go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6
GOBIN="$TOOLS" go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
PATH="$TOOLS:$PATH" protoc -I api/proto --go_out=. --go_opt=module=github.com/tomasmaciej/ackrelay --go-grpc_out=. --go-grpc_opt=module=github.com/tomasmaciej/ackrelay api/proto/notification/v1/gateway.proto
