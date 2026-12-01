#!/bin/sh
# Regenerates supervisor/api/pb from the .proto files. CI runs it and fails on a diff.
set -eu
cd "$(dirname "$0")/.."
BIN=$(mktemp -d)
trap 'rm -rf "$BIN"' EXIT
GOBIN="$BIN" go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.11
GOBIN="$BIN" go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
export PATH="$BIN:$PATH"
cd supervisor/api/proto
BUF="go run github.com/bufbuild/buf/cmd/buf@v1.75.0"
$BUF lint
$BUF generate
