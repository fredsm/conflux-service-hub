#!/usr/bin/env bash
# Isolated, compile-only dependency check; no production module changes.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp "$here/probe_test.go.txt" "$tmp/probe_test.go"
cd "$tmp"
export GOTOOLCHAIN=local GOWORK=off
go mod init conflux-http3-probe
go get github.com/quic-go/quic-go/http3@v0.67.0
go mod verify
go test -count=1 .
