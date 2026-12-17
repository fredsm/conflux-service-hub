#!/usr/bin/env bash
set -euo pipefail
[[ $# == 3 ]] || exit 2
version=$1
commit=$2
out=$3
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ && $commit =~ ^[a-f0-9]{40}$ ]] || exit 2
channel=${CONFLUX_RELEASE_CHANNEL:-stable}
[[ "$channel" == stable || "$channel" == development ]] || exit 2
mkdir -p "$out"
out=$(realpath "$out")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
date=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for arch in amd64 arm64; do
  mkdir -p "$work/$arch/deployments/systemd"
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-X main.version=$version -X main.commit=$commit -X main.buildDate=$date" -o "$work/$arch/conflux" ./cmd/conflux
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$work/$arch/conflux-updater" ./cmd/conflux-updater
  cp deployments/install.sh deployments/conflux.env "$work/$arch/deployments/"
  cp deployments/systemd/conflux.service deployments/systemd/conflux-updater-control.service "$work/$arch/deployments/systemd/"
  tar -C "$work/$arch" -czf "$out/conflux-$version-linux-$arch.tar.gz" conflux conflux-updater deployments
done
schema=$(go run ./cmd/conflux -schema-version)
python3 - "$out" "$version" "$commit" "$date" "$schema" "$channel" <<'PY'
import hashlib, json, pathlib, sys
out, version, commit, date, schema, channel = sys.argv[1:]
root = pathlib.Path(out)
assets = []
for arch in ("amd64", "arm64"):
    name = f"conflux-{version}-linux-{arch}.tar.gz"
    data = (root / name).read_bytes()
    assets.append(dict(name=name, os="linux", arch=arch, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
(root / "manifest.json").write_text(json.dumps(dict(format=1, version=version, channel=channel, commit=commit, build_date=date, database_schema=int(schema), assets=assets), indent=2) + "\n")
PY
