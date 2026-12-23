#!/usr/bin/env bash
set -euo pipefail
[[ $# == 3 ]] || exit 2
version=$1
commit=$2
out=$3
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ && $commit =~ ^[a-f0-9]{40}$ ]] || exit 2
channel=${CONFLUX_RELEASE_CHANNEL:-stable}
updater_version=${CONFLUX_UPDATER_VERSION:-$version}
supervisor_version=${CONFLUX_SUPERVISOR_VERSION:-$updater_version}
[[ "$supervisor_version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
[[ "$updater_version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
[[ "$channel" == stable || "$channel" == development ]] || exit 2
mkdir -p "$out"
out=$(realpath "$out")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
date=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for arch in amd64 arm64; do
  mkdir -p "$work/$arch/deployments/systemd"
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-X main.version=$version -X main.commit=$commit -X main.buildDate=$date" -o "$work/$arch/conflux" ./cmd/conflux
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-X github.com/fredsm/conflux-service-hub/internal/updater.BuildVersion=$updater_version" -o "$work/$arch/conflux-updater" ./cmd/conflux-updater
  cp "$work/$arch/conflux-updater" "$out/conflux-updater-$updater_version-linux-$arch"
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-X main.version=$supervisor_version" -o "$work/$arch/conflux-updater-supervisor" ./cmd/conflux-updater-supervisor
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$work/$arch/conflux-migrator" ./cmd/conflux-migrator
  cp deployments/install.sh deployments/upgrade-updater.sh deployments/conflux.env "$work/$arch/deployments/"
  cp deployments/systemd/conflux.service deployments/systemd/conflux-updater-control.service deployments/systemd/conflux-updater-replace.service "$work/$arch/deployments/systemd/"
  tar -C "$work/$arch" -czf "$out/conflux-$version-linux-$arch.tar.gz" conflux conflux-updater conflux-updater-supervisor conflux-migrator deployments
  mkdir -p "$work/$arch/software-tools"
  for tool in conflux-install-agent conflux-app-lifecycle; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$work/$arch/software-tools/$tool" "./cmd/$tool"
  done
  cp deployments/systemd/conflux-software-agent@.{service,timer} "$work/$arch/software-tools/"
  tar -C "$work/$arch/software-tools" -czf "$out/conflux-software-tools-$version-linux-$arch.tar.gz" conflux-install-agent conflux-app-lifecycle conflux-software-agent@.service conflux-software-agent@.timer
  mkdir -p "$work/$arch/remote-agent"
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-X main.version=$version" -o "$work/$arch/remote-agent/conflux-agent" ./cmd/conflux-agent
  cp deployments/remote-agent/conflux-agent.service deployments/remote-agent/agent.env.example "$work/$arch/remote-agent/"
  tar -C "$work/$arch/remote-agent" -czf "$out/conflux-remote-agent-$version-linux-$arch.tar.gz" conflux-agent conflux-agent.service agent.env.example
done
schema=$(go run ./cmd/conflux -schema-version)
python3 - "$out" "$version" "$commit" "$date" "$schema" "$channel" "$updater_version" "$supervisor_version" <<'PY'
import hashlib, json, pathlib, sys
out, version, commit, date, schema, channel, updater_version, supervisor_version = sys.argv[1:]
root = pathlib.Path(out)
assets = []
software_tools = []
remote_agents = []
updaters = []
for arch in ("amd64", "arm64"):
    name = f"conflux-{version}-linux-{arch}.tar.gz"
    data = (root / name).read_bytes()
    assets.append(dict(name=name, os="linux", arch=arch, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    name = f"conflux-updater-{updater_version}-linux-{arch}"
    data = (root / name).read_bytes()
    updaters.append(dict(name=name, os="linux", arch=arch, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    name = f"conflux-software-tools-{version}-linux-{arch}.tar.gz"
    data = (root / name).read_bytes()
    software_tools.append(dict(name=name, os="linux", arch=arch, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    name = f"conflux-remote-agent-{version}-linux-{arch}.tar.gz"
    data = (root / name).read_bytes()
    remote_agents.append(dict(name=name, os="linux", arch=arch, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
(root / "manifest.json").write_text(json.dumps(dict(format=1, version=version, channel=channel, commit=commit, build_date=date, database_schema=int(schema), update_protocol=1, migration_protocol=1, minimum_source_schema=3, assets=assets, updater=dict(version=updater_version,replacement_protocol=1,assets=updaters), supervisor=dict(version=supervisor_version,replacement_protocol=1), software_tools=software_tools, remote_agents=remote_agents), indent=2) + "\n")
PY
