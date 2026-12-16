#!/usr/bin/env bash
# Run only on a disposable Linux runner/VM with systemd and sudo.
set -euo pipefail
[[ -d /run/systemd/system ]] || { echo "systemd required"; exit 1; }
[[ ! -e /opt/conflux/current && ! -e /etc/systemd/system/conflux.service ]] || { echo "Refusing to test on an existing installation"; exit 1; }
work=$(mktemp -d)
trap 'sudo systemctl stop conflux.service || true; sudo journalctl -u conflux.service --no-pager -n 80 || true; sudo rm -rf -- "$work"' EXIT
go build -trimpath -ldflags '-X main.version=v0.1.0' -o "$work/conflux" ./cmd/conflux
go build -trimpath -ldflags '-X main.version=v0.2.0' -o "$work/candidate" ./cmd/conflux
go build -trimpath -o "$work/conflux-updater" ./cmd/conflux-updater
openssl genpkey -algorithm ED25519 -out "$work/private.pem"
openssl pkey -in "$work/private.pem" -pubout -out "$work/public.pem"
bundle() {
    local version=$1 binary=$2 dir="$work/$1" arch
    arch=$(go env GOARCH)
    mkdir -p "$dir/payload/deployments/systemd"
    cp "$binary" "$dir/payload/conflux"
    cp "$work/conflux-updater" "$dir/payload/"
    cp deployments/install.sh deployments/conflux.env "$dir/payload/deployments/"
    cp deployments/systemd/conflux.service "$dir/payload/deployments/systemd/"
    tar -C "$dir/payload" -czf "$dir/conflux-$version-linux-$arch.tar.gz" conflux conflux-updater deployments
    python3 - "$dir" "$version" "$arch" <<'PY'
import sys,json,hashlib,pathlib
d,v,a=sys.argv[1:]
p=pathlib.Path(d)/f"conflux-{v}-linux-{a}.tar.gz"
(pathlib.Path(d)/"manifest.json").write_text(json.dumps(dict(format=1,version=v,database_schema=3,assets=[dict(name=p.name,os="linux",arch=a,size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())])))
PY
    openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$dir/manifest.json" -out "$dir/manifest.sig"
}
bundle v0.1.0 "$work/conflux"
sudo "$work/conflux-updater" -key "$work/public.pem" -offline "$work/v0.1.0" -prepare-install "$work/verified"
sudo bash "$work/verified/deployments/install.sh" "$work/verified/conflux" v0.1.0 "$work/verified/conflux-updater"
sudo install -m 0644 "$work/public.pem" /etc/conflux/release-public.pem
sudo systemctl start conflux
health() {
  curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 http://127.0.0.1:8443/management/v1/system | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["version"]==sys.argv[1] and d["database"]=="ready",d' "$1"
}
health v0.1.0
updater=/opt/conflux/updater/conflux-updater
bundle v0.2.0 "$work/candidate"
sudo "$updater" -offline "$work/v0.2.0" -stage
health v0.1.0
sudo "$updater" -offline "$work/v0.2.0" -activate
health v0.2.0
# Valid signed package whose binary reports the wrong version: health gate must roll back.
bundle v0.3.0 "$work/candidate"
if sudo "$updater" -offline "$work/v0.3.0" -activate; then
  echo "Unhealthy release unexpectedly activated"; exit 1
fi
health v0.2.0
sudo "$updater" -recover
sudo "$updater" -history | python3 -c 'import json,sys; h=json.load(sys.stdin); assert h["current"]=="v0.2.0"; assert {t["phase"] for t in h["history"]} >= {"committed","rolled-back"}'
