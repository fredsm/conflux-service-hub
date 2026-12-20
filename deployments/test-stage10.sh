#!/usr/bin/env bash
# Disposable Linux CI host only; installs inert helper binaries, no enabled units.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=v0.0.0-stage10-test
bash deployments/package-release.sh "$version" "$(git rev-parse HEAD)" "$work"
openssl genpkey -algorithm ED25519 -out "$work/private.pem"
openssl pkey -in "$work/private.pem" -pubout -out "$work/public.pem"
openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$work/manifest.json" -out "$work/manifest.sig"
for arch in amd64 arm64; do
  python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/public.pem" --verify-only --arch "$arch"
  # Legacy Core extractor has a closed archive member set. Do not add companion files.
  tar -tzf "$work/conflux-$version-linux-$arch.tar.gz" | sort > "$work/core-members"
  printf '%s\n' conflux conflux-updater deployments/ deployments/conflux.env deployments/install.sh deployments/systemd/ deployments/systemd/conflux.service deployments/systemd/conflux-updater-control.service | sort | diff - "$work/core-members"
done
cp "$work/conflux-software-tools-$version-linux-amd64.tar.gz" "$work/original.tar.gz"
printf x >> "$work/conflux-software-tools-$version-linux-amd64.tar.gz"
if python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/public.pem" --verify-only --arch amd64; then
  echo "Tampered companion accepted"; exit 1
fi
mv "$work/original.tar.gz" "$work/conflux-software-tools-$version-linux-amd64.tar.gz"
openssl genpkey -algorithm ED25519 -out "$work/wrong.pem"
openssl pkey -in "$work/wrong.pem" -pubout -out "$work/wrong-public.pem"
if python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/wrong-public.pem" --verify-only; then
  echo "Wrong signature key accepted"; exit 1
fi
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  test ! -e /opt/conflux-software-tools
  sudo python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/public.pem"
  sudo python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/public.pem"
  test "$(readlink /opt/conflux-software-tools/current)" = "releases/$version"
  test "$(stat -c '%u:%a' /opt/conflux-software-tools/current/conflux-install-agent)" = "0:755"
  test "$(stat -c '%u:%a' /opt/conflux-software-tools/current/conflux-app-lifecycle)" = "0:755"
  if sudo /opt/conflux-software-tools/current/conflux-install-agent --target unprovisioned --plan /dev/null; then exit 1; fi
  if /opt/conflux-software-tools/current/conflux-app-lifecycle --target unprovisioned --online; then exit 1; fi
  if sudo /opt/conflux-software-tools/current/conflux-app-lifecycle --target unprovisioned --online; then exit 1; fi
  test ! -e /etc/systemd/system/conflux-software-agent@.timer
fi
