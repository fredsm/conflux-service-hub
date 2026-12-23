#!/usr/bin/env bash
# Disposable Linux CI host only; installs inert helper binaries, no enabled units.
set -euo pipefail
work=$(mktemp -d)
ci_root=
trap 'if [[ -n "$ci_root" && "$ci_root" == /var/lib/conflux-software-tools-ci.* ]]; then sudo rm -rf -- "$ci_root"; fi; rm -rf "$work"' EXIT
version=v0.0.0-stage10-test
CONFLUX_SUPERVISOR_VERSION=v0.0.2 CONFLUX_UPDATER_VERSION=v0.0.1 bash deployments/package-release.sh "$version" "$(git rev-parse HEAD)" "$work"
openssl genpkey -algorithm ED25519 -out "$work/private.pem"
openssl pkey -in "$work/private.pem" -pubout -out "$work/public.pem"
openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$work/manifest.json" -out "$work/manifest.sig"
for arch in amd64 arm64; do
  python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/public.pem" --verify-only --arch "$arch"
  python3 deployments/install-remote-agent.py --bundle "$work" --public-key "$work/public.pem" --verify-only --arch "$arch"
  # Core archive has a closed member set; the one-shot migrator is now an
  # explicitly supported signed member. Companion packages remain separate.
  tar -tzf "$work/conflux-$version-linux-$arch.tar.gz" | sort > "$work/core-members"
  printf '%s\n' conflux conflux-updater conflux-updater-supervisor conflux-migrator deployments/ deployments/conflux.env deployments/install.sh deployments/upgrade-updater.sh deployments/systemd/ deployments/systemd/conflux.service deployments/systemd/conflux-updater-control.service deployments/systemd/conflux-updater-replace.service | sort | diff - "$work/core-members"
  tar -xOzf "$work/conflux-$version-linux-$arch.tar.gz" conflux-updater | cmp - "$work/conflux-updater-v0.0.1-linux-$arch"
  python3 - "$work" "$arch" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]);m=json.loads((root/"manifest.json").read_text());u=m["updater"]
assert m["supervisor"]=={"version":"v0.0.2","replacement_protocol":1}
assert m["database_schema"]==26
assert u["version"]=="v0.0.1" and u["replacement_protocol"]==1
a,=[a for a in u["assets"] if a["arch"]==sys.argv[2]]
p=root/a["name"];assert p.stat().st_size==a["size"] and hashlib.sha256(p.read_bytes()).hexdigest()==a["sha256"]
PY
done
# Native supervisor identity matches the signed independently versioned catalog.
native_arch=$(go env GOARCH)
tar -xOzf "$work/conflux-$version-linux-$native_arch.tar.gz" conflux-updater-supervisor > "$work/supervisor-check"
chmod 0700 "$work/supervisor-check"
"$work/supervisor-check" -build-info | python3 -c 'import json,sys;assert json.load(sys.stdin)=={"version":"v0.0.2","replacement_protocol":1}'
cp "$work/conflux-software-tools-$version-linux-amd64.tar.gz" "$work/original.tar.gz"
printf x >> "$work/conflux-software-tools-$version-linux-amd64.tar.gz"
if python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/public.pem" --verify-only --arch amd64; then
  echo "Tampered companion accepted"; exit 1
fi
mv "$work/original.tar.gz" "$work/conflux-software-tools-$version-linux-amd64.tar.gz"
remote="$work/conflux-remote-agent-$version-linux-amd64.tar.gz"
cp "$remote" "$work/agent-original.tar.gz"
printf x >> "$remote"
if python3 deployments/install-remote-agent.py --bundle "$work" --public-key "$work/public.pem" --verify-only --arch amd64; then
  echo "Tampered remote agent accepted"; exit 1
fi
mv "$work/agent-original.tar.gz" "$remote"
openssl genpkey -algorithm ED25519 -out "$work/wrong.pem"
openssl pkey -in "$work/wrong.pem" -pubout -out "$work/wrong-public.pem"
if python3 deployments/install-software-tools.py --bundle "$work" --public-key "$work/wrong-public.pem" --verify-only; then
  echo "Wrong signature key accepted"; exit 1
fi
if python3 deployments/install-remote-agent.py --bundle "$work" --public-key "$work/wrong-public.pem" --verify-only; then
  echo "Wrong remote-agent signature key accepted"; exit 1
fi
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  # Hosted runners may have a group-writable /opt. Do not relax the
  # production installer's ancestor checks or change shared runner permissions.
  ci_root=$(sudo mktemp -d /var/lib/conflux-software-tools-ci.XXXXXXXX)
  sudo chmod 0755 "$ci_root"
  install_fixture() {
    sudo python3 - "$ci_root/software-tools" "$work" <<'PY'
import importlib.util
import pathlib
import sys

# Override the install root only inside this isolated test process. The
# production CLI still has a fixed /opt root and checks every ancestor.
sys.dont_write_bytecode = True
root, bundle = sys.argv[1:]
spec = importlib.util.spec_from_file_location("companion_installer", "deployments/install-software-tools.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
installer.ROOT = pathlib.Path(root)
sys.argv = ["install-software-tools.py", "--bundle", bundle, "--public-key", bundle + "/public.pem"]
installer.main()
PY
  }
  # An insecure ancestor must fail closed, including on CI.
  sudo chmod 0775 "$ci_root"
  if install_fixture; then
    echo "Writable installation ancestor accepted"; exit 1
  fi
  test ! -e "$ci_root/software-tools"
  sudo chmod 0755 "$ci_root"
  install_fixture
  install_fixture
  installed="$ci_root/software-tools/current"
  test "$(readlink "$installed")" = "releases/$version"
  test "$(stat -c '%u:%a' "$installed/conflux-install-agent")" = "0:755"
  test "$(stat -c '%u:%a' "$installed/conflux-app-lifecycle")" = "0:755"
  if sudo "$installed/conflux-install-agent" --target unprovisioned --plan /dev/null; then exit 1; fi
  if "$installed/conflux-app-lifecycle" --target unprovisioned --online; then exit 1; fi
  if sudo "$installed/conflux-app-lifecycle" --target unprovisioned --online; then exit 1; fi
  # Install only in a disposable protected fixture; service remains inert.
  sudo python3 - "$ci_root/remote-agent" "$work" <<'PY'
import importlib.util
import pathlib
import sys
sys.dont_write_bytecode = True
root, bundle = sys.argv[1:]
spec = importlib.util.spec_from_file_location("agent_installer", "deployments/install-remote-agent.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
installer.companion.ROOT = pathlib.Path(root)
sys.argv = ["install-remote-agent.py", "--bundle", bundle, "--public-key", bundle + "/public.pem"]
installer.companion.main()
installer.companion.main()
PY
  test "$(readlink "$ci_root/remote-agent/current")" = "releases/$version"
  test "$(stat -c '%u:%a' "$ci_root/remote-agent/current/conflux-agent")" = "0:755"
  test "$(stat -c '%u:%a' "$ci_root/remote-agent/current/conflux-agent.service")" = "0:644"
  test "$("$ci_root/remote-agent/current/conflux-agent" --version)" = "$version"
  test ! -e /opt/conflux-agent
  test ! -e /etc/systemd/system/conflux-agent.service
  test ! -e /opt/conflux-software-tools
  test ! -e /etc/systemd/system/conflux-software-agent@.timer
fi
