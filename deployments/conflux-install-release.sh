#!/usr/bin/env bash
# Download and verify a signed stable release, then launch the interactive
# native installation manager. The trusted public key must already exist.
set -euo pipefail
umask 077

VERSION="${1:-}"
REPO="fredsm/conflux-service-hub"
KEY="/etc/conflux/release-public.pem"

die() {
    echo "Error: $*" >&2
    exit 1
}

[[ $EUID -eq 0 ]] || die "Run this script as root."
[[ $# -eq 1 && "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    die "Usage: $0 v0.1.0"
[[ "$(uname -s)" == Linux ]] || die "Linux is required."
[[ -d /run/systemd/system ]] || die "Systemd is required."

for cmd in curl openssl python3; do
    command -v "$cmd" >/dev/null ||
        die "Missing dependency: $cmd"
done

case "$(uname -m)" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    *) die "Unsupported architecture." ;;
esac

# Validate the existing trusted signing key. Never download or replace it.
for dir in /etc /etc/conflux; do
    [[ -d "$dir" && ! -L "$dir" ]] ||
        die "Invalid trusted directory: $dir"
    [[ "$(stat -c %u "$dir")" == 0 ]] ||
        die "Trusted directory must be root-owned: $dir"
    (( (8#$(stat -c %a "$dir") & 022) == 0 )) ||
        die "Unsafe directory permissions: $dir"
done

[[ -f "$KEY" && ! -L "$KEY" ]] ||
    die "Trusted release public key is missing."
[[ "$(stat -c '%u:%h' "$KEY")" == "0:1" ]] ||
    die "Invalid public key ownership."
(( (8#$(stat -c %a "$KEY") & 022) == 0 )) ||
    die "Unsafe public key permissions."
[[ "$(stat -c %s "$KEY")" -le 4096 ]] ||
    die "Invalid public key size."

# Isolate every attempt; preserve the verified files for local maintenance.
WORK=$(mktemp -d "/root/conflux-install-${VERSION}.XXXXXXXX")
BUNDLE="$WORK/conflux-upgrade-$VERSION"
VERIFIED="$WORK/conflux-verified-$VERSION"
BASE="https://github.com/$REPO/releases/download/$VERSION"
mkdir -m 700 "$BUNDLE"
cd "$BUNDLE"
echo "Working directory: $WORK"

download() {
    local name="$1"
    local limit="$2"
    echo "Downloading $name..."
    curl -q \
        --fail \
        --location \
        --retry 3 \
        --connect-timeout 15 \
        --max-time 600 \
        --max-filesize "$limit" \
        --remove-on-error \
        --proto '=https' \
        --proto-redir '=https' \
        --output "$name" \
        "$BASE/$name"
    chmod 600 "$name"
}

download manifest.json 1048576
download manifest.sig 64
[[ "$(stat -c %s manifest.sig)" == 64 ]] ||
    die "Invalid signature size."
[[ "$(stat -c %s manifest.json)" -le 1048576 ]] ||
    die "Invalid manifest size."

echo "Verifying signed manifest..."
openssl pkeyutl -verify \
    -pubin -inkey "$KEY" \
    -rawin \
    -in manifest.json \
    -sigfile manifest.sig

# Only authenticated catalogs may select asset names. The same validation
# runs again before any downloaded executable may be launched.
manifest_assets() {
    python3 -I - "$VERSION" "$ARCH" "$1" <<'PY'
import json
import re
import hashlib
import pathlib
import sys

version, arch, mode = sys.argv[1:]
m = json.loads(pathlib.Path("manifest.json").read_text())

def require(ok, message):
    if not ok:
        raise SystemExit(message)

require(m.get("format") == 1, "Unsupported manifest format")
require(m.get("version") == version, "Release version mismatch")
require(m.get("channel", "stable") == "stable", "Not a stable release")

u = m["updater"]
uv = u["version"]
require(
    re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", uv),
    "Invalid updater version"
)

for catalog, name in [
    (m["assets"], f"conflux-{version}-linux-{arch}.tar.gz"),
    (u["assets"], f"conflux-updater-{uv}-linux-{arch}")
]:
    matches = [
        a for a in catalog
        if a.get("os") == "linux" and a.get("arch") == arch
    ]
    require(len(matches) == 1, "Missing or duplicate asset")
    a = matches[0]
    require(a.get("name") == name, "Invalid asset name")
    require(
        type(a.get("size")) is int
        and 0 < a["size"] <= 256 * 1024 * 1024,
        "Invalid asset size"
    )
    require(
        re.fullmatch(r"[0-9a-f]{64}", a.get("sha256", "")),
        "Invalid SHA-256 digest"
    )
    if mode == "verify":
        p = pathlib.Path(name)
        require(p.is_file() and not p.is_symlink(), f"Invalid file: {name}")
        require(p.stat().st_size == a["size"], f"Size mismatch: {name}")
        with p.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        require(digest == a["sha256"], f"Checksum mismatch: {name}")
        print(f"Verified: {name}")
    else:
        print(name)
PY
}

FILES=$(manifest_assets list)
mapfile -t ASSETS <<< "$FILES"
[[ ${#ASSETS[@]} -eq 2 ]] ||
    die "Unexpected release asset catalog."
CORE_FILE="${ASSETS[0]}"
UPDATER_FILE="${ASSETS[1]}"

download "$CORE_FILE" 268435456
download "$UPDATER_FILE" 268435456

echo "Verifying release assets..."
manifest_assets verify

chmod 700 "$UPDATER_FILE"
echo "Preparing verified installation package..."
"./$UPDATER_FILE" \
    -key "$KEY" \
    -offline "$BUNDLE" \
    -prepare-install "$VERIFIED"

echo
echo "Release:  $VERSION"
echo "Bundle:   $BUNDLE"
echo "Verified: $VERIFIED"
echo
echo "Launching Conflux Installation Manager..."

# The packaged installer independently verifies the same bundle. Deliberately
# leave mode and component unspecified so the operator chooses interactively.
exec bash "$VERIFIED/deployments/install.sh" --bundle "$BUNDLE"
