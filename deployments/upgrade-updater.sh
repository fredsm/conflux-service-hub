#!/usr/bin/env bash
# One-time bridge from the v0.0.5 installed updater; never installs Core.
# Execute ONLY from an independently signature-verified package (see docs).
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 1 ]] || { echo "Usage: sudo bash upgrade-updater.sh ROOT_PRIVATE_SIGNED_BUNDLE" >&2; exit 2; }
bundle=$(realpath "$1")
[[ "$bundle" == "$1" && $(stat -c '%u:%a' "$bundle") == 0:700 && -d "$bundle" ]] || exit 2
root=/opt/conflux
state=/var/lib/conflux-updater
key=/etc/conflux/release-public.pem
[[ $(readlink "$root/current") == releases/v0.0.5 ]] || { echo "Bridge is for the v0.0.5 installation only" >&2; exit 1; }
[[ -f "$key" && ! -L "$key" && $(stat -c %u "$key") == 0 ]] || exit 1
(( (8#$(stat -c %a "$key") & 022) == 0 )) || exit 1
for path in "$bundle/manifest.json" "$bundle/manifest.sig"; do [[ -f "$path" && ! -L "$path" ]] || exit 1; done
[[ $(stat -c %s "$bundle/manifest.json") -le 1048576 && $(stat -c %s "$bundle/manifest.sig") == 64 ]] || exit 1
openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$bundle/manifest.json" -sigfile "$bundle/manifest.sig"
work=$(mktemp -d "$state/.bridge-XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
# Copy only the exact signed raw updater asset, using a root-private path.
python3 - "$bundle" "$work" <<'PY'
import hashlib,json,os,pathlib,platform,re,sys
bundle,work=map(pathlib.Path,sys.argv[1:])
m=json.loads((bundle/"manifest.json").read_text())
arch={"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
u=m["updater"];v=u["version"]
assert m["format"]==1 and m.get("channel","stable")=="stable" and u["replacement_protocol"]==1 and arch
assert re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",v) and tuple(map(int,v[1:].split(".")))>(0,0,5)
assets=[a for a in u["assets"] if a["os"]=="linux" and a["arch"]==arch]
assert len(assets)==1
a=assets[0];assert a["name"]==f"conflux-updater-{v}-linux-{arch}" and 0<a["size"]<=256*1024*1024
p=bundle/a["name"];assert p.is_file() and not p.is_symlink() and p.stat().st_size==a["size"]
data=p.read_bytes();assert hashlib.sha256(data).hexdigest()==a["sha256"]
dest=work/"verified-updater";dest.write_bytes(data);dest.chmod(0o700)
(work/"version").write_text(v)
PY
candidate="$work/verified-updater"
"$candidate" -build-info | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["version"]==sys.argv[1] and d["replacement_protocol"]==1' "$(cat "$work/version")"
"$candidate" -offline "$bundle" -prepare-install "$work/package"
cmp "$candidate" "$work/package/conflux-updater"
test -x "$work/package/conflux-updater-supervisor"
test -f "$work/package/deployments/systemd/conflux-updater-replace.service"
guard=/etc/systemd/system/conflux-updater-control.service.d/replacement-guard.conf
coreguard=/etc/systemd/system/conflux.service.d/activation-guard.conf
replaceunit=/etc/systemd/system/conflux-updater-replace.service
supervisor="$root/updater/conflux-updater-supervisor"
old="$root/updater/conflux-updater.pre-13aa"
installed="$root/updater/conflux-updater"
for p in "$guard" "$coreguard" "$replaceunit" "$supervisor" "$old" "$state/updater-replacement"; do
 [[ ! -e "$p" && ! -L "$p" ]] || { echo "Bridge artifact already exists: $p; inspect locally" >&2; exit 1; }
done
[[ -f "$installed" && ! -L "$installed" && $(stat -c '%u' "$installed") == 0 ]] || exit 1
exec 9>"$root/.update.lock"
flock -n 9
python3 - "$state" <<'PY'
import json,pathlib,sys
s=pathlib.Path(sys.argv[1])
p=s/"transaction.json"
if p.exists(): assert json.loads(p.read_text())["phase"] in ("committed","rolled-back")
p=s/"control.json"
if p.exists():
    d=json.loads(p.read_text()).get("job",{})
    assert not d.get("started") or d.get("finished")
PY
install -o root -g root -m 0700 "$installed" "$old"
sync -f "$old"
sync -f "$root/updater"
# Do not stop Core, replace the Core unit, or modify the database.
rollback=1
cleanup(){
 rc=$?
 trap - EXIT
 if [[ $rollback == 1 ]]; then
   systemctl stop conflux-updater-control.service || true
   if install -o root -g root -m 0755 "$old" "$root/updater/.bridge-restore"; then
     mv -T "$root/updater/.bridge-restore" "$installed"
   fi
   rm -f -- "$guard" "$coreguard" "$replaceunit" "$supervisor"
   systemctl daemon-reload || true
   systemctl reset-failed conflux-updater-control.service || true
   systemctl start conflux-updater-control.service || true
   echo "Bridge failed; previous updater backup retained at $old. Verify service locally." >&2
 fi
 rm -rf -- "$work"
 exit "$rc"
}
trap cleanup EXIT
systemctl stop conflux-updater-control.service
getent group conflux-migrate >/dev/null || groupadd --system conflux-migrate
id conflux-migrate >/dev/null 2>&1 || useradd --system --gid conflux-migrate --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin conflux-migrate
[[ $(id -u conflux-migrate) != 0 && $(id -u conflux-migrate) != $(id -u conflux) && $(id -gn conflux-migrate) == conflux-migrate ]] || exit 1
install -d -o root -g root -m 0711 "$root/migration-work"
install -d -o root -g root -m 0755 "$(dirname "$guard")" "$(dirname "$coreguard")"
install -o root -g root -m 0755 "$work/package/conflux-updater-supervisor" "$supervisor"
install -o root -g root -m 0644 "$work/package/deployments/systemd/conflux-updater-replace.service" "$replaceunit"
printf '%s\n' '[Service]' 'ExecStartPre=/opt/conflux/updater/conflux-updater-supervisor -guard-start' > "$guard"
printf '%s\n' '[Service]' 'ExecCondition=+/usr/bin/test ! -e /var/lib/conflux-updater/activation-block' > "$coreguard"
chmod 0644 "$guard" "$coreguard"
install -o root -g root -m 0755 "$candidate" "$root/updater/.bridge-candidate"
sync -f "$root/updater/.bridge-candidate"
mv -T "$root/updater/.bridge-candidate" "$installed"
sync -f "$root/updater"
systemctl daemon-reload
systemctl reset-failed conflux-updater-control.service || true
systemctl start conflux-updater-control.service
"$installed" -updater-health
rollback=0
echo "Updater bridge complete. Core was not replaced. Use Update Manager to check and install the signed Core release."
