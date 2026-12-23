#!/usr/bin/env bash
# Native installation. Run this script only from independently trusted/verified media.
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo "Run as root" >&2; exit 1; }
# Signed lifecycle manager. Keep the archive member set unchanged so v0.0.6
# can still verify and stage releases. The positional local-build path below
# remains initial-install-only.
manager=0
state=/var/lib/conflux-install
root=/opt/conflux
units=(conflux.service conflux-updater-control.service conflux-updater-replace.service)
paths=("$root/releases" "$root/current" "$root/updater" "$root/migration-work"
       /var/lib/conflux /var/lib/conflux-updater /etc/conflux
       /etc/systemd/system/conflux.service
       /etc/systemd/system/conflux-updater-control.service
       /etc/systemd/system/conflux-updater-replace.service
       /etc/systemd/system/conflux.service.d/require-initialized.conf
       /etc/systemd/system/conflux.service.d/activation-guard.conf
       /etc/systemd/system/conflux-updater-control.service.d/replacement-guard.conf)
die(){ echo "Installation: $*" >&2; exit 1; }
exists(){ [[ -e "$1" || -L "$1" ]]; }
private_dir(){
  if ! exists "$1"; then install -d -o root -g root -m 0700 "$1"; fi
  [[ -d "$1" && ! -L "$1" && $(stat -c '%u:%a' "$1") == 0:700 ]] || die "Untrusted private directory: $1"
}
root_dir(){
  [[ -d "$1" && ! -L "$1" && $(stat -c %u "$1") == 0 ]] || die "Untrusted directory: $1"
  (( (8#$(stat -c %a "$1") & 022) == 0 )) || die "Writable privileged directory: $1"
}
root_file(){
  [[ -f "$1" && ! -L "$1" && $(stat -c %u:%h "$1") == 0:1 ]] || die "Untrusted file: $1"
  (( (8#$(stat -c %a "$1") & 022) == 0 )) || die "Writable privileged file: $1"
}
write_private_line(){
  local dest=$1 value=$2 tmp
  # mktemp requests mode 0600 even on a filesystem with a default ACL.
  tmp=$(mktemp "$(dirname "$dest")/.private-line.XXXXXXXX") || return 1
  chmod 0600 "$tmp" || return 1
  printf '%s\n' "$value" > "$tmp" || return 1
  sync -f "$tmp" || return 1
  mv -T -- "$tmp" "$dest" || return 1
  sync -f "$(dirname "$dest")"
}
set_phase(){
  printf '%s\n' "$1" > "$journal/.phase" || return 1
  chmod 0600 "$journal/.phase" || return 1
  sync -f "$journal/.phase" || return 1
  mv -T "$journal/.phase" "$journal/phase" || return 1
  sync -f "$journal"
}
archive_slot(){
  local p=$1 area
  case "$p" in /opt/*) area=/opt;; /var/lib/*) area=/var/lib;; /etc/*) area=/etc;; *) return 1;; esac
  printf '%s/.conflux-install-archives/%s/%s\n' "$area" "$id" "${p//\//_}"
}
durable_move(){
  local src=$1 dest=$2
  [[ $(stat -c %d "$(dirname "$src")") == "$(stat -c %d "$(dirname "$dest")")" ]] || return 1
  ! exists "$dest" || return 1
  mv -T -- "$src" "$dest" || return 1
  sync -f "$(dirname "$src")" || return 1
  sync -f "$(dirname "$dest")"
}
unit_loaded(){ [[ $(systemctl show -p LoadState --value "$1") != not-found ]]; }
stop_units(){
  local u
  for u in "${units[2]}" "${units[1]}" "${units[0]}"; do
    if unit_loaded "$u"; then
      systemctl stop "$u" || return 1
      [[ $(systemctl show -p MainPID --value "$u") == 0 ]] || return 1
      if systemctl is-active --quiet "$u"; then return 1; fi
    fi
  done
}
fence(){
  local u d g
  touch "$state/activation-block" || return 1
  sync -f "$state" || return 1
  for u in "${units[@]}"; do
    d="/etc/systemd/system/$u.d"
    if exists "$d"; then root_dir "$d"; else install -d -o root -g root -m 0755 "$d" || return 1; fi
    g="$d/99-conflux-install-guard.conf"
    if exists "$g"; then root_file "$g"; fi
    printf '%s\n' '[Service]' 'ExecCondition=+/usr/bin/test ! -e /var/lib/conflux-install/activation-block' > "$g" || return 1
    chmod 0644 "$g" || return 1
    sync -f "$d" || return 1
  done
  systemctl daemon-reload
}
unfence(){ rm -f -- "$state/activation-block" && sync -f "$state"; }
check_journals(){
  python3 -I - /var/lib/conflux-updater <<'PY'
import json, pathlib, sys
s=pathlib.Path(sys.argv[1])
def require(condition):
    if not condition: raise SystemExit("Unresolved updater journal; recover locally before installation")
def load(p):
    require(p.is_file() and not p.is_symlink() and p.stat().st_size<=1048576)
    return json.loads(p.read_text())
def exists(p): return p.exists() or p.is_symlink()
require(not exists(s/"activation-block"))
p=s/"transaction.json"
if exists(p): require(load(p).get("phase") in ("committed","rolled-back"))
p=s/"updater-replacement"
if exists(p):
    require(p.is_dir() and not p.is_symlink())
    require(load(p/"journal.json").get("phase") in ("committed","rolled-back","failed"))
p=s/"control.json"
if exists(p):
    job=load(p).get("job",{})
    require(not job.get("started") or job.get("finished"))
PY
}
lock_install(){
  # Check privileged parents before creating lock/state paths beneath them.
  root_dir /opt
  root_dir /var/lib
  private_dir "$state"
  if exists "$state/install.lock"; then root_file "$state/install.lock"; else install -o root -g root -m 0600 /dev/null "$state/install.lock"; fi
  exec 9>>"$state/install.lock"
  flock -n 9 || die "Another installer is running"
  if ! exists "$root"; then install -d -o root -g root -m 0755 "$root"; fi
  root_dir "$root"
  if exists "$root/.update.lock"; then root_file "$root/.update.lock"; else install -o root -g root -m 0600 /dev/null "$root/.update.lock"; fi
  exec 8>"$root/.update.lock"
  flock -n 8 || die "An updater transaction is running"
}
# This recovery never overwrites a candidate that may have accepted writes.
# It is also usable after a reboot before the first candidate start.
restore_before_start(){
  local phase p a failed u
  phase=$(cat "$journal/phase") || return 1
  case "$phase" in
    committed|rolled-back) [[ ! -e "$state/activation-block" ]] && rm -f -- "$state/pending" && sync -f "$state"; return $?;;
    prepared|archiving|installing|restoring-prestart) ;;
    *) return 1;;
  esac
  fence || return 1
  stop_units || return 1
  # Store the original rollback scope durably; retrying recovery cannot move
  # a restored original back out of the way.
  if [[ $phase != restoring-prestart ]]; then
    printf '%s\n' "$phase" > "$journal/rollback-scope" || return 1
    chmod 0600 "$journal/rollback-scope" || return 1
    sync -f "$journal/rollback-scope" || return 1
    set_phase restoring-prestart || return 1
  fi
  phase=$(cat "$journal/rollback-scope") || return 1
  [[ $phase == prepared || $phase == archiving || $phase == installing ]] || return 1
  for p in "${paths[@]}"; do
    a=$(archive_slot "$p") || return 1
    failed="$a.failed"
    # Only the installing phase may have created new top-level paths.
    # If original exists in archive, move any candidate aside before restore.
    if exists "$a"; then
      if exists "$p"; then durable_move "$p" "$failed" || return 1; fi
      durable_move "$a" "$p" || return 1
    elif [[ $phase == installing ]]; then
      if grep -Fxq -- "$p" "$journal/originals"; then
        exists "$p" || return 1
      elif exists "$p"; then
        durable_move "$p" "$failed" || return 1
      fi
    fi
  done
  systemctl daemon-reload || return 1
  # Do not restart an originally stopped service. Preserve enabled state:
  # enabling is only performed after candidate readiness has passed.
  unfence || return 1
  for u in "${units[0]}" "${units[1]}"; do
    if grep -Fxq "$u" "$journal/active"; then
      systemctl reset-failed "$u" || true
      systemctl start "$u" || return 1
      systemctl is-active --quiet "$u" || return 1
    fi
  done
  set_phase rolled-back || return 1
  rm -f -- "$state/pending" || return 1
  sync -f "$state"
}
# The local component journal has a narrower fence than Fresh/Reinstall.
# In particular, component-only repair never stops or fences Core.
control_fence(){
  local u d g
  touch "$state/control-block" || return 1
  sync -f "$state" || return 1
  for u in "${units[1]}" "${units[2]}"; do
    d="/etc/systemd/system/$u.d"
    if exists "$d"; then root_dir "$d"; else install -d -o root -g root -m 0755 "$d" || return 1; fi
    g="$d/98-conflux-component-guard.conf"
    if exists "$g"; then root_file "$g"; fi
    printf '%s\n' '[Service]' 'ExecCondition=+/usr/bin/test ! -e /var/lib/conflux-install/control-block' > "$g" || return 1
    chmod 0644 "$g" || return 1
    sync -f "$d" || return 1
  done
  systemctl daemon-reload
}
control_unfence(){ rm -f -- "$state/control-block" && sync -f "$state"; }
stop_control(){
  local u
  for u in "${units[2]}" "${units[1]}"; do
    if unit_loaded "$u"; then
      systemctl stop "$u" || return 1
      [[ $(systemctl show -p MainPID --value "$u") == 0 ]] || return 1
      if systemctl is-active --quiet "$u"; then return 1; fi
    fi
  done
}
# No incumbent executable is invoked to obtain version or perform the swap.
# Health uses the candidate's authenticated socket query and the running inode.
start_control_verified(){
  local expected=${1:-} info i
  control_unfence || return 1
  systemctl reset-failed "${units[1]}" || true
  systemctl start "${units[1]}" || return 1
  for ((i=0;i<30;i++)); do
    if info=$("$journal/verified-updater" -installed-updater-info 2>/dev/null) &&
       python3 -I -c 'import json,sys;d=json.loads(sys.argv[1]);sys.exit(bool(sys.argv[2]) and d["version"]!=sys.argv[2])' "$info" "$expected"; then return 0; fi
    sleep 1
  done
  return 1
}
selected_files(){
  case "$1" in
    core) ;;
    updater) printf '%s\n' conflux-updater .local-updater-version;;
    supervisor) printf '%s\n' conflux-updater-supervisor .local-supervisor-version;;
    all) printf '%s\n' conflux-updater conflux-updater-supervisor .local-updater-version .local-supervisor-version;;
    *) return 1;;
  esac
}
# Atomic file replacement on the executable's filesystem. Retained originals
# are root-private copies made before the pending marker is published.
atomic_component(){
  local src=$1 name=$2 tmp
  case "$name" in conflux-updater|conflux-updater-supervisor|.local-updater-version|.local-supervisor-version) ;; *) return 1;; esac
  tmp=$(mktemp "$root/updater/.local-swap.XXXXXXXX") || return 1
  cp --preserve=mode,ownership -- "$src" "$tmp" || return 1
  sync -f "$tmp" || return 1
  mv -T -- "$tmp" "$root/updater/$name" || return 1
  sync -f "$root/updater"
}
verify_recovery_updater(){
  local key=/etc/conflux/release-public.pem
  root_file "$key"
  for p in manifest.json manifest.sig verified-updater; do root_file "$journal/$p"; done
  [[ $(stat -c %s "$journal/manifest.json") -le 1048576 && $(stat -c %s "$journal/manifest.sig") == 64 ]] || return 1
  openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$journal/manifest.json" -sigfile "$journal/manifest.sig" || return 1
  python3 -I - "$journal" <<'PY'
import hashlib,json,pathlib,platform,sys
p=pathlib.Path(sys.argv[1]); m=json.loads((p/"manifest.json").read_text())
arch={"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
a=[a for a in m["updater"]["assets"] if a["os"]=="linux" and a["arch"]==arch]
b=p/"verified-updater"
if len(a)!=1 or not 0<a[0]["size"]<=256*1024*1024 or b.stat().st_size!=a[0]["size"]: raise SystemExit("Invalid retained updater asset")
with b.open("rb") as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
if digest!=a[0]["sha256"]: raise SystemExit("Retained updater digest mismatch")
PY
}
# Return old/new only if an unambiguous terminal Core state is observed.
# An unresolved database promotion must be handled by the existing updater
# recovery rules, never by swapping release links or copying SQLite here.
core_ready(){
  local expected=$1 schema=$2 pid i
  for ((i=0;i<30;i++)); do
    pid=$(systemctl show -p MainPID --value conflux.service) || return 1
    if [[ $pid =~ ^[1-9][0-9]*$ && $(readlink "/proc/$pid/exe") == "$root/releases/$expected/conflux" ]] &&
       curl --noproxy '*' --fail --silent --max-time 2 http://127.0.0.1:8444/internal/ready 2>/dev/null | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not(d["status"]=="ok" and d["version"]==sys.argv[1] and d["database_schema"]==int(sys.argv[2])))' "$expected" "$schema" 2>/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}
core_outcome(){
  python3 -I - "$journal" "$root" <<'PY'
import json, pathlib, sys, os
j,r=map(pathlib.Path,sys.argv[1:])
old=(j/"core-source").read_text().strip()
target=(j/"selection").read_text().split()[2]
current=os.readlink(r/"current")
p=pathlib.Path("/var/lib/conflux-updater/transaction.json")
t=json.loads(p.read_text()) if p.exists() else None
if current=="releases/"+target and t and t.get("next")==target and t.get("phase")=="committed": print("new")
elif current=="releases/"+old and (not t or (t.get("phase")=="committed" and t.get("next")==old) or (t.get("phase")=="rolled-back" and t.get("previous")==old)): print("old")
else: print("unknown")
PY
}
# Only the native updater transaction is permitted to touch Core and SQLite.
# Hand off the common update lock while retaining the installer lock and
# the pending journal; the verified candidate takes the standard update lock.
delegate_core(){
  local operation=$1 rc=0
  shift
  flock -u 8 || return 1
  update_locked=0
  "$journal/verified-updater" "$operation" -local-install-id "$id" "$@" || rc=$?
  flock -n 8 || return 1
  update_locked=1
  return "$rc"
}
restore_upgrade(){
  local phase selected target outcome name expected
  phase=$(cat "$journal/phase") || return 1
  read -r kind selected target < "$journal/selection" || return 1
  [[ $kind == upgrade && ( $selected == core || $selected == updater || $selected == supervisor || $selected == all ) ]] || return 1
  if [[ $phase == committed || $phase == rolled-back ]]; then
    [[ ! -e "$state/control-block" ]] && rm -f -- "$state/pending" && sync -f "$state"
    return $?
  fi
  # Never mutate components if another update transaction took the lock.
  if [[ ${update_locked:-1} == 0 ]]; then flock -n 8 || return 1; update_locked=1; fi
  verify_recovery_updater || return 1
  control_fence || return 1
  stop_control || return 1
  if [[ $phase == upgrade-core || $phase == upgrade-core-finished ]]; then
    outcome=$(core_outcome) || return 1
    if [[ $outcome == unknown && ${explicit_recovery:-0} == 1 && $phase == upgrade-core ]]; then
      delegate_core -recover || return 1
      outcome=$(core_outcome) || return 1
    fi
    [[ $outcome != unknown ]] || return 1
    if [[ $outcome == new ]]; then
      "$journal/verified-updater" -build-info >/dev/null || return 1
      core_ready "$target" "$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["database_schema"])' "$journal/manifest.json")" || return 1
      # Core committed. Do NOT replace its database or reverse its release.
      set_phase upgrade-core-finished || return 1
      if [[ $selected == all ]]; then
        expected=$(cat "$journal/updater-version") || return 1
        start_control_verified "$expected" || return 1
      elif grep -Fxq "${units[1]}" "$journal/active"; then
        start_control_verified || return 1
      else control_unfence || return 1; fi
      set_phase committed || return 1
      rm -f -- "$state/pending" || return 1
      sync -f "$state"
      return $?
    fi
    # A durable old state (including an updater-verified rollback) permits
    # restoring component files without touching the database.
    [[ $phase != upgrade-core-finished ]] || return 1
  elif [[ $phase != upgrade-prepared && $phase != upgrade-components && $phase != upgrade-restoring ]]; then return 1
  fi
  set_phase upgrade-restoring || return 1
  while IFS= read -r name; do
    [[ -n $name ]] || continue
    if grep -Fxq -- "$name" "$journal/originals"; then
      root_file "$journal/backup/$name"
      (cd "$journal/backup" && sha256sum -c -- "$name.sha256") || return 1
      atomic_component "$journal/backup/$name" "$name" || return 1
    elif exists "$root/updater/$name"; then
      root_file "$root/updater/$name"
      # Preserve the newly introduced file before removing it from the live
      # namespace. A missing original must remain missing after rollback.
      if ! exists "$journal/backup/$name.failed"; then
        cp -a -- "$root/updater/$name" "$journal/backup/$name.failed" || return 1
        sync -f "$journal/backup" || return 1
      fi
      rm -f -- "$root/updater/$name" || return 1
      sync -f "$root/updater" || return 1
    fi
  done < <(selected_files "$selected")
  if grep -Fxq "${units[1]}" "$journal/active"; then
    start_control_verified || return 1
  else control_unfence || return 1; fi
  set_phase rolled-back || return 1
  rm -f -- "$state/pending" || return 1
  sync -f "$state"
}
version_at_least(){
  python3 -I -c 'import re,sys;v=lambda s:tuple(map(int,s[1:].split(".")));sys.exit(not(all(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",x) for x in sys.argv[1:]) and v(sys.argv[1])>=v(sys.argv[2])))' "$1" "$2"
}
check_component_version(){
  local kind=$1 wanted=$2 known=0 old info meta="$root/updater/.local-$1-version"
  if exists "$meta"; then
    root_file "$meta"
    old=$(cat "$meta")
    version_at_least "$wanted" "$old" || die "$kind component downgrade or invalid recorded identity"
    known=1
  fi
  if [[ $kind == updater ]]; then
    if info=$("$work/verified-updater" -installed-updater-info 2>/dev/null); then
      old=$(python3 -I -c 'import json,sys;print(json.loads(sys.argv[1])["version"])' "$info")
      version_at_least "$wanted" "$old" || die "Updater downgrade is not supported"
      known=1
    fi
    # The normal independent self-updater can advance past the installer
    # record; terminal replacement history is another trusted lower bound.
    if [[ -f /var/lib/conflux-updater/updater-replacement/journal.json ]]; then
      old=$(python3 -I -c 'import json;d=json.load(open("/var/lib/conflux-updater/updater-replacement/journal.json"));print(d["next"] if d["phase"]=="committed" else d["previous"])')
      version_at_least "$wanted" "$old" || die "Updater downgrade relative to replacement history"
      known=1
    fi
  fi
  if [[ $known == 0 && $repair_confirmed == 0 ]]; then
    if [[ -t 0 ]]; then
      read -r -p "Installed $kind identity unavailable. Repair using signed $wanted? Type REPAIR: " answer
      [[ $answer == REPAIR ]] || die "Repair cancelled"
    else die "Installed $kind version unavailable; explicit --confirm-repair required"; fi
  fi
}
run_upgrade(){
  local p name expected old_pid new_pid active
  [[ -L "$root/current" && -d /var/lib/conflux-updater && ! -L /var/lib/conflux-updater ]] || die "Upgrade requires an established native installation"
  root_dir "$root/updater"
  for u in "${units[@]}"; do [[ -f /etc/systemd/system/$u ]] || die "Missing managed unit $u; use reinstall"; done
  old_release=$(basename "$(readlink "$root/current")")
  # A component-only repair can use its independently versioned catalog
  # even when the bundle's Core is older; it never installs that Core.
  if [[ $component == core || $component == all ]]; then
    [[ $release != "$old_release" ]] && version_at_least "$release" "$old_release" || die "Core upgrade requires a newer release; use reinstall to repair same version"
  fi
  check_journals
  if systemctl is-active --quiet "${units[2]}"; then die "Replacement supervisor active"; fi
  if [[ $component == updater || $component == all ]]; then check_component_version updater "$updater_version"; fi
  if [[ $component == supervisor || $component == all ]]; then check_component_version supervisor "$supervisor_version"; fi
  while IFS= read -r name; do
    [[ -n $name ]] || continue
    if exists "$root/updater/$name"; then root_file "$root/updater/$name"; fi
  done < <(selected_files "$component")
  active=$(systemctl show -p ActiveState --value "${units[1]}")
  [[ $active == active || $active == inactive || $active == failed ]] || die "Updater service transition in progress"
  old_pid=$(systemctl show -p MainPID --value "${units[0]}")
  journal=$(mktemp -d "$state/install-XXXXXXXXXXXX")
  id=$(basename "$journal")
  private_dir "$journal/backup"
  : > "$journal/originals"; : > "$journal/active"
  if [[ $active == active ]]; then echo "${units[1]}" > "$journal/active"; fi
  printf '%s\n' "upgrade $component $release" > "$journal/selection"
  printf '%s\n' "$old_release" > "$journal/core-source"
  printf '%s\n' "$updater_version" > "$journal/updater-version"
  printf '%s\n' "$supervisor_version" > "$journal/supervisor-version"
  chmod 0600 "$journal/originals" "$journal/active" "$journal/selection" "$journal/core-source" "$journal/updater-version" "$journal/supervisor-version"
  cp -a "$work/manifest.json" "$work/manifest.sig" "$work/verified-updater" "$journal/"
  chmod 0600 "$journal/manifest.json" "$journal/manifest.sig"
  chmod 0700 "$journal/verified-updater"
  while IFS= read -r name; do
    [[ -n $name ]] || continue
    if exists "$root/updater/$name"; then
      cp -a -- "$root/updater/$name" "$journal/backup/$name"
      (cd "$journal/backup" && sha256sum -- "$name" > "$name.sha256" && chmod 0600 "$name.sha256")
      echo "$name" >> "$journal/originals"
    fi
  done < <(selected_files "$component")
  sync -f "$journal"
  set_phase upgrade-prepared
  printf '%s\n' "$id" > "$state/.pending"
  chmod 0600 "$state/.pending"
  sync -f "$state/.pending"
  mv -T "$state/.pending" "$state/pending"
  sync -f "$state"
  control_fence
  stop_control
  check_journals
  set_phase upgrade-components
  if [[ $component == updater || $component == all ]]; then
    atomic_component "$package/conflux-updater" conflux-updater
    write_private_line "$work/.local-updater-version" "$updater_version"
    atomic_component "$work/.local-updater-version" .local-updater-version
  fi
  if [[ $component == supervisor || $component == all ]]; then
    atomic_component "$package/conflux-updater-supervisor" conflux-updater-supervisor
    write_private_line "$work/.local-supervisor-version" "$supervisor_version"
    atomic_component "$work/.local-supervisor-version" .local-supervisor-version
  fi
  if [[ $component != core ]]; then
    expected=
    if [[ $component == updater || $component == all ]]; then expected=$updater_version; fi
    start_control_verified "$expected" || die "Candidate control service readiness failed"
  fi
  if [[ $component == core || $component == all ]]; then
    control_fence
    stop_control
    set_phase upgrade-core
    delegate_core -activate -offline "$work" -database /var/lib/conflux/conflux.db -health-address 127.0.0.1:8444 || die "Core update transaction failed; inspect updater journal"
    [[ $(core_outcome) == new ]] || die "Core transaction did not commit"
    set_phase upgrade-core-finished
    if [[ $component == all ]]; then start_control_verified "$updater_version" || die "Post-upgrade updater readiness failed"
    elif grep -Fxq "${units[1]}" "$journal/active"; then start_control_verified || die "Previous control service failed readiness"
    else control_unfence; fi
  else
    new_pid=$(systemctl show -p MainPID --value "${units[0]}")
    [[ $new_pid == "$old_pid" ]] || die "Core service changed unexpectedly during component repair"
  fi
  set_phase committed
  rm -f -- "$state/pending"
  sync -f "$state"
  echo "Upgrade $component committed. Recovery copies: $journal/backup"
}

manager_exit(){
  local rc=$?
  trap - EXIT INT TERM
  if [[ $rc != 0 && -n ${journal:-} && -f "$journal/phase" && -f "$state/pending" ]]; then
    if grep -q "^upgrade " "$journal/selection"; then
      if restore_upgrade; then echo "Local upgrade recovery: $(cat "$journal/phase")." >&2
      else
        # Core may have accepted writes. Fence only the control plane, and
        # retain both updater and installer journals for explicit recovery.
        if [[ ${update_locked:-1} == 1 ]]; then control_fence || true; stop_control || true; fi
        echo "Local upgrade interrupted; preserve Core and inspect $journal and /var/lib/conflux-updater/transaction.json." >&2
      fi
    elif restore_before_start; then
      echo "Installation failed before candidate start; previous installation restored." >&2
    else
      # A candidate may have opened the database. Never discard its writes.
      fence || true
      stop_units || true
      echo "Installation interrupted; services fenced. Preserve candidate and archives. Inspect $journal/phase and $journal." >&2
    fi
  fi
  if [[ -n ${work:-} && -d "$work" ]]; then rm -rf -- "$work"; fi
  exit "$rc"
}
if [[ ${1:-} == --recover-install ]]; then
  [[ $# == 1 ]] || die "Usage: install.sh --recover-install"
  lock_install
  root_file "$state/pending"
  id=$(cat "$state/pending")
  [[ $id =~ ^install-[A-Za-z0-9]{12}$ ]] || die "Invalid pending installation ID"
  journal="$state/$id"
  [[ -d "$journal" ]] || die "Missing pending journal"
  private_dir "$journal"
  if grep -q "^upgrade " "$journal/selection"; then
    explicit_recovery=1
    if restore_upgrade; then echo "Local upgrade recovery: $(cat "$journal/phase")."; exit 0; fi
    if [[ ${update_locked:-1} == 1 ]]; then control_fence || true; stop_control || true; fi
    die "Local upgrade recovery requires inspection; preserve Core state and both journals"
  fi
  for area in /opt /var/lib /etc; do private_dir "$area/.conflux-install-archives"; private_dir "$area/.conflux-install-archives/$id"; done
  if ! restore_before_start; then
    fence || true; stop_units || true
    die "Automatic recovery is not safe. Inspect $journal; do not overwrite candidate database or archives."
  fi
  echo "Previous installation restored."
  exit 0
fi

if [[ ${1:-} == --bundle ]]; then
  manager=1
  [[ $# -ge 2 ]] || die "Missing signed bundle"
  bundle=$2
  shift 2
  mode= db_choice= config_choice= component= confirmed=0 repair_confirmed=0
  while (($#)); do
    case "$1" in
      --mode) [[ $# -ge 2 ]] || die "Missing mode"; mode=$2; shift 2;;
      --database) [[ $# -ge 2 ]] || die "Missing database choice"; db_choice=$2; shift 2;;
      --configuration) [[ $# -ge 2 ]] || die "Missing configuration choice"; config_choice=$2; shift 2;;
      --confirm-reset) confirmed=1; shift;;
      --component) [[ $# -ge 2 ]] || die "Missing component"; component=$2; shift 2;;
      --confirm-repair) repair_confirmed=1; shift;;
      *) die "Unsupported argument: $1";;
    esac
  done
  [[ $(uname -s) == Linux && -d /run/systemd/system ]] || die "Linux with systemd required"
  [[ $bundle == "$(realpath -e "$bundle")" ]] || die "Use a canonical absolute bundle directory"
  [[ -d "$bundle" && ! -L "$bundle" && $(stat -c '%u:%a' "$bundle") == 0:700 ]] || die "Bundle must be a root-private 0700 directory"
  key=/etc/conflux/release-public.pem
  root_dir /etc
  root_dir /etc/conflux
  root_file "$key"
  [[ $(stat -c %s "$key") -le 4096 ]] || die "Invalid pinned release key"
  # Verify the bootstrap raw updater before executing ANY candidate code.
  # Stage into root-private memory/disk; do not execute paths in download dir.
  work=$(mktemp -d /var/tmp/conflux-install.XXXXXXXX)
  trap manager_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  for p in "$bundle/manifest.json" "$bundle/manifest.sig"; do root_file "$p"; done
  [[ $(stat -c %s "$bundle/manifest.json") -le 1048576 && $(stat -c %s "$bundle/manifest.sig") == 64 ]] || die "Invalid signed manifest size"
  cp "$bundle/manifest.json" "$bundle/manifest.sig" "$work/"
  chmod 0600 "$work/manifest.json" "$work/manifest.sig"
  openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$work/manifest.json" -sigfile "$work/manifest.sig"
  python3 -I - "$bundle" "$work" <<'PY'
import hashlib, json, pathlib, platform, re, stat, sys
bundle,work=map(pathlib.Path,sys.argv[1:])
def require(ok):
    if not ok: raise SystemExit("Unsupported or invalid signed installation bundle")
def object_pairs(pairs):
    d=dict(pairs); require(len(d)==len(pairs)); return d
m=json.loads((work/"manifest.json").read_text(),object_pairs_hook=object_pairs)
arch={"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
stable=lambda x: isinstance(x,str) and len(x)<=80 and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",x)
require(arch and m["format"]==1 and m.get("channel","stable")=="stable" and stable(m["version"]))
require(m["update_protocol"]==m["migration_protocol"]==1 and 3<=m["minimum_source_schema"]<=m["database_schema"]<=2147483647)
u=m["updater"]; require(stable(u["version"]) and u["replacement_protocol"]==1)
s=m.get("supervisor"); require(isinstance(s,dict) and stable(s.get("version")) and s.get("replacement_protocol")==1)
for assets,name,dest in ((u["assets"],f"conflux-updater-{u['version']}-linux-{arch}","verified-updater"),
                         (m["assets"],f"conflux-{m['version']}-linux-{arch}.tar.gz",None)):
    matches=[a for a in assets if a["os"]=="linux" and a["arch"]==arch]
    require(len(matches)==1)
    a=matches[0]; require(a["name"]==name and 0<a["size"]<=256*1024*1024 and re.fullmatch(r"[0-9a-f]{64}",a["sha256"]))
    src=bundle/name; st=src.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size==a["size"])
    h=hashlib.sha256()
    with src.open("rb") as i,(work/(dest or name)).open("xb") as o:
        while data:=i.read(1024*1024): h.update(data); o.write(data)
    require(h.hexdigest()==a["sha256"])
    if dest: (work/dest).chmod(0o700)
(work/"release").write_text(m["version"])
(work/"schema").write_text(str(m["database_schema"]))
(work/"minimum").write_text(str(m["minimum_source_schema"]))
(work/"updater-version").write_text(u["version"])
(work/"supervisor-version").write_text(s["version"])
PY
  release=$(cat "$work/release")
  target_schema=$(cat "$work/schema")
  updater_version=$(cat "$work/updater-version")
  supervisor_version=$(cat "$work/supervisor-version")
  "$work/verified-updater" -build-info | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not (d["version"]==sys.argv[1] and d["replacement_protocol"]==d["update_protocol"]==d["migration_protocol"]==1))' "$updater_version"
  "$work/verified-updater" -offline "$work" -prepare-install "$work/package"
  package="$work/package"
  cmp "$work/verified-updater" "$package/conflux-updater"
  for p in conflux conflux-migrator conflux-updater-supervisor; do [[ -x "$package/$p" ]] || die "Missing signed $p"; done
  "$package/conflux" -build-info | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not (d["version"]==sys.argv[1] and d["database_schema"]==int(sys.argv[2])))' "$release" "$target_schema"
  "$package/conflux" -h > "$work/core-help" 2>&1
  grep -q -- "-setup-token" "$work/core-help" || die "Release predates secure setup-token support"
  "$package/conflux-migrator" -action capabilities | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not (d["migration_protocol"]==1 and d["target_schema"]==int(sys.argv[1])))' "$target_schema"
  "$package/conflux-updater-supervisor" -build-info | python3 -I -c 'import json,sys; d=json.load(sys.stdin);sys.exit(not(d["version"]==sys.argv[1] and d["replacement_protocol"]==1))' "$supervisor_version"
  # Validate the signed deployment files before any changes.
  for u in "${units[@]}"; do [[ -f "$package/deployments/systemd/$u" ]] || die "Missing signed unit $u"; done

  lock_install
  ! exists "$state/pending" && ! exists "$state/activation-block" && ! exists "$state/control-block" || die "Previous installation pending; inspect or use --recover-install"
  # Detect and reject custom/mounted layouts; never move external data or
  # custom units. Only standard Stage 13AA native installations are accepted.
  python3 -I - "$package" "${paths[@]}" <<'PY'
import pathlib, os, stat, sys, re
package=pathlib.Path(sys.argv[1]); paths=[pathlib.Path(p) for p in sys.argv[2:]]
def require(ok,msg):
    if not ok: raise SystemExit(msg)
def exists(p): return p.exists() or p.is_symlink()
def protected(p, directory=False):
    st=p.lstat()
    require((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)) and st.st_uid==0 and not st.st_mode&0o022, f"Untrusted path: {p}")
for p in map(pathlib.Path,("/opt","/var/lib","/etc","/etc/systemd","/etc/systemd/system","/opt/conflux","/etc/conflux")): protected(p,True)
allowed={"releases","current","updater","migration-work",".update.lock"}
require(all(p.name in allowed for p in pathlib.Path("/opt/conflux").iterdir()),"Unsupported /opt/conflux contents; inspect manually")
for p in paths:
    if not exists(p): continue
    if str(p)=="/opt/conflux/current":
        require(p.is_symlink() and re.fullmatch(r"releases/v[0-9]+\.[0-9]+\.[0-9]+",os.readlink(p)),"Unsupported active release link")
    elif str(p)=="/var/lib/conflux":
        require(p.is_dir() and not p.is_symlink(),"Unsupported data directory")
    elif str(p).startswith("/etc/systemd/"): protected(p)
    else: protected(p,True)
# Reject custom DB/Vault/probe paths and environment overrides without sourcing
# the files or executing values. Non-default storage roots are left untouched.
for name in ("common.env","conflux.env","updater.env"):
    p=pathlib.Path("/etc/conflux")/name
    if not exists(p): continue
    protected(p)
    used=set()
    for line in p.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith(("#",";")): continue
        require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*",line) is not None,"Unsupported environment syntax")
        k,v=line.split("=",1)
        require(k not in used and not v.endswith("\\") and "\x00" not in v,"Duplicate or multiline environment assignment")
        used.add(k)
        if k in ("CONFLUX_DATABASE","CONFLUX_HEALTH_LISTEN"):
            require(name=="common.env" and v=={"CONFLUX_DATABASE":"/var/lib/conflux/conflux.db","CONFLUX_HEALTH_LISTEN":"127.0.0.1:8444"}[k],"Custom database or probe requires manual maintenance")
        if k=="CONFLUX_VAULT_KEY_DIR":
            require(v=="/var/lib/conflux/conflux.db.vault-keys","Custom Vault key path requires manual maintenance")
known={"require-initialized.conf":"[Service]\nExecStart=\nExecStart=/opt/conflux/current/conflux -require-initialized-db\n",
       "activation-guard.conf":"[Service]\nExecCondition=+/usr/bin/test ! -e /var/lib/conflux-updater/activation-block\n",
       "replacement-guard.conf":"[Service]\nExecStartPre=/opt/conflux/updater/conflux-updater-supervisor -guard-start\n",
       "99-conflux-install-guard.conf":"[Service]\nExecCondition=+/usr/bin/test ! -e /var/lib/conflux-install/activation-block\n",
       "98-conflux-component-guard.conf":"[Service]\nExecCondition=+/usr/bin/test ! -e /var/lib/conflux-install/control-block\n"}
for unit in ("conflux.service","conflux-updater-control.service","conflux-updater-replace.service"):
    p=pathlib.Path("/etc/systemd/system")/unit
    if exists(p):
        require(p.read_bytes()==(package/"deployments/systemd"/unit).read_bytes(),"Custom or unsupported unit: "+unit)
    for base in ("/etc/systemd/system","/run/systemd/system"):
        d=pathlib.Path(base)/(unit+".d")
        if not exists(d): continue
        protected(d,True)
        for f in d.iterdir():
            permitted={"conflux.service":{"require-initialized.conf","activation-guard.conf"},"conflux-updater-control.service":{"replacement-guard.conf","98-conflux-component-guard.conf"},"conflux-updater-replace.service":{"98-conflux-component-guard.conf"}}[unit]|{"99-conflux-install-guard.conf"}
            require(base=="/etc/systemd/system" and f.name in permitted,"Unsupported unit override: "+str(f))
            protected(f); require(f.read_text()==known[f.name],"Modified managed override: "+str(f))
    require(not exists(pathlib.Path("/run/systemd/system")/unit),"Runtime unit override present")
# Refuse active mount points anywhere inside affected trees.
for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines():
    mp=pathlib.Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),line.split()[4]))
    require(not any(mp==p or p in mp.parents for p in paths),"Mounted installation path requires manual maintenance")
PY
  for u in "${units[@]}"; do
    fragment=$(systemctl show -p FragmentPath --value "$u")
    [[ -z $fragment || $fragment == "/etc/systemd/system/$u" ]] || die "Unsupported effective unit: $u"
    for drop in $(systemctl show -p DropInPaths --value "$u"); do
      [[ $drop == "/etc/systemd/system/$u.d/require-initialized.conf" || $drop == "/etc/systemd/system/$u.d/activation-guard.conf" || $drop == "/etc/systemd/system/$u.d/replacement-guard.conf" || $drop == "/etc/systemd/system/$u.d/99-conflux-install-guard.conf" || ( $u != conflux.service && $drop == "/etc/systemd/system/$u.d/98-conflux-component-guard.conf" ) ]] || die "Unsupported effective override: $drop"
    done
  done
  existing=0
  for p in "$root/current" "$root/releases" "$root/updater" /var/lib/conflux /var/lib/conflux-updater /etc/systemd/system/conflux.service /etc/conflux/common.env /etc/conflux/conflux.env; do if exists "$p"; then existing=1; fi; done
  if [[ -z $mode ]]; then
    [[ -t 0 ]] || die "Specify --mode fresh or reinstall in unattended installations"
    echo "CONFLUX installation manager (existing=$existing), verified release $release"
    echo "1) Fresh install  2) Reinstall  3) Upgrade  4) Exit"
    read -r -p "Selection: " choice
    case "$choice" in 1) mode=fresh;; 2) mode=reinstall;; 3) mode=upgrade;; 4) exit 0;; *) die "Invalid selection";; esac
    if [[ $mode == reinstall ]]; then
      read -r -p "Database, users and Vault keys (keep/reset): " db_choice
      read -r -p "Configuration (keep/reset): " config_choice
    fi
    if [[ $mode == upgrade ]]; then
      echo "1) Core + migrator  2) Updater  3) Updater supervisor  4) All"
      read -r -p "Component: " choice
      case "$choice" in 1) component=core;; 2) component=updater;; 3) component=supervisor;; 4) component=all;; *) die "Invalid component";; esac
    elif [[ $existing == 1 ]]; then
      read -r -p "Archive and replace existing installation? Type CONFIRM: " answer
      [[ $answer == CONFIRM ]] || die "Cancelled"
      confirmed=1
    fi
  fi
  case "$mode" in
    fresh) [[ -z $db_choice && -z $config_choice ]] || die "Fresh always resets data and configuration"; db_choice=reset; config_choice=reset;;
    reinstall) [[ $existing == 1 && -L "$root/current" && -f /etc/systemd/system/conflux.service ]] || die "Reinstall requires an existing standard installation; use fresh for partial installations"
       [[ $db_choice == keep || $db_choice == reset ]] && [[ $config_choice == keep || $config_choice == reset ]] || die "Specify --database keep/reset and --configuration keep/reset";;
    upgrade) [[ -z $db_choice && -z $config_choice && $confirmed == 0 ]] || die "Upgrade always preserves data and configuration"
      [[ $component == core || $component == updater || $component == supervisor || $component == all ]] || die "Specify --component core/updater/supervisor/all"
      run_upgrade
      exit 0;;
    *) die "Unknown installation mode";;
  esac
  [[ -z $component && $repair_confirmed == 0 ]] || die "Component options apply only to upgrade"
  [[ $existing == 0 || $confirmed == 1 ]] || die "Existing installation requires --confirm-reset (archives all affected state)"
  if [[ $db_choice == keep ]]; then
    [[ -f /var/lib/conflux/conflux.db && ! -L /var/lib/conflux/conflux.db ]] || die "Missing database"
  fi
  if [[ $config_choice == keep ]]; then
    [[ -f /etc/conflux/common.env && -f /etc/conflux/conflux.env ]] || die "Missing native configuration"
    grep -qx 'CONFLUX_DATABASE=/var/lib/conflux/conflux.db' /etc/conflux/common.env || die "Missing default database setting"
    grep -qx 'CONFLUX_HEALTH_LISTEN=127.0.0.1:8444' /etc/conflux/common.env || die "Missing default health setting"
  fi
  if [[ -L "$root/current" ]]; then
    old_release=$(basename "$(readlink "$root/current")")
    python3 -I -c 'import sys; v=lambda s:tuple(map(int,s[1:].split("."))); sys.exit(v(sys.argv[1])<v(sys.argv[2]))' "$release" "$old_release" || die "Release downgrade is not supported"
  fi
  check_journals
  # Record before stopping services. The one-shot supervisor must be idle.
  if systemctl is-active --quiet "${units[2]}"; then die "Replacement supervisor active"; fi
  journal=$(mktemp -d "$state/install-XXXXXXXXXXXX")
  id=$(basename "$journal")
  for area in /opt /var/lib /etc; do
    private_dir "$area/.conflux-install-archives"
    private_dir "$area/.conflux-install-archives/$id"
  done
  : > "$journal/active"; : > "$journal/originals"
  for u in "${units[0]}" "${units[1]}"; do
    status=$(systemctl show -p ActiveState --value "$u")
    case "$status" in active) echo "$u" >> "$journal/active";; inactive|failed) ;; *) die "Service transition in progress: $u";; esac
  done
  for p in "${paths[@]}"; do
    if exists "$p"; then
      a=$(archive_slot "$p")
      [[ $(stat -c %d "$(dirname "$p")") == "$(stat -c %d "$(dirname "$a")")" ]] || die "Archive must be on same filesystem: $p"
      echo "$p" >> "$journal/originals"
    fi
  done
  printf '%s\n' "$mode $db_choice $config_choice $release" > "$journal/selection"
  chmod 0600 "$journal/active" "$journal/originals" "$journal/selection"
  sync -f "$journal"
  set_phase prepared
  printf '%s\n' "$id" > "$state/.pending"
  chmod 0600 "$state/.pending"
  sync -f "$state/.pending"
  mv -T "$state/.pending" "$state/pending"
  sync -f "$state"
  fence
  stop_units
  check_journals
  set_phase archiving
  for p in "${paths[@]}"; do if exists "$p"; then durable_move "$p" "$(archive_slot "$p")"; fi; done
  set_phase installing
  # Keep copies, not the archived originals, so a failed candidate cannot
  # mutate the recovery data.
  if [[ $db_choice == keep ]]; then
    cp -a --reflink=auto "$(archive_slot /var/lib/conflux)" /var/lib/conflux
    for sub in cache data; do
      if exists "/var/lib/conflux/$sub"; then
        [[ -d "/var/lib/conflux/$sub" && ! -L "/var/lib/conflux/$sub" ]] || die "Linked application state directory"
      fi
    done
  fi
  if [[ $config_choice == keep ]]; then cp -a --reflink=auto "$(archive_slot /etc/conflux)" /etc/conflux
  else
    install -d -o root -g root -m 0750 /etc/conflux
    cp -a "$(archive_slot /etc/conflux)/release-public.pem" "$key"
  fi
  # Preserve selected updater preferences but never stale jobs, transactions,
  # cached candidates or unattended install authority across a reinstall.
  if [[ $config_choice == keep && -f "$(archive_slot /var/lib/conflux-updater)/control.json" ]]; then
    install -d -o root -g root -m 0700 /var/lib/conflux-updater
    python3 -I - "$(archive_slot /var/lib/conflux-updater)/control.json" /var/lib/conflux-updater/control.json <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
channel=d.get("channel","stable")
if channel not in ("stable","development"): raise SystemExit("Invalid retained release channel")
with open(sys.argv[2],"x") as f: json.dump({"channel":channel,"automatic":"disabled"},f)
PY
  fi
  set -- "$package/conflux" "$release" "$package/conflux-updater" "$package/conflux-migrator" "$package/conflux-updater-supervisor"
fi

[[ $# == 2 || $# == 3 || $# == 4 || $# == 5 ]] || { echo "Usage: $0 BINARY RELEASE_ID [UPDATER_BINARY [MIGRATOR_BINARY [SUPERVISOR_BINARY]]]" >&2; exit 2; }
binary=$(realpath "$1")
release=$2
updater=${3:-}
migrator=${4:-}
supervisor=${5:-}
if [[ -n $supervisor ]]; then supervisor=$(realpath "$supervisor"); [[ -f $supervisor && -x $supervisor && -n $updater ]] || exit 2; fi
if [[ -n $migrator ]]; then migrator=$(realpath "$migrator"); [[ -f $migrator && -x $migrator ]] || exit 2; fi
if [[ -n $updater ]]; then updater=$(realpath "$updater"); [[ -f $updater && -x $updater ]] || exit 2; fi
[[ $release =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$ && -f $binary && -x $binary ]] || exit 2
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || { echo "Linux with systemd required" >&2; exit 1; }
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ $manager == 1 ]]; then here="$package/deployments"; fi
# New signed packages must use the explicitly supplied verified migrator.
if [[ -f "$here/../conflux-migrator" && -z $migrator ]]; then
  echo "Pass the verified conflux-migrator as the fourth argument" >&2; exit 2
fi
if [[ -f "$here/../conflux-updater-supervisor" && -z $supervisor ]]; then
  echo "Pass the verified supervisor as the fifth argument" >&2; exit 2
fi
if [[ $manager == 0 ]]; then
root_dir /var/lib
private_dir "$state"
if exists "$state/install.lock"; then root_file "$state/install.lock"; else install -o root -g root -m 0600 /dev/null "$state/install.lock"; fi
exec 9>>"$state/install.lock"
flock -n 9
[[ ! -e /opt/conflux/current && ! -L /opt/conflux/current && ! -e /etc/systemd/system/conflux.service ]] || { echo "Existing installation; use future updater, not this installer" >&2; exit 1; }
if [[ -n $migrator ]]; then
  [[ ! -e /var/lib/conflux/conflux.db && ! -L /var/lib/conflux/conflux.db ]] || { echo "Existing database; use recovery/upgrade, not fresh initialization" >&2; exit 1; }
  if [[ -e /etc/conflux/common.env ]]; then
    [[ $(grep -c '^CONFLUX_DATABASE=' /etc/conflux/common.env || true) == 1 ]] &&
      grep -qx 'CONFLUX_DATABASE=/var/lib/conflux/conflux.db' /etc/conflux/common.env ||
      { echo "Custom database path requires explicit offline initialization; stop" >&2; exit 1; }
  fi
fi
  [[ ! -e /var/lib/conflux-install/pending && ! -e /var/lib/conflux-install/activation-block && ! -e /var/lib/conflux-install/control-block ]] || die "Pending signed installation requires recovery"
fi
getent group conflux >/dev/null || groupadd --system conflux
id conflux >/dev/null 2>&1 || useradd --system --gid conflux --home-dir /var/lib/conflux --no-create-home --shell /usr/sbin/nologin conflux
[[ $(id -gn conflux) == conflux && $(id -u conflux) != 0 ]] || exit 1
getent group conflux-migrate >/dev/null || groupadd --system conflux-migrate
id conflux-migrate >/dev/null 2>&1 || useradd --system --gid conflux-migrate --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin conflux-migrate
[[ $(id -u conflux-migrate) != 0 && $(id -u conflux-migrate) != $(id -u conflux) && $(id -gn conflux-migrate) == conflux-migrate ]] || exit 1
install -d -o root -g root -m 0755 /opt/conflux /opt/conflux/releases /opt/conflux/updater
install -d -o root -g root -m 0711 /opt/conflux/migration-work
install -d -o root -g conflux -m 0750 /etc/conflux
install -d -o conflux -g conflux -m 0700 /var/lib/conflux /var/lib/conflux/cache /var/lib/conflux/data
install -d -o root -g root -m 0700 /var/lib/conflux-updater /var/lib/conflux-updater/backups /var/lib/conflux-updater/updates
target=/opt/conflux/releases/$release
[[ ! -e $target && ! -L $target ]] || { echo "Release already exists" >&2; exit 1; }
stage=$(mktemp -d /opt/conflux/releases/.install.XXXXXXXX)
if [[ $manager == 0 ]]; then trap 'rm -rf -- "$stage"' EXIT; fi
install -o root -g root -m 0755 "$binary" "$stage/conflux"
chmod 0755 "$stage"
if [[ -n $migrator ]]; then
  install -o root -g root -m 0755 "$migrator" "$stage/conflux-migrator"
  if [[ $manager == 1 && $db_choice == keep ]]; then
    # Work on the offline copy only. Reject linked files and recover any copied
    # SQLite sidecars with SQLite as the state owner, never as root.
    runuser -u conflux -- python3 -I - /var/lib/conflux/conflux.db <<'PY'
import os,pathlib,sqlite3,stat,sys
p=pathlib.Path(sys.argv[1])
for name in ("","-wal","-shm","-journal"):
    f=pathlib.Path(str(p)+name)
    if not f.exists() and not f.is_symlink() and name: continue
    s=f.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_nlink!=1 or s.st_mode&0o077: raise SystemExit("Unsafe copied SQLite file")
c=sqlite3.connect(p.as_uri()+"?mode=rw",uri=True)
if c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]!=0: raise SystemExit("Copied database is busy")
if c.execute("PRAGMA journal_mode=DELETE").fetchone()[0]!="delete": raise SystemExit("Copied database journal mode")
c.close()
PY
    source_schema=$(runuser -u conflux -- "$stage/conflux-migrator" -action plan -workspace /var/lib/conflux | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["source_schema"])')
    (( source_schema >= $(cat "$work/minimum") && source_schema <= target_schema )) || die "Preserved database outside signed migration range"
    if (( source_schema < target_schema )); then
      runuser -u conflux -- "$stage/conflux-migrator" -action migrate -workspace /var/lib/conflux -source-schema "$source_schema" -confirm-staged-copy
    fi
  else
    runuser -u conflux -- "$stage/conflux-migrator" -action initialize -workspace /var/lib/conflux -source-schema 0 -confirm-staged-copy
  fi
  runuser -u conflux -- "$stage/conflux-migrator" -action validate -workspace /var/lib/conflux
fi

# Both native units read the root-controlled common settings.
# Both native units read this root-controlled file.
if [[ ! -e /etc/conflux/common.env ]]; then
  printf '%s\n' 'CONFLUX_DATABASE=/var/lib/conflux/conflux.db' 'CONFLUX_HEALTH_LISTEN=127.0.0.1:8444' > "$stage/common.env"
  install -o root -g conflux -m 0640 "$stage/common.env" /etc/conflux/common.env
  rm -f -- "$stage/common.env"
fi
mv -T "$stage" "$target"
if [[ ! -e /etc/conflux/conflux.env ]]; then
  install -o root -g conflux -m 0640 "$here/conflux.env" /etc/conflux/conflux.env
fi
install -o root -g root -m 0644 "$here/systemd/conflux.service" /etc/systemd/system/conflux.service
if [[ -n $migrator ]]; then
  install -d -o root -g root -m 0755 /etc/systemd/system/conflux.service.d
  printf '%s\n' '[Service]' 'ExecStart=' 'ExecStart=/opt/conflux/current/conflux -require-initialized-db' > /etc/systemd/system/conflux.service.d/require-initialized.conf
  chmod 0644 /etc/systemd/system/conflux.service.d/require-initialized.conf
fi
if [[ -n $updater ]]; then
  install -o root -g root -m 0755 "$updater" /opt/conflux/updater/conflux-updater
  if [[ -f "$here/systemd/conflux-updater-control.service" ]]; then
    install -o root -g root -m 0644 "$here/systemd/conflux-updater-control.service" /etc/systemd/system/conflux-updater-control.service
  fi
fi
if [[ -n $supervisor ]]; then
  install -o root -g root -m 0755 "$supervisor" /opt/conflux/updater/conflux-updater-supervisor
  install -o root -g root -m 0644 "$here/systemd/conflux-updater-replace.service" /etc/systemd/system/conflux-updater-replace.service
  install -d -o root -g root -m 0755 /etc/systemd/system/conflux-updater-control.service.d
  printf "%s\n" "[Service]" "ExecStartPre=/opt/conflux/updater/conflux-updater-supervisor -guard-start" > /etc/systemd/system/conflux-updater-control.service.d/replacement-guard.conf
  chmod 0644 /etc/systemd/system/conflux-updater-control.service.d/replacement-guard.conf
fi
if [[ $manager == 1 ]]; then
  # A default directory ACL may override umask during file creation.
  # Publish private version records atomically in the trusted component dir.
  write_private_line "$root/updater/.local-updater-version" "$updater_version"
  write_private_line "$root/updater/.local-supervisor-version" "$supervisor_version"
fi
ln -s "releases/$release" /opt/conflux/current
systemctl daemon-reload
if [[ $manager == 1 ]]; then
  # Persist the point of no automatic rollback BEFORE unblocking Core.
  sync -f "$root"; sync -f /var/lib/conflux; sync -f /etc/conflux; sync -f /etc/systemd/system
  set_phase starting
  unfence
  systemctl reset-failed conflux.service conflux-updater-control.service || true
  systemctl start conflux.service
  ready=0
  for ((attempt=0; attempt<30; attempt++)); do
    pid=$(systemctl show -p MainPID --value conflux.service)
    if [[ $pid =~ ^[1-9][0-9]*$ && $(readlink "/proc/$pid/exe") == "$target/conflux" ]] &&
       curl --noproxy '*' --fail --silent --max-time 2 http://127.0.0.1:8444/internal/ready | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not(d["status"]=="ok" and d["version"]==sys.argv[1] and d["database_schema"]==int(sys.argv[2])))' "$release" "$target_schema"; then
      ready=1; break
    fi
    sleep 1
  done
  [[ $ready == 1 ]] || die "Candidate Core readiness failed"
  systemctl start conflux-updater-control.service
  "$root/updater/conflux-updater" -updater-health
  systemctl enable conflux.service conflux-updater-control.service
  set_phase committed
  rm -f -- "$state/pending"
  sync -f "$state"
  echo "Installed and verified $release. Archives: /{opt,var/lib,etc}/.conflux-install-archives/$id"
  if [[ $db_choice == reset ]]; then
    if [[ -t 1 ]]; then
      runuser -u conflux -- "$root/current/conflux" -require-initialized-db -database /var/lib/conflux/conflux.db -setup-token || echo "Generate the administrator setup token locally when ready."
    else
      echo "Generate the administrator setup token at a trusted console (not in unattended logs):"
      echo "runuser -u conflux -- /opt/conflux/current/conflux -require-initialized-db -database /var/lib/conflux/conflux.db -setup-token"
    fi
  fi
else
  echo "Installed. Start explicitly with: systemctl enable --now conflux"
fi
