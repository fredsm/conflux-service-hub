#!/usr/bin/env bash
# Initial installation only. Run as root with a trusted, locally built binary.
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo "Run as root" >&2; exit 1; }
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
# New signed packages must use the explicitly supplied verified migrator.
if [[ -f "$here/../conflux-migrator" && -z $migrator ]]; then
  echo "Pass the verified conflux-migrator as the fourth argument" >&2; exit 2
fi
if [[ -f "$here/../conflux-updater-supervisor" && -z $supervisor ]]; then
  echo "Pass the verified supervisor as the fifth argument" >&2; exit 2
fi
exec 9>/run/lock/conflux-install.lock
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
trap 'rm -rf -- "$stage"' EXIT
install -o root -g root -m 0755 "$binary" "$stage/conflux"
chmod 0755 "$stage"
if [[ -n $migrator ]]; then
  install -o root -g root -m 0755 "$migrator" "$stage/conflux-migrator"
  runuser -u conflux -- "$stage/conflux-migrator" -action initialize -workspace /var/lib/conflux -source-schema 0 -confirm-staged-copy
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
ln -s "releases/$release" /opt/conflux/current
systemctl daemon-reload
echo "Installed. Start explicitly with: systemctl enable --now conflux"
