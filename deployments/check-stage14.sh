#!/usr/bin/env bash
# Read-only Stage 14 deployment acceptance. Run on a disposable/test LXC
# or an already prepared host. Does not change configuration or services.
set -euo pipefail
usage() {
  printf '%s\n' 'Usage:' '  sudo bash deployments/check-stage14.sh baseline [unused-preview-port]' '  sudo bash deployments/check-stage14.sh preview https://127.0.0.1:19443/static CA.pem bearer-header-file'
}
fail() { printf 'Stage 14 check: %s\n' "$1" >&2; exit 1; }
if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; exit 0; fi
mode=${1:-}
case "$mode" in
  baseline) [[ $# -le 2 ]] || { usage; exit 2; };;
  preview) [[ $# == 4 ]] || { usage; exit 2; };;
  *) usage; exit 2;;
esac
[[ $EUID == 0 ]] || fail 'run as root to inspect the actual Core process environment'
for cmd in systemctl curl python3 ss runuser; do command -v "$cmd" >/dev/null || fail "missing $cmd"; done
systemctl is-active --quiet conflux || fail 'Core inactive'
systemctl is-active --quiet conflux-updater-control || fail 'updater control inactive'
pid=$(systemctl show -p MainPID --value conflux)
[[ $pid =~ ^[1-9][0-9]*$ ]] || fail 'Core PID unavailable'
test "$(/opt/conflux/current/conflux -schema-version)" = 29 || fail 'expected schema 29'
# Use only the protected native readiness endpoint, not assumed UI proxy settings.
curl -q --noproxy '*' --fail --silent --show-error --max-time 5 http://127.0.0.1:8444/internal/ready |
  python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["status"]=="ok" and d["database_schema"]==29, "Core not ready on schema 29"; print("Ready:",d["version"],"schema",d["database_schema"])'
# Never print the process environment, header file, bearer, or payload.
if [[ $mode == baseline ]]; then
  runuser -u conflux -- python3 -I - "$pid" <<'PY'
import pathlib,sys
env=dict(x.split(b"=",1) for x in pathlib.Path("/proc/"+sys.argv[1]+"/environ").read_bytes().split(b"\0") if b"=" in x)
assert not env.get(b"CONFLUX_HTTP3_PREVIEW") and not env.get(b"CONFLUX_HTTP3_UPSTREAM_PREVIEW"), "HTTP/3 preview is not disabled"
PY
  if [[ $# == 2 ]]; then
    [[ $2 =~ ^[1-9][0-9]{0,4}$ ]] && (( $2 >= 1024 && $2 <= 65535 )) || fail 'invalid preview port'
    binds=$(ss -H -lun "sport = :$2") || fail 'cannot inspect UDP binds'
    [[ -z $binds ]] || fail 'UDP bind already present on designated preview port'
  fi
  printf '%s\n' 'HTTP/3 deployment selections disabled.'
else
  url=$2; ca=$3; header=$4
  [[ -f $ca && -f $header && ! -L $header ]] || fail 'CA or regular private bearer header file missing'
  python3 -I - "$url" "$header" <<'PY'
import pathlib,re,stat,sys,urllib.parse
u=urllib.parse.urlsplit(sys.argv[1])
assert u.scheme=="https" and u.hostname in ("127.0.0.1","::1") and u.port and 1024<=u.port<=65535 and not (u.username or u.password or u.query or u.fragment) and u.path.startswith("/"), "expected explicit loopback HTTPS test route"
p=pathlib.Path(sys.argv[2])
assert stat.S_IMODE(p.stat().st_mode)&0o077==0 and p.stat().st_uid==0 and p.stat().st_size<=512, "bearer header must be root-owned and private"
assert re.fullmatch(rb"Authorization: Bearer [A-Za-z0-9._~+/=-]+\n?",p.read_bytes()), "expected one bearer header"
PY
  runuser -u conflux -- python3 -I - "$pid" "$url" <<'PY'
import pathlib,sys,urllib.parse
u=urllib.parse.urlsplit(sys.argv[2])
env=dict(x.split(b"=",1) for x in pathlib.Path("/proc/"+sys.argv[1]+"/environ").read_bytes().split(b"\0") if b"=" in x)
expected=(f"[{u.hostname}]:{u.port}" if ":" in u.hostname else f"{u.hostname}:{u.port}").encode()
assert any(entry.partition(b"=")[2]==expected for entry in env.get(b"CONFLUX_HTTP3_PREVIEW",b"").split(b",")), "test bind not approved in running Core"
PY
  curl -q --version | grep -q 'Features:.*HTTP3' || fail 'this curl build lacks native HTTP/3; use an HTTP/3-capable curl inside the test LXC'
  work=$(mktemp -d)
  trap 'rm -f -- "$work/tcp" "$work/h3" "$work/tcp.headers" "$work/h3.headers"; rmdir -- "$work"' EXIT
  for proto in tcp h3; do
    if [[ $proto == tcp ]]; then option=--http1.1; expected='1.1 200'; else option=--http3-only; expected='3 200'; fi
    result=$(curl -q --noproxy '*' "$option" --proto '=https' --cacert "$ca" --header "@$header" --fail --silent --show-error --max-time 15 --max-filesize 1048576 --dump-header "$work/$proto.headers" --output "$work/$proto" --write-out '%{http_version} %{http_code}' "$url")
    [[ $result == "$expected" ]] || fail "unexpected $proto response or negotiated protocol"
    if grep -qi '^Alt-Svc:' "$work/$proto.headers"; then fail 'unexpected public upgrade advertisement'; fi
  done
  cmp -s "$work/tcp" "$work/h3" || fail 'TCP and HTTP/3 response bodies differ'
  printf '%s\n' 'Native HTTP/1.1 and HTTP/3 verified against the same authenticated route.'
fi
[[ $(systemctl show -p MainPID --value conflux) == "$pid" ]] || fail 'Core restarted during check'
systemctl show conflux -p MainPID -p MemoryCurrent -p CPUUsageNSec
