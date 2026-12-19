#!/usr/bin/env bash
# Runs as the non-root CI service identity. No actual systemd or Nginx needed.
set -euo pipefail
umask 077
binary=$(realpath "$1")
dir=$(mktemp -d /tmp/cfx9.XXXXXXXX)
pid=
cleanup() {
  if [[ -n "$pid" ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  cat "$dir/core.log" 2>/dev/null || true
  rm -rf -- "$dir"
}
trap cleanup EXIT
mkdir -m 0700 "$dir/runtime"
export CONFLUX_ENABLE_WORKERS=true CONFLUX_ENABLE_INDEPENDENT_INGRESS=true
export CONFLUX_WORKER_RUNTIME_DIR="$dir/runtime"
export CONFLUX_DATABASE="$dir/db"
printf '%s\n' 'stage9 test password' | "$binary" -bootstrap-admin admin -password-stdin
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' -keyout "$dir/key" -out "$dir/cert" >/dev/null 2>&1
args=(-listen 127.0.0.1:18493 -health-listen 127.0.0.1:18494 -tls-cert "$dir/cert" -tls-key "$dir/key")
base=https://127.0.0.1:18493/management/v1
api() { curl --fail --silent --show-error --max-time 15 --cacert "$dir/cert" -b "$dir/cookies" "$@"; }
# An invalid environment and an occupied socket must fail, not start embedded.
if CONFLUX_ENABLE_WORKERS=invalid timeout -k 5 25 "$binary" "${args[@]}"; then exit 1; else code=$?; if [[ "$code" == 124 || "$code" == 137 ]]; then exit 1; fi; fi
touch "$dir/runtime/worker.sock"
if timeout -k 5 25 "$binary" "${args[@]}"; then exit 1; else code=$?; if [[ "$code" == 124 || "$code" == 137 ]]; then exit 1; fi; fi
test -f "$dir/runtime/worker.sock"
rm "$dir/runtime/worker.sock"
start() {
  "$binary" "${args[@]}" >>"$dir/core.log" 2>&1 &
  pid=$!
  curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 --max-time 3 http://127.0.0.1:18494/internal/ready | grep '"status":"ok"'
  test -S "$dir/runtime/worker.sock"
  test "$(stat -c %a "$dir/runtime/worker.sock")" = 600
  rm -f "$dir/cookies"
  csrf=$(api -c "$dir/cookies" -H 'Content-Type: application/json' -d '{"username":"admin","password":"stage9 test password"}' "$base/auth/login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
  api "$base/worker-diagnostics" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["supervisor_configured"] and d["execution_available"] and not d["resource_limits_enforced"], d'
}
worker_pid() {
  local child
  for i in {1..30}; do
    child=$(api "$base/worker-diagnostics" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((w["pid"] for w in d["workers"] if w["state"]=="ready"), ""))')
    if [[ -n "$child" ]]; then
      test "$(ps -o ppid= -p "$child" | tr -d " ")" = "$pid"
      echo "$child"
      return
    fi
    sleep 1
  done
  return 1
}
stop() {
  kill -TERM "$pid"
  wait "$pid"
  pid=
  test ! -e "$dir/runtime/worker.sock"
  test -z "$(find "$dir/runtime" -mindepth 1 -print -quit)"
  test ! -d "/proc/$1"
}
start
draft=$(api -X PUT -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"base_revision":0,"expected_token":"","definition":{"apiVersion":"conflux/v1alpha1","id":"stage9-smoke","name":"Stage 9 smoke","type":"direct-handler","runtime":"dedicated-worker","enabled":true,"settings":{"mode":"static","methods":["GET"],"static_format":"text","static_body":"worker smoke"}}}' "$base/flux-drafts/stage9-smoke")
token=$(printf '%s' "$draft" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
api -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$token\"}" "$base/flux-drafts/stage9-smoke/activate" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["activation"]=="applied", d'
child=$(worker_pid)
stop "$child"
start
restored=$(worker_pid)
test "$restored" != "$child"
stop "$restored"
# Disabling the deployment gate must not recreate or silently embed the worker.
unset CONFLUX_ENABLE_WORKERS CONFLUX_ENABLE_INDEPENDENT_INGRESS CONFLUX_WORKER_RUNTIME_DIR
"$binary" "${args[@]}" >>"$dir/core.log" 2>&1 &
pid=$!
curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 --max-time 3 http://127.0.0.1:18494/internal/ready | grep '"status":"ok"'
rm -f "$dir/cookies"
api -c "$dir/cookies" -H 'Content-Type: application/json' -d '{"username":"admin","password":"stage9 test password"}' "$base/auth/login" >/dev/null
api "$base/worker-diagnostics" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert not d["supervisor_configured"] and not d["execution_available"] and d["workers"]==[], d'
test ! -e "$dir/runtime/worker.sock"
kill -TERM "$pid"
wait "$pid"
pid=
