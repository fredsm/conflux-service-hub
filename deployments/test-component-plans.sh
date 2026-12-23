# Sourced only by test-native.sh on the disposable current-baseline runner,
# after the real installer acceptance and before the intentionally fenced
# final recovery test. No changes to production endpoints or trust defaults.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "Run only through deployments/test-native.sh on disposable CI"; exit 1
fi
[[ ${CONFLUX_TEST_NEW_INSTALL:-0} == 1 && "${target_schema:-}" == 26 && -d "${work:-}" ]] || return 1
echo "13AC.5: signed online component plans"
catalogs="$work/component-catalogs"
mkdir -p "$catalogs"
go build -trimpath -ldflags '-X main.version=v0.6.0' -o "$work/component-core-6" ./cmd/conflux
go build -trimpath -ldflags '-X main.version=v0.7.0' -o "$work/component-core-7" ./cmd/conflux
go build -trimpath -ldflags '-X github.com/fredsm/conflux-service-hub/internal/updater.BuildVersion=v0.4.0' -o "$work/component-updater-4" ./cmd/conflux-updater
go build -trimpath -ldflags '-X github.com/fredsm/conflux-service-hub/internal/updater.BuildVersion=v0.5.0' -o "$work/component-updater-5" ./cmd/conflux-updater
go build -trimpath -ldflags '-X github.com/fredsm/conflux-service-hub/internal/updater.BuildVersion=v0.6.0' -o "$work/component-updater-6" ./cmd/conflux-updater
cat > "$work/component-updater-bad" <<'SH'
#!/bin/sh
if [ "$1" = "-build-info" ]; then
  printf '%s\n' '{"version":"v0.5.0","replacement_protocol":1,"update_protocol":1,"migration_protocol":1}'
  exit 0
fi
exit 1
SH
chmod 755 "$work/component-updater-bad"
component_catalog() {
  local tag=$1 uv=$2 core=$3 update=$4 d="$catalogs/$1" raw payload
  mkdir -p "$d"
  raw="conflux-updater-$uv-linux-$arch"
  cp "$update" "$d/$raw"
  payload="conflux-$tag-linux-$arch.tar.gz"
  if [[ "$core" == missing ]]; then
    # A signed but invalid archive: must not be downloaded after updater
    # rollback; must fail staging if the updater has committed.
    printf 'Invalid Core archive\n' > "$d/$payload"
  else
    local stage
    stage=$(mktemp -d "$work/component-payload.XXXXXXXX")
    cp "$core" "$stage/conflux"
    cp "${5:-$work/conflux-migrator}" "$stage/conflux-migrator"
    tar -C "$stage" -czf "$d/$payload" conflux conflux-migrator
    rm -rf -- "$stage"
  fi
  python3 - "$d" "$tag" "$uv" "$arch" <<'PY'
import hashlib,json,pathlib,sys
d,v,u,a=sys.argv[1:];d=pathlib.Path(d)
def asset(name):
    p=d/name
    return dict(name=name,os="linux",arch=a,size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
m=dict(format=1,version=v,channel="stable",database_schema=26,update_protocol=1,migration_protocol=1,minimum_source_schema=3,assets=[asset(f"conflux-{v}-linux-{a}.tar.gz")],updater=dict(version=u,replacement_protocol=1,assets=[asset(f"conflux-updater-{u}-linux-{a}")]),supervisor=dict(version="v0.9.0",replacement_protocol=1))
(d/"manifest.json").write_text(json.dumps(m))
PY
  openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$d/manifest.json" -out "$d/manifest.sig"
}
component_catalog v0.4.0 v0.4.0 "$work/core-local-all" "$work/component-updater-4"
component_catalog v0.5.0 v0.5.0 missing "$work/component-updater-bad"
component_catalog v0.6.0 v0.5.0 "$work/component-core-6" "$work/component-updater-5"
component_catalog v0.7.0 v0.5.0 "$work/component-core-7" "$work/component-updater-5"
component_catalog v0.8.0 v0.6.0 missing "$work/component-updater-6"
# Signed archive with a failing capabilities command; neither the running
# Core nor its database should be stopped or touched by preflight rejection.
printf '#!/bin/sh\nexit 42\n' > "$work/component-migrator-bad"
chmod 755 "$work/component-migrator-bad"
component_catalog v0.9.0 v0.6.0 "$work/component-core-7" "$work/component-updater-6" "$work/component-migrator-bad"
printf '%s\n' v0.4.0 > "$catalogs/latest"

# Exercise the unchanged GitHub HTTPS client with a disposable CA and
# loopback-only CONNECT proxy that never forwards requests. Scope the CA and
# proxy to the updater service, not the OS trust store or Core.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=api.github.com' \
  -addext 'subjectAltName=DNS:api.github.com' -addext 'basicConstraints=critical,CA:TRUE' \
  -keyout "$work/component-tls.key" -out "$work/component-tls.pem" 2>/dev/null
python3 deployments/test-component-release-proxy.py "$catalogs" "$work/component-tls.pem" \
  "$work/component-tls.key" "$work/component-port" > "$work/component-downloads.log" 2>&1 &
component_proxy_pid=$!
for attempt in {1..30}; do
  [[ -s "$work/component-port" ]] && break
  sleep 1
done
port=$(cat "$work/component-port")
sudo install -o root -g root -m 0644 "$work/component-tls.pem" /etc/conflux/component-ci-ca.pem
dropin=/etc/systemd/system/conflux-updater-control.service.d/component-ci.conf
printf '[Service]\nEnvironment="HTTPS_PROXY=http://127.0.0.1:%s" "NO_PROXY=localhost,127.0.0.1" "SSL_CERT_FILE=/etc/conflux/component-ci-ca.pem"\n' "$port" | sudo tee "$dropin" >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart conflux-updater-control
sudo "$updater" -updater-health

# Use the real administrator, cookie, Origin and CSRF protection, not root
# access to the broker socket. Sessions continue through Core activation.
component_login(){
  curl --max-time 10 --fail --silent --show-error -D "$work/component-login-headers" -o "$work/component-login" \
    "${proxy_headers[@]}" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' \
    -d '{"username":"upgradeadmin","password":"local upgrade password"}' "$proxy_base/management/v1/auth/login"
  component_cookie=$(grep -i '^Set-Cookie:' "$work/component-login-headers" | sed -E 's/^[^:]+: ([^;]+);.*$/\1/' | tr -d '\r')
  component_csrf=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["csrf_token"])' "$work/component-login")
}
component_status(){
  curl --max-time 10 --fail --silent --show-error "${proxy_headers[@]}" -H "Cookie: $component_cookie" "$proxy_base/management/v1/updates"
}
component_post(){
  curl --max-time 10 --fail --silent --show-error "${proxy_headers[@]}" -H "Cookie: $component_cookie" \
    -H "X-CSRF-Token: $component_csrf" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' \
    -d "$1" "$proxy_base/management/v1/updates"
}
component_wait(){
  local action=$1 phase=$2
  for attempt in $(seq 1 180); do
    if component_status > "$work/component-status.json" 2>/dev/null && \
      python3 - "$work/component-status.json" "$action" "$phase" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));j=d.get("job",{})
sys.exit(0 if j.get("action")==sys.argv[2] and j.get("finished",0)>0 and j.get("phase")==sys.argv[3] else 1)
PY
    then return 0; fi
    sleep 1
  done
  cat "$work/component-status.json" "$work/component-downloads.log"
  sudo journalctl -u conflux-updater-control -u conflux-updater-replace --no-pager -n 120
  return 1
}
component_check(){
  local tag=$1 core=$2 updater_selected=$3
  printf '%s\n' "$tag" > "$catalogs/latest"
  component_post '{"action":"check-plan"}' >/dev/null
  component_wait check-plan completed
  python3 - "$work/component-status.json" "$tag" "$core" "$updater_selected" > "$work/component-approval.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));p=d["plan"]
assert d["component_plan_protocol"]==1 and d["plan_installable"] and p["release"]==sys.argv[2],d
assert p["upgrade_core"]==(sys.argv[3]=="yes") and p["upgrade_updater"]==(sys.argv[4]=="yes"),p
assert p["source_schema"]==p["target_schema"]==26 and p["supervisor_manual"] and p["supervisor_from"]=="v0.3.0",p
print(json.dumps(dict(action="install-plan",version=p["release"],plan_id=p["id"])))
PY
}
component_install(){
  component_post "$(cat "$work/component-approval.json")" >/dev/null
  component_wait install-plan "$1"
  python3 - "$work/component-status.json" "$work/component-approval.json" "$1" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));a=json.load(open(sys.argv[2]));o=d["combined"]
assert o["phase"]==sys.argv[3] and o["finished"]>0 and o["plan"]["id"]==a["plan_id"],d
assert "plan" not in d and "candidate" not in d and "updater_candidate" not in d,d
PY
}
component_login
component_post '{"action":"settings","channel":"stable","automatic":"disabled"}' >/dev/null
test "$(curl --silent -o /dev/null -w '%{http_code}' "${proxy_headers[@]}" -H "Cookie: $component_cookie" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' -d '{"action":"check-plan"}' "$proxy_base/management/v1/updates")" = 403

# Updater-only: the Core PID must not change, and no Core artifact is fetched.
before_core=$(sudo systemctl show -p MainPID --value conflux)
component_check v0.4.0 no yes
component_install completed
wait_replacement v0.4.0 committed
sudo cmp "$updater" "$work/component-updater-4"
test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_core"
health v0.4.0
if grep -F "v0.4.0 conflux-v0.4.0-linux-$arch.tar.gz" "$work/component-downloads.log"; then echo "Unexpected component download"; exit 1; fi

# Wrong approval ID must fail before starting an operation. A valid signature
# on a changed manifest must also invalidate previously granted approval.
component_check v0.5.0 yes yes
bad_approval=$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));d["plan_id"]="0"*64;print(json.dumps(d))' "$work/component-approval.json")
test "$(curl --silent -o /dev/null -w '%{http_code}' "${proxy_headers[@]}" -H "Cookie: $component_cookie" -H "X-CSRF-Token: $component_csrf" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' -d "$bad_approval" "$proxy_base/management/v1/updates")" = 409
python3 - "$catalogs/v0.5.0/manifest.json" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);m=json.loads(p.read_text());m["minimum_source_schema"]=4;p.write_text(json.dumps(m))
PY
openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$catalogs/v0.5.0/manifest.json" -out "$catalogs/v0.5.0/manifest.sig"
component_install failed
test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_core"
sudo cmp "$updater" "$work/component-updater-4"
if grep -F "v0.5.0 conflux-updater-v0.5.0-linux-$arch" "$work/component-downloads.log"; then echo "Changed catalog downloaded updater"; exit 1; fi

# A signed updater that fails readiness must roll back without downloading
# Core. The restored broker observes the terminal supervisor failure.
component_check v0.5.0 yes yes
component_install failed
wait_replacement v0.5.0 rolled-back
sudo cmp "$updater" "$work/component-updater-4"
test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_core"
health v0.4.0
if grep -F "v0.5.0 conflux-v0.5.0-linux-$arch.tar.gz" "$work/component-downloads.log"; then echo "Unexpected component download"; exit 1; fi

# Combined: updater first, then Core + migrator; exact approved Core journal.
component_check v0.6.0 yes yes
component_install completed
wait_replacement v0.5.0 committed
sudo cmp "$updater" "$work/component-updater-5"
health v0.6.0
sudo python3 - "$work/component-approval.json" <<'PY'
import json,sys
a=json.load(open(sys.argv[1]));t=json.load(open("/var/lib/conflux-updater/transaction.json"))
assert t["plan_id"]==a["plan_id"] and t["phase"]=="committed" and t["previous"]=="v0.4.0" and t["next"]=="v0.6.0",t
assert t["previous_schema"]==t["next_schema"]==26,t
PY
python3 - "$work/component-downloads.log" "$arch" <<'PY'
import sys
lines=open(sys.argv[1]).read().splitlines();a=sys.argv[2]
assert lines.index(f"v0.6.0 conflux-updater-v0.5.0-linux-{a}") < lines.index(f"v0.6.0 conflux-v0.6.0-linux-{a}.tar.gz"),lines
PY

# Core-only: retain the updater process and supervisor, as with default UI.
component_login
before_updater=$(sudo systemctl show -p MainPID --value conflux-updater-control)
component_check v0.7.0 yes no
component_install completed
health v0.7.0
test "$(sudo systemctl show -p MainPID --value conflux-updater-control)" = "$before_updater"
if grep -F "v0.7.0 conflux-updater-v0.5.0-linux-$arch" "$work/component-downloads.log"; then echo "Unexpected component download"; exit 1; fi
# A valid updater commit is retained if the subsequent signed Core asset
# cannot be staged. The old healthy Core and its database are untouched.
component_login
before_core=$(sudo systemctl show -p MainPID --value conflux)
component_check v0.8.0 yes yes
component_install failed
wait_replacement v0.6.0 committed
health v0.7.0
test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_core"
sudo test ! -e /opt/conflux/releases/v0.8.0
grep -F "v0.8.0 conflux-v0.8.0-linux-$arch.tar.gz" "$work/component-downloads.log"
# The actual candidate capabilities command fails in the same sandbox
# before activation intent is written or Core is stopped.
component_login
before_core=$(sudo systemctl show -p MainPID --value conflux)
component_check v0.9.0 yes no
component_install failed
health v0.7.0
test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_core"
sudo test ! -e /var/lib/conflux-updater/transaction.json
sudo cmp "$supervisor" "$work/supervisor-local-next"
sudo cmp "$updater" "$work/component-updater-6"
test "$(sudo cat /opt/conflux/updater/.local-supervisor-version)" = v0.3.0
test "$(sudo sha256sum /etc/conflux/release-public.pem)" = "$pinned"
test "$(sudo sha256sum /etc/conflux/conflux.env)" = "$upgrade_config_hash"
test "$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)" = "$preserved_key"
sudo -u conflux python3 -c 'import sqlite3;c=sqlite3.connect("/var/lib/conflux/conflux.db");assert c.execute("PRAGMA integrity_check").fetchone()==("ok",);assert c.execute("SELECT value FROM platform_settings WHERE key=?",("local-upgrade-check",)).fetchone()==("retained",);assert c.execute("SELECT count(*) FROM users WHERE username=?",("upgradeadmin",)).fetchone()==(1,);c.close()'
component_login
# Restore normal service environment. No test CA/proxy remains configured.
sudo rm -f "$dropin" /etc/conflux/component-ci-ca.pem
sudo systemctl daemon-reload
sudo systemctl restart conflux-updater-control
sudo "$updater" -updater-health
component_status | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["current"]=="v0.7.0" and d["updater_version"]=="v0.6.0" and d["combined"]["phase"]=="failed" and d["automatic"]=="disabled",d'
kill "$component_proxy_pid"
wait "$component_proxy_pid" || true
component_proxy_pid=
echo "13AC.5: online component acceptance passed"
