#!/usr/bin/env bash
# Run only on a disposable Linux runner/VM with systemd and sudo.
set -euo pipefail
[[ -d /run/systemd/system ]] || { echo "systemd required"; exit 1; }
[[ ! -e /opt/conflux/current && ! -e /etc/systemd/system/conflux.service ]] || { echo "Refusing to test on an existing installation"; exit 1; }
work=$(mktemp -d)
trap 'if [[ -n ${proxy_pid:-} ]]; then kill "$proxy_pid" 2>/dev/null || true; fi; if [[ -n ${component_proxy_pid:-} ]]; then kill "$component_proxy_pid" 2>/dev/null || true; fi; sudo systemctl stop conflux-updater-control.service conflux.service || true; sudo journalctl -u conflux.service --no-pager -n 80 || true; sudo rm -rf -- "$work"' EXIT
if [[ $# == 1 ]]; then
  (cd "$1"; go mod tidy; go build -trimpath -ldflags '-X main.version=v0.1.0' -o "$work/conflux" ./cmd/conflux)
  source_schema=$("$work/conflux" -build-info | python3 -c 'import json,sys;print(json.load(sys.stdin)["database_schema"])')
else
  go build -trimpath -ldflags '-X main.version=v0.1.0' -o "$work/conflux" ./cmd/conflux
  source_schema=$("$work/conflux" -build-info | python3 -c 'import json,sys;print(json.load(sys.stdin)["database_schema"])')
fi
go build -trimpath -ldflags '-X main.version=v0.2.0' -o "$work/candidate" ./cmd/conflux
target_schema=$("$work/candidate" -schema-version)
go build -trimpath -ldflags "-X github.com/fredsm/conflux-service-hub/internal/updater.BuildVersion=v0.1.0" -o "$work/conflux-updater" ./cmd/conflux-updater
go build -trimpath -ldflags "-X github.com/fredsm/conflux-service-hub/internal/updater.BuildVersion=v0.2.0" -o "$work/updater-next" ./cmd/conflux-updater
go build -trimpath -ldflags "-X main.version=v0.2.0" -o "$work/conflux-updater-supervisor" ./cmd/conflux-updater-supervisor
go build -trimpath -o "$work/conflux-migrator" ./cmd/conflux-migrator
openssl genpkey -algorithm ED25519 -out "$work/private.pem"
openssl pkey -in "$work/private.pem" -pubout -out "$work/public.pem"
bundle() {
    local version=$1 binary=$2 dir="$work/$1" arch
    arch=$(go env GOARCH)
    mkdir -p "$dir/payload/deployments/systemd"
    cp "$binary" "$dir/payload/conflux"
    cp "$work/conflux-updater" "$work/conflux-updater-supervisor" "$dir/payload/"
    cp deployments/install.sh deployments/upgrade-updater.sh deployments/conflux.env "$dir/payload/deployments/"
    cp deployments/systemd/conflux.service deployments/systemd/conflux-updater-control.service deployments/systemd/conflux-updater-replace.service "$dir/payload/deployments/systemd/"
    local members=(conflux conflux-updater conflux-updater-supervisor deployments)
    if [[ "$version" != v0.1.0 || ( "$source_schema" == "$target_schema" && ${CONFLUX_TEST_NEW_INSTALL:-0} == 1 ) ]]; then
        cp "$work/conflux-migrator" "$dir/payload/"
        members+=(conflux-migrator)
    fi
    tar -C "$dir/payload" -czf "$dir/conflux-$version-linux-$arch.tar.gz" "${members[@]}"
    local schema
    schema=${3:-}
    if [[ -z $schema ]]; then schema=$("$binary" -schema-version); fi
    python3 - "$dir" "$version" "$arch" "$schema" <<'PY'
import sys,json,hashlib,pathlib
d,v,a,schema=sys.argv[1:]
p=pathlib.Path(d)/f"conflux-{v}-linux-{a}.tar.gz"
manifest=dict(format=1,version=v,database_schema=int(schema),assets=[dict(name=p.name,os="linux",arch=a,size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())])
if v != "v0.1.0":
    manifest.update(update_protocol=1,migration_protocol=1,minimum_source_schema=3)
if v == "v0.2.0":
    # A signed companion catalog must not affect the Core install transaction.
    companion=pathlib.Path(d)/f"conflux-software-tools-{v}-linux-{a}.tar.gz"
    companion.write_bytes(b"companion fixture; never extracted by updater")
    manifest["software_tools"]=[dict(name=companion.name,os="linux",arch=a,size=companion.stat().st_size,sha256=hashlib.sha256(companion.read_bytes()).hexdigest())]
(pathlib.Path(d)/"manifest.json").write_text(json.dumps(manifest))
PY
    openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$dir/manifest.json" -out "$dir/manifest.sig"
}
bundle v0.1.0 "$work/conflux" "$source_schema"
sudo "$work/conflux-updater" -key "$work/public.pem" -offline "$work/v0.1.0" -prepare-install "$work/verified"
if [[ "${CONFLUX_TEST_NEW_INSTALL:-0}" == 1 ]]; then
  # PrepareInstall deliberately creates a root-private (0700) directory.
  # Check the expected migration member as root, never relax its permissions.
  sudo test -x "$work/verified/conflux-migrator"
  sudo bash "$work/verified/deployments/install.sh" "$work/verified/conflux" v0.1.0 "$work/verified/conflux-updater" "$work/verified/conflux-migrator" "$work/verified/conflux-updater-supervisor"
  sudo test -f /etc/systemd/system/conflux.service.d/require-initialized.conf
  sudo -u conflux /opt/conflux/current/conflux-migrator -action validate -workspace /var/lib/conflux | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["target_schema"]==26 and d["integrity_ok"],d'
else
  sudo test ! -e "$work/verified/conflux-migrator"
  sudo bash "$work/verified/deployments/install.sh" "$work/verified/conflux" v0.1.0 "$work/verified/conflux-updater" "" "$work/verified/conflux-updater-supervisor"
fi
sudo install -m 0644 "$work/public.pem" /etc/conflux/release-public.pem
sudo test -f /etc/conflux/common.env
# Historical test binaries predate environment defaults. Keep their original
# command line until the first new binary is active.
if [[ $# == 1 ]]; then
  sudo mkdir -p /etc/systemd/system/conflux.service.d
  printf '%s\n' '[Service]' 'ExecStart=' 'ExecStart=/opt/conflux/current/conflux -database /var/lib/conflux/conflux.db -listen 127.0.0.1:8443' | sudo tee /etc/systemd/system/conflux.service.d/legacy-ci.conf >/dev/null
  sudo systemctl daemon-reload
fi
sudo systemctl start conflux
health() {
  curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 http://127.0.0.1:8444/internal/ready | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["version"]==sys.argv[1] and d["status"]=="ok" and d["database_schema"]==int(sys.argv[2]),d' "$1" "${2:-$target_schema}"
}
source_health() {
  if [[ $source_schema == 3 ]]; then
    curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 http://127.0.0.1:8443/management/v1/system | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["version"]=="v0.1.0" and d["database"]=="ready",d'
  else
    health v0.1.0 "$source_schema"
  fi
}
source_health
sudo systemctl stop conflux
sudo -u conflux python3 -c 'import sqlite3; c=sqlite3.connect("/var/lib/conflux/conflux.db"); c.execute("INSERT INTO platform_settings VALUES (?,?)",("native-check","retained")); c.commit(); c.close()'
# The new migration utility independently previews each historical baseline
# against a consistent disposable database plus copied keys. Live state stays
# on its original schema and the legacy updater still activates as before.
sudo install -o root -g root -m 0755 "$work/conflux-migrator" /opt/conflux/migration-fixture
migration_work=$(sudo -u conflux mktemp -d /var/lib/conflux/.migration-ci.XXXXXXXX)
sudo -u conflux python3 - "$migration_work" <<'PY'
import sqlite3, pathlib, sys, os
os.umask(0o077)
source=sqlite3.connect("file:/var/lib/conflux/conflux.db?mode=ro",uri=True)
destination=sqlite3.connect(str(pathlib.Path(sys.argv[1])/"conflux.db"))
source.backup(destination)
destination.close()
source.close()
PY
if sudo test -d /var/lib/conflux/conflux.db.vault-keys; then
  sudo cp -a /var/lib/conflux/conflux.db.vault-keys "$migration_work/"
fi
sudo -u conflux /opt/conflux/migration-fixture -action plan -workspace "$migration_work" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["source_schema"]==int(sys.argv[1]) and d["target_schema"]==26,d' "$source_schema"
sudo -u conflux /opt/conflux/migration-fixture -action migrate -workspace "$migration_work" -source-schema "$source_schema" -confirm-staged-copy | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["integrity_ok"] and d["preservation_checked"],d'
sudo -u conflux /opt/conflux/migration-fixture -action validate -workspace "$migration_work"
sudo -u conflux python3 -c 'import sqlite3,sys; c=sqlite3.connect("file:/var/lib/conflux/conflux.db?mode=ro",uri=True); assert c.execute("PRAGMA user_version").fetchone()==(int(sys.argv[1]),); c.close()' "$source_schema"
sudo systemctl start conflux
source_health
updater=/opt/conflux/updater/conflux-updater
bundle v0.2.0 "$work/candidate"
sudo "$updater" -offline "$work/v0.2.0" -stage
source_health
sudo "$updater" -offline "$work/v0.2.0" -activate
health v0.2.0
sudo "$updater" -history | python3 -c 'import json,sys; t=json.load(sys.stdin)["transaction"]; assert t["phase"]=="committed" and bool(t.get("database_promotion"))==(int(sys.argv[1])<int(sys.argv[2])),t' "$source_schema" "$target_schema"
sudo test -x /opt/conflux/current/conflux-migrator
if [[ $# == 1 ]]; then
  sudo rm -f /etc/systemd/system/conflux.service.d/legacy-ci.conf
  sudo systemctl daemon-reload
  sudo systemctl restart conflux
  health v0.2.0
fi
# The updater must refuse a wrong, existing database before stopping core.
sudo -u conflux python3 -c 'import sqlite3; c=sqlite3.connect("/var/lib/conflux/wrong.db"); c.execute("CREATE TABLE unrelated(x)"); c.close()'
sudo chmod 0600 /var/lib/conflux/wrong.db
before_pid=$(sudo systemctl show --property=MainPID --value conflux)
bundle v0.9.0 "$work/candidate"
if sudo env CONFLUX_DATABASE=/var/lib/conflux/wrong.db "$updater" -offline "$work/v0.9.0" -activate; then
  echo "Mismatched database unexpectedly accepted"; exit 1
fi
test "$(sudo systemctl show --property=MainPID --value conflux)" = "$before_pid"
health v0.2.0
sudo test -f /var/lib/conflux/conflux.db.vault-keys/key-0000000001
sudo stat -c %a /var/lib/conflux/conflux.db.vault-keys | grep -x 700
sudo stat -c %a /var/lib/conflux/conflux.db.vault-keys/key-0000000001 | grep -x 600
key_hash=$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)
test "$(curl --silent --output /dev/null --write-out '%{http_code}' http://127.0.0.1:8443/management/v1/system)" = 401
sudo systemctl stop conflux
sudo -u conflux python3 -c 'import sqlite3; c=sqlite3.connect("/var/lib/conflux/conflux.db"); assert c.execute("SELECT value FROM platform_settings WHERE key=?",("native-check",)).fetchone()==("retained",); c.close()'
# Provision a read-only approved CDN root outside application state.
sudo install -d -o root -g root -m 0755 /srv/conflux/native-cdn
printf '0123456789abcdef' | sudo tee /srv/conflux/native-cdn/content.txt >/dev/null
sudo chmod 0644 /srv/conflux/native-cdn/content.txt
sudo ln -s /etc/passwd /srv/conflux/native-cdn/blocked.txt
echo CONFLUX_STORAGE_ROOTS=/srv/conflux/native-cdn | sudo tee -a /etc/conflux/conflux.env >/dev/null
# Configure TLS using the same root-owned environment file as LXC installations.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' -keyout "$work/management.key" -out "$work/management.crt"
sudo install -o root -g conflux -m 0640 "$work/management.key" /etc/conflux/tls.key
sudo install -o root -g conflux -m 0640 "$work/management.crt" /etc/conflux/tls.crt
printf '%s\n' 'CONFLUX_TLS_CERT=/etc/conflux/tls.crt' 'CONFLUX_TLS_KEY=/etc/conflux/tls.key' | sudo tee -a /etc/conflux/conflux.env >/dev/null
printf '%s\n' 'native-test password' | sudo -u conflux /opt/conflux/current/conflux -database /var/lib/conflux/conflux.db -bootstrap-admin admin -password-stdin
sudo systemctl start conflux
health v0.2.0
base=https://127.0.0.1:8443
cert="$work/management.crt"
jar="$work/management-cookies"
curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 --cacert "$cert" "$base/" | grep '/ui/app.js'
curl --fail --silent --cacert "$cert" "$base/ui/react.js" >/dev/null
session=$(curl --fail --silent --cacert "$cert" -c "$jar" -H 'Content-Type: application/json' -d '{"username":"admin","password":"native-test password"}' "$base/management/v1/auth/login")
csrf=$(printf '%s' "$session" | python3 -c 'import json,sys;print(json.load(sys.stdin)["csrf_token"])')
# Stage 10: signed Core upgrade leaves external software completely opt-in.
test ! -e /opt/conflux-software-tools
test ! -e /etc/systemd/system/conflux-software-agent@.timer
curl --fail --silent --cacert "$cert" "$base/ui/software.js" -o "$work/software-ui.js"
grep -q "SoftwareManagement" "$work/software-ui.js"
test "$(curl --silent --cacert "$cert" -o /dev/null -w '%{http_code}' "$base/management/v1/software/registries")" = 401
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/software/targets" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert not d["planning_available"] and not d["execution_available"] and d["items"]==[]'
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/software/acquisitions" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert not d["acquisition_available"]'

curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"apiVersion":"conflux/v1alpha1","id":"native-draft","name":"Native draft","type":"cdn","runtime":"embedded","enabled":false},"base_revision":0,"expected_token":""}' "$base/management/v1/flux-drafts/native-draft" | grep '"token"'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"id":"native-secret","type":"api-key","name":"Native secret","value":"native-test-value"}' "$base/management/v1/vault" | grep '"version":1'
# Stage 7A-C: typed CDN resources and drafts remain configuration-only.
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-maps","name":"Native maps","kind":"storage","storage":{"root":"/srv/conflux/maps","backend":"mounted"}},"expected_revision":0}' "$base/management/v1/connectivity/native-maps" | grep '"revision":1'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-cache","name":"Native cache","kind":"cache-policy","cache_policy":{"mode":"disk","max_bytes":1073741824,"max_object_bytes":67108864,"default_ttl_seconds":60,"max_ttl_seconds":3600,"cache_ranges":true,"segment_bytes":1048576}},"expected_revision":0}' "$base/management/v1/connectivity/native-cache" | grep '"revision":1'
cdn_draft=$(curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"apiVersion":"conflux/v1alpha1","id":"native-cdn","name":"Native CDN","type":"cdn","runtime":"embedded","enabled":false,"resourceRefs":["native-maps","native-cache"],"settings":{"sources":[{"kind":"mounted","resource_id":"native-maps"}],"cache_policy_id":"native-cache"}},"base_revision":0,"expected_token":""}' "$base/management/v1/flux-drafts/native-cdn")
cdn_token=$(printf '%s' "$cdn_draft" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["definition"]["settings"]["sources"][0]["kind"]=="mounted"; print(d["token"])')
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$cdn_token\"}" "$base/management/v1/flux-drafts/native-cdn/validate" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["configuration_valid"] and not d["activatable"] and not d["storage_tested"]'
test "$(curl --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$cdn_token\"}" -o /dev/null -w '%{http_code}' "$base/management/v1/flux-drafts/native-cdn/activate")" = 400
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-edge","name":"Native edge","kind":"listener","listener":{"address":"127.0.0.1:19443","protocol":"https"}},"expected_revision":0}' "$base/management/v1/connectivity/native-edge" | grep '"revision":1'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-route","name":"Native route","kind":"route","route":{"listener_id":"native-edge","host":"*","path_prefix":"/maps","flux_id":"native-draft","action":"read"}},"expected_revision":0}' "$base/management/v1/connectivity/native-route" | grep '"revision":1'
# Stage 4A–C registry metadata must not open a data-plane socket.
python3 -c 'import socket; s=socket.socket(); s.settimeout(2); assert s.connect_ex(("127.0.0.1",19443)) != 0, "configuration-only listener unexpectedly active"; s.close()'
# Stage 4D–F: import disposable CA and leaf as separate Vault material records.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=Native test CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$work/native-ca.key" -out "$work/native-ca.crt"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=edge.internal' -keyout "$work/native-edge.key" -out "$work/native-edge.csr"
cat >"$work/native-edge.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:edge.internal
EOF
openssl x509 -req -in "$work/native-edge.csr" -CA "$work/native-ca.crt" -CAkey "$work/native-ca.key" -CAcreateserial -days 1 -extfile "$work/native-edge.ext" -out "$work/native-edge.crt"
python3 -c 'import json,pathlib,sys; print(json.dumps({"id":"native-ca","type":"certificate","name":"Native CA","value":pathlib.Path(sys.argv[1]).read_text()}))' "$work/native-ca.crt" | curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary @- "$base/management/v1/vault" | grep '"version":1'
python3 -c 'import json,pathlib,sys; print(json.dumps({"id":"native-pair","type":"tls-keypair","name":"Native pair","value":{"certificate_pem":pathlib.Path(sys.argv[1]).read_text(),"private_key_pem":pathlib.Path(sys.argv[2]).read_text()}}))' "$work/native-edge.crt" "$work/native-edge.key" | curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary @- "$base/management/v1/vault" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["version"]==1 and "value" not in d and "private_key_pem" not in d'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-trust","name":"Native trust","kind":"trust","trust":{"mode":"custom","authorities":[{"ref":"vault://native-ca","version":1}]}},"expected_revision":0}' "$base/management/v1/connectivity/native-trust" | grep '"revision":1'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-certificate","name":"Native certificate","kind":"certificate-profile","certificate":{"material":{"ref":"vault://native-pair","version":1},"trust_profile_id":"native-trust","usage":"server","names":["edge.internal"]}},"expected_revision":0}' "$base/management/v1/connectivity/native-certificate" | grep '"revision":1'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-edge","name":"Native edge","kind":"listener","listener":{"address":"127.0.0.1:19443","protocol":"https","certificate_profile_id":"native-certificate","client_trust_profile_id":"native-trust"}},"expected_revision":1}' "$base/management/v1/connectivity/native-edge" | grep '"revision":2'
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity/native-certificate/tls-status" | grep '"valid":true'
python3 -c 'import socket; s=socket.socket(); s.settimeout(2); assert s.connect_ex(("127.0.0.1",19443)) != 0, "configuration-only listener unexpectedly active"; s.close()'
# Stage 4J–L: explicitly enable the configured listener in production.
# Use server-only TLS here; mTLS admission is exercised by Go integration tests.
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-edge","name":"Native edge","kind":"listener","listener":{"address":"127.0.0.1:19443","protocol":"https","certificate_profile_id":"native-certificate","enabled":true}},"expected_revision":2}' "$base/management/v1/connectivity/native-edge" | grep '"revision":3'
service_status() {
  for i in $(seq 1 20); do
    if curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity/native-edge/runtime-status" | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["state"]=="running" and d["observed_revision"]==3' 2>/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}
service_status
service_code() {
  curl --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" --output /dev/null --write-out '%{http_code}' "https://edge.internal:19443$1"
}
test "$(service_code /maps)" = 401
test "$(service_code /management/v1/system)" = 404
test "$(service_code /internal/ready)" = 404
# Stage 4M–O: protected status, route preview and no-network upstream checks.
curl --fail --silent --cacert "$cert" -b "$jar" "$base/ui/connectivity.js" -o "$work/connectivity.js"
grep -q "ConnectivityListeners" "$work/connectivity.js"
test "$(curl --silent --cacert "$cert" -o /dev/null -w '%{http_code}' "$base/management/v1/connectivity-diagnostics")" = 401
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity-diagnostics" | python3 -c 'import json,sys;d=json.load(sys.stdin);r=next(x for x in d["listeners"] if x["id"]=="native-edge");assert r["state"]=="running" and r["counters"]["authentication_denied"]>=1 and r["counters"]["no_route"]>=2,r'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"listener_id":"native-edge","host":"edge.internal","path":"/maps/tile","method":"GET"}' "$base/management/v1/connectivity-route-preview" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["matched"] and d["route_id"]=="native-route" and d["host_declared"] and d["required_scope"]["resource"]=="flux:native-draft" and d["target_desired"]=="missing",d'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"protected-upstream","name":"Protected upstream","kind":"upstream","upstream":{"origin":"http://127.0.0.1:8443","allow_plain_http":true,"allowed_cidrs":["127.0.0.1/32"],"allow_loopback":true}},"expected_revision":0}' "$base/management/v1/connectivity/protected-upstream" >/dev/null
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity/protected-upstream/transport-status" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert not d["valid"] and d["code"]=="egress_denied" and not d["network_tested"],d'
# Stage 5A-C: typed HTTP draft validation is configuration-only.
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"relay-origin","name":"Relay origin","kind":"upstream","upstream":{"origin":"http://127.0.0.1:19445","allow_plain_http":true,"allow_loopback":true,"allowed_cidrs":["127.0.0.1/32"]}},"expected_revision":0}' "$base/management/v1/connectivity/relay-origin" >/dev/null
relay_draft=$(curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"apiVersion":"conflux/v1alpha1","id":"relay-draft","name":"Relay draft","type":"api-relay","runtime":"embedded","enabled":true,"resourceRefs":["relay-origin"],"settings":{"upstream_id":"relay-origin","path_mode":"fixed","upstream_path":"/proxy-test.txt","methods":["GET"]}},"base_revision":0,"expected_token":""}' "$base/management/v1/flux-drafts/relay-draft")
relay_token=$(printf '%s' "$relay_draft" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["definition"]["settings"]["upstream_id"]=="relay-origin";print(d["token"])')
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$relay_token\"}" "$base/management/v1/flux-drafts/relay-draft/validate" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["configuration_valid"] and d["activatable"] and d["valid"] and not d["network_tested"],d'
test "$(curl --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$relay_token\"}" -o /dev/null -w '%{http_code}' "$base/management/v1/flux-drafts/relay-draft/activate")" = 200
test "$(curl --silent --cacert "$cert" -b "$jar" -o /dev/null -w '%{http_code}' "$base/management/v1/fluxes/relay-draft")" = 200
# Stage 5D-F: the native binary exposes the implemented HTTP capabilities.
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/library" | python3 -c 'import json,sys;d={v["id"]:v["available"] for v in json.load(sys.stdin)};assert d["http-proxy"] and d["api-relay"] and d["direct-handler"] and d["transform"] and d["cdn"],d'
mkdir "$work/proxy-content"
printf '%s' 'native-proxy-content' > "$work/proxy-content/proxy-test.txt"
dd if=/dev/zero of="$work/proxy-content/proxy-large.bin" bs=1048576 count=2 2>/dev/null
python3 -m http.server 19445 --bind 127.0.0.1 --directory "$work/proxy-content" > "$work/upstream.log" 2>&1 &
proxy_pid=$!
curl --fail --silent --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:19445/proxy-test.txt >/dev/null
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-proxy-origin","name":"Native proxy origin","kind":"upstream","upstream":{"origin":"http://127.0.0.1:19445","allow_plain_http":true,"allow_loopback":true,"allowed_cidrs":["127.0.0.1/32"]}},"expected_revision":0}' "$base/management/v1/connectivity/native-proxy-origin" >/dev/null
proxy_draft=$(curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"apiVersion":"conflux/v1alpha1","id":"native-proxy","name":"Native proxy","type":"http-proxy","runtime":"embedded","enabled":true,"resourceRefs":["native-proxy-origin"],"settings":{"upstream_id":"native-proxy-origin","path_mode":"strip-prefix","query_mode":"none","streaming":true,"max_response_bytes":4194304}},"base_revision":0,"expected_token":""}' "$base/management/v1/flux-drafts/native-proxy")
proxy_draft_token=$(printf '%s' "$proxy_draft" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$proxy_draft_token\"}" "$base/management/v1/flux-drafts/native-proxy/validate" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["valid"] and d["activatable"] and not d["network_tested"],d'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$proxy_draft_token\"}" "$base/management/v1/flux-drafts/native-proxy/activate" | grep '"activation":"applied"'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-proxy-route","name":"Native proxy route","kind":"route","route":{"listener_id":"native-edge","host":"edge.internal","path_prefix":"/proxy","flux_id":"native-proxy","action":"read"}},"expected_revision":0}' "$base/management/v1/connectivity/native-proxy-route" >/dev/null
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"id":"native-proxy-client","name":"Native proxy client"}' "$base/management/v1/clients" >/dev/null
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PATCH -d '{"enabled":true}' "$base/management/v1/clients/native-proxy-client" >/dev/null
proxy_cred=$(curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"label":"native","scopes":[{"resource":"flux:native-proxy","action":"read"},{"resource":"flux:relay-draft","action":"read"},{"resource":"flux:native-direct","action":"read"},{"resource":"flux:native-local","action":"read"},{"resource":"flux:native-cached","action":"read"}]}' "$base/management/v1/clients/native-proxy-client/credentials")
native_proxy_token=$(printf '%s' "$proxy_cred" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"client_id":"native-proxy-client","enabled":true,"expected_revision":0,"name":"Native proxy access","rules":[{"effect":"allow","resource":"flux:native-proxy","action":"read","methods":["GET"]},{"effect":"allow","resource":"flux:relay-draft","action":"read","methods":["GET"]},{"effect":"allow","resource":"flux:native-direct","action":"read","methods":["GET"]},{"effect":"allow","resource":"flux:native-local","action":"read","methods":["GET","HEAD"]},{"effect":"allow","resource":"flux:native-cached","action":"read","methods":["GET"]}]}' "$base/management/v1/policies/native-proxy-policy" >/dev/null
native_proxy_get() {
  curl --fail --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" "https://edge.internal:19443/proxy/proxy-test.txt"
}
test "$(service_code /proxy/proxy-test.txt)" = 401
test "$(native_proxy_get)" = native-proxy-content
# Stage 5J-L: the installed service streams a binary object end-to-end.
curl --fail --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" "https://edge.internal:19443/proxy/proxy-large.bin" -o "$work/proxy-download.bin"
cmp "$work/proxy-content/proxy-large.bin" "$work/proxy-download.bin"
# Both HTTP adapters share the actual admitted listener and scoped egress.
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-relay-route","name":"Native relay route","kind":"route","route":{"listener_id":"native-edge","host":"edge.internal","path_prefix":"/relay","flux_id":"relay-draft","action":"read"}},"expected_revision":0}' "$base/management/v1/connectivity/native-relay-route" >/dev/null
test "$(curl --fail --silent --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" "https://edge.internal:19443/relay/ignored?ignored=yes")" = native-proxy-content
# Stage 6I: local processing has no upstream and retains the same secured ingress.
direct_draft=$(curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"apiVersion":"conflux/v1alpha1","id":"native-direct","name":"Native direct","type":"direct-handler","runtime":"embedded","enabled":true,"settings":{"mode":"static","methods":["GET"],"static_format":"json","static_body":"{\"ok\":true}"}},"base_revision":0,"expected_token":""}' "$base/management/v1/flux-drafts/native-direct")
direct_token=$(printf '%s' "$direct_draft" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$direct_token\"}" "$base/management/v1/flux-drafts/native-direct/validate" | python3 -c 'import json,sys;assert json.load(sys.stdin)["valid"]'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$direct_token\"}" "$base/management/v1/flux-drafts/native-direct/activate" | grep '"activation":"applied"'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-direct-route","name":"Native direct route","kind":"route","route":{"listener_id":"native-edge","host":"edge.internal","path_prefix":"/local","flux_id":"native-direct","action":"read"}},"expected_revision":0}' "$base/management/v1/connectivity/native-direct-route" >/dev/null
native_direct_get() {
 curl --fail --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" "https://edge.internal:19443/local"
}
test "$(service_code /local)" = 401
test "$(native_direct_get)" = '{"ok":true}'
# Stage 7D–7F: an authenticated CDN on the real systemd service.
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-local-root","name":"Native local files","kind":"storage","storage":{"root":"/srv/conflux/native-cdn","backend":"local"}},"expected_revision":0}' "$base/management/v1/connectivity/native-local-root" >/dev/null
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity/native-local-root/storage-status" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["available"] and d["revision"]==1 and d["capabilities"]=={"read":True,"seek":True,"write":False} and d["reader_limit"]==64 and d["global_reader_limit"]==256 and d["active_readers"]==0,d'
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity/native-maps/storage-status" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert not d["available"],d'
local_draft=$(curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"apiVersion":"conflux/v1alpha1","id":"native-local","name":"Native local CDN","type":"cdn","runtime":"embedded","enabled":true,"resourceRefs":["native-local-root","native-cache"],"settings":{"sources":[{"kind":"local","resource_id":"native-local-root"}],"cache_policy_id":"native-cache","max_response_bytes":64}},"base_revision":0,"expected_token":""}' "$base/management/v1/flux-drafts/native-local")
local_token=$(printf '%s' "$local_draft" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$local_token\"}" "$base/management/v1/flux-drafts/native-local/validate" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["activatable"] and not d["storage_tested"],d'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"token\":\"$local_token\"}" "$base/management/v1/flux-drafts/native-local/activate" | grep '"activation":"applied"'
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-local-route","name":"Native CDN route","kind":"route","route":{"listener_id":"native-edge","host":"edge.internal","path_prefix":"/cdn","flux_id":"native-local","action":"read"}},"expected_revision":0}' "$base/management/v1/connectivity/native-local-route" >/dev/null
native_local_get(){
 curl --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" "$@" "https://edge.internal:19443/cdn/content.txt"
}
test "$(service_code /cdn/content.txt)" = 401
test "$(native_local_get --fail)" = 0123456789abcdef
test "$(native_local_get --fail -H 'Range: bytes=3-6' -D "$work/cdn-range-headers")" = 3456
grep -i '^Content-Range: bytes 3-6/16' "$work/cdn-range-headers"
native_local_get --fail -I | grep -i '^Content-Length: 16'
test "$(native_local_get -H 'Range: bytes=99-' -o /dev/null -w '%{http_code}')" = 416
# Stage 7M: overlapping local ranges use the same complete disk segment.
for attempt in $(seq 1 20); do
 if curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/fluxes/native-local/http-metrics" | python3 -c 'import json,sys;assert json.load(sys.stdin)["metrics"]["counters"]["cache_range_fills"] >= 1'; then break; fi
 sleep 0.2
done
test "$(native_local_get --fail -H 'Range: bytes=4-7')" = 4567
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/fluxes/native-local/http-metrics" | python3 -c 'import json,sys;d=json.load(sys.stdin)["metrics"]["counters"];assert d["cache_range_fills"] >= 1 and d["cache_range_hits"] >= 1 and d["cdn_sources"][0]["resource_id"]=="native-local-root" and d["cdn_sources"][0]["revision"]==1 and d["cdn_sources"][0]["completed"]>=1,d'

# Stage 6R: publish and pin keyed pipelines through protected management APIs,
# then exercise the actual HTTPS service listener and live grant revocation.
mgmt() {
  local endpoint=$1; shift
  curl --fail --silent --show-error --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' "$@" "$base/management/v1/$endpoint"
}
# Stage 7U: hybrid disk-backed CDN, local precedence and not-found fallback. The origin fixture
# changes after population; a normal hit remains fresh until its TTL.
mgmt connectivity/native-whole-cache -X PUT -d '{"definition":{"id":"native-whole-cache","name":"Whole cache","kind":"cache-policy","cache_policy":{"mode":"disk","max_bytes":1048576,"max_object_bytes":65536,"default_ttl_seconds":60,"max_ttl_seconds":120}},"expected_revision":0}' >/dev/null
cached_draft=$(mgmt flux-drafts/native-cached -X PUT -d '{"definition":{"apiVersion":"conflux/v1alpha1","id":"native-cached","name":"Native cached CDN","type":"cdn","runtime":"embedded","enabled":true,"resourceRefs":["native-local-root","native-proxy-origin","native-whole-cache"],"settings":{"sources":[{"kind":"local","resource_id":"native-local-root"},{"kind":"remote","resource_id":"native-proxy-origin"}],"fallback_on_not_found":true,"cache_policy_id":"native-whole-cache"}},"base_revision":0,"expected_token":""}')
cached_token=$(printf '%s' "$cached_draft" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
mgmt flux-drafts/native-cached/validate -d "{\"token\":\"$cached_token\"}" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["activatable"] and d["cache_revision"]==1 and d["source_revisions"]=={"native-local-root":1,"native-proxy-origin":1} and not d["network_tested"] and not d["storage_tested"],d'
mgmt flux-drafts/native-cached/activate -d "{\"token\":\"$cached_token\"}" | grep '"activation":"applied"'
mgmt connectivity/native-cached-route -X PUT -d '{"definition":{"id":"native-cached-route","name":"Native cache route","kind":"route","route":{"listener_id":"native-edge","host":"edge.internal","path_prefix":"/cached","flux_id":"native-cached","action":"read"}},"expected_revision":0}' >/dev/null
printf '%s' 'original-cache-content' > "$work/proxy-content/cache-test.txt"
native_cached_get(){
 curl --fail --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" "$@" "https://edge.internal:19443/cached/cache-test.txt"
}
# A local denial must not fall through to the same name at the remote origin.
printf '%s' 'must-not-fall-back' > "$work/proxy-content/blocked.txt"
test "$(curl --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" -o /dev/null -w '%{http_code}' "https://edge.internal:19443/cached/blocked.txt")" = 404
test "$(curl --fail --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_proxy_token" "https://edge.internal:19443/cached/content.txt")" = 0123456789abcdef
test "$(native_cached_get -D "$work/cache-headers")" = original-cache-content
grep -i '^Cache-Control: no-store' "$work/cache-headers"
for attempt in $(seq 1 20); do
 if mgmt fluxes/native-cached/http-metrics | python3 -c 'import json,sys;d=json.load(sys.stdin)["metrics"]["counters"];assert d["cache_stores"] >= 1 and d["cdn_sources"][1]["completed"] >= 1'; then break; fi
 sleep 0.2
done
mgmt fluxes/native-cached/http-metrics | python3 -c 'import json,sys;d=json.load(sys.stdin)["metrics"]["counters"];assert d["cache_stores"] >= 1 and d["cdn_sources"][1]["completed"] >= 1'
printf '%s' 'changed-origin-content' > "$work/proxy-content/cache-test.txt"
test "$(native_cached_get)" = original-cache-content
test "$(native_cached_get -H 'Cache-Control: no-cache')" = changed-origin-content
test "$(service_code /cached/cache-test.txt)" = 401
mgmt fluxes/native-cached/http-metrics | python3 -c 'import json,sys;d=json.load(sys.stdin)["metrics"]["counters"];assert d["cache_hits"] >= 1 and d["cache_bypasses"] >= 1 and d["cdn_sources"][0]["failures"] >= 1 and d["cdn_sources"][0]["misses"] >= 2 and d["cdn_sources"][1]["completed"] >= 1,d'

# Resource metadata cannot be exposed on the service listener or to an unauthenticated user.
test "$(curl --silent --cacert "$cert" -o /dev/null -w '%{http_code}' "$base/management/v1/connectivity/native-local-root/storage-status")" = 401
test "$(service_code /management/v1/connectivity/native-local-root/storage-status)" = 404
test "$(curl --silent --cacert "$cert" -b "$jar" -H 'Content-Type: application/json' -d '{"expected_revision":1}' -o /dev/null -w '%{http_code}' "$base/management/v1/fluxes/native-local/cache/purge")" = 403
mgmt auth/reauthenticate -d '{"password":"native-test password"}' >/dev/null
# Stage 7O: purge is revision-fenced, CSRF protected and audited.
test "$(curl --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"expected_revision":2}' -o /dev/null -w '%{http_code}' "$base/management/v1/fluxes/native-local/cache/purge")" = 409
mgmt fluxes/native-local/cache/purge -d '{"expected_revision":1}' | python3 -c 'import json,sys;assert json.load(sys.stdin)["purged"]'
mgmt fluxes/native-local/http-metrics | python3 -c 'import json,sys;d=json.load(sys.stdin)["metrics"]["counters"];assert d["cache_entries"]==0 and d["cache_purges"]==1,d'
test "$(native_local_get --fail -H 'Range: bytes=4-7')" = 4567

test "$(curl --silent --cacert "$cert" -o /dev/null -w '%{http_code}' "$base/management/v1/pipelines")" = 401
test "$(service_code /management/v1/pipelines)" = 404
payload_key=$(openssl rand -base64 32)
mgmt vault -d "{\"id\":\"native-payload-key\",\"name\":\"Native payload key\",\"type\":\"encryption-key\",\"value\":\"$payload_key\"}" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["version"]==1 and "value" not in d'
unset payload_key
for operation in encrypt decrypt; do
  id="native-$operation"
  mgmt "vault/native-payload-key/grants/$id" -X PUT >/dev/null
  mgmt "vault/native-payload-key/crypto-grants/$id/$operation" -X PUT >/dev/null
  saved=$(mgmt "pipeline-drafts/$id" -X PUT -d "{\"definition\":{\"apiVersion\":\"conflux/pipeline/v1alpha1\",\"id\":\"$id\",\"name\":\"Native $operation\",\"directions\":[\"direct\"],\"input_format\":\"bytes\",\"output_format\":\"bytes\",\"limits\":{\"input_bytes\":4096,\"intermediate_bytes\":4096,\"output_bytes\":4096,\"duration_millis\":5000},\"steps\":[{\"id\":\"protect\",\"operation\":\"$operation\",\"crypto\":{\"algorithm\":\"aes-256-gcm\",\"key_ref\":\"vault://native-payload-key\",\"key_version\":1,\"aad\":\"native-v1\"}}]},\"base_revision\":0,\"expected_token\":\"\"}")
  token=$(printf '%s' "$saved" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
  mgmt "pipeline-drafts/$id/validate" -d "{\"token\":\"$token\"}" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["valid"] and d["requires_vault"] and d["output_format"]=="bytes",d'
  mgmt "pipeline-drafts/$id/publish" -d "{\"token\":\"$token\"}" | python3 -c 'import json,sys;assert json.load(sys.stdin)["revision"]==1'
  saved=$(mgmt "flux-drafts/$id" -X PUT -d "{\"definition\":{\"apiVersion\":\"conflux/v1alpha1\",\"id\":\"$id\",\"name\":\"Native $operation\",\"type\":\"transform\",\"runtime\":\"embedded\",\"enabled\":true,\"secretRefs\":[\"vault://native-payload-key\"],\"requestPipeline\":\"$id\",\"requestPipelineRevision\":1,\"settings\":{\"mode\":\"process\",\"methods\":[\"POST\"]}},\"base_revision\":0,\"expected_token\":\"\"}")
  token=$(printf '%s' "$saved" | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
  mgmt "flux-drafts/$id/validate" -d "{\"token\":\"$token\"}" | python3 -c 'import json,sys;assert json.load(sys.stdin)["valid"]'
  mgmt "flux-drafts/$id/activate" -d "{\"token\":\"$token\"}" | grep '"activation":"applied"'
  mgmt "connectivity/$id-route" -X PUT -d "{\"definition\":{\"id\":\"$id-route\",\"name\":\"Native $operation route\",\"kind\":\"route\",\"route\":{\"listener_id\":\"native-edge\",\"host\":\"edge.internal\",\"path_prefix\":\"/crypto/$operation\",\"flux_id\":\"$id\",\"action\":\"invoke\"}},\"expected_revision\":0}" >/dev/null
done
mgmt clients -d '{"id":"native-crypto-client","name":"Native crypto client"}' >/dev/null
mgmt clients/native-crypto-client -X PATCH -d '{"enabled":true}' >/dev/null
native_crypto_token=$(mgmt clients/native-crypto-client/credentials -d '{"label":"native","scopes":[{"resource":"flux:native-encrypt","action":"invoke"},{"resource":"flux:native-decrypt","action":"invoke"}]}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
mgmt policies/native-crypto-policy -X PUT -d '{"client_id":"native-crypto-client","enabled":true,"expected_revision":0,"name":"Native crypto access","rules":[{"effect":"allow","resource":"flux:native-encrypt","action":"invoke","methods":["POST"]},{"effect":"allow","resource":"flux:native-decrypt","action":"invoke","methods":["POST"]}]}' >/dev/null
native_crypto_call() {
  curl --silent --show-error --noproxy '*' --resolve edge.internal:19443:127.0.0.1 --cacert "$work/native-ca.crt" -H "Authorization: Bearer $native_crypto_token" -H 'Content-Type: application/octet-stream' --data-binary "@$2" -o "$3" -w '%{http_code}' "https://edge.internal:19443/crypto/$1"
}
printf 'native binary\000payload\n' > "$work/crypto-plain"
test "$(native_crypto_call encrypt "$work/crypto-plain" "$work/crypto-cipher")" = 200
if cmp -s "$work/crypto-plain" "$work/crypto-cipher"; then echo "Encryption returned plaintext"; exit 1; fi
test "$(native_crypto_call decrypt "$work/crypto-cipher" "$work/crypto-out")" = 200
cmp "$work/crypto-plain" "$work/crypto-out"
python3 - "$work/crypto-cipher" "$work/crypto-tampered" <<'PY'
import sys
data=bytearray(open(sys.argv[1],"rb").read())
data[-1]^=1
open(sys.argv[2],"wb").write(data)
PY
test "$(native_crypto_call decrypt "$work/crypto-tampered" "$work/crypto-error")" = 400
if grep -aF 'native binary' "$work/crypto-error"; then echo 'Processing failure exposed plaintext'; exit 1; fi
mgmt vault/native-payload-key/crypto-grants/native-decrypt/decrypt -X DELETE >/dev/null
test "$(native_crypto_call decrypt "$work/crypto-cipher" "$work/crypto-error")" = 503
if grep -aF 'native binary' "$work/crypto-error"; then echo 'Processing failure exposed plaintext'; exit 1; fi
mgmt vault/native-payload-key/crypto-grants/native-decrypt/decrypt -X PUT >/dev/null
test "$(native_crypto_call decrypt "$work/crypto-cipher" "$work/crypto-out")" = 200
cmp "$work/crypto-plain" "$work/crypto-out"
# Stage 5M-O: observed HTTP activity is authenticated and revision scoped.
test "$(curl --silent --cacert "$cert" -o /dev/null -w '%{http_code}' "$base/management/v1/fluxes/native-proxy/http-metrics")" = 401
# HTTP clients may finish reading before the handler publishes its final counters.
for attempt in {1..20}; do
  if curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/fluxes/native-proxy/http-metrics" | python3 -c 'import json,sys;d=json.load(sys.stdin);m=d["metrics"];c=m["counters"];assert d["desired_revision"]==m["observed_revision"]==1 and m["available"] and c["completed"]>=2 and c["response_bytes"]>=2097152 and c["response_2xx"]>=2,d' &&
     curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/fluxes/relay-draft/http-metrics" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["type"]=="api-relay" and d["metrics"]["counters"]["completed"]>=1,d'; then break; fi
  if [ "$attempt" = 20 ]; then exit 1; fi
  sleep .1
done
test "$(service_code /management/v1/fluxes/native-proxy/http-metrics)" = 404
# Refuse service-side diagnostics even with a configured wildcard route.
test "$(service_code /management/v1/connectivity-diagnostics)" = 404
# Enabling an address reserved for the actual management endpoint is rejected.
test "$(curl --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"protected","name":"Protected","kind":"listener","listener":{"address":"127.0.0.1:8443","protocol":"http","enabled":true}},"expected_revision":0}' --output /dev/null --write-out '%{http_code}' "$base/management/v1/connectivity/protected")" = 409
# Valid signed package whose binary reports the wrong version: health gate must roll back.
bundle v0.3.0 "$work/candidate"
if sudo "$updater" -offline "$work/v0.3.0" -activate; then
  echo "Unhealthy release unexpectedly activated"; exit 1
fi
health v0.2.0
test "$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)" = "$key_hash"
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/flux-drafts/native-draft" | grep "native-draft"
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/vault/native-secret" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["version"]==1 and "value" not in d'
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity/native-route" | grep '"listener_id":"native-edge"'
curl --fail --silent --cacert "$cert" -b "$jar" "$base/management/v1/connectivity/native-certificate/tls-status" | grep '"valid":true'
service_status
test "$(service_code /maps)" = 401
test "$(native_proxy_get)" = native-proxy-content
test "$(native_direct_get)" = '{"ok":true}'
test "$(native_local_get --fail -H 'Range: bytes=-4')" = cdef
mgmt pipelines/native-decrypt/revisions/1 | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["revision"]==1 and d["definition"]["steps"][0]["crypto"]["key_version"]==1'
test "$(native_crypto_call decrypt "$work/crypto-cipher" "$work/crypto-out")" = 200
cmp "$work/crypto-plain" "$work/crypto-out"
kill "$proxy_pid"
wait "$proxy_pid" || true
proxy_pid=
# Disable the listener and verify the socket closes without stopping management.
curl --fail --silent --cacert "$cert" -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT -d '{"definition":{"id":"native-edge","name":"Native edge","kind":"listener","listener":{"address":"127.0.0.1:19443","protocol":"https","certificate_profile_id":"native-certificate","enabled":false}},"expected_revision":3}' "$base/management/v1/connectivity/native-edge" | grep '"revision":4'
python3 - <<'PY'
import socket,time
deadline=time.monotonic()+10
while time.monotonic()<deadline:
    with socket.socket() as s:
        s.settimeout(.25)
        if s.connect_ex(("127.0.0.1",19443)) != 0:
            break
    time.sleep(.25)
else:
    raise AssertionError("disabled socket still open")
PY
health v0.2.0
sudo "$updater" -recover
sudo "$updater" -history | python3 -c 'import json,sys; h=json.load(sys.stdin); assert h["current"]=="v0.2.0"; assert {t["phase"] for t in h["history"]} >= {"committed","rolled-back"}'

# Stage 3S: switch the running systemd installation to trusted-proxy mode.
# Loopback aliases emulate distinct proxy and non-proxy peers in CI.
sudo systemctl stop conflux
printf '%s\n' 'CONFLUX_LISTEN=127.0.0.1:8443' 'CONFLUX_MANAGEMENT_MODE=trusted-proxy' 'CONFLUX_TRUSTED_PROXIES=127.0.0.1' 'CONFLUX_PROXY_HOST=conflux.test' | sudo tee /etc/conflux/conflux.env >/dev/null
sudo systemctl start conflux
health v0.2.0
proxy_base=http://127.0.0.1:8443
proxy_headers=(-H 'Host: conflux.test' -H 'X-Forwarded-Proto: https')
curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 "${proxy_headers[@]}" "$proxy_base/healthz" >/dev/null
test "$(curl --silent -o /dev/null -w '%{http_code}' -H 'Host: conflux.test' "$proxy_base/healthz")" = 426
test "$(curl --silent --interface 127.0.0.2 -o /dev/null -w '%{http_code}' "${proxy_headers[@]}" "$proxy_base/healthz")" = 403
curl --fail --silent -D "$work/proxy-headers" -o "$work/proxy-login" "${proxy_headers[@]}" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' -d '{"username":"admin","password":"native-test password"}' "$proxy_base/management/v1/auth/login"
grep -i '^Set-Cookie:.*Secure' "$work/proxy-headers" >/dev/null
grep -i '^Set-Cookie:.*HttpOnly' "$work/proxy-headers" >/dev/null
curl --fail --silent -D "$work/proxy-page-headers" -o /dev/null "${proxy_headers[@]}" "$proxy_base/"
grep -i "style-src 'self' 'unsafe-inline';" "$work/proxy-page-headers" >/dev/null
test "$(curl --silent -o /dev/null -w '%{http_code}' "${proxy_headers[@]}" "$proxy_base/internal/ready")" = 404

# Stage 3T: exercise the real root broker from the non-root management service.
sudo systemctl start conflux-updater-control
for i in {1..20}; do
    if sudo test -S /run/conflux-updater-control/control.sock; then break; fi
    sleep 1
done
sudo test -S /run/conflux-updater-control/control.sock
# Stage 13T: check the effective native service privilege boundary, not only
# the checked-in unit text. No new sandbox restrictions are activated here.
assert_boundary() {
    local unit=$1 account=$2 pid uid
    test "$(sudo systemctl show "$unit" --property=User --value)" = "$account"
    test "$(sudo systemctl show "$unit" --property=NoNewPrivileges --value)" = yes
    test "$(sudo systemctl show "$unit" --property=ProtectSystem --value)" = strict
    test "$(sudo systemctl show "$unit" --property=UMask --value)" = 0077
    pid=$(sudo systemctl show "$unit" --property=MainPID --value)
    test "$pid" -gt 0
    uid=$(id -u "$account")
    sudo awk -v expected="$uid" '$1=="Uid:" { ok=($2==expected && $3==expected) } END { exit !ok }' "/proc/$pid/status"
    sudo awk '$1=="NoNewPrivs:" { ok=($2==1) } END { exit !ok }' "/proc/$pid/status"
}
assert_boundary conflux.service conflux
assert_boundary conflux-updater-control.service root
if sudo -u nobody curl --silent --unix-socket /run/conflux-updater-control/control.sock -X POST -d '{"action":"status"}' http://localhost/v1/control >/dev/null; then
    echo 'Unprivileged unrelated user reached the update socket'; exit 1
fi
proxy_cookie=$(grep -i '^Set-Cookie:' "$work/proxy-headers" | sed -E 's/^[^:]+: ([^;]+);.*$/\1/' | tr -d '\r')
proxy_csrf=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["csrf_token"])' "$work/proxy-login")
test -n "$proxy_cookie"
test "$(curl --silent -o /dev/null -w '%{http_code}' "${proxy_headers[@]}" "$proxy_base/management/v1/updates")" = 401
curl --fail --silent "${proxy_headers[@]}" -H "Cookie: $proxy_cookie" "$proxy_base/management/v1/updates" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["current"]=="v0.2.0" and d["key_ready"] and d["automatic"]=="disabled"'
test "$(curl --silent -o /dev/null -w '%{http_code}' "${proxy_headers[@]}" -H "Cookie: $proxy_cookie" -H 'Content-Type: application/json' -d '{"action":"settings","channel":"stable","automatic":"check"}' "$proxy_base/management/v1/updates")" = 403
curl --fail --silent "${proxy_headers[@]}" -H "Cookie: $proxy_cookie" -H "X-CSRF-Token: $proxy_csrf" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' -d '{"action":"settings","channel":"development","automatic":"check"}' "$proxy_base/management/v1/updates" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["channel"]=="development" and d["automatic"]=="check"'
sudo systemctl restart conflux-updater-control
for i in {1..20}; do
    if curl --fail --silent "${proxy_headers[@]}" -H "Cookie: $proxy_cookie" "$proxy_base/management/v1/updates" | python3 -c 'import json,sys;assert json.load(sys.stdin)["channel"]=="development"'; then break; fi
    sleep 1
done
curl --fail --silent "${proxy_headers[@]}" -H "Cookie: $proxy_cookie" "$proxy_base/management/v1/updates" | python3 -c 'import json,sys;assert json.load(sys.stdin)["channel"]=="development"'
sudo systemctl stop conflux-updater-control

# 13AA: independent updater replacement leaves the Core PID and schema unchanged.
sudo systemctl start conflux-updater-control
sudo "$updater" -updater-health
core_pid=$(sudo systemctl show -p MainPID --value conflux)
updater_bundle(){
  local version=$1 binary=$2 dir="$work/updater-$1" arch
  arch=$(go env GOARCH)
  mkdir -p "$dir"
  cp "$binary" "$dir/conflux-updater-$version-linux-$arch"
  python3 - "$dir" "$version" "$arch" <<'PY'
import hashlib,json,pathlib,sys
d,v,a=sys.argv[1:];p=pathlib.Path(d)/f"conflux-updater-{v}-linux-{a}"
# The independent updater catalog must remain usable even if Core's protocol increases.
m=dict(format=1,version=v,channel="stable",database_schema=27,update_protocol=2,
       updater=dict(version=v,replacement_protocol=1,assets=[dict(name=p.name,os="linux",arch=a,size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())]))
(pathlib.Path(d)/"manifest.json").write_text(json.dumps(m))
PY
  openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$dir/manifest.json" -out "$dir/manifest.sig"
}
wait_replacement(){
  for attempt in $(seq 1 90); do
    if sudo python3 -c 'import json,sys; d=json.load(open("/var/lib/conflux-updater/updater-replacement/journal.json")); assert d["next"]==sys.argv[1] and d["phase"]==sys.argv[2],d' "$1" "$2" 2>/dev/null; then return 0; fi
    sleep 1
  done
  sudo journalctl -u conflux-updater-replace.service --no-pager -n 100
  sudo cat /var/lib/conflux-updater/updater-replacement/journal.json
  return 1
}
updater_bundle v0.2.0 "$work/updater-next"
sudo "$updater" -self-update -offline "$work/updater-v0.2.0"
wait_replacement v0.2.0 committed
sudo "$updater" -updater-health
test "$(sudo systemctl show -p MainPID --value conflux)" = "$core_pid"
health v0.2.0
# A properly signed candidate that reports its expected build but fails control
# readiness must trigger binary rollback, without rolling back or stopping Core.
cat > "$work/updater-bad" <<'SH'
#!/bin/sh
if [ "$1" = "-build-info" ]; then
  printf '%s\n' '{"version":"v0.3.0","replacement_protocol":1,"update_protocol":1,"migration_protocol":1}'
  exit 0
fi
exit 1
SH
chmod 755 "$work/updater-bad"
updater_bundle v0.3.0 "$work/updater-bad"
sudo "$updater" -self-update -offline "$work/updater-v0.3.0"
wait_replacement v0.3.0 rolled-back
sudo "$updater" -updater-health
test "$(sudo systemctl show -p MainPID --value conflux)" = "$core_pid"
health v0.2.0
if sudo "$updater" -self-update -offline "$work/updater-v0.2.0"; then
  echo "Updater replay unexpectedly accepted"; exit 1
fi
sudo systemctl stop conflux-updater-control

# Stage 13AB: only the current fixture supports the setup-token CLI. Reuse
# the real binaries and signed bundle to test archive/reinstall/fresh modes.
if [[ "${CONFLUX_TEST_NEW_INSTALL:-0}" == 1 ]]; then
  sudo rm -f /opt/conflux/migration-fixture
  dir="$work/lifecycle-bundle"
  mkdir -p "$dir/payload/deployments/systemd"
  cp "$work/candidate" "$dir/payload/conflux"
  cp "$work/updater-next" "$dir/payload/conflux-updater"
  cp "$work/conflux-updater-supervisor" "$work/conflux-migrator" "$dir/payload/"
  cp deployments/install.sh deployments/upgrade-updater.sh deployments/conflux.env "$dir/payload/deployments/"
  cp deployments/systemd/conflux.service deployments/systemd/conflux-updater-control.service deployments/systemd/conflux-updater-replace.service "$dir/payload/deployments/systemd/"
  arch=$(go env GOARCH)
  raw="conflux-updater-v0.2.0-linux-$arch"
  cp "$work/updater-next" "$dir/$raw"
  tar -C "$dir/payload" -czf "$dir/conflux-v0.2.0-linux-$arch.tar.gz" conflux conflux-updater conflux-updater-supervisor conflux-migrator deployments
  python3 - "$dir" "$arch" "$target_schema" <<'PY'
import sys,json,hashlib,pathlib
d,a,schema=sys.argv[1:];d=pathlib.Path(d)
def asset(name):
    p=d/name
    return dict(name=name,os="linux",arch=a,size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
m=dict(format=1,version="v0.2.0",channel="stable",database_schema=int(schema),update_protocol=1,migration_protocol=1,minimum_source_schema=3,assets=[asset(f"conflux-v0.2.0-linux-{a}.tar.gz")],updater=dict(version="v0.2.0",replacement_protocol=1,assets=[asset(f"conflux-updater-v0.2.0-linux-{a}")]),supervisor=dict(version="v0.2.0",replacement_protocol=1))
(d/"manifest.json").write_text(json.dumps(m))
PY
  openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$dir/manifest.json" -out "$dir/manifest.sig"
  signed=$(sudo mktemp -d /var/tmp/conflux-lifecycle-ci.XXXXXXXX)
  sudo install -o root -g root -m 0600 "$dir/manifest.json" "$dir/manifest.sig" "$dir/$raw" "$dir/conflux-v0.2.0-linux-$arch.tar.gz" "$signed/"
  pinned=$(sudo sha256sum /etc/conflux/release-public.pem)
  before_pid=$(sudo systemctl show -p MainPID --value conflux)
  # Tampered raw binary must fail before stopping or executing anything.
  sudo sh -c 'printf x >> "$1"' sh "$signed/$raw"
  if sudo bash deployments/install.sh --bundle "$signed" --mode reinstall --database keep --configuration keep --confirm-reset >"$work/lifecycle-tampered.log" 2>&1; then
    echo "Tampered installer bundle unexpectedly accepted"; exit 1
  fi
  cat "$work/lifecycle-tampered.log"
  grep -q "Unsupported or invalid signed installation bundle" "$work/lifecycle-tampered.log"
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_pid"
  sudo install -o root -g root -m 0600 "$dir/$raw" "$signed/$raw"
  # Reject a manifest signed by an unrelated key, then a valid signature
  # over an incompatible supervisor protocol. Neither may stop Core.
  openssl genpkey -algorithm ED25519 -out "$work/lifecycle-wrong.pem"
  openssl pkeyutl -sign -rawin -inkey "$work/lifecycle-wrong.pem" -in "$dir/manifest.json" -out "$work/lifecycle-wrong.sig"
  sudo install -o root -g root -m 0600 "$work/lifecycle-wrong.sig" "$signed/manifest.sig"
  if sudo bash deployments/install.sh --bundle "$signed" --mode reinstall --database keep --configuration keep --confirm-reset; then
    echo "Untrusted signing key accepted"; exit 1
  fi
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_pid"
  python3 - "$dir/manifest.json" "$work/lifecycle-protocol.json" <<'PY'
import json,pathlib,sys
m=json.loads(pathlib.Path(sys.argv[1]).read_text())
m["supervisor"]["replacement_protocol"]=999
pathlib.Path(sys.argv[2]).write_text(json.dumps(m))
PY
  openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$work/lifecycle-protocol.json" -out "$work/lifecycle-protocol.sig"
  sudo install -o root -g root -m 0600 "$work/lifecycle-protocol.json" "$signed/manifest.json"
  sudo install -o root -g root -m 0600 "$work/lifecycle-protocol.sig" "$signed/manifest.sig"
  if sudo bash deployments/install.sh --bundle "$signed" --mode reinstall --database keep --configuration keep --confirm-reset >"$work/lifecycle-protocol.log" 2>&1; then
    echo "Incompatible replacement protocol accepted"; exit 1
  fi
  cat "$work/lifecycle-protocol.log"
  grep -q "Unsupported or invalid signed installation bundle" "$work/lifecycle-protocol.log"
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_pid"
  sudo test ! -e /var/lib/conflux-install/pending
  sudo install -o root -g root -m 0600 "$dir/manifest.json" "$signed/manifest.json"
  sudo install -o root -g root -m 0600 "$dir/manifest.sig" "$signed/manifest.sig"
  # Existing installs require explicit archive/reset confirmation.
  if sudo bash deployments/install.sh --bundle "$signed" --mode fresh >"$work/lifecycle-confirm.log" 2>&1; then exit 1; fi
  cat "$work/lifecycle-confirm.log"
  grep -q "Existing installation requires --confirm-reset" "$work/lifecycle-confirm.log"
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$before_pid"
  # Signed fixture whose migration capability matches, but fails before
  # first candidate start. The installer must restore the previous state.
  good_archive="$dir/conflux-v0.2.0-linux-$arch.tar.gz"
  cp "$good_archive" "$dir/good.tar.gz"
  cp "$dir/manifest.json" "$dir/good.json"
  cp "$dir/manifest.sig" "$dir/good.sig"
  cat > "$dir/payload/conflux-migrator" <<'SH'
#!/bin/sh
if [ "$1" = "-action" ] && [ "$2" = "capabilities" ]; then
  printf '%s\n' '{"migration_protocol":1,"target_schema":26}'
  exit 0
fi
exit 1
SH
  chmod 755 "$dir/payload/conflux-migrator"
  tar -C "$dir/payload" -czf "$good_archive" conflux conflux-updater conflux-updater-supervisor conflux-migrator deployments
  python3 - "$dir/manifest.json" "$good_archive" <<'PY'
import hashlib,json,pathlib,sys
p,a=map(pathlib.Path,sys.argv[1:]);m=json.loads(p.read_text())
m["assets"][0].update(size=a.stat().st_size,sha256=hashlib.sha256(a.read_bytes()).hexdigest())
p.write_text(json.dumps(m))
PY
  openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$dir/manifest.json" -out "$dir/manifest.sig"
  sudo install -o root -g root -m 0600 "$dir/manifest.json" "$dir/manifest.sig" "$good_archive" "$signed/"
  if sudo bash deployments/install.sh --bundle "$signed" --mode reinstall --database keep --configuration keep --confirm-reset >"$work/lifecycle-rollback.log" 2>&1; then
    echo "Broken migrator unexpectedly accepted"; exit 1
  fi
  cat "$work/lifecycle-rollback.log"
  grep -q "Installation failed before candidate start; previous installation restored." "$work/lifecycle-rollback.log"
  sudo python3 -c 'import pathlib; root=pathlib.Path("/var/lib/conflux-install"); phases=[p.read_text().strip() for p in root.glob("install-*/phase")]; assert phases==["rolled-back"],phases'
  health v0.2.0
  sudo test ! -e /var/lib/conflux-install/pending
  test "$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)" = "$key_hash"
  sudo install -o root -g root -m 0600 "$dir/good.json" "$signed/manifest.json"
  sudo install -o root -g root -m 0600 "$dir/good.sig" "$signed/manifest.sig"
  sudo install -o root -g root -m 0600 "$dir/good.tar.gz" "$signed/conflux-v0.2.0-linux-$arch.tar.gz"
  # Preserve users, data, deployment configuration and the exact Vault keys.
  sudo bash deployments/install.sh --bundle "$signed" --mode reinstall --database keep --configuration keep --confirm-reset
  health v0.2.0
  sudo "$updater" -updater-health
  test "$(sudo sha256sum /etc/conflux/release-public.pem)" = "$pinned"
  test "$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)" = "$key_hash"
  curl --fail --silent "$proxy_base/management/v1/auth/login" "${proxy_headers[@]}" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' -d '{"username":"admin","password":"native-test password"}' | python3 -c 'import json,sys;assert json.load(sys.stdin)["csrf_token"]'
  sudo -u conflux python3 -c 'import sqlite3; c=sqlite3.connect("/var/lib/conflux/conflux.db"); assert c.execute("SELECT value FROM platform_settings WHERE key=?",("native-check",)).fetchone()==("retained",);c.close()'
  sudo test ! -e /var/lib/conflux-install/pending
  # A clean reset retains old state in root-private archive, not in fresh DB.
  sudo bash deployments/install.sh --bundle "$signed" --mode fresh --confirm-reset
  health v0.2.0
  sudo "$updater" -updater-health
  test "$(sudo sha256sum /etc/conflux/release-public.pem)" = "$pinned"
  sudo -u conflux python3 -c 'import sqlite3; c=sqlite3.connect("/var/lib/conflux/conflux.db"); assert c.execute("SELECT count(*) FROM users").fetchone()==(0,);assert c.execute("SELECT count(*) FROM platform_settings WHERE key=?",("native-check",)).fetchone()==(0,);c.close()'
  sudo test ! -e /var/lib/conflux-install/pending
  sudo python3 - <<'PY'
import pathlib,stat
state=pathlib.Path("/var/lib/conflux-install")
committed=[x for x in state.glob("install-*") if (x/"phase").read_text().strip()=="committed"]
assert len(committed)==2,committed
for j in committed:
    for base in ("/opt","/etc","/var/lib"):
        a=pathlib.Path(base)/".conflux-install-archives"/j.name
        assert a.stat().st_uid==0 and stat.S_IMODE(a.stat().st_mode)==0o700
    assert (pathlib.Path("/var/lib/.conflux-install-archives")/j.name/"_var_lib_conflux/conflux.db").is_file()
PY
  sudo rm -rf -- "$signed"

  # Fresh intentionally resets management configuration. Check that the
  # prior proxy policy was not carried forward, then explicitly configure
  # the disposable host for the authenticated upgrade/recovery checks.
  sudo cmp deployments/conflux.env /etc/conflux/conflux.env
  sudo systemctl stop conflux
  printf '%s\n' 'CONFLUX_LISTEN=127.0.0.1:8443' 'CONFLUX_MANAGEMENT_MODE=trusted-proxy' 'CONFLUX_TRUSTED_PROXIES=127.0.0.1' 'CONFLUX_PROXY_HOST=conflux.test' | sudo tee /etc/conflux/conflux.env >/dev/null
  sudo systemctl reset-failed conflux
  sudo systemctl start conflux
  health v0.2.0
  curl --fail --silent --show-error --retry 20 --retry-connrefused --retry-delay 1 "${proxy_headers[@]}" "$proxy_base/healthz" >/dev/null
  upgrade_config_hash=$(sudo sha256sum /etc/conflux/conflux.env)

  # Version records must be private even under an inherited directory ACL.
  test "$(sudo stat -c '%u:%a' /opt/conflux/updater/.local-updater-version)" = 0:600
  test "$(sudo stat -c '%u:%a' /opt/conflux/updater/.local-supervisor-version)" = 0:600

  # 13AB.4: build one full signed catalog with independently versioned
  # maintenance components, then exercise repairs without invoking incumbents.
  go build -trimpath -ldflags '-X main.version=v0.3.0' -o "$work/core-local-next" ./cmd/conflux
  go build -trimpath -ldflags '-X github.com/fredsm/conflux-service-hub/internal/updater.BuildVersion=v0.3.0' -o "$work/updater-local-next" ./cmd/conflux-updater
  go build -trimpath -ldflags '-X main.version=v0.3.0' -o "$work/supervisor-local-next" ./cmd/conflux-updater-supervisor
  local_bundle(){
    local version=$1 core=$2 supervisor_bin=$3 out=$4 unsigned="$work/local-$1"
    mkdir -p "$unsigned/payload/deployments/systemd"
    cp "$core" "$unsigned/payload/conflux"
    cp "$work/updater-local-next" "$unsigned/payload/conflux-updater"
    cp "$supervisor_bin" "$unsigned/payload/conflux-updater-supervisor"
    cp "$work/conflux-migrator" "$unsigned/payload/"
    cp deployments/install.sh deployments/upgrade-updater.sh deployments/conflux.env "$unsigned/payload/deployments/"
    cp deployments/systemd/conflux.service deployments/systemd/conflux-updater-control.service deployments/systemd/conflux-updater-replace.service "$unsigned/payload/deployments/systemd/"
    cp "$work/updater-local-next" "$unsigned/conflux-updater-v0.3.0-linux-$arch"
    tar -C "$unsigned/payload" -czf "$unsigned/conflux-$version-linux-$arch.tar.gz" conflux conflux-updater conflux-updater-supervisor conflux-migrator deployments
    python3 - "$unsigned" "$version" "$arch" "$target_schema" <<'PY'
import sys,json,hashlib,pathlib
d,v,a,schema=sys.argv[1:];d=pathlib.Path(d)
def asset(name):
    p=d/name
    return dict(name=name,os="linux",arch=a,size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
m=dict(format=1,version=v,channel="stable",database_schema=int(schema),update_protocol=1,migration_protocol=1,minimum_source_schema=3,assets=[asset(f"conflux-{v}-linux-{a}.tar.gz")],updater=dict(version="v0.3.0",replacement_protocol=1,assets=[asset(f"conflux-updater-v0.3.0-linux-{a}")]),supervisor=dict(version="v0.3.0",replacement_protocol=1))
(d/"manifest.json").write_text(json.dumps(m))
PY
    openssl pkeyutl -sign -rawin -inkey "$work/private.pem" -in "$unsigned/manifest.json" -out "$unsigned/manifest.sig"
    sudo install -o root -g root -m 0600 "$unsigned/manifest.json" "$unsigned/manifest.sig" "$unsigned/conflux-updater-v0.3.0-linux-$arch" "$unsigned/conflux-$version-linux-$arch.tar.gz" "$out/"
  }
  signed=$(sudo mktemp -d /var/tmp/conflux-local-upgrade-ci.XXXXXXXX)
  local_bundle v0.3.0 "$work/core-local-next" "$work/supervisor-local-next" "$signed"
  # A real administrator and SQLite row must survive all upgrade choices.
  printf '%s\n' 'local upgrade password' | sudo runuser -u conflux -- /opt/conflux/current/conflux -require-initialized-db -database /var/lib/conflux/conflux.db -bootstrap-admin upgradeadmin -password-stdin
  sudo -u conflux python3 -c 'import sqlite3;c=sqlite3.connect("/var/lib/conflux/conflux.db");c.execute("INSERT INTO platform_settings(key,value) VALUES (?,?)",("local-upgrade-check","retained"));c.commit();c.close()'
  preserved_key=$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)
  unchanged_core=$(sudo systemctl show -p MainPID --value conflux)
  supervisor=/opt/conflux/updater/conflux-updater-supervisor
  # Broken installed supervisor must not be executed as a repair tool.
  sudo systemctl stop conflux-updater-control
  printf '#!/bin/sh\nexit 42\n' > "$work/broken-component"
  sudo install -o root -g root -m 0755 "$work/broken-component" "$supervisor"
  # Simulate the pre-13AB supervisor whose version is not recorded.
  sudo rm -f /opt/conflux/updater/.local-supervisor-version
  if sudo bash deployments/install.sh --bundle "$signed" --mode upgrade --component supervisor > "$work/local-confirm.log" 2>&1; then exit 1; fi
  cat "$work/local-confirm.log"
  grep -q "explicit --confirm-repair required" "$work/local-confirm.log"
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$unchanged_core"
  sudo bash deployments/install.sh --bundle "$signed" --mode upgrade --component supervisor --confirm-repair
  sudo cmp "$supervisor" "$work/supervisor-local-next"
  test "$(sudo stat -c '%u:%a' /opt/conflux/updater/.local-supervisor-version)" = 0:600
  sudo "$updater" -updater-health
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$unchanged_core"
  health v0.2.0
  # Broken installed updater is likewise replaced with the signed standalone
  # binary, without restarting Core or reading its database from installer.
  sudo systemctl stop conflux-updater-control
  sudo install -o root -g root -m 0755 "$work/broken-component" "$updater"
  sudo bash deployments/install.sh --bundle "$signed" --mode upgrade --component updater
  sudo cmp "$updater" "$work/updater-local-next"
  test "$(sudo stat -c '%u:%a' /opt/conflux/updater/.local-updater-version)" = 0:600
  sudo "$updater" -updater-health
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$unchanged_core"
  test "$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)" = "$preserved_key"
  # A signed supervisor reporting the correct identity but failing its guard
  # must restore the previous supervisor and its originally active broker.
  cat > "$work/supervisor-local-bad" <<'SH'
#!/bin/sh
if [ "$1" = "-build-info" ]; then
  printf '%s\n' '{"version":"v0.3.0","replacement_protocol":1}'
  exit 0
fi
exit 42
SH
  chmod 755 "$work/supervisor-local-bad"
  local_bundle v0.3.0 "$work/core-local-next" "$work/supervisor-local-bad" "$signed"
  if sudo bash deployments/install.sh --bundle "$signed" --mode upgrade --component supervisor > "$work/local-rollback.log" 2>&1; then
    echo "Broken supervisor candidate unexpectedly accepted"; exit 1
  fi
  cat "$work/local-rollback.log"
  grep -q 'Local upgrade recovery: rolled-back' "$work/local-rollback.log"
  sudo cmp "$supervisor" "$work/supervisor-local-next"
  sudo "$updater" -updater-health
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$unchanged_core"
  sudo test ! -e /var/lib/conflux-install/pending
  local_bundle v0.3.0 "$work/core-local-next" "$work/supervisor-local-next" "$signed"
  if sudo "$updater" -offline "$signed" -activate -local-install-id install-aaaaaaaaaaaa; then
    echo "Unauthorized local Core activation accepted"; exit 1
  fi
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$unchanged_core"
  sudo bash deployments/install.sh --bundle "$signed" --mode upgrade --component core
  health v0.3.0
  sudo "$updater" -updater-health
  sudo cmp "$supervisor" "$work/supervisor-local-next"
  sudo cmp "$updater" "$work/updater-local-next"
  sudo test ! -e /var/lib/conflux-install/pending

  # All may intentionally retain independent maintenance component versions.
  # Core still advances through the original SQLite migration transaction.
  go build -trimpath -ldflags '-X main.version=v0.4.0' -o "$work/core-local-all" ./cmd/conflux
  local_bundle v0.4.0 "$work/core-local-all" "$work/supervisor-local-next" "$signed"
  sudo bash deployments/install.sh --bundle "$signed" --mode upgrade --component all
  health v0.4.0
  sudo "$updater" -updater-health
  sudo cmp "$supervisor" "$work/supervisor-local-next"
  sudo cmp "$updater" "$work/updater-local-next"
  test "$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)" = "$preserved_key"
  test "$(sudo sha256sum /etc/conflux/release-public.pem)" = "$pinned"
  sudo -u conflux python3 -c 'import sqlite3;c=sqlite3.connect("/var/lib/conflux/conflux.db");assert c.execute("SELECT value FROM platform_settings WHERE key=?",("local-upgrade-check",)).fetchone()==("retained",);assert c.execute("SELECT count(*) FROM users WHERE username=?",("upgradeadmin",)).fetchone()==(1,);c.close()'
  sudo test ! -e /var/lib/conflux-install/pending
  sudo test ! -e /var/lib/conflux-install/control-block

  # 13AB.5: construct the durable state left by an interrupted installer.
  # Use real retained signed artifacts and require the production recovery
  # entry point; no test-only hooks in privileged production code.
  install_state=/var/lib/conflux-install
  recovery_pid=$(sudo systemctl show -p MainPID --value conflux)
  # A component swap was interrupted before any Core operation. Clone
  # the actual all-upgrade journal, but snapshot today's known-good
  # supervisor as the original and record a supervisor-only selection.
  all_journal=$(sudo python3 - "$install_state" <<'PY'
import pathlib,sys
state=pathlib.Path(sys.argv[1])
matches=[j for j in state.glob("install-*") if (j/"selection").read_text().strip()=="upgrade all v0.4.0" and (j/"phase").read_text().strip()=="committed"]
assert len(matches)==1,matches
print(matches[0])
PY
)
  interrupted=$(sudo mktemp -d "$install_state/install-XXXXXXXXXXXX")
  sudo cp -a "$all_journal/." "$interrupted/"
  sudo python3 - "$interrupted" <<'PY'
import hashlib,pathlib,shutil,sys
j=pathlib.Path(sys.argv[1]); base=pathlib.Path("/opt/conflux/updater")
def record(name,value):
    p=j/name;p.write_text(value+"\n");p.chmod(0o600)
record("selection","upgrade supervisor v0.4.0")
record("core-source","v0.4.0")
record("phase","upgrade-components")
record("originals","conflux-updater-supervisor\n.local-supervisor-version")
record("active","conflux-updater-control.service")
for name in ("conflux-updater-supervisor",".local-supervisor-version"):
    p=j/"backup"/name
    shutil.copy2(base/name,p)
    record("backup/"+name+".sha256",hashlib.sha256(p.read_bytes()).hexdigest()+"  "+name)
PY
  printf '%s\n' "$(basename "$interrupted")" | sudo tee "$install_state/pending" >/dev/null
  sudo chmod 0600 "$install_state/pending"
  sudo touch "$install_state/control-block"
  sudo systemctl stop conflux-updater-control
  sudo install -o root -g root -m 0755 "$work/broken-component" "$supervisor"
  printf '%s\n' v0.9.0 | sudo tee /opt/conflux/updater/.local-supervisor-version >/dev/null
  # A normal service start and an unrelated updater mutation must be fenced.
  sudo systemctl start conflux-updater-control || true
  test "$(sudo systemctl show -p MainPID --value conflux-updater-control)" = 0
  if sudo "$updater" -offline "$signed" -stage >"$work/interrupted-pending.log" 2>&1; then
    echo "Updater mutation accepted during pending installer"; exit 1
  fi
  grep -q "local installation pending" "$work/interrupted-pending.log"
  health v0.4.0
  # Recovery itself must not execute a tampered retained candidate.
  sudo sh -c 'printf x >> "$1"' sh "$interrupted/verified-updater"
  if sudo bash deployments/install.sh --recover-install >"$work/interrupted-tampered.log" 2>&1; then
    echo "Tampered recovery updater accepted"; exit 1
  fi
  cat "$work/interrupted-tampered.log"
  grep -q "Invalid retained updater asset" "$work/interrupted-tampered.log"
  test "$(sudo cat "$install_state/pending")" = "$(basename "$interrupted")"
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$recovery_pid"
  sudo install -o root -g root -m 0700 "$all_journal/verified-updater" "$interrupted/verified-updater"
  sudo bash deployments/install.sh --recover-install
  test "$(sudo cat "$interrupted/phase")" = rolled-back
  sudo cmp "$supervisor" "$work/supervisor-local-next"
  test "$(sudo cat /opt/conflux/updater/.local-supervisor-version)" = v0.3.0
  test "$(sudo stat -c '%u:%a' /opt/conflux/updater/.local-supervisor-version)" = 0:600
  sudo "$updater" -updater-health
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$recovery_pid"
  sudo test ! -e "$install_state/pending"
  sudo test ! -e "$install_state/control-block"

  # Core has already committed but the outer installer was interrupted
  # before recording completion. Recovery must finish, not reverse it.
  interrupted=$(sudo mktemp -d "$install_state/install-XXXXXXXXXXXX")
  sudo cp -a "$all_journal/." "$interrupted/"
  printf '%s\n' upgrade-core | sudo tee "$interrupted/phase" >/dev/null
  printf '%s\n' "$(basename "$interrupted")" | sudo tee "$install_state/pending" >/dev/null
  sudo chmod 0600 "$install_state/pending"
  sudo touch "$install_state/control-block"
  sudo systemctl stop conflux-updater-control
  sudo bash deployments/install.sh --recover-install
  test "$(sudo cat "$interrupted/phase")" = committed
  test "$(sudo systemctl show -p MainPID --value conflux)" = "$recovery_pid"
  sudo cmp "$updater" "$work/updater-local-next"
  sudo cmp "$supervisor" "$work/supervisor-local-next"
  sudo "$updater" -updater-health
  health v0.4.0
  sudo test ! -e "$install_state/pending"
  sudo test ! -e "$install_state/control-block"

  # Simulate an interruption during archival, before any candidate startup.
  # Only the current link has been moved; the database is still the original.
  interrupted=$(sudo mktemp -d "$install_state/install-XXXXXXXXXXXX")
  sudo python3 - "$interrupted" <<'PY'
import pathlib,sys
j=pathlib.Path(sys.argv[1])
for name,value in (("phase","archiving"),("selection","reinstall keep keep v0.4.0"),("originals","/opt/conflux/current"),("active","conflux.service\nconflux-updater-control.service")):
    p=j/name;p.write_text(value+"\n");p.chmod(0o600)
PY
  printf '%s\n' "$(basename "$interrupted")" | sudo tee "$install_state/pending" >/dev/null
  sudo chmod 0600 "$install_state/pending"
  sudo touch "$install_state/activation-block"
  sudo systemctl stop conflux-updater-control conflux
  archive="/opt/.conflux-install-archives/$(basename "$interrupted")"
  sudo install -d -o root -g root -m 0700 "$archive"
  sudo mv -T /opt/conflux/current "$archive/_opt_conflux_current"
  sudo bash deployments/install.sh --recover-install
  test "$(sudo cat "$interrupted/phase")" = rolled-back
  test "$(readlink /opt/conflux/current)" = releases/v0.4.0
  sudo test ! -L "$archive/_opt_conflux_current"
  sudo test ! -e "$install_state/pending"
  sudo test ! -e "$install_state/activation-block"
  health v0.4.0
  sudo "$updater" -updater-health
  test "$(sudo sha256sum /var/lib/conflux/conflux.db.vault-keys/key-0000000001)" = "$preserved_key"
  test "$(sudo sha256sum /etc/conflux/release-public.pem)" = "$pinned"
  sudo -u conflux python3 -c 'import sqlite3;c=sqlite3.connect("/var/lib/conflux/conflux.db");assert c.execute("PRAGMA integrity_check").fetchone()==("ok",);assert c.execute("SELECT value FROM platform_settings WHERE key=?",("local-upgrade-check",)).fetchone()==("retained",);assert c.execute("SELECT count(*) FROM users WHERE username=?",("upgradeadmin",)).fetchone()==(1,);c.close()'
  test "$(sudo sha256sum /etc/conflux/conflux.env)" = "$upgrade_config_hash"
  curl --fail --silent --show-error -o "$work/recovery-login" "${proxy_headers[@]}" -H 'Origin: https://conflux.test' -H 'Content-Type: application/json' -d '{"username":"upgradeadmin","password":"local upgrade password"}' "$proxy_base/management/v1/auth/login"
  python3 -c 'import json,sys;assert json.load(sys.stdin)["csrf_token"]' < "$work/recovery-login"

  # Stage 14: signed Core and updater upgrade must leave HTTP/3 disabled.
  sudo bash deployments/check-stage14.sh baseline

  # 13AC.5: authenticated online component plans on the actual services.
  source deployments/test-component-plans.sh

  # Last, on this disposable runner only: once a candidate may have
  # written, automatic Fresh/Reinstall rollback must refuse and retain
  # the pending journal and the database. Deliberately leave it fenced.
  interrupted=$(sudo mktemp -d "$install_state/install-XXXXXXXXXXXX")
  sudo python3 - "$interrupted" <<'PY'
import pathlib,sys
j=pathlib.Path(sys.argv[1])
for name,value in (("phase","starting"),("selection","reinstall keep keep v0.7.0"),("originals","/opt/conflux/current"),("active","conflux.service\nconflux-updater-control.service")):
    p=j/name;p.write_text(value+"\n");p.chmod(0o600)
PY
  printf '%s\n' "$(basename "$interrupted")" | sudo tee "$install_state/pending" >/dev/null
  sudo chmod 0600 "$install_state/pending"
  if sudo bash deployments/install.sh --recover-install >"$work/interrupted-starting.log" 2>&1; then
    echo "Unsafe post-start recovery accepted"; exit 1
  fi
  cat "$work/interrupted-starting.log"
  grep -q "Automatic recovery is not safe" "$work/interrupted-starting.log"
  test "$(sudo cat "$interrupted/phase")" = starting
  test "$(sudo cat "$install_state/pending")" = "$(basename "$interrupted")"
  sudo test -e "$install_state/activation-block"
  test "$(sudo systemctl show -p MainPID --value conflux)" = 0
  test "$(sudo systemctl show -p MainPID --value conflux-updater-control)" = 0
  test "$(readlink /opt/conflux/current)" = releases/v0.7.0
  sudo -u conflux python3 -c 'import sqlite3;c=sqlite3.connect("file:/var/lib/conflux/conflux.db?mode=ro",uri=True);assert c.execute("SELECT value FROM platform_settings WHERE key=?",("local-upgrade-check",)).fetchone()==("retained",);c.close()'
  sudo rm -rf -- "$signed"
fi
