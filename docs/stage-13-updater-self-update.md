# Stage 13AA — secure independent updater replacement

Schema 26 is unchanged. The release has **three** application executables
(Core, updater, migrator), plus a small root-only one-shot updater supervisor.
The supervisor is not a network service, does not open SQLite, and is not
automatically replaced. A future incompatible supervisor protocol requires
a separately reviewed manual signed transition.

## 13AA.1 — signed independent version and catalog

The release workflow accepts an optional independent numeric updater version
(defaults to the Core release tag). Never reuse an updater version for changed
bytes. The manifest includes an independent `updater` catalog with replacement
protocol 1 and Linux amd64/arm64 raw executable size and SHA-256 digest.
The same verified updater is included in the Core installation archive.
The replacement protocol is independent of the candidate Core database
schema and migration protocol; a later Core protocol can require a newer
updater without making the updater catalog inaccessible. Stable releases
only, strictly newer updater versions, Ed25519 signature verified against the
local root-owned release key. No GitHub token or release content may change
the trusted key. The development channel cannot replace the updater.

## 13AA.2–13AA.4 — activation and recovery

In Update Manager, **Check updater** independently checks the latest stable
release; **Install updater** explicitly authorizes only the updater operation.
Download the raw asset, independently verify and persist the signed request
in the private updater state directory, then hand off to the fixed
`conflux-updater-replace.service`. The supervisor runs as root through systemd,
acquires the same lock as Core activation, re-verifies the signed binary,
checks the candidate build identity, keeps a digest-bound previous executable,
stops only the updater control service, atomically renames the replacement,
starts the control service and checks its version through the root-authenticated
Unix socket and the actual executable inode of systemd's MainPID.
Core and SQLite stay running. No scheduled self-install is allowed; handing
off an interactive updater replacement disables automatic Core installation
until an administrator re-enables it.

A private replacement journal records queued, prepared, switching, starting,
committed, rolling-back, rolled-back, failed, manual-recovery. If health fails,
the supervisor restores the digest-verified previous executable and verifies
its control service. The start guard restores previous bytes if the supervisor
was interrupted before the replacement committed. If the previous binary is
missing or changed, the guard fails closed and requires local recovery.
Do not delete journal files or the previous executable while a transaction is
pending. The new updater refuses Core activation during a pending replacement.
The latest terminal replacement status is retained; the next request replaces
the old terminal journal. Core transaction history is unaffected.

Root offline operation (download and verify the stable signed release bundle,
including the architecture-specific raw updater):
```sh
sudo /opt/conflux/updater/conflux-updater -build-info
sudo /opt/conflux/updater/conflux-updater -self-update -offline /root/conflux-upgrade
sudo systemctl status conflux-updater-replace.service
sudo /opt/conflux/updater/conflux-updater -updater-health
```
If dispatch failed but the journal is queued, inspect the journal and run
`sudo systemctl start conflux-updater-replace.service` to complete the handoff.
The same command recovers a nonterminal interrupted swap by restoring the
previous updater; it does not blindly resume a binary replacement.
The supervisor must remain installed and protected.

## 13AA.5 — one-time v0.0.5 bridge

**Do not use the old updater to extract the new release. Do not replace the
release-signing key from a download.** The v0.0.5 updater cannot understand
the new archive members. On the target, as root, download the stable release's
manifest.json, manifest.sig, raw updater for the host architecture, and Core
tar.gz into a private root-owned directory (mode 0700). Keep a separate
database and Vault backup. Before executing any downloaded code, independently
verify the manifest and the exact raw updater asset.

Example for amd64 and a future signed v0.0.6 release (adjust the release and
updater versions to match the signed manifest):

```sh
cd /root/conflux-upgrade-v0.0.6
chmod 700 .
openssl pkeyutl -verify -pubin -inkey /etc/conflux/release-public.pem \
  -rawin -in manifest.json -sigfile manifest.sig
```

Do not proceed unless the signature is valid. Verify the independent asset
using the signed manifest (choose exactly one architecture match):
```sh
python3 - <<'PY'
import hashlib,json,pathlib,platform
m=json.load(open("manifest.json"))
arch={"x86_64":"amd64","aarch64":"arm64"}[platform.machine()]
u=m["updater"]
assert m["format"]==1 and m.get("channel","stable")=="stable" and u["replacement_protocol"]==1
a,=[a for a in u["assets"] if a["os"]=="linux" and a["arch"]==arch]
assert a["name"]==f'conflux-updater-{u["version"]}-linux-{arch}'
p=pathlib.Path(a["name"])
assert p.is_file() and not p.is_symlink() and p.stat().st_size==a["size"]
assert hashlib.sha256(p.read_bytes()).hexdigest()==a["sha256"]
p.chmod(0o700)
print(p)
PY
```

Use the exact printed filename in the next command, not an arbitrary binary.
The verified updater verifies the signed Core archive and extracts it into
a new private folder without running any extracted code.
```sh
./conflux-updater-v0.0.6-linux-amd64 -offline "$PWD" -prepare-install /root/conflux-verified-v0.0.6
bash /root/conflux-verified-v0.0.6/deployments/upgrade-updater.sh "$PWD"
```

The bridge independently rechecks the signature, raw asset and Core archive;
compares the raw and packaged updater bytes; acquires the activation lock;
requires the currently installed Core release v0.0.5 and no interrupted
Core transaction. It provisions the dedicated migration account, root private
migration staging parent, supervisor and updater/Core guard drop-ins. It
retains the original updater as `/opt/conflux/updater/conflux-updater.pre-13aa`,
restarts only the updater control service, and verifies the new updater.
If a normal command fails it attempts to restore the old binary and removes
only new bridge service files. The existing Core unit, environment, release
symlink and database are not replaced. An abrupt power interruption during
this one-time administrative bridge may require local manual recovery from
the retained original binary and inspection of these new drop-ins. Do not
re-run the bridge over partial artifacts without inspecting them.

After verifying the new updater control service, check and install the
signed **Core** release through Update Manager as a separate operation.
Schema-changing Core releases still use the 13Z staged migration workflow.

Fresh verified installations use the five arguments: Core binary, release
ID, updater binary, migrator binary, supervisor binary. The supervisor is
installed once, never swapped by an updater transaction.

## 13AA.6 — validation

Go tests cover independent catalog negotiation despite newer Core protocols,
signature/digest and protocol rejection, interrupted swap recovery and
tampered previous binary failure. Native CI includes a signed newer updater
replacement and a signed unhealthy test candidate that rolls back, checking
the Core PID and schema remain unchanged; replay is rejected. The real
v0.0.5-to-new-release bridge and actual Debian 13 Proxmox LXC are separate
manual acceptance gates. No release is published by committing this phase.
