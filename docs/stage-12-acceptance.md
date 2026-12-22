# Stage 12V–12X — Console, native agent provisioning and acceptance

## Management console

The Orchestration navigation group exposes Blueprints, Deployments & reconciliation, Git repositories, Topology & placement, and Remote agents. Blueprint/Topology read roles can inspect records; Git metadata is limited to administrators and security administrators. Blueprint, deployment, node, assignment and operation mutations are administrator actions; Git credential grants are available to the two authorized security roles. Server authorization, recent authentication, CSRF, revision fences and plan validation remain authoritative.

The console supports a typed static Direct Handler Blueprint starter, metadata editing, portable JSON file import/export for the complete Blueprint contract, typed parameter/resource resolution, revision lookup, preview and explicit approval of instantiation, drift status, reconciliation, rollback and recovery. Advanced multi-service Blueprint composition and dependencies are authored through portable Blueprint definitions, not a visual designer. Git refresh and snapshot import are explicit and do not deploy. Topology graph and placement results are diagnostic views, not a drag-and-drop scheduler. Agent credentials require only a public certificate; the agent private key never enters the console. Assignment approval, disable, operation queue and receipt inspection use the existing leased static-only capability.

## Signed independent companion

Releases publish `conflux-remote-agent-VERSION-linux-amd64.tar.gz` and `conflux-remote-agent-VERSION-linux-arm64.tar.gz`. Both are listed in the signed manifest's `remote_agents` field with size and SHA-256. The Core/update archive's member set and manifest `assets` are unchanged. The Core updater does not install or update remote agents.

On a Debian 13 agent host, obtain the bundle (manifest.json, manifest.sig, matching architecture archive) and the independently trusted release public key. Obtain both installer scripts from a trusted, reviewed checkout of the release. Do not run an installer extracted from an unverified archive.

```sh
python3 deployments/install-remote-agent.py --bundle ./bundle --public-key ./release-public.pem --verify-only
sudo python3 deployments/install-remote-agent.py --bundle ./bundle --public-key ./release-public.pem
```

The verifier requires Ed25519 signature verification, digest/size match, exact closed regular-file members, architecture match and bounded decompression. Installation requires explicit root invocation and protected root-owned ancestors. An immutable version directory is published under /opt/conflux-agent/releases and current is switched atomically. The installer does not create credentials, copy units, enable services or start processes.

Provision the dedicated account and configuration explicitly (first installation only):

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin conflux-agent
sudo install -d -m 0750 -o root -g conflux-agent /etc/conflux-agent
sudo install -m 0640 -o root -g conflux-agent /opt/conflux-agent/current/agent.env.example /etc/conflux-agent/agent.env
sudo install -m 0644 /opt/conflux-agent/current/conflux-agent.service /etc/systemd/system/conflux-agent.service
```

Follow [agent enrollment](stage-12-remote-agent.md) for the dedicated CA and certificates. Configure agent.env with exact Core URL, Core identity and registered node ID. Place public CA and certificate chains under /etc/conflux-agent with read access for the agent; the private key must be agent-owned mode 0600, and must not be copied to Core. Keep the directory root-owned and the environment file root-controlled. Core's direct private mTLS listener is opt-in; do not proxy it through Nginx. Then explicitly run:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now conflux-agent
sudo systemctl status conflux-agent
```

On upgrade, verify/install the new companion, install its reviewed unit if changed, daemon-reload and restart the agent explicitly. Do not overwrite agent.env or credentials. Versions remain on disk for an administrator-directed rollback; no automatic downgrade or remote shell is provided.

## Acceptance

CI checks the unchanged Core archive, signed agent binaries for Linux amd64 and arm64, wrong trust key and mutated archive rejection, protected inert fixture installation and idempotent re-installation. Browser smoke exercises Blueprint creation, exact preview/approval, disabled agent controls and role gates. Go tests exercise Blueprint-owned source → remote assignment → mTLS delivery → supervised result → lost acknowledgement expiry → source stop and credential revocation. Existing Git, drift, placement, migration, native deployment and rollback tests remain required.

Schema stays at 26. Stage 12 does not implement arbitrary remote Flux execution, autonomous Git application, automatic failover or root remote operations. Real Debian LXC installation and multi-host load/recovery tests remain production acceptance work.
