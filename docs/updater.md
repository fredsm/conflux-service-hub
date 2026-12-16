# Independent updater (2H–2J)

Build cmd/conflux-updater and install it as a root-owned executable under
/opt/conflux/updater. Release packages also include the updater executable.
Provision the trusted Ed25519 public key independently at
/etc/conflux/release-public.pem. For private repositories provide a read-only
GitHub token via CONFLUX_GITHUB_TOKEN in a protected root environment.

Run conflux-updater to discover and verify the latest stable release.
Run conflux-updater -stage to download and stage its application binary.
Staging leaves the current symlink and running service unchanged. Activation
uses the guarded transaction and explicit recovery described in update-recovery.md.

Release format 1 and database schemas 3 through 7 are accepted by the Stage 3L
updater. Downloads are bounded but currently buffered in memory. No automatic
updater replacement is implemented. Schema 3, 4, 5 or 6 → 7 activation requires the
compatible updater; it verifies a stopped backup and previews migration on a
disposable copy before switching the release. Downgrades are rejected.
The root installation directories and trusted key must not be writable by the
application account.

## Offline installation and updates (2M)

Transfer manifest.json, manifest.sig and the matching architecture package
into one directory. Provision the trusted signing public key and the initial
updater separately; never trust an updater or a public key solely because it
was supplied with an unverified release.

    sudo conflux-updater -key /path/to/trusted.pem -offline /path/to/bundle -prepare-install /root/conflux-verified
    sudo bash /root/conflux-verified/deployments/install.sh /root/conflux-verified/conflux v0.1.0 /root/conflux-verified/conflux-updater

Use the actual stable signed release version in place of v0.1.0. Install
the trusted key at /etc/conflux/release-public.pem, then start the service.
For an existing installation:

    sudo /opt/conflux/updater/conflux-updater -offline /path/to/bundle -stage
    sudo /opt/conflux/updater/conflux-updater -offline /path/to/bundle -activate
    sudo /opt/conflux/updater/conflux-updater -history
    sudo /opt/conflux/updater/conflux-updater -recover

The offline path does not contact GitHub. Previously staged binaries can be
reused only when they match a freshly verified package. A different binary
under an existing version is rejected. Initial extraction accepts only
known archive members. Stage and activation do not replace the updater.


## Stage 2 to Stage 3 bridge

The old Stage 2 updater intentionally rejects a newer-schema manifest. Before
attempting Stage 3 activation, independently obtain the newer updater from
a trusted, verified build or package. Do not bypass signature verification or
install an updater directly from an unverified archive. With no interrupted
transaction pending, a root administrator can replace the updater executable
with the trusted compatible version (root:root, mode 0755), using the existing
update lock and an atomic rename on the same filesystem. The application,
database and service unit remain unchanged. Then verify/stage/activate the
signed Stage 3 release with the upgraded updater as above.

Schema-4, schema-5 and schema-6 updaters must be independently upgraded before schema-7 activation. Vault key files are not included in the SQLite backup; see [Vault recovery](stage-3-vault.md).
The new updater defaults to the private probe at 127.0.0.1:8444 and can verify
the existing schema-3 server through its legacy loopback endpoint on port 8443.
For custom addresses use -health-address and -legacy-health-address respectively.
The Stage 3 service automatically opens its dedicated probe using the default
when the existing Stage 2 systemd unit starts the new application.
After the schema changes, a failed activation is left stopped for manual
recovery instead of silently overwriting the live database. See recovery.

## Stage 3 to Stage 4 bridge

The Stage 4A–4C updater supports schema 8 and the schema-7 readiness probe.
Independently install the compatible trusted updater before schema-8 activation;
older schema-7 updaters intentionally reject the new manifest. The existing
configuration, Vault keys and session records remain persistent. The migration
preview and explicit cross-schema recovery rules remain unchanged.

The Stage 4J–4L updater supports schema 11. Independently provision a trusted compatible updater before activating schema-11 releases. Existing records and external Vault key files remain intact; schema 11 permits explicit opt-in service listener activation. Older executables are not permitted to open schema 11.
