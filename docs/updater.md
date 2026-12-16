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

Only schema 3 and release format 1 are accepted for now. Downloads are bounded
but currently buffered in memory. No automatic updater replacement or cross-schema upgrade is implemented yet.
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
