# Stage 2E–2G release format

Version tags use vMAJOR.MINOR.PATCH with optional prerelease suffix.
The release workflow tests the source, packages Linux amd64 and arm64, and
publishes only after signing manifest.json. The manifest records exact asset
names, sizes, SHA-256 digests, architecture, source commit and schema version.

Create an Ed25519 key offline:

    openssl genpkey -algorithm ED25519 -out release-private.pem
    openssl pkey -in release-private.pem -pubout -out release-public.pem

Set the repository Actions secret RELEASE_SIGNING_KEY to the private PEM.
Keep a secure offline backup. Distribute the public key through an independent
trusted channel, not by trusting a key downloaded with the release.

Verify the manifest before trusting any asset metadata:

    openssl pkeyutl -verify -rawin -pubin -inkey release-public.pem -in manifest.json -sigfile manifest.sig

Then check the selected asset's exact size and SHA-256 against the verified
manifest before extraction or installation. The automated verifier and safe
extraction are future updater work. Never execute unverified downloads.

The binary supports -version and -build-info. Schema 3 is the current
compatibility marker; this does not imply downgrade compatibility.
No signing key or tag is created by this implementation.

Remote agent companions for Linux amd64/arm64 are published separately in the signed manifest's remote_agents list. They are not installed by the Core updater. See [Stage 12 native agent provisioning](stage-12-acceptance.md).
