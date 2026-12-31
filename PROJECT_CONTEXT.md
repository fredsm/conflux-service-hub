# Conflux | Project handover

Development branch: dev. Stage A closed on 636916d (both CI workflows green). Stage B6 secure CSR checkpoint follows. Check branch and HEAD before resuming.

Conflux separates reusable capabilities in the Flux Library from independently configured, running Flux instances. The service hub manages placement, acquisition, deployment, routing and diagnostics.

## Last verified repository state

Stage 14V–14X added HTTP/3 diagnostics and mixed-load and loss-recovery checks on schema 26. The client/policy redesign moved to schema 27. Stage B1–B3 retained schema 27; B4 increased to 28 for protected CA key custody and dedicated CA permissions; B5 increased to 29 for the immutable issuance ledger and distinct issuance permission; B6 increases to 30 for protected CSR custody/provenance. Existing TLS/trust/profile enforcement is unchanged.

### Client and policy redesign, 2026-12-31

- Credentials authenticate exactly one client and have no permission mode; each client can own multiple credentials. Independent policies can be assigned to multiple clients, and clients can reference multiple policies. Live default-deny and explicit deny precedence remain enforced.
- Dedicated Credentials, Clients and Access policies screens; typed rule controls replace JSON and client-side assignment replaces policy ownership. Listeners, Routes, Certificates & trust and other dedicated pages remain. Resource-specific service fences are still enforced. See docs/client-policy-library.md.
- Schema 27 adds policy-library and assignment tables through the independent migrator. Existing platform/human/Flux data stays intact. Old client-owned policy rows remain inert and legacy scoped credentials cannot authenticate; no compatibility mapping is attempted.
- Local Linux Go 1.26.12: full test run after corrections passed all tests except eight worker/core/updater IPC tests in four packages; this environment denies creation of Unix sockets. Targeted store, management, transfer, dataplane and HTTP Flux suites passed, as did new shared-policy/exclusive-credential and legacy migration tests, go vet, eight Node UI contract tests and syntax/asset checks. New browser smoke scenarios added but local Chromium was missing its binary. On 9efcfda Native Deployment CI passed all eight jobs, and Go Foundation security-audit passed; Go Foundation verify stopped in browser smoke at the exact Client label selector on the dedicated Credentials screen. No release or live deployment performed.
- CI follow-up: explicitly label both Credentials dropdowns (Client and Credential type), and extend the browser smoke assertion to cover both. All eight UI contract scripts, JS syntax, embedded asset verification and React server-rendered selector markup passed locally. The local Chromium download returned HTTP 403, so full browser smoke required GitHub validation. Both GitHub CI workflows subsequently passed on 636916d; Stage A closed. Schema 27 and authorization logic unchanged.

### Certificate Manager Stage B1–B3, 2026-12-31

- User approved an independent central Certificate Manager for CONFLUX and external services, optional private CA, self-signed identities, external imports, CSR issuance and later export/renewal. B1–B11 plan recorded in docs/stage-b-certificate-manager.md.
- B1–B3 implemented the Vault-backed certificate inventory, on-demand public metadata inspection, strict imports of CA bundles and matching TLS identity keypairs, and single-purpose non-CA ECDSA P-256 self-signed server/client generation. New Security → Certificate manager screen, human-only API, recent authentication, CSRF, atomic encrypted Vault custody and typed audit events. No separate key store, schema change, new dependency, automatic trust, CA signing, export, or changes to listeners/client enrollment.
- Verification: focused TLS material, store and management Go suites passed, all affected TLS material, store and management race suites passed (including focused new security tests), go vet passed; broader test run passed with eight known Unix-socket tests excluded (local AF_UNIX creation denied). Nine Node UI contract scripts (including new certificate manager test), JS syntax, React rendered markup and embedded asset checks passed. Browser smoke added but local Chromium unavailable; both GitHub CI workflows subsequently passed on a2733f2. No deployment or release.

### Certificate Manager Stage B4, 2026-12-31

- Dedicated administrator-only Certificate authorities screen and human API for creating, inspecting and permanently retiring private roots. P-256 self-signed root, 1–3650 days, path length zero, cert/CRL signing only. Protected CA key type is encrypted in the existing Vault with type-bound authenticated encryption and excluded from generic management, Flux resolution, ordinary TLS identities and trust bundles. No signing, CSR, export, external revocation or automatic trust. CA private keys are software-held, not HSM-backed.
- Schema 28 introduces the dedicated administrator CA-management permission and prevents older binaries from operating on the new record type. Independent migrator preserves existing data. All historical migration fixtures and native schema test expectations updated. No new dependencies.
- Focused crypto, Vault, store and management tests, including malicious type/grant cases, encrypted persistence/reopen, admin-only access, CSRF, reauth, duplicate and stale revisions, retirement and explicit schema-27 migration passed. Full Go suite passed excluding the eight known AF_UNIX-restricted tests; go vet and affected TLS material, Vault, store and management race suites passed. Final store/management/dataplane/core regression passed after adding explicit CA fences to blueprint and listener metadata checks. All nine Node UI contracts, JS syntax, embedded asset and shell syntax checks passed. Browser smoke extended; local Chromium launcher exists but executable is missing. Both GitHub CI workflows passed on 497d93a. No release/deployment.

### Certificate Manager Stage B5, 2026-12-31

- Explicit CA row selection, issuer revision fence, administrator-only distinct human issuance permission, fresh authentication, CSRF, and verified P-256 server/client leaf issuance. Validity 1–365 days within the root interval; precise usage, required canonical server SANs, no CA/subordinate/extension overrides. Chain verified against exactly the chosen CA. No automatic trust, client enrollment, service activation, export, or CSR.
- Schema 29: independent migrator adds immutable issuance ledger with version pins, unique issuer-fingerprint/serial, leaf fingerprint, purpose and validity. Keypair, ledger and audit atomic; issuance serializes with retirement. CA retirement does not revoke existing leaves. Issued TLS keypairs appear in existing certificate library with metadata; generic rotation/deletion blocked pending managed lifecycle; ordinary local disable/metadata changes allowed. No new dependencies.
- Focused crypto/Vault/store/management Go tests passed, including failed ledger-write rollback, separate permission boundary, server/client EKU and SAN, incorrect CA and expiry, serial uniqueness, encrypted persistence, retirement, and migration of a real schema-28 CA. Broader Go tests passed with eight known AF_UNIX-restricted tests excluded; local AF_UNIX bind explicitly denied. Nine UI contract scripts, JS, embedded assets and shell/Python syntax passed; updated browser smoke requires CI because local Chromium executable is missing. Go vet and affected TLS material, Vault, store and management race tests passed; a final focused rerun included ledger consistency and real CA migration. Both GitHub CI workflows passed on 7fa8564. No release or deployment.

### Certificate Manager Stage B6, 2026-12-31

- Security → Certificate requests: generate local P-256 CSR with encrypted managed key, import external public PKCS#10 CSR with key staying at origin, inspect, explicit CA selection/sign or cancel. Strict 16 KiB single PEM, proof-of-possession signature, supported key/signature algorithms, CN-only subject and DNS/IP SAN-only requested extensions. Reject unknown attributes/extensions, additional subject fields, malformed/duplicate blocks, wildcard/mixed purpose, unrelated names, CA requests and API private-key fields. No arbitrary extensions copied. B5 issuer/validity/serial/permission fences apply.
- Schema 30 companion CSR issuance ledger preserves schema-29 rows; exact CSR fingerprint and key custody linked to issued version. Pending protected type cannot be generically read, granted, resolved or modified. Atomic conversion of same ID from pending v1 to managed TLS keypair v2 or isolated public-only certificate v2; failed ledger write restores pending key. Public-chain retrieval is human administrator-only, never returns keys, works after CA retirement. Cancellation deletes pending ciphertext, not guaranteed secure erase of backups/WAL. Local CSR signing uses Conflux CA; completion with external CA certificates and external machine APIs/export deferred. No dependency, automatic trust or enrollment changes.
- Focused crypto/store/management tests pass (tamper, signer proof, weak key, malicious extensions, wrong custody, stale fingerprint, rollback, conversion, encrypted persistence, retirement, permission/CSRF/strict input); full Go regression passes excluding eight known AF_UNIX tests. Nine UI contract scripts, syntax and asset checks pass; updated mocked browser smoke requires GitHub CI because local Chromium executable missing. Schema-29 real issuance preservation, go vet, and affected TLS material/Vault/store/management race tests passed. No release or deployment.
- Next B7: expiration, renewal/rotation and revocation lifecycle; distinguish local revocation from external consumers, preserve issuer/key pins and CSR lifecycle. B8 trust, B9 internal integration, B10 external API/export, B11 regression. Do not start guided Flux setup until Stage B is validated.

### Local Windows build check, 2026-12-30

At dev 2d8d33d the Windows host cross-compiled Linux AMD64 and ARM64 using Go 1.26.12. Native Windows compilation fails on Unix filesystem calls. A separate local VS Code workspace targets Linux. For release packaging use committed LF sources, since Windows CRLF conversion changes embedded React bytes. The checkout has no tracked go.sum. Resolve modules in an isolated copy or Go workspace.

Module verification, Linux AMD64 vet and test compilation, React comparisons, eight UI tests, Edge smoke, four installer tests and two performance fixture tests passed. Go and npm scans reported no findings. The unsigned v0.0.0 development preview used a local packaging helper, with schema 26 read from source. All eight artifact checksums and target architectures were verified. No deployment or publication occurred.

Next, use a Linux environment for runtime, unit, race and native deployment tests before considering a signed release. No WSL distribution was installed. Network storage and GitHub release integration remain deferred.

## What to check next

### Last conversation checkpoint

The first Flux, test-direct, had been activated; no end-to-end access test yet. User approved Stage A and B; A and B1–B5 are closed with both CI workflows green; B6 is implemented. After B6 CI, proceed to B7. Publish a signed build only when approved. Stage C guided cross-resource creation, D/E Flux integration, F connection/testing/diagnostics, G full regression remain planned. Resume Step 3 on the target LXC with the new UI only after the redesign.

### Verification

Check both CI workflows for the selected commit, target LXC acceptance and signed-release gates before treating the optional HTTP/3 preview as ready for release. Review TCP fallback and shared connection limits when changing transports.

## Repository references

- docs/client-policy-library.md
- docs/stage-b-certificate-manager.md
- docs/architecture.md
- docs/roadmap.md
- docs/stage-14-http3.md
- docs/development.md

## Recent changes

- 7fa8564 B5: verified CA-signed identities and atomic issuance ledger

- 497d93a B4: protected private CA custody and retirement

- a2733f2 B1–B3: Vault-backed certificate manager and self-signed identities

- 9efcfda Separate client authentication from reusable access policies

- 4bd4ace Distinguish sidebar section headings from navigation items
- 264d7e5 Stage 14V-X: bounded HTTP/3 diagnostics, mixed-load loss recovery and native acceptance
- 4628885 Fix Stage 14 native HTTP service test selector and remove duplicate CDN step
- f42e1ed Stage 14S-U: HTTP/3 service parity, fixed-length stream fencing and Connectivity status
- c951d8f Stage 14P-R: native CDN HTTP/3 bodyless admission and cache parity coverage
