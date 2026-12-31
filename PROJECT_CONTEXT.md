# Conflux | Project handover

Development branch: dev. Stage A closed on 636916d (both CI workflows green). Stage B1–B3 certificate-manager checkpoint follows. Check branch and HEAD before resuming.

Conflux separates reusable capabilities in the Flux Library from independently configured, running Flux instances. The service hub manages placement, acquisition, deployment, routing and diagnostics.

## Last verified repository state

Stage 14V–14X added HTTP/3 diagnostics and mixed-load and loss-recovery checks on schema 26. The client/policy redesign moved to schema 27. Stage B1–B3 retains schema 27 and existing TLS/trust/profile enforcement.

### Client and policy redesign, 2026-12-31

- Credentials authenticate exactly one client and have no permission mode; each client can own multiple credentials. Independent policies can be assigned to multiple clients, and clients can reference multiple policies. Live default-deny and explicit deny precedence remain enforced.
- Dedicated Credentials, Clients and Access policies screens; typed rule controls replace JSON and client-side assignment replaces policy ownership. Listeners, Routes, Certificates & trust and other dedicated pages remain. Resource-specific service fences are still enforced. See docs/client-policy-library.md.
- Schema 27 adds policy-library and assignment tables through the independent migrator. Existing platform/human/Flux data stays intact. Old client-owned policy rows remain inert and legacy scoped credentials cannot authenticate; no compatibility mapping is attempted.
- Local Linux Go 1.26.12: full test run after corrections passed all tests except eight worker/core/updater IPC tests in four packages; this environment denies creation of Unix sockets. Targeted store, management, transfer, dataplane and HTTP Flux suites passed, as did new shared-policy/exclusive-credential and legacy migration tests, go vet, eight Node UI contract tests and syntax/asset checks. New browser smoke scenarios added but local Chromium was missing its binary. On 9efcfda Native Deployment CI passed all eight jobs, and Go Foundation security-audit passed; Go Foundation verify stopped in browser smoke at the exact Client label selector on the dedicated Credentials screen. No release or live deployment performed.
- CI follow-up: explicitly label both Credentials dropdowns (Client and Credential type), and extend the browser smoke assertion to cover both. All eight UI contract scripts, JS syntax, embedded asset verification and React server-rendered selector markup passed locally. The local Chromium download returned HTTP 403, so full browser smoke required GitHub validation. Both GitHub CI workflows subsequently passed on 636916d; Stage A closed. Schema 27 and authorization logic unchanged.

### Certificate Manager Stage B1–B3, 2026-12-31

- User approved an independent central Certificate Manager for CONFLUX and external services, optional private CA, self-signed identities, external imports, CSR issuance and later export/renewal. B1–B11 plan recorded in docs/stage-b-certificate-manager.md.
- B1–B3 implemented the Vault-backed certificate inventory, on-demand public metadata inspection, strict imports of CA bundles and matching TLS identity keypairs, and single-purpose non-CA ECDSA P-256 self-signed server/client generation. New Security → Certificate manager screen, human-only API, recent authentication, CSRF, atomic encrypted Vault custody and typed audit events. No separate key store, schema change, new dependency, automatic trust, CA signing, export, or changes to listeners/client enrollment.
- Verification: focused TLS material, store and management Go suites passed, all affected TLS material, store and management race suites passed (including focused new security tests), go vet passed; broader test run passed with eight known Unix-socket tests excluded (local AF_UNIX creation denied). Nine Node UI contract scripts (including new certificate manager test), JS syntax, React rendered markup and embedded asset checks passed. Browser smoke added but local Chromium unavailable; full repository CI race/browser/native validation pending. No deployment or release.
- Next B4: design distinct CA signing-key type and issuance role boundary, no generic Flux resolution or automatic trust. Then B5–B6 issuance/CSR, B7 lifecycle/revocation, B8 trust including explicit self-signed leaf support, B9 internal integration, B10 external API/export, B11 regression. Do not start guided Flux setup until Stage B is validated.

### Local Windows build check, 2026-12-30

At dev 2d8d33d the Windows host cross-compiled Linux AMD64 and ARM64 using Go 1.26.12. Native Windows compilation fails on Unix filesystem calls. A separate local VS Code workspace targets Linux. For release packaging use committed LF sources, since Windows CRLF conversion changes embedded React bytes. The checkout has no tracked go.sum. Resolve modules in an isolated copy or Go workspace.

Module verification, Linux AMD64 vet and test compilation, React comparisons, eight UI tests, Edge smoke, four installer tests and two performance fixture tests passed. Go and npm scans reported no findings. The unsigned v0.0.0 development preview used a local packaging helper, with schema 26 read from source. All eight artifact checksums and target architectures were verified. No deployment or publication occurred.

Next, use a Linux environment for runtime, unit, race and native deployment tests before considering a signed release. No WSL distribution was installed. Network storage and GitHub release integration remain deferred.

## What to check next

### Last conversation checkpoint

The first Flux, test-direct, had been activated; no end-to-end access test yet. User approved Stage A and B; A is closed with both CI workflows green, B1–B3 implemented. After B1–B3 CI, proceed to B4 at the next security checkpoint. Publish a signed build only when approved. Stage C guided cross-resource creation, D/E Flux integration, F connection/testing/diagnostics, G full regression remain planned. Resume Step 3 on the target LXC with the new UI only after the redesign.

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

- 9efcfda Separate client authentication from reusable access policies

- 4bd4ace Distinguish sidebar section headings from navigation items
- 264d7e5 Stage 14V-X: bounded HTTP/3 diagnostics, mixed-load loss recovery and native acceptance
- 4628885 Fix Stage 14 native HTTP service test selector and remove duplicate CDN step
- f42e1ed Stage 14S-U: HTTP/3 service parity, fixed-length stream fencing and Connectivity status
- c951d8f Stage 14P-R: native CDN HTTP/3 bodyless admission and cache parity coverage
