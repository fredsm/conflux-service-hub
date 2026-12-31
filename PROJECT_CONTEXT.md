# Conflux | Project handover

Development branch: dev. Security redesign committed as 9efcfda, followed by the credential selector accessibility fix. Check branch and HEAD before resuming.

Conflux separates reusable capabilities in the Flux Library from independently configured, running Flux instances. The service hub manages placement, acquisition, deployment, routing and diagnostics.

## Last verified repository state

Stage 14V–14X added HTTP/3 diagnostics and mixed-load and loss-recovery checks on schema 26. The client/policy redesign moves to schema 27; transport and certificate/trust-profile architecture is otherwise unchanged.

### Client and policy redesign, 2026-12-31

- Credentials authenticate exactly one client and have no permission mode; each client can own multiple credentials. Independent policies can be assigned to multiple clients, and clients can reference multiple policies. Live default-deny and explicit deny precedence remain enforced.
- Dedicated Credentials, Clients and Access policies screens; typed rule controls replace JSON and client-side assignment replaces policy ownership. Listeners, Routes, Certificates & trust and other dedicated pages remain. Resource-specific service fences are still enforced. See docs/client-policy-library.md.
- Schema 27 adds policy-library and assignment tables through the independent migrator. Existing platform/human/Flux data stays intact. Old client-owned policy rows remain inert and legacy scoped credentials cannot authenticate; no compatibility mapping is attempted.
- Local Linux Go 1.26.12: full test run after corrections passed all tests except eight worker/core/updater IPC tests in four packages; this environment denies creation of Unix sockets. Targeted store, management, transfer, dataplane and HTTP Flux suites passed, as did new shared-policy/exclusive-credential and legacy migration tests, go vet, eight Node UI contract tests and syntax/asset checks. New browser smoke scenarios added but local Chromium was missing its binary. On 9efcfda Native Deployment CI passed all eight jobs, and Go Foundation security-audit passed; Go Foundation verify stopped in browser smoke at the exact Client label selector on the dedicated Credentials screen. No release or live deployment performed.
- CI follow-up: explicitly label both Credentials dropdowns (Client and Credential type), and extend the browser smoke assertion to cover both. All eight UI contract scripts, JS syntax, embedded asset verification and React server-rendered selector markup passed locally. The local Chromium download returned HTTP 403, so full browser smoke, remaining Go Foundation checks and new-commit Native CI require GitHub validation. Schema 27 and authorization logic unchanged.

### Local Windows build check, 2026-12-30

At dev 2d8d33d the Windows host cross-compiled Linux AMD64 and ARM64 using Go 1.26.12. Native Windows compilation fails on Unix filesystem calls. A separate local VS Code workspace targets Linux. For release packaging use committed LF sources, since Windows CRLF conversion changes embedded React bytes. The checkout has no tracked go.sum. Resolve modules in an isolated copy or Go workspace.

Module verification, Linux AMD64 vet and test compilation, React comparisons, eight UI tests, Edge smoke, four installer tests and two performance fixture tests passed. Go and npm scans reported no findings. The unsigned v0.0.0 development preview used a local packaging helper, with schema 26 read from source. All eight artifact checksums and target architectures were verified. No deployment or publication occurred.

Next, use a Linux environment for runtime, unit, race and native deployment tests before considering a signed release. No WSL distribution was installed. Network storage and GitHub release integration remain deferred.

## What to check next

### Last conversation checkpoint

The first Flux, test-direct, had been activated; no end-to-end access test yet. User approved the reusable client policy redesign first, with certificate and trust-profile discussion deferred until after the redesign. Check CI, publish a signed build only when approved, then resume Step 3 using the new UI and verify the HTTPS listener at 127.0.0.1:19443 and /test route. Plan a guided, cross-resource creation workflow separately after the shared model is validated.

### Verification

Check both CI workflows for the selected commit, target LXC acceptance and signed-release gates before treating the optional HTTP/3 preview as ready for release. Review TCP fallback and shared connection limits when changing transports.

## Repository references

- docs/client-policy-library.md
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
