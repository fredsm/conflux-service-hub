# Conflux | Project handover

Local check on dev at 2d8d33d. Check the current branch and working tree before resuming.

Conflux separates reusable capabilities in the Flux Library from independently configured, running Flux instances. The service hub manages placement, acquisition, deployment, routing and diagnostics.

## Last verified repository state

Stage 14V–14X added HTTP/3 diagnostics and mixed-load and loss-recovery checks. Schema 26 is unchanged. The more recent sidebar styling change is separate from transport readiness.

### Local Windows build check, 2026-12-30

At dev 2d8d33d the Windows host cross-compiled Linux AMD64 and ARM64 using Go 1.26.12. Native Windows compilation fails on Unix filesystem calls. A separate local VS Code workspace targets Linux. For release packaging use committed LF sources, since Windows CRLF conversion changes embedded React bytes. The checkout has no tracked go.sum. Resolve modules in an isolated copy or Go workspace.

Module verification, Linux AMD64 vet and test compilation, React comparisons, eight UI tests, Edge smoke, four installer tests and two performance fixture tests passed. Go and npm scans reported no findings. The unsigned v0.0.0 development preview used a local packaging helper, with schema 26 read from source. All eight artifact checksums and target architectures were verified. No deployment or publication occurred.

Next, use a Linux environment for runtime, unit, race and native deployment tests before considering a signed release. No WSL distribution was installed. Network storage and GitHub release integration remain deferred.

## What to check next

### Last conversation checkpoint

Code - Conflux - 1 stopped at Step 3. The first Flux, test-direct, had been activated. Resume by checking the HTTPS listener at 127.0.0.1:19443, the /test route, client authentication and policy. Confirm the listener exists on this machine. A successful end-to-end request was not recorded in that turn.

### Verification

Check both CI workflows for the selected commit, target LXC acceptance and signed-release gates before treating the optional HTTP/3 preview as ready for release. Review TCP fallback and shared connection limits when changing transports.

## Repository references

- docs/architecture.md
- docs/roadmap.md
- docs/stage-14-http3.md
- docs/development.md

## Recent changes

- 4bd4ace Distinguish sidebar section headings from navigation items
- 264d7e5 Stage 14V-X: bounded HTTP/3 diagnostics, mixed-load loss recovery and native acceptance
- 4628885 Fix Stage 14 native HTTP service test selector and remove duplicate CDN step
- f42e1ed Stage 14S-U: HTTP/3 service parity, fixed-length stream fencing and Connectivity status
- c951d8f Stage 14P-R: native CDN HTTP/3 bodyless admission and cache parity coverage
