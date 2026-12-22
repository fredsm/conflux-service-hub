# Stage 13A–13C — Performance baseline

## Scope and safety

Schema remains **26**. The performance suite is test-only: no new service
listeners, metrics endpoints, background collectors, runtime configuration,
dependencies or production behavior. Fixtures use synthetic data, temporary
SQLite databases and loopback connections. Do not substitute production
databases, credentials or customer payloads for the fixtures. No profiler
runs in the production process.

Measure before changing buffers, timers, connection reuse, cache locking,
database connection counts, transaction durability or live admission checks.
Maintain all revision, authorization, cancellation and resource fences.

## Workload inventory (13A)

| Fixture | Measures | Boundary |
| --- | --- | --- |
| Core Health / EmbeddedDirect | Repeated health checks and static JSON dispatch | Core + SQLite / embedded executor, pre-admitted synthetic route |
| ProxyLoopback (1 KiB, 1 MiB) | Streaming POST and same-sized response; aggregate upload + download bytes | Real loopback HTTP client, proxy and origin; test transport disables upstream keepalives |
| JSONMapping | Compiled JSON mapping | Processing engine, excludes compilation |
| MemoryCache HitRange / Miss | 4 KiB cached range or absent lookup | In-memory cache, fixed synthetic timestamp |
| SQLite ReadParallel / DurableWrite | Concurrent indexed reads and durable writes | Fresh schema 26 database; production WAL/FULL and one connection |
| TCPSession | Bidirectional 64 KiB transfer and half-close | Loopback TCP; includes two connection setups/teardown |
| NetworkBudget | Reserve/release | Application resource accounting, not network throughput |
| WorkerFraming | Bounded 256 KiB frame encode/decode | In-memory IPC framing, not process dispatch |
| RemoteStaticExecution | Exact leased static operation | Agent supervisor only, not mTLS/host latency |
| Journal (100/1,000/10,000) | Record after retention is full | Existing journal append/eviction |

The optional native scenario suite reuses existing integration fixtures for
API relay, CDN/segments, HTTPS/SFTP/WebDAV, TCP/UDP/forward, worker execution
and remote leases. Scenario elapsed times include setup, security checks and
teardown and are **not** protocol throughput or cross-host benchmarks.
Native remote-agent end-to-end latency and target-host throughput remain
separate acceptance measurements.

## Reproduce and profile (13B)

From a clean repository checkout on an isolated Linux benchmark host with
the pinned Go 1.26 toolchain, Python 3 and Git:

```sh
python3 tools/performance/stage13.py --output /tmp/conflux-baseline-1 \
  --machine lxc-test --cpu 2 --benchtime 1s --count 5 --scenarios --idle
python3 tools/performance/stage13.py --output /tmp/conflux-profile-1 \
  --machine lxc-test --profile httpflux
go tool pprof -top /tmp/conflux-profile-1/profiles/fixture.test /tmp/conflux-profile-1/profiles/cpu.pprof
go tool pprof -top -alloc_space /tmp/conflux-profile-1/profiles/fixture.test /tmp/conflux-profile-1/profiles/mem.pprof
go tool pprof -top /tmp/conflux-profile-1/profiles/fixture.test /tmp/conflux-profile-1/profiles/mutex.pprof
go tool trace /tmp/conflux-profile-1/profiles/runtime.trace
```

Profile outputs are stored in the requested **new** directory. CPU, heap,
mutex, block and runtime trace are separate from reported benchmark samples.
Profiling adds overhead; never compare profiled timing with normal timing.
Use traces offline on a trusted machine; do not expose the trace viewer
or profile files. Generated artifacts can contain filesystem paths.

The optional idle sample records Go heap, runtime memory, allocations,
goroutines and GC before/after a five-second fresh Core idle period. On Linux it also samples process RSS, threads and CPU time ticks from /proc;
the runner derives percent of one CPU core. This covers the test process,
not a deployed daemon. On the actual LXC, separately measure a
fresh isolated service's process CPU, RSS, file descriptors, threads and
available cgroup resources (e.g. systemd-cgtop and /proc/PID/status) over a
longer idle and sustained workload window. Distinguish Core, each worker,
updater and agent; embedded per-Flux memory is not separately measurable.
SQLite read benchmarks report wait count and wait nanoseconds per operation.

## Baselines and regression review (13C)

The tool emits raw Go JSONL results and report.json containing commit,
toolchain/host label, controls and individual samples. Keep the output
outside the checkout or archive in an authorized test artifact location.
Use the same host, CPU quota, RAM limit, filesystem, Go version, CPU setting,
workload and repeat count. Record LXC placement, kernel, CPU model, competing
work and storage characteristics alongside the baseline. Do not compare CI
VM or development Windows numbers with target LXC numbers.

After a candidate optimization, repeat with matching settings:

```sh
python3 tools/performance/stage13.py --output /tmp/conflux-candidate-1 \
  --machine lxc-test --cpu 2 --benchtime 1s --count 5 \
  --baseline /tmp/conflux-baseline-1/report.json
```

Comparison requires matching environment and benchmark names. The report
shows median ns/op, allocation bytes/op, allocations/op and MB/s where
available and flags >10% worse results for review (including nonzero new
allocations from a zero median). These are review signals, not absolute
production guarantees. Re-run noisy results and investigate profiles before
changing behavior. Review CPU, RSS, errors, tail latency and correctness
under sustained production-like load independently. Never trade security,
durability or correctness for a benchmark gain.

Go Foundation CI runs one iteration of every benchmark with one repetition
and validates reporter tests; it checks functionality, not speed. Native
Deployment CI remains unchanged. Actual repeated target-LXC baselines,
multi-host load testing and long-duration acceptance are pending; no
fabricated baseline values are committed.


Stage 13D–13F: [Bounded streaming, timer, CDN cache and SQLite query optimizations](stage-13-optimization.md) on unchanged schema 26. Scoped upstream snapshots and durability/authorization fences remain unchanged. Target LXC performance acceptance remains pending.


Stage 13G–13I: [Central metrics, latency/resource observations and protected health aggregation](stage-13-observability.md) on unchanged schema 26. No new listener or background collector; the updater probe is unchanged.
