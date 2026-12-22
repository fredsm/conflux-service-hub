# Stage 13D–13F — Bounded runtime and SQLite optimization

Schema remains **26**. No protocol, listener, privilege, external dependency,
config format, permission, byte limit, connection budget or durability mode
has changed. The optimizations use the Stage 13A–13C fixtures, focused
correctness tests and query plans. Target LXC baselines remain pending.

## 13D — Streaming buffers and idle timers

HTTP response forwarding, CDN segment fill, bounded response collection
and bidirectional TCP relay share a process-local 32 KiB scratch-buffer
pool. Cache at most 16 idle buffers (512 KiB); allocate on demand if empty,
never block a transfer waiting for a reusable buffer, and scrub every
buffer before release (including buffers dropped when the pool is full).
Only the caller owns a checked-out buffer; no writer returns it while
another reader can still use it. Existing admission and active memory
reservations continue to apply; the pool is not an active memory limit.
The fixed idle cap is a deliberate allocation-versus-retained-memory tradeoff.

Response reads reuse one stopped timeout timer and completion channel per
sequential body; no timer is active between reads. If a callback wins the
stop race, join it before returning. The canceled context fences subsequent
reads. Upload inactivity fencing, deadlines, overflow probes, body counts,
synchronous writes and publication rules are unchanged.

TCP relays replace the <=250 ms recurring idle poll with a deadline timer.
A successful write updates the same atomic last-activity timestamp; a timer
wake after activity recomputes the remaining idle interval, while expired
idle time cancels the relay. Half-close, aggregate byte budget, cancellation
and socket ownership are unchanged.

## 13E — Cache efficiency and connection lifecycle

The CDN cache tracks a conservative lower bound on visible retention
deadlines under the existing mutex. Before that bound, lookup and fill
can skip the full expiry scan. A sweep recomputes the minimum; publishing
or refreshing an entry updates the bound. Retirement can leave an early
bound (an extra scan), never a late bound. The entry cap, LRU eviction,
pin accounting, TTL, stale revalidation and local publication/epoch fences
are unchanged. No new background goroutine is introduced.

The HTTP upstream manager currently constructs a fresh scoped origin
transport on each request and closes idle connections on response close
or error. Cross-request reuse is **not enabled**: reusing an existing TCP/TLS
connection could bypass fresh DNS egress checks or survive a changed Vault,
trust, credential or revision scope. Any future connection pool must prove
those invariants, explicitly bound retired generations, and benchmark the
real TLS path. Existing intra-transport limits remain in place.

## 13F — SQLite query and transaction efficiency

- Node-specific remote assignment queries use a direct node_id equality
  predicate, allowing the existing remote_assignments_node index to seek
  instead of scanning the ordered global registry via an optional-filter OR.
  The global list retains the same ordering, limit and return shape.
  Every row receives the same validation, including disabled assignments.
- Trust profile certificate presence and file write-domain conflict tests
  use EXISTS rather than counting every matching row. Only zero/nonzero
  was used; exact quota, capacity and audit counts are untouched.
- Single-connection serialization, WAL, synchronous FULL, foreign keys,
  busy timeout, transaction boundaries, revocation and current revision
  checks remain unchanged. No new schema or migration is required.

## Verification

Focused checks cover reusable buffer clearing and exclusive concurrency,
read timeout reuse (including waiting between reads), TCP half-close and
idle/limit behavior, activity extending the TCP deadline, CDN expiration,
pinned readers, stale refresh and full-cache lookup, and an EXPLAIN QUERY
PLAN assertion on the production schema.

Preliminary local Windows/Go 1.27.5 results (Intel N97, CPU=2, three short
repetitions; not production capacity claims):

| Workload | Prior median | Optimized median |
| --- | ---: | ---: |
| TCP session allocation | 70,367 B/op | 4,806 B/op |
| TCP session elapsed | 1,310,055 ns/op | 1,125,468 ns/op |
| Full 256-entry cache lookup | 3,667 ns/op | 109 ns/op |

The cache benchmark measures only in-memory lookup and pin/release, not
overall CDN throughput. The baseline was the unchanged prior source with
the same full-cache fixture. The local SQLite planner showed global index
scan for the optional filter versus indexed node search for the new query;
the Go integration test checks the actual SQLite schema in CI.

Reproduce regular workloads using the [Stage 13 benchmark runner](stage-13-performance.md).
For the full-cache fixture (not in the original benchmark inventory, to
retain compatible baseline comparison keys), run:

```sh
go test -run '^$' -bench '^BenchmarkCacheFullLookup$' -benchmem -cpu 2 -benchtime=1s -count=5 ./internal/cdncache
```

Run both existing CI workflows. Repeat benchmarks on the target LXC with
matching Go version, CPU allocation and filesystem before making further
runtime changes or claiming production performance. Stage 13G–13I follows
with metrics and health aggregation.
