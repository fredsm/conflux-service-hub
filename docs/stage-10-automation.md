# Stage 10S–10U — controlled agent automation, security and diagnostics

Schema 17 unchanged. The existing offline workflow is preserved. Core does not
gain root permissions, a new listener, a service manager credential, or a
general remote execution interface. Software deployment and acquisition remain
opt-in. No automatic new release activation, acquisition, discovery scheduling
or package-manager execution is introduced.

## 10S — approved operation pull

Optional host target lifecycle.online object:
- client_id: the exact existing enabled CONFLUX machine identity provisioned for this target.
- control_url: the exact HTTPS management origin, no path beyond "/", query, fragment, userinfo or redirect.

Root provisions a machine bearer token in /etc/conflux-app-lifecycle-keys/<target>.token
(mode 0600, root-owned; parent 0700). The token has exact scope
software-target:<target> action invoke with an explicit enabled policy allowing POST.
The host config is root-protected and its fingerprint includes online provisioning;
create a new deployment revision when adding or changing it. Token rotation does
not alter the fingerprint. The target catalog rejects reuse of an online client identity between targets; do not reuse tokens;
target-side receipt signing still uses the independent Ed25519 seed.

The administrator stages the verified candidate under the isolated installer account
and approves an activation or rollback using the existing human operation API.
The root operator can then run the existing host helper in one-shot pull mode:

    conflux-app-lifecycle --target app-one --online

It can be invoked by a root-controlled timer, but no timer or new daemon is
automatically installed at this checkpoint. It fetches at most one approved operation
and submits the signed receipt. HTTPS uses system certificate validation, a fixed
origin, no proxy or redirects, bounded body and request deadlines. No arbitrary
remote commands, units, URLs, OS identities or filesystem paths are accepted.
Artifact downloading and inactive staging remain distinct, unprivileged steps.

## 10T — live admission and recovery

Machine-only POST endpoints under /management/v1/software/agent/targets/{target}:
- /claim: no body; 204 when no pending operation, otherwise exact request plus execute or recover-only mode.
- /admit: operation_id and request_hash; 204 only while current trust, desired revision, publication, target fingerprint, credential and policy permit the exact claimed operation.
- /receipt: the signed lifecycle receipt; 204 on accepted or identical duplicate.

A human administrator may POST /management/v1/software/operations/{id}/cancel to request cancellation of an online operation. The operation remains locked until a signed host result; a previously exported offline file cannot be retracted. No cookies, human fallback or policy wildcard on agent routes. All machine admission is
transactional with the existing credential/policy checks and exact root-pinned
client ID. A durable claim binds the operation to that identity; no automatic
lease takeover or expiry while an exported request might still execute. First
claim and changed admission decisions are audited. Online healthy receipts require at least one recorded successful admission. Recovery-only permits
recovery of an already pending local journal or return of an already finalized
receipt; if the sequence was never started, it persists a signed cancelled
receipt without switching the application or claiming fresh health.

Online execution checks Core before stopping, selecting, starting and committing
healthy state. Admission loss after journaling triggers independent local rollback.
A pending local journal is recovered before network access on a later invocation,
even if the token has expired. Signed receipts remain in the root journal for
re-delivery; identical imports are idempotent. A cancelled operation does not
overwrite the prior last-reported observation. Root trust is always rechecked,
including during rollback. Changing host fingerprint or receipt key while work
is pending requires local reconciliation, not automatic bypass.

Admission is a bounded series of checks, not distributed atomic revocation of
an already authorized side effect. Offline exports retain the earlier offline
operator trust boundary. Manual signed receipt import remains available for
operator recovery if online credentials are revoked.

## 10U — operational diagnostics

GET /management/v1/software/diagnostics (existing human software read permission):
- artifact count/bytes and state counts, enabled publication count,
  acquisition/lifecycle job and operation-phase counts;
- repository runtime availability, active acquisition, download readers,
  and recovery-required state without filesystem paths or secrets;
- target inventory status, desired revision, last reported active revision/digest,
  observation age, pending operation, claim/admission timestamps and blocked state;
- last authorized agent poll (durably coalesced to one write per minute per target),
  stale indicator after five minutes; observation stale after fifteen minutes.

Poll freshness indicates contact, not verified application health. Observations
are last signed results, not continuous live monitoring. Diagnostics do not expose
bearer tokens, receipt keys, publisher proofs, host paths or raw provider errors.

## Verification

Foundation CI includes agent scope isolation, credential/identity revocation,
publication revalidation, signed receipt/cancellation and rollback tests; both
architectures compile the existing lifecycle helper. Native deployment remains
unchanged pending 10V–10X packaging, typed UI, host timer integration and actual
Debian LXC acceptance. Test two isolated identities and root users, interrupted
network/activation, revoked publication/credential, duplicate receipts and
diagnostic freshness before enabling a host timer.
