# Stage 3D–3F: Human identity, sessions, authorization and audit

Management login is operational over HTTPS. The management and independent
updater listeners remain loopback-only; do not expose Conflux publicly.
The probe on port 8444 exposes no identity or session data. No default
credentials, HTTP signup or remote first-admin setup exist.

## Provision and sign in

Provision the initial administrator through the local command documented in
[management foundation](stage-3-management.md). Start Conflux with an
operator-provisioned TLS certificate and key, then open the management address
over HTTPS with certificate verification. For LXC access use SSH port
forwarding and a certificate valid for the forwarded hostname/address.
The small embedded login/logout page is temporary; React administration
screens arrive in 3N–3P.

New passwords require 12–1024 bytes by default. Set -password-min-length
to 12–128 to raise the minimum, using the same setting for local provisioning
and the running server. Existing passwords are not invalidated by raising the
minimum. Passwords use independently salted Argon2id verifiers. The password
work limiter allows two concurrent hash operations, 8 attempts per
account/actor and 30 per peer per fixed minute, with a global cap of 120.
The limiter is memory-only and resets on process restart. Failed credential
attempts and the most recent successful login are persisted for known users.
Unknown accounts are checked against a dummy verifier; login responses do
not identify valid usernames.

## Roles

| Role | System/Flux/library/events read | Flux write (future) | User administration | Security audit | Role changes |
|---|---|---|---|---|---|
| Administrator | Yes | Yes | All | Yes | Yes |
| Operator | Yes | Yes | No | No | No |
| Viewer | Yes | No | No | No | No |
| Security Administrator | Yes | No | Operator/Viewer only | Yes | No |

Client, Vault, access policy and system administration permissions are
reserved for future endpoints. No wildcard or custom roles. One built-in
role per user. Security Administrators cannot create or reset privileged
accounts, disable them, change roles or revoke their sessions. The last
enabled Administrator cannot be disabled or demoted. Users are disabled,
not deleted, to retain audit identity. Role/username/disabled-state changes,
password change and reset revoke existing sessions. Store mutations recheck
the active session, permission and target's role in the same transaction as
the change and successful audit record.

## Sessions and API

Sessions use random 256-bit tokens; only hashes are persisted, and the raw
token is sent solely in the Secure, HttpOnly, SameSite=Strict, host-only
cookie. Separate opaque public session IDs are used for viewing/revocation.
Sessions have 12-hour absolute expiration, 30-minute idle expiration
(last-seen writes throttled to one per minute), and a cap of 16 active
sessions per account. Sessions persist across restart and local recovery
revokes all sessions for the recovered administrator. Recent authentication
(within five minutes) is required for privileged user and session mutations.
Password change requires the current password. Reauthentication renews the
recent-authentication timestamp, not the absolute session lifetime.

Use JSON for request bodies. Login returns a CSRF token and session metadata.
GET /auth/me returns the current profile, metadata and CSRF token. Send
X-CSRF-Token for mutations, including logout. Do not log the token or cookie.
Cross-origin requests are rejected; no trusted proxy headers or CORS bypass.
All routes below are under /management/v1.

| Method | Path | Purpose |
|---|---|---|
| POST | /auth/login | username, password (HTTPS only) |
| GET | /auth/me | Current user, session, CSRF |
| POST | /auth/logout | Revoke current session |
| POST | /auth/reauthenticate | password |
| POST | /auth/password | current_password, new_password; revokes sessions |
| GET | /auth/sessions | Own active sessions |
| GET | /users | User listing |
| GET | /users/{id} | User metadata |
| POST | /users | username, password, role |
| PATCH | /users/{id} | username, enabled, role (optional fields) |
| POST | /users/{id}/password | new_password (administrator-assisted reset) |
| DELETE | /users/{id}/sessions | Revoke all target sessions |
| GET | /roles | Built-in roles and permissions |
| GET | /sessions | All active sessions (privileged) |
| DELETE | /sessions/{id} | Revoke own or authorized target session |
| GET | /audit | Persistent security events |

Lists accept limit (1–100, default 50) and after (the previous page's
next_cursor). Audit is newest-first, other lists use opaque ID order.
Authorization checks never accept a supplied user/role header. Passwords,
hashes, raw cookies and session verifiers are never returned by list APIs.
Errors use the existing stable envelope. A 403 reauthentication_required
means the caller must reauthenticate before retrying.

## Audit and migration

Security actions are durably recorded with timestamp, actor kind/ID, action,
target ID and outcome; no passwords, request bodies or raw errors. Successful
security mutations and their audit events commit together. Login failures
and authenticated permission denials are also stored. To avoid unbounded
storage, retention is pruned every 128 insertions (approximately 90 days
and at most 100,127 rows); this is a local, not tamper-proof audit log.
Malformed and unauthenticated probes and rate-limited requests are not
individually logged. The lifecycle diagnostics journal remains separate.

Schema 5 adds login metadata, role permission seeds, a one-role-per-user
constraint, session expiry/reauthentication fields and audit indexes. It
preserves the prior administrator and configuration, and invalidates old
schema-4 placeholder sessions. At this checkpoint the updater accepted schemas 3–5
for verification and backup, previews migration to its current schema,
and refuses unsafe rollback over migrated data. A compatible independent
updater must be installed before activating schema 5 from an earlier
updater. See [updater](updater.md).

TOTP/MFA is not enabled yet; it requires its own credential enrollment,
challenge and recovery tests. Machine identity and token authentication are implemented in [3G–3I](stage-3-client-security.md), Vault encryption and secure delivery remain in 3J–3L, and
remote management deployment is gated on the final Stage 3 checks.
