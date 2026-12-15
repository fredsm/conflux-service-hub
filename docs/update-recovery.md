# Stage 2K–2L transaction foundation

The updater now has a SQLite VACUUM INTO snapshot operation, schema and integrity
checks, durable transaction records, and an internal stopped-service activation
transaction with a service interface. Same-schema rollback switches binaries
without restoring the database, preserving possible new writes.

The transaction journal is intentionally retained after completion. Any existing
journal blocks a new activation until an administrator inspects it. Interrupted
transactions fail closed; automatic resumption, systemd adapter, authenticated
health probing, downgrade policy and CLI activation are not yet implemented.
The current implementation is a tested-in-CI foundation, not a production
upgrade command. Backups must remain root-owned and protected.
