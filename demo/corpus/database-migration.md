# Upgrading the store schema

Schema changes ship as numbered migration files and are applied only by `argus migrate`.

1. `argus migrate --check` reports the pending migrations and any pre-flight problem, such as
   duplicate event identities that a new unique index would reject. It changes nothing.
2. `argus migrate` takes a verified backup, sets the write pause so hooks spool instead of
   writing, applies every pending migration in one transaction, checks the ledger invariants and
   lifts the pause.
3. A store that fails its post-migration checks stays paused until a person restores the backup.

An applied migration file is never edited: its checksum is recorded in every store.
