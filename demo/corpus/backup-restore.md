# Restoring the ledger from a backup

Use this when the activity store reports a malformed image or an integrity failure.

1. Stop every writer: disable the sync timer and leave the hooks in place; captures wait in the spool.
2. List the verified copies with `argus backup list`. Each one has a manifest with its SHA-256,
   a full integrity check and the event digest.
3. Run `argus backup restore-check <copy>`. It restores the copy into a private scratch
   directory, re-verifies it and proves the current store still holds every event the copy holds.
4. Move the damaged file aside as evidence, copy the verified backup into its place and start
   the timer again. The spool drains on the next capture, so no history recorded during the
   outage is lost.

Never repair a damaged store in place: keep it, so the cause can be investigated later.
