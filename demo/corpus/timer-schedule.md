# How often the index refreshes

The shallow sync runs from `argus-sync.timer` five minutes after boot and then every fifteen
minutes. It drains the capture spool, indexes the configured corpus roots, embeds new chunks and
refreshes the ANN sidecar.

The deep run comes from `argus-deep.timer` once a day at 03:40 with `RandomizedDelaySec=10min`
and `Persistent=true`, so a machine that was off at that time catches up after boot. It also
prunes rows a corpus rule no longer admits, re-hashes every file against disk and runs a full
integrity check.

Both runs share one lock, so the daily run waits for a shallow run instead of racing it.
