# Keeping logs bounded

The capture log holds one payload-free line per refused or spooled capture: time, harness,
event and outcome, never the content. It is rotated once at 1 MiB, from `capture.log` to
`capture.log.1`, so it cannot grow without limit.

The sync log works the same way and records only counts and states. For service output, the
journal applies its own size limit; set `SystemMaxUse=` in `journald.conf` to cap it.
