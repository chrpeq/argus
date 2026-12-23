# When the disk fills up

Symptoms: writes fail with "database or disk is full", builds stop half way, and the shell
reports "No space left on device".

Find what grew with `du -xh --max-depth=1 /var | sort -h` and `df -h`. The usual culprits are
build caches under `target/`, container images, and the system journal. Trim the journal with
`journalctl --vacuum-size=500M`. Remove old build output with the project's clean command rather
than by hand.

Captures that fail during the shortage are spooled, not dropped. Once space is free, the next
sync delivers them in their original order.
