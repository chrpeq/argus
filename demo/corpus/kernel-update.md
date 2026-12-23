# Kernel updates and reboots

Security updates for the kernel take effect only after a reboot. Apply them with the package
manager, then check `needrestart` or compare `uname -r` with the newest installed kernel.

Schedule the reboot for a quiet moment: long-running agent sessions lose their in-memory state,
although every captured event is already in the ledger. Keep at least one older kernel installed
as a fallback.
