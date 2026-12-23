# Upgrading the graphics driver

Install the new driver package from the distribution repository, then rebuild the kernel module
with DKMS. Reboot and check `nvidia-smi` or `glxinfo -B` for the expected version.

If the screen stays black or the desktop falls back to a low resolution after the upgrade, boot
the previous kernel from the boot menu, switch to a text console and reinstall the earlier
driver version that is still in the package cache. Keep the old package until the new one has
run for a week.
