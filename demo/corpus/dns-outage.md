# Name resolution failures

When `curl` reports "Could not resolve host" but pinging a numeric address such as 192.0.2.10
works, the network is up and only name lookup is failing.

Check `resolvectl status` for the upstream servers, then `resolvectl query example.org`. A
stale or empty `/etc/resolv.conf` usually means the resolver service was restarted without
its stub link. Restart `systemd-resolved` and confirm the link points at the stub file again.
