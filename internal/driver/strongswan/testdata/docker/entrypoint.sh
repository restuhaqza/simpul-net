#!/bin/sh
set -e

# charon-systemd is the Debian strongSwan 6 daemon. It runs without systemd;
# systemd only supplies readiness notification on the distributions that use it.
/usr/sbin/charon-systemd &
exec sleep infinity
