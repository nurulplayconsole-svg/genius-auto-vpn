#!/bin/sh
set -eu
D="$1"
case "$D" in /run/genius-r75-*/edge|/run/genius-r75-*/router) ;; *) exit 1;; esac
[ -d "$D/ppp" ] && [ -d "$D/run" ] && [ -d /etc/ppp ]
# This script is always started by ip netns exec + unshare --mount;
# mount propagation is private, so the host's /etc/ppp and /run are untouched.
[ "$(stat -Lc %i /proc/self/ns/mnt)" != "$2" ]
[ "$(stat -Lc %i /proc/self/ns/net)" = "$3" ]
mount --make-rprivate /
mount --bind "$D/ppp" /etc/ppp
mount --bind "$D/run" /run
# Config files need to remain visible after /run is isolated.
# The config/source paths are copied to the private /run before starting.
exec /usr/sbin/xl2tpd -D -c /run/xl2tpd.conf -p /run/xl2tpd.pid -C /run/control
