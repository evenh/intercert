#!/bin/sh
# Runs before the package is removed or upgraded. The argument is "remove" or "upgrade" for deb,
# and the number of installed packages after this action (0 for a removal) for rpm.
set -e
case "$1" in
remove | 0)
    if [ -d /run/systemd/system ]; then
        systemctl disable --now intercert.service || true
    fi
    ;;
esac
