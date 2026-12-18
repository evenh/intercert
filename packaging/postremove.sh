#!/bin/sh
# Runs after the package is removed. The identity of the machine in /var/lib/intercert and the
# files in /etc/intercert stay, so that a new install can use them.
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
