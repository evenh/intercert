#!/bin/sh
# Runs after the package is installed or upgraded. It makes the user of the service. It does not
# enable or start the service, because the service needs a configuration and an enrollment key
# first.
set -e
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/intercert.conf
elif ! getent passwd intercert >/dev/null 2>&1; then
    useradd --system --user-group --home-dir /var/lib/intercert --no-create-home \
        --shell /usr/sbin/nologin intercert
fi
# The package files belong to root, because the group intercert does not exist at the unpack.
chgrp intercert /etc/intercert
chmod 0750 /etc/intercert
if [ -f /etc/intercert/config.yaml ]; then
    chgrp intercert /etc/intercert/config.yaml
fi
if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/intercert.conf
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    # On an upgrade, start the new binary if the service runs.
    systemctl try-restart intercert.service || true
fi
