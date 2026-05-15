#!/bin/bash
# Magnetar RPM %postun scriptlet: $1=0 for last uninstall, $1>=1 for upgrade.
# setup.sh is gone in last-uninstall, so cleanup is inline.

set -e

if [ "$1" -eq 0 ]; then
	if getent passwd magnetar >/dev/null; then
		userdel magnetar || true
	fi
	if getent group magnetar >/dev/null; then
		groupdel magnetar || true
	fi
	rm -rf /var/lib/magnetar
fi

systemctl daemon-reload || true
exit 0
