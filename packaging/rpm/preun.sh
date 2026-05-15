#!/bin/bash
# Magnetar RPM %preun scriptlet: $1=0 for last uninstall, $1>=1 for upgrade.

set -e

MAGNETAR_UNIT_PATH=/usr/lib/systemd/system/magnetar.service
export MAGNETAR_UNIT_PATH

# shellcheck source=/usr/libexec/magnetar/setup.sh
. /usr/libexec/magnetar/setup.sh

if [ "$1" -eq 0 ]; then
	magnetar_stop_disable_service
fi

exit 0
