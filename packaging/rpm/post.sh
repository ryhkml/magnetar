#!/bin/bash
# Magnetar RPM %post scriptlet: $1=1 for first install, $1>=2 for upgrade.

set -e

MAGNETAR_UNIT_PATH=/usr/lib/systemd/system/magnetar.service
export MAGNETAR_UNIT_PATH

# shellcheck source=/usr/libexec/magnetar/setup.sh
. /usr/libexec/magnetar/setup.sh

magnetar_ensure_group
magnetar_ensure_service_user
magnetar_apply_capability /usr/bin/magnetar

systemctl daemon-reload
if [ "$1" -eq 1 ]; then
	magnetar_enable_service
else
	systemctl try-restart magnetar.service || true
fi

exit 0
