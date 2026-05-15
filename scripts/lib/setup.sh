#!/usr/bin/env bash
# Shared idempotent setup helpers for Magnetar installation.
#
# Sourced by scripts/install.sh (source build) and future .deb/.rpm
# maintainer scripts so every install path applies the same system
# setup (group, user, capability, systemd unit).
#
# Caller is responsible for shell options (set -e, etc.). All helpers
# auto-detect whether to prefix commands with sudo based on EUID; set
# MAGNETAR_SUDO_CMD as an array before sourcing to override.
#
# Configuration via env vars (defaults shown):
#   MAGNETAR_GROUP=magnetar
#   MAGNETAR_USER=magnetar
#   MAGNETAR_UNIT_PATH=/etc/systemd/system/magnetar.service
#   MAGNETAR_DATA_DIR=/var/lib/magnetar

: "${MAGNETAR_GROUP:=magnetar}"
: "${MAGNETAR_USER:=magnetar}"
: "${MAGNETAR_UNIT_PATH:=/etc/systemd/system/magnetar.service}"
: "${MAGNETAR_DATA_DIR:=/var/lib/magnetar}"

if [[ -z "${MAGNETAR_SUDO_CMD+x}" ]]; then
	if ((EUID == 0)); then
		MAGNETAR_SUDO_CMD=()
	else
		MAGNETAR_SUDO_CMD=(sudo)
	fi
fi

magnetar_log() {
	printf '%s\n' "$*" >&2
}

magnetar_die() {
	magnetar_log "error: $*"
	exit 1
}

magnetar_ensure_group() {
	if getent group "$MAGNETAR_GROUP" >/dev/null; then
		return 0
	fi
	magnetar_log "Creating system group: $MAGNETAR_GROUP"
	"${MAGNETAR_SUDO_CMD[@]}" groupadd --system "$MAGNETAR_GROUP"
}

magnetar_ensure_service_user() {
	if id -u "$MAGNETAR_USER" >/dev/null 2>&1; then
		return 0
	fi
	magnetar_log "Creating system user: $MAGNETAR_USER"
	"${MAGNETAR_SUDO_CMD[@]}" useradd --system --no-create-home \
		--gid "$MAGNETAR_GROUP" --shell /usr/sbin/nologin "$MAGNETAR_USER"
}

magnetar_register_invoking_user() {
	local target_user="${1:-}"
	if [[ -z "$target_user" || "$target_user" == "root" ]]; then
		return 0
	fi
	if id -nG "$target_user" 2>/dev/null | tr ' ' '\n' | grep -qx "$MAGNETAR_GROUP"; then
		return 0
	fi
	magnetar_log "Adding user '$target_user' to group: $MAGNETAR_GROUP"
	"${MAGNETAR_SUDO_CMD[@]}" usermod -aG "$MAGNETAR_GROUP" "$target_user"
}

magnetar_apply_capability() {
	local binary="${1:-}"
	[[ -n "$binary" ]] || magnetar_die "binary path required for capability"

	magnetar_log "Securing $binary (root:$MAGNETAR_GROUP, 0750, CAP_NET_RAW)..."
	"${MAGNETAR_SUDO_CMD[@]}" chown "root:$MAGNETAR_GROUP" "$binary"
	"${MAGNETAR_SUDO_CMD[@]}" chmod 0750 "$binary"
	"${MAGNETAR_SUDO_CMD[@]}" setcap cap_net_raw+ep "$binary"
}

magnetar_service_installed() {
	[[ -f "$MAGNETAR_UNIT_PATH" ]] \
		|| systemctl list-unit-files --no-legend magnetar.service 2>/dev/null \
		| grep -q '^magnetar\.service[[:space:]]'
}

magnetar_install_unit() {
	local source_path="${1:-}"
	[[ -n "$source_path" ]] || magnetar_die "unit source path required"
	[[ -f "$source_path" ]] || magnetar_die "unit file not found: $source_path"

	magnetar_log "Installing $source_path -> $MAGNETAR_UNIT_PATH"
	"${MAGNETAR_SUDO_CMD[@]}" install -o root -g root -m 0644 "$source_path" "$MAGNETAR_UNIT_PATH"
	"${MAGNETAR_SUDO_CMD[@]}" systemctl daemon-reload
}

magnetar_enable_service() {
	magnetar_log "Enabling and starting magnetar.service..."
	"${MAGNETAR_SUDO_CMD[@]}" systemctl enable --now magnetar.service
}

magnetar_restart_service() {
	magnetar_log "Restarting magnetar.service..."
	"${MAGNETAR_SUDO_CMD[@]}" systemctl restart magnetar.service
}

magnetar_stop_disable_service() {
	if ! command -v systemctl >/dev/null 2>&1; then
		return 0
	fi
	if ! magnetar_service_installed; then
		return 0
	fi
	magnetar_log "Stopping and disabling magnetar.service..."
	"${MAGNETAR_SUDO_CMD[@]}" systemctl disable --now magnetar.service || true
}

magnetar_reset_data() {
	local db_path="$MAGNETAR_DATA_DIR/magnetar.db"
	local reports_dir="$MAGNETAR_DATA_DIR/reports"

	magnetar_log "Resetting daemon database at $db_path"
	if magnetar_service_installed; then
		"${MAGNETAR_SUDO_CMD[@]}" systemctl stop magnetar.service || true
	fi
	"${MAGNETAR_SUDO_CMD[@]}" rm -f -- "$db_path" "$db_path-wal" "$db_path-shm"
	"${MAGNETAR_SUDO_CMD[@]}" rm -rf -- "$reports_dir"
}
