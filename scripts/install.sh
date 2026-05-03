#!/usr/bin/env bash
# Install or update Magnetar. Default install runs as the calling user

set -Eeuo pipefail
shopt -s inherit_errexit
IFS=$'\n\t'

readonly SCRIPT_NAME="${0##*/}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
readonly PROJECT_DIR
readonly INSTALL_PATH="/usr/local/bin/magnetar"
readonly GROUP="magnetar"
readonly SERVICE_USER="magnetar"
readonly UNIT_SOURCE="$PROJECT_DIR/systemd/magnetar.service"
readonly UNIT_TARGET="/etc/systemd/system/magnetar.service"
readonly DAEMON_DATA_DIR="/var/lib/magnetar"
readonly DAEMON_DB_PATH="$DAEMON_DATA_DIR/magnetar.db"
readonly DAEMON_REPORTS_DIR="$DAEMON_DATA_DIR/reports"
readonly INSTALL_USER="${SUDO_USER:-${USER:-}}"

INSTALL_DAEMON=false
RESET_DATA=false

usage() {
	printf 'Usage: %s [--daemon] [--reset]\n' "$SCRIPT_NAME"
}

log() {
	printf '%s\n' "$*" >&2
}

die() {
	log "error: $*"
	exit 1
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

parse_args() {
	while (($# > 0)); do
		case "$1" in
			--daemon)
				INSTALL_DAEMON=true
				;;
			--reset)
				RESET_DATA=true
				;;
			-h | --help)
				usage
				exit 0
				;;
			*)
				die "unknown argument: $1"
				;;
		esac
		shift
	done
}

check_requirements() {
	need_cmd cargo
	need_cmd getcap
	need_cmd getent
	need_cmd id
	need_cmd install
	need_cmd setcap
	need_cmd sha256sum
	need_cmd sudo
	sudo groupadd --help >/dev/null 2>&1 || die "missing required command: groupadd"
	sudo usermod --help >/dev/null 2>&1 || die "missing required command: usermod"
	if [[ "$INSTALL_DAEMON" == true ]]; then
		need_cmd systemctl
		if ! service_installed; then
			need_cmd useradd
		fi
	fi
}

validate_args() {
	if [[ "$RESET_DATA" == true && "$INSTALL_DAEMON" != true ]]; then
		die "--reset must be used with --daemon"
	fi
}

ensure_group() {
	if getent group "$GROUP" >/dev/null; then
		return 0
	fi

	log "Creating system group: $GROUP"
	sudo groupadd --system "$GROUP"
}

ensure_install_user_group() {
	if [[ -z "$INSTALL_USER" || "$INSTALL_USER" == "root" ]]; then
		return 0
	fi

	if id -nG "$INSTALL_USER" | tr ' ' '\n' | grep -qx "$GROUP"; then
		return 0
	fi

	log "Adding user '$INSTALL_USER' to group: $GROUP"
	sudo usermod -aG "$GROUP" "$INSTALL_USER"
}

ensure_service_user() {
	if id -u "$SERVICE_USER" >/dev/null 2>&1; then
		return 0
	fi

	log "Creating system user: $SERVICE_USER"
	sudo useradd --system --no-create-home --gid "$GROUP" --shell /usr/sbin/nologin "$SERVICE_USER"
}

build_release() {
	log "Building release binary..."
	cargo build --release --locked
}

install_binary() {
	local source_path
	local temp_path
	source_path="$PROJECT_DIR/target/release/magnetar"
	temp_path="${INSTALL_PATH}.tmp.$$"
	[[ -x "$source_path" ]] || die "release binary not found or not executable: $source_path"

	log "Installing $source_path -> $INSTALL_PATH"
	sudo install -o root -g "$GROUP" -m 0750 "$source_path" "$temp_path"

	log "Granting CAP_NET_RAW..."
	if ! sudo setcap cap_net_raw+ep "$temp_path"; then
		sudo rm -f -- "$temp_path"
		return 1
	fi
	if ! sudo mv -f -- "$temp_path" "$INSTALL_PATH"; then
		sudo rm -f -- "$temp_path"
		return 1
	fi
}

service_installed() {
	[[ -f "$UNIT_TARGET" ]] \
		|| systemctl list-unit-files --no-legend magnetar.service 2>/dev/null \
		| grep -q '^magnetar\.service[[:space:]]'
}

restart_service() {
	log "Restarting magnetar.service..."
	sudo systemctl restart magnetar.service
}

disable_service_for_user_install() {
	if [[ "$INSTALL_DAEMON" == true ]]; then
		return 0
	fi

	if ! command -v systemctl >/dev/null 2>&1 || ! service_installed; then
		return 0
	fi

	log "Stopping and disabling magnetar.service for user-run install..."
	sudo systemctl disable --now magnetar.service || true
}

install_service() {
	if [[ "$INSTALL_DAEMON" != true ]]; then
		return 0
	fi

	if service_installed; then
		restart_service
		return 0
	fi

	[[ -f "$UNIT_SOURCE" ]] || die "unit file not found: $UNIT_SOURCE"
	log "Installing $UNIT_SOURCE -> $UNIT_TARGET"
	sudo install -o root -g root -m 0644 "$UNIT_SOURCE" "$UNIT_TARGET"
	sudo systemctl daemon-reload

	log "Enabling and starting magnetar.service..."
	sudo systemctl enable --now magnetar.service
}

reset_daemon_data() {
	if [[ "$RESET_DATA" != true ]]; then
		return 0
	fi

	log "Resetting daemon database at $DAEMON_DB_PATH"
	if service_installed; then
		sudo systemctl stop magnetar.service || true
	fi

	sudo rm -f -- "$DAEMON_DB_PATH" "$DAEMON_DB_PATH-wal" "$DAEMON_DB_PATH-shm"
	sudo rm -rf -- "$DAEMON_REPORTS_DIR"
}

verify_install() {
	local source_path
	local source_hash
	local installed_hash
	source_path="$PROJECT_DIR/target/release/magnetar"

	source_hash="$(sha256sum "$source_path" | awk '{print $1}')"
	installed_hash="$(sha256sum "$INSTALL_PATH" | awk '{print $1}')"

	[[ "$source_hash" == "$installed_hash" ]] || die "installed binary hash differs from release binary"

	getcap "$INSTALL_PATH" | grep -q 'cap_net_raw=ep' \
		|| die "missing cap_net_raw capability on $INSTALL_PATH"

	log "Installed successfully:"
	ls -l "$INSTALL_PATH"
	getcap "$INSTALL_PATH"

	if [[ "$INSTALL_DAEMON" == true ]]; then
		systemctl --no-pager --full status magnetar.service || true
	fi

	if [[ -n "$INSTALL_USER" && "$INSTALL_USER" != "root" ]]; then
		log "Note: group membership changes require a new login session."
		log "If '$INSTALL_USER' cannot run magnetar yet, log out and back in, or run: newgrp $GROUP"
	fi
}

main() {
	parse_args "$@"
	validate_args
	check_requirements

	cd "$PROJECT_DIR"
	build_release
	ensure_group
	ensure_install_user_group
	if [[ "$INSTALL_DAEMON" == true ]] && ! service_installed; then
		ensure_service_user
	fi
	install_binary
	disable_service_for_user_install
	reset_daemon_data
	install_service
	verify_install
}

main "$@"
