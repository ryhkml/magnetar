#!/usr/bin/env bash
# Install or update Magnetar from source. Default install runs as the
# calling user; pass --daemon to register and start the systemd unit.

set -Eeuo pipefail
shopt -s inherit_errexit
IFS=$'\n\t'

readonly SCRIPT_NAME="${0##*/}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
readonly PROJECT_DIR
readonly INSTALL_PATH="/usr/bin/magnetar"
readonly UNIT_SOURCE="$PROJECT_DIR/packaging/systemd/magnetar.service"
readonly INSTALL_USER="${SUDO_USER:-${USER:-}}"

# shellcheck source-path=SCRIPTDIR source=lib/setup.sh
source "$SCRIPT_DIR/lib/setup.sh"

INSTALL_DAEMON=false
RESET_DATA=false

usage() {
	printf 'Usage: %s [--daemon] [--reset]\n' "$SCRIPT_NAME"
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || magnetar_die "missing required command: $1"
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
				magnetar_die "unknown argument: $1"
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
	sudo groupadd --help >/dev/null 2>&1 || magnetar_die "missing required command: groupadd"
	sudo usermod --help >/dev/null 2>&1 || magnetar_die "missing required command: usermod"
	if [[ "$INSTALL_DAEMON" == true ]]; then
		need_cmd systemctl
		if ! magnetar_service_installed; then
			need_cmd useradd
		fi
	fi
}

validate_args() {
	if [[ "$RESET_DATA" == true && "$INSTALL_DAEMON" != true ]]; then
		magnetar_die "--reset must be used with --daemon"
	fi
}

build_release() {
	magnetar_log "Building release binary..."
	cargo build --release --locked
}

install_binary() {
	local source_path
	local temp_path
	source_path="$PROJECT_DIR/target/release/magnetar"
	temp_path="${INSTALL_PATH}.tmp.$$"
	[[ -x "$source_path" ]] || magnetar_die "release binary not found or not executable: $source_path"

	magnetar_log "Installing $source_path -> $INSTALL_PATH"
	"${MAGNETAR_SUDO_CMD[@]}" install -o root -g "$MAGNETAR_GROUP" -m 0750 "$source_path" "$temp_path"

	if ! magnetar_apply_capability "$temp_path"; then
		"${MAGNETAR_SUDO_CMD[@]}" rm -f -- "$temp_path"
		return 1
	fi
	if ! "${MAGNETAR_SUDO_CMD[@]}" mv -f -- "$temp_path" "$INSTALL_PATH"; then
		"${MAGNETAR_SUDO_CMD[@]}" rm -f -- "$temp_path"
		return 1
	fi
}

install_service() {
	if [[ "$INSTALL_DAEMON" != true ]]; then
		return 0
	fi
	local was_installed=false
	if magnetar_service_installed; then
		was_installed=true
	fi
	magnetar_install_unit "$UNIT_SOURCE"
	if [[ "$was_installed" == true ]]; then
		magnetar_restart_service
	else
		magnetar_enable_service
	fi
}

cleanup_legacy_binary() {
	local legacy_path="/usr/local/bin/magnetar"
	if [[ -e "$legacy_path" || -L "$legacy_path" ]]; then
		magnetar_log "Removing legacy binary at $legacy_path"
		"${MAGNETAR_SUDO_CMD[@]}" rm -f -- "$legacy_path"
	fi
}

disable_service_for_user_install() {
	if [[ "$INSTALL_DAEMON" == true ]]; then
		return 0
	fi
	magnetar_stop_disable_service
}

reset_daemon_data() {
	if [[ "$RESET_DATA" != true ]]; then
		return 0
	fi
	magnetar_reset_data
}

verify_install() {
	local source_path
	local source_hash
	local installed_hash
	source_path="$PROJECT_DIR/target/release/magnetar"

	source_hash="$(sha256sum "$source_path" | awk '{print $1}')"
	installed_hash="$("${MAGNETAR_SUDO_CMD[@]}" sha256sum "$INSTALL_PATH" | awk '{print $1}')"

	[[ "$source_hash" == "$installed_hash" ]] || magnetar_die "installed binary hash differs from release binary"

	"${MAGNETAR_SUDO_CMD[@]}" getcap "$INSTALL_PATH" | grep -q 'cap_net_raw=ep' \
		|| magnetar_die "missing cap_net_raw capability on $INSTALL_PATH"

	magnetar_log "Installed successfully:"
	ls -l "$INSTALL_PATH"
	"${MAGNETAR_SUDO_CMD[@]}" getcap "$INSTALL_PATH"

	if [[ "$INSTALL_DAEMON" == true ]]; then
		systemctl --no-pager --full status magnetar.service || true
	fi

	if [[ -n "$INSTALL_USER" && "$INSTALL_USER" != "root" ]]; then
		magnetar_log "Note: group membership changes require a new login session."
		magnetar_log "If '$INSTALL_USER' cannot run magnetar yet, log out and back in, or run: newgrp $MAGNETAR_GROUP"
	fi
}

main() {
	parse_args "$@"
	validate_args
	check_requirements

	cd "$PROJECT_DIR"
	build_release
	magnetar_ensure_group
	magnetar_register_invoking_user "$INSTALL_USER"
	if [[ "$INSTALL_DAEMON" == true ]] && ! magnetar_service_installed; then
		magnetar_ensure_service_user
	fi
	install_binary
	disable_service_for_user_install
	reset_daemon_data
	install_service
	verify_install
	cleanup_legacy_binary
}

main "$@"
