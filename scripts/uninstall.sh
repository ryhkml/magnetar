#!/usr/bin/env bash
# Fully uninstall Magnetar from the default install locations

set -Eeuo pipefail
shopt -s inherit_errexit
IFS=$'\n\t'

readonly SCRIPT_NAME="${0##*/}"
readonly INSTALL_PATH="/usr/bin/magnetar"
readonly GROUP="magnetar"
readonly SERVICE_USER="magnetar"
readonly UNIT_TARGET="/etc/systemd/system/magnetar.service"
readonly DAEMON_DATA_DIR="/var/lib/magnetar"
readonly RUNTIME_DIR="/run/magnetar"
readonly TARGET_USER="${SUDO_USER:-${USER:-}}"

ASSUME_YES=false
ERRORS=0

usage() {
	printf 'Usage: %s [--yes]\n' "$SCRIPT_NAME"
}

log() {
	printf '%s\n' "$*" >&2
}

die() {
	log "error: $*"
	exit 1
}

soft() {
	if ! "$@"; then
		log "warning: '$*' failed"
		ERRORS=$((ERRORS + 1))
	fi
	return 0
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

parse_args() {
	while (($# > 0)); do
		case "$1" in
			-y | --yes)
				ASSUME_YES=true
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
	need_cmd getent
	need_cmd id
	need_cmd sudo
	need_cmd cut
	sudo rm --help >/dev/null 2>&1 || die "missing required command: rm"
	sudo userdel --help >/dev/null 2>&1 || die "missing required command: userdel"
	sudo groupdel --help >/dev/null 2>&1 || die "missing required command: groupdel"
}

confirm_uninstall() {
	if [[ "$ASSUME_YES" == true ]]; then
		return 0
	fi

	log "This will remove Magnetar binary, daemon service, daemon data, runtime socket, service user, group, and the invoking user's standalone data."
	log "Note: standalone data of OTHER users on this host will NOT be removed."
	printf 'Type "uninstall" to continue: ' >&2
	local answer
	if ! read -r answer; then
		die "confirmation required; use --yes for non-interactive cleanup"
	fi
	[[ "$answer" == "uninstall" ]] || die "aborted"
}

service_installed() {
	[[ -f "$UNIT_TARGET" ]] \
		|| systemctl list-unit-files --no-legend magnetar.service 2>/dev/null \
		| grep -q '^magnetar\.service[[:space:]]'
}

stop_disable_service() {
	if ! command -v systemctl >/dev/null 2>&1 || ! service_installed; then
		return 0
	fi

	log "Stopping and disabling magnetar.service..."
	sudo systemctl disable --now magnetar.service || true
}

stop_strays() {
	if ! command -v pgrep >/dev/null 2>&1; then
		return 0
	fi

	if pgrep -f '^/usr/bin/magnetar' >/dev/null 2>&1; then
		log "Stopping stray magnetar processes..."
		sudo pkill -f '^/usr/bin/magnetar' || true
		sleep 1
		if pgrep -f '^/usr/bin/magnetar' >/dev/null 2>&1; then
			log "Forcing stray magnetar processes (SIGKILL)..."
			sudo pkill -KILL -f '^/usr/bin/magnetar' || true
		fi
	fi
}

remove_unit() {
	if command -v systemctl >/dev/null 2>&1; then
		sudo systemctl reset-failed magnetar.service 2>/dev/null || true
	fi

	if [[ -f "$UNIT_TARGET" ]]; then
		log "Removing systemd unit: $UNIT_TARGET"
		soft sudo rm -f -- "$UNIT_TARGET"
	fi

	if command -v systemctl >/dev/null 2>&1; then
		sudo systemctl daemon-reload || true
	fi
}

remove_binary() {
	if [[ -e "$INSTALL_PATH" ]]; then
		log "Removing binary: $INSTALL_PATH"
		soft sudo rm -f -- "$INSTALL_PATH"
	fi
}

remove_daemon_paths() {
	[[ "$DAEMON_DATA_DIR" == /var/lib/magnetar ]] || die "refusing to rm: $DAEMON_DATA_DIR"
	[[ "$RUNTIME_DIR" == /run/magnetar ]] || die "refusing to rm: $RUNTIME_DIR"

	if [[ -e "$DAEMON_DATA_DIR" || -e "$RUNTIME_DIR" ]]; then
		log "Removing daemon data and runtime paths..."
		soft sudo rm -rf -- "$DAEMON_DATA_DIR" "$RUNTIME_DIR"
	fi
}

target_home() {
	if [[ -z "$TARGET_USER" ]]; then
		return 1
	fi

	getent passwd "$TARGET_USER" | cut -d: -f6
}

remove_user_data() {
	local home_dir
	home_dir="$(target_home || true)"
	if [[ -z "$home_dir" || ! -d "$home_dir" ]]; then
		return 0
	fi

	local data_dir="$home_dir/.local/share/magnetar"
	if [[ -n "${XDG_DATA_HOME:-}" && "$TARGET_USER" == "${USER:-}" ]]; then
		# Stricter than the Rust side: rm -rf must never leave the home directory.
		if [[ "$XDG_DATA_HOME" == "$home_dir/"* && ! "$XDG_DATA_HOME" =~ (^|/)\.\.(/|$) ]]; then
			data_dir="$XDG_DATA_HOME/magnetar"
		else
			log "warning: ignoring XDG_DATA_HOME outside $home_dir: $XDG_DATA_HOME"
		fi
	fi

	[[ "$data_dir" == "$home_dir/"*/magnetar ]] || die "refusing to rm: $data_dir"

	if [[ -e "$data_dir" ]]; then
		log "Removing user data: $data_dir"
		if ((EUID != 0)) && [[ "$TARGET_USER" == "${USER:-}" ]]; then
			soft rm -rf -- "$data_dir"
		else
			soft sudo rm -rf -- "$data_dir"
		fi
	fi
}

remove_service_user() {
	if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
		return 0
	fi

	log "Removing service user: $SERVICE_USER"
	soft sudo userdel -f "$SERVICE_USER"
}

remove_group() {
	if ! getent group "$GROUP" >/dev/null; then
		return 0
	fi

	local gid
	gid="$(getent group "$GROUP" | cut -d: -f3)"

	local primary_users=""
	local entry name pgid
	while IFS= read -r entry; do
		name="${entry%%:*}"
		pgid="$(printf '%s' "$entry" | cut -d: -f4)"
		if [[ "$pgid" == "$gid" ]]; then
			primary_users="${primary_users:+$primary_users,}$name"
		fi
	done < <(getent passwd)

	if [[ -n "$primary_users" ]]; then
		log "warning: group '$GROUP' is the primary group of: $primary_users"
		log "Leaving group in place. Reassign those users' primary group, then re-run uninstall."
		ERRORS=$((ERRORS + 1))
		return 0
	fi

	log "Removing group: $GROUP"
	soft sudo groupdel "$GROUP"
}

verify_uninstall() {
	local residual=()
	[[ -e "$INSTALL_PATH" ]] && residual+=("$INSTALL_PATH")
	[[ -e "$UNIT_TARGET" ]] && residual+=("$UNIT_TARGET")
	[[ -e "$DAEMON_DATA_DIR" ]] && residual+=("$DAEMON_DATA_DIR")
	[[ -e "$RUNTIME_DIR" ]] && residual+=("$RUNTIME_DIR")
	id -u "$SERVICE_USER" >/dev/null 2>&1 && residual+=("user:$SERVICE_USER")
	getent group "$GROUP" >/dev/null && residual+=("group:$GROUP")
	if command -v systemctl >/dev/null 2>&1; then
		if systemctl list-unit-files --no-legend magnetar.service 2>/dev/null \
			| grep -q '^magnetar\.service[[:space:]]'; then
			residual+=("unit-file:magnetar.service")
		fi
	fi
	if command -v pgrep >/dev/null 2>&1 \
		&& pgrep -f '^/usr/bin/magnetar' >/dev/null 2>&1; then
		residual+=("running-process:magnetar")
	fi

	if ((${#residual[@]} == 0)); then
		log "Magnetar uninstall completed: clean."
		return 0
	fi

	log "Magnetar uninstall finished with residual items:"
	printf '  - %s\n' "${residual[@]}" >&2
	if ((ERRORS == 0)); then
		ERRORS=1
	fi
}

main() {
	parse_args "$@"
	check_requirements
	confirm_uninstall

	stop_disable_service
	stop_strays
	remove_unit
	remove_binary
	remove_daemon_paths
	remove_user_data
	remove_service_user
	remove_group
	verify_uninstall

	exit "$ERRORS"
}

main "$@"
