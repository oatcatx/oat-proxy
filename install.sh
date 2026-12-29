#!/usr/bin/env bash
set -euo pipefail

# Minimal bootstrapper for OatProxy (https://github.com/oatcatx/oat-proxy)
# Downloads the two static binaries (oatctl + oatop) and hands off all
# configuration, kernel installation, systemd setup, and validation to `oatctl install`
#
# One-line GitHub install:
#   curl -fsSL https://raw.githubusercontent.com/oatcatx/oat-proxy/master/install.sh \
#     | sudo bash -s -- --repo oatcatx/oat-proxy --net-tune

# Restore on a fresh target with --restore /path/to/oat-proxy.tar.gz
# The native launcher handles checksum verification and data extraction

# A source checkout may contain stale cross-compiled binaries for another CPU
matches_linux_arch() {
	local file="$1" arch="$2" machine
	[ -x "$file" ] || return 1
	machine="$(LC_ALL=C od -An -tx1 -j18 -N2 "$file" | tr -d '[:space:]')" || return 1
	case "$arch:$machine" in
		amd64:3e00|arm64:b700) return 0 ;;
		*) return 1 ;;
	esac
}

main() {
	if [ "$(id -u)" != 0 ]; then
		echo "Please run as root: sudo $0 [options]" >&2
		exit 1
	fi

	local REPO="${OAT_REPO:-}" REF="${OAT_REF:-}" TARGET_DIR="${OAT_HOME:-}"
	local install_args=(install)
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--repo|--ref|--dir)
				[ -n "${2:-}" ] || { echo "Missing value for $1" >&2; exit 2; }
				case "$1" in
					--repo) REPO="$2" ;;
					--ref) REF="$2" ;;
					--dir) TARGET_DIR="$2" ;;
				esac
				shift 2 ;;
			--kernel|--ip|--restore|--proxy-port|--web-port|--tls|--sni|--hy2-pass|--trojan-pass|--web-user|--web-pass|--source|--web-source|--group)
				# Forward option values verbatim, even if they look like bootstrap flags
				[ "$#" -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }
				install_args+=("$1" "$2")
				shift 2 ;;
			*) install_args+=("$1"); shift ;;
		esac
	done

	# Reuse a local installation when running its copy of install.sh
	local SCRIPT_DIR=""
	if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
		SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	fi
	if [ -z "$TARGET_DIR" ]; then
		if [ -n "$SCRIPT_DIR" ] && [ -d "$SCRIPT_DIR/bin" ]; then
			TARGET_DIR="$SCRIPT_DIR"
		elif [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
			local su_home
			su_home="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
			TARGET_DIR="${su_home:-/opt}/oat-proxy"
		else
			TARGET_DIR="/opt/oat-proxy"
		fi
	fi

	local ARCH
	case "$(uname -m)" in
		x86_64|amd64) ARCH="amd64" ;;
		aarch64|arm64) ARCH="arm64" ;;
		*) echo "Unsupported CPU architecture: $(uname -m)" >&2; exit 1 ;;
	esac

	mkdir -p "$TARGET_DIR/bin"

	local bin use_dist=1
	local missing=()
	for bin in oatctl oatop; do
		if [ -x "$TARGET_DIR/bin/$bin" ] && ! matches_linux_arch "$TARGET_DIR/bin/$bin" "$ARCH"; then
			echo "Incompatible $TARGET_DIR/bin/$bin for linux/$ARCH. Use a fresh --dir and --restore." >&2
			exit 1
		fi
		if [ ! -x "$TARGET_DIR/bin/$bin" ]; then
			missing+=("$bin")
			if [ -z "$SCRIPT_DIR" ] || ! matches_linux_arch "$SCRIPT_DIR/src/dist/$bin" "$ARCH"; then
				use_dist=0
			fi
		fi
	done

	if [ "${#missing[@]}" -gt 0 ]; then
		# Stage the complete set before replacing any running binary
		local tmp base_url asset
		tmp="$(mktemp -d "$TARGET_DIR/bin/.oat-bootstrap.XXXXXX")"
		trap 'rm -rf "$tmp"' EXIT INT TERM
		if [ "$use_dist" = 0 ] && [ -n "$REPO" ]; then
			if [ -n "$REF" ]; then
				base_url="https://github.com/${REPO}/releases/download/${REF}"
			else
				base_url="https://github.com/${REPO}/releases/latest/download"
			fi
			echo "Downloading OatProxy binaries (linux/${ARCH}) from github.com/${REPO} ..."
			curl -fsSL --retry 2 -o "$tmp/SHA256SUMS" "${base_url}/SHA256SUMS" 2>/dev/null || true
			for bin in "${missing[@]}"; do
				asset="${bin}-linux-${ARCH}"
				curl -fsSL --retry 2 -o "$tmp/$asset" "${base_url}/${asset}"
				if [ -s "$tmp/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
					(cd "$tmp" && grep " ${asset}\$" SHA256SUMS | sha256sum -c - >/dev/null)
				fi
				install -m 0755 "$tmp/$asset" "$tmp/$bin"
			done
		else
			if [ "$use_dist" = 0 ]; then
				if [ -z "$SCRIPT_DIR" ] || [ ! -f "$SCRIPT_DIR/Makefile" ] || ! command -v cargo >/dev/null 2>&1 || ! command -v go >/dev/null 2>&1; then
					echo "ERROR: Missing $TARGET_DIR/bin/{oatctl,oatop}. Pass --repo oatcatx/oat-proxy or build with 'make build'." >&2
					exit 1
				fi
				echo "Building oatop & oatctl from local source ..."
				make -C "$SCRIPT_DIR" build ARCH="$ARCH"
			fi
			for bin in "${missing[@]}"; do
				install -m 0755 "$SCRIPT_DIR/src/dist/$bin" "$tmp/$bin"
			done
		fi
		for bin in "${missing[@]}"; do
			if ! matches_linux_arch "$tmp/$bin" "$ARCH"; then
				echo "Incompatible $bin for linux/$ARCH" >&2
				exit 1
			fi
		done
		for bin in "${missing[@]}"; do
			mv -f "$tmp/$bin" "$TARGET_DIR/bin/$bin"
		done
		rm -rf "$tmp"
		trap - EXIT INT TERM
	fi

	exec "$TARGET_DIR/bin/oatctl" "${install_args[@]}" --dir "$TARGET_DIR"
}

main "$@"
