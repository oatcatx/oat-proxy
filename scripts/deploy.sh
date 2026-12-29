#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST=""
REMOTE_DIR=""
DO_BUILD=1
PUSH_BINS=1
WEB_ONLY=0
REINSTALL=0
NO_RESTART=0
ARCH_OVERRIDE=""

usage() {
	cat <<USAGE
Usage: $0 <ssh-host> [options]

Develop locally in $REPO_ROOT and sync/deploy cleanly to a remote Linux VPS over SSH.
Never overwrites remote config/proxy/, config/web/, state/, or proxy kernels (concord/mihomo/sing-box).

Examples:
  $0 my-vps                  # test + cross-compile oatop & oatctl, sync & restart monitor/web
  $0 my-vps --web-only       # sync web HTML/CSS/JS to <remote>/web/ only (instant hot-reload)
  $0 my-vps --reinstall      # full sync + run remote 'sudo <dir>/bin/oatctl install'
  $0 my-vps --prebuilt       # push existing src/dist/{oatop,oatctl} without recompiling

Options:
  --dir <REMOTE_PATH>     Remote OatProxy directory (default: <remote \$HOME>/oat-proxy)
  --arch <amd64|arm64>    Override target arch (default: auto-detect via remote uname -m)
  --web-only              Sync src/oatctl/assets/web/* -> <remote>/web/ only (zero build/restart)
  --prebuilt              Skip local build and push existing src/dist/{oatop,oatctl}
  --no-build              Sync repo files & web assets without touching remote binaries
  --reinstall             Run remote 'sudo <dir>/bin/oatctl install' after sync
  --no-restart            Do not restart remote services after sync
  -h, --help              Show this help
USAGE
}

[ $# -eq 0 ] && { usage >&2; exit 2; }

while [ $# -gt 0 ]; do
	case "$1" in
		--dir) REMOTE_DIR="${2:-}"; shift 2 ;;
		--arch) ARCH_OVERRIDE="${2:-}"; shift 2 ;;
		--web-only) WEB_ONLY=1; DO_BUILD=0; PUSH_BINS=0; NO_RESTART=1; shift ;;
		--prebuilt) DO_BUILD=0; PUSH_BINS=1; shift ;;
		--no-build) DO_BUILD=0; PUSH_BINS=0; shift ;;
		--reinstall) REINSTALL=1; shift ;;
		--no-restart) NO_RESTART=1; shift ;;
		-h|--help) usage; exit 0 ;;
		-*) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
		*)
			[ -z "$HOST" ] || { echo "Unexpected argument: $1" >&2; exit 2; }
			HOST="$1"; shift ;;
	esac
done

[ -n "$HOST" ] || { echo "ERROR: Missing <ssh-host>." >&2; exit 2; }

PROBE="$(ssh -o BatchMode=yes "$HOST" 'printf "%s\t%s\n" "$HOME" "$(uname -m)"')"
REMOTE_HOME="$(printf '%s' "$PROBE" | cut -f1)"
REMOTE_UNAME="$(printf '%s' "$PROBE" | cut -f2)"
[ -z "$REMOTE_DIR" ] && REMOTE_DIR="${REMOTE_HOME}/oat-proxy"

if [ -n "$ARCH_OVERRIDE" ]; then
	TARGET_ARCH="$ARCH_OVERRIDE"
else
	case "$REMOTE_UNAME" in
		x86_64|amd64) TARGET_ARCH="amd64" ;;
		aarch64|arm64) TARGET_ARCH="arm64" ;;
		*) echo "Unsupported remote arch: $REMOTE_UNAME" >&2; exit 1 ;;
	esac
fi

echo "==> Target: ${HOST}:${REMOTE_DIR} (${TARGET_ARCH})"

tar_pack() {
	if tar --version 2>&1 | grep -qi bsdtar; then
		COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs -czf - "$@"
	else
		COPYFILE_DISABLE=1 tar -czf - "$@"
	fi
}

if [ "$WEB_ONLY" = 1 ]; then
	echo "==> Syncing web assets -> ${HOST}:${REMOTE_DIR}/web ..."
	tar_pack -C "$REPO_ROOT/src/oatctl/assets/web" . \
		| ssh "$HOST" "mkdir -p '$REMOTE_DIR/web' && rm -f '$REMOTE_DIR/web'/*.html '$REMOTE_DIR/web'/*.css '$REMOTE_DIR/web'/*.js '$REMOTE_DIR/web'/*.svg && tar -xzf - -C '$REMOTE_DIR/web' && chmod 0755 '$REMOTE_DIR/web' && chmod 0644 '$REMOTE_DIR/web'/*"
	echo "Done! Web templates & assets hot-reloaded on ${HOST} (zero downtime)."
	exit 0
fi

if [ "$DO_BUILD" = 1 ]; then
	echo "==> Building & testing locally for linux/${TARGET_ARCH} ..."
	make -C "$REPO_ROOT" build ARCH="$TARGET_ARCH"
fi

STAGE="$(mktemp -d /tmp/oat-proxy-deploy.XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT INT TERM
mkdir -p "$STAGE/bin" "$STAGE/web" "$STAGE/scripts" "$STAGE/src/oatop"

for f in .gitignore .dockerignore README.md Makefile Dockerfile docker-compose.yml install.sh; do
	[ -f "$REPO_ROOT/$f" ] && cp "$REPO_ROOT/$f" "$STAGE/$f"
done
cp "$REPO_ROOT/scripts/deploy.sh" "$STAGE/scripts/deploy.sh"
[ -d "$REPO_ROOT/.github" ] && cp -R "$REPO_ROOT/.github" "$STAGE/.github"
cp -R "$REPO_ROOT/src/oatctl/assets/web/." "$STAGE/web/"
cp -R "$REPO_ROOT/src/oatctl" "$STAGE/src/oatctl"
for item in .cargo Cargo.toml Cargo.lock rustfmt.toml src; do
	[ -e "$REPO_ROOT/src/oatop/$item" ] && cp -R "$REPO_ROOT/src/oatop/$item" "$STAGE/src/oatop/$item"
done

if [ "$PUSH_BINS" = 1 ]; then
	for b in oatop oatctl; do
		[ -x "$REPO_ROOT/src/dist/$b" ] || { echo "ERROR: Missing src/dist/$b; run 'make build' first." >&2; exit 1; }
		install -m 0755 "$REPO_ROOT/src/dist/$b" "$STAGE/bin/.${b}.new"
	done
fi
chmod 0755 "$STAGE/install.sh" "$STAGE/scripts/deploy.sh"

echo "==> Syncing repository & binaries to ${HOST}:${REMOTE_DIR} ..."
tar_pack -C "$STAGE" . | ssh "$HOST" "set -euo pipefail
mkdir -p '$REMOTE_DIR/bin'
rm -rf '$REMOTE_DIR/src' '$REMOTE_DIR/web' '$REMOTE_DIR/scripts'
tar -xzf - -C '$REMOTE_DIR'
if [ -f '$REMOTE_DIR/bin/.oatop.new' ]; then
	mv -f '$REMOTE_DIR/bin/.oatop.new' '$REMOTE_DIR/bin/oatop'
fi
if [ -f '$REMOTE_DIR/bin/.oatctl.new' ]; then
	mv -f '$REMOTE_DIR/bin/.oatctl.new' '$REMOTE_DIR/bin/oatctl'
	ln -sfn oatctl '$REMOTE_DIR/bin/oatweb'
	ln -sfn oatctl '$REMOTE_DIR/bin/oatkernel'
	ln -sfn oatctl '$REMOTE_DIR/bin/oat-supervisor'
fi
chmod 0755 '$REMOTE_DIR/web'
chmod 0644 '$REMOTE_DIR/web'/*
"

if [ "$REINSTALL" = 1 ]; then
	echo "==> Running remote 'oatctl install' on ${HOST} (preserving configs, state & kernels) ..."
	ssh "$HOST" "sudo '$REMOTE_DIR/bin/oatctl' install --dir '$REMOTE_DIR'"
elif [ "$NO_RESTART" = 0 ]; then
	echo "==> Reloading oat-monitor & oat-web on ${HOST} (proxy kernel untouched) ..."
	ssh "$HOST" "set -euo pipefail
sudo systemctl restart oat-monitor.service
sudo systemctl try-restart oat-web.service
echo ''
oatkernel status
echo ''
oatweb status
"
else
	echo "Sync complete (--no-restart set)."
fi
