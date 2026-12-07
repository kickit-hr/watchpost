#!/bin/sh
# Watchpost container entrypoint.
#  - Runs the app as PUID:PGID (default 1000:1000), so files in the mounted folders belong to that user.
#  - Creates the master key on first start if no key is provided, and asks for a backup.
set -eu

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
DATA_DIR="${WATCHPOST_DATA_DIR:-${ESC_DATA_DIR:-/data}}"

# Master key: an explicit file, the legacy Docker secret, or /secrets/master_key (created if missing).
# Without a volume on /secrets the key would be lost with the container, so it then goes to the data folder.
if [ -z "${WATCHPOST_MASTER_KEY_FILE:-}" ] && [ -z "${ESC_MASTER_KEY_FILE:-}" ] && [ ! -f /run/secrets/esc_master_key ]; then
    if grep -q " /secrets " /proc/self/mountinfo; then
        export WATCHPOST_MASTER_KEY_FILE=/secrets/master_key
    else
        echo "Watchpost: no volume mounted on /secrets, the master key is kept in $DATA_DIR/master.key."
        echo "           Mount ./secrets:/secrets to keep it apart from the data (see compose.yaml)."
        export WATCHPOST_MASTER_KEY_FILE="$DATA_DIR/master.key"
    fi
fi
KEY_FILE="${WATCHPOST_MASTER_KEY_FILE:-${ESC_MASTER_KEY_FILE:-}}"

make_key() {
    # Atomic: write a temporary file and hard-link it, so web and worker starting together cannot both create a key.
    python - "$1" <<'EOF'
import base64, os, sys
path = sys.argv[1]
os.makedirs(os.path.dirname(path), exist_ok=True)
tmp = f"{path}.{os.getpid()}.tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as fh:
    fh.write(base64.b64encode(os.urandom(32)).decode())
try:
    os.link(tmp, path)
    print("=" * 72)
    print(f"Watchpost: a new master key was created in {path}.")
    print("It encrypts all stored credentials. BACK IT UP now and keep it apart from the data")
    print("backup: without it, every stored password and API secret must be entered again.")
    print("=" * 72)
except FileExistsError:
    pass
finally:
    os.unlink(tmp)
EOF
}

if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA_DIR"
    if [ "$(stat -c %u:%g "$DATA_DIR")" != "$PUID:$PGID" ]; then
        echo "Watchpost: setting owner of $DATA_DIR to $PUID:$PGID"
        chown -R "$PUID:$PGID" "$DATA_DIR"
    fi
    # Docker creates a missing bind-mount folder as root: hand the folder (not its other files) to PUID:PGID.
    if [ -d /secrets ] && grep -q " /secrets " /proc/self/mountinfo \
        && [ "$(stat -c %u:%g /secrets)" != "$PUID:$PGID" ]; then
        chown "$PUID:$PGID" /secrets 2>/dev/null || true
    fi
    case "$KEY_FILE" in /secrets/master_key|"$DATA_DIR"/master.key) OWN_KEY=1 ;; *) OWN_KEY=0 ;; esac
    if [ "$OWN_KEY" = 1 ] && [ ! -f "$KEY_FILE" ]; then
        make_key "$KEY_FILE"
    fi
    if [ "$OWN_KEY" = 1 ] && [ -f "$KEY_FILE" ]; then
        chown "$PUID:$PGID" "$KEY_FILE"
        chmod 600 "$KEY_FILE"
    fi
    exec setpriv --reuid="$PUID" --regid="$PGID" --clear-groups -- "$@"
fi

# Started as a non-root user (compose "user:"): no ownership changes, only the key.
case "$KEY_FILE" in /secrets/master_key|"$DATA_DIR"/master.key) OWN_KEY=1 ;; *) OWN_KEY=0 ;; esac
if [ "$OWN_KEY" = 1 ] && [ ! -f "$KEY_FILE" ]; then
    make_key "$KEY_FILE"
fi
exec "$@"
