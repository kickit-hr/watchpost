#!/bin/sh
# Watchpost installer for a Linux Docker host.
#
#   curl -fsSL https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy/install.sh | sh
#
# It checks Docker and Compose, creates the install folder, downloads compose.yaml, writes .env
# (host IP and name, owner, time zone, latest release), starts Watchpost and prints the console address.
# Nothing else on the host is changed. Run it again on an existing installation and it stops without changes.
#
# Optional settings, as environment variables in front of "sh":
#   WATCHPOST_DIR=/opt/watchpost        install folder
#   WATCHPOST_VERSION=1.0.1             release to install (default: latest release)
#   WATCHPOST_PUBLIC_HOST=watchpost.example.com,10.0.0.5   host names/IPs used in the browser
#   WATCHPOST_PORT=8765                 console port
#   TZ=Europe/Berlin                    time zone for report schedules (default: the host's)
# Example:  curl -fsSL .../install.sh | WATCHPOST_DIR=/srv/watchpost WATCHPOST_PORT=8080 sh
set -eu

REPO_RAW="https://raw.githubusercontent.com/kickit-hr/watchpost/main/deploy"
REPO_API="https://api.github.com/repos/kickit-hr/watchpost/releases/latest"
DIR="${WATCHPOST_DIR:-/opt/watchpost}"
PORT="${WATCHPOST_PORT:-8765}"

cd / 2>/dev/null || true   # the caller's folder may be gone (e.g. a removed old install folder)

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# --- Privileges: use sudo only where needed --------------------------------------------------------
if [ "$(id -u)" = 0 ]; then SUDO=""; else SUDO="sudo"; fi
need_sudo() { [ -z "$SUDO" ] || command -v sudo >/dev/null 2>&1 || die "sudo is required (or run as root)."; }

# Owner of ./data and ./secrets: the user who runs the installer (also behind sudo).
if [ -n "${SUDO_UID:-}" ] && [ "${SUDO_UID}" != 0 ]; then
    OWNER_UID="$SUDO_UID"; OWNER_GID="${SUDO_GID:-$SUDO_UID}"
elif [ "$(id -u)" != 0 ]; then
    OWNER_UID="$(id -u)"; OWNER_GID="$(id -g)"
else
    OWNER_UID=1000; OWNER_GID=1000
fi

# --- 1. Requirements -------------------------------------------------------------------------------
step "Checking requirements"
command -v curl >/dev/null 2>&1 || die "curl is not installed."
command -v docker >/dev/null 2>&1 || die "Docker is not installed. See https://docs.docker.com/engine/install/"
if docker info >/dev/null 2>&1; then
    DOCKER="docker"
else
    need_sudo
    $SUDO docker info >/dev/null 2>&1 || die "Docker is installed but not running (try: sudo systemctl start docker)."
    DOCKER="$SUDO docker"
fi
$DOCKER compose version >/dev/null 2>&1 \
    || die "Docker Compose v2 is missing (package docker-compose-plugin). See https://docs.docker.com/compose/install/linux/"
case "$(uname -m)" in
    x86_64|amd64|aarch64|arm64) ;;
    *) die "Unsupported CPU architecture $(uname -m); images exist for amd64 and arm64." ;;
esac
say "Docker $($DOCKER version --format '{{.Server.Version}}' 2>/dev/null || echo '?'), Compose $($DOCKER compose version --short 2>/dev/null || echo 'v2')"

if [ -f "$DIR/compose.yaml" ] || [ -f "$DIR/.env" ]; then
    die "$DIR already contains a Watchpost installation. To upgrade, see docs/UPGRADE.md; to reinstall, remove the folder first."
fi
if command -v ss >/dev/null 2>&1 && ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$PORT\$"; then
    die "Port $PORT is already in use. Choose another one: ... | WATCHPOST_PORT=8080 sh"
fi
if command -v timedatectl >/dev/null 2>&1 && timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q no; then
    say "Warning: the system clock is not synchronised (NTP). API sign-ins fail when the clock is off."
fi

# --- 2. Settings -----------------------------------------------------------------------------------
step "Detecting settings"
VERSION="${WATCHPOST_VERSION:-}"
if [ -z "$VERSION" ]; then
    VERSION="$(curl -fsSL "$REPO_API" 2>/dev/null | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -n1)"
    [ -n "$VERSION" ] || { VERSION="latest"; say "Warning: latest release not found, using the 'latest' tag."; }
fi

PUBLIC_HOST="${WATCHPOST_PUBLIC_HOST:-}"
if [ -z "$PUBLIC_HOST" ]; then
    IP="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)"
    [ -n "$IP" ] || IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
    NAME="$(hostname -s 2>/dev/null || hostname)"
    FQDN="$(hostname -f 2>/dev/null || true)"
    PUBLIC_HOST="$IP"
    for h in "$NAME" "$FQDN"; do
        case ",$PUBLIC_HOST," in *",$h,"*) ;; *) [ -n "$h" ] && [ "$h" != localhost ] && PUBLIC_HOST="${PUBLIC_HOST:+$PUBLIC_HOST,}$h" ;; esac
    done
fi
[ -n "$PUBLIC_HOST" ] || die "Could not detect the host address. Set it: ... | WATCHPOST_PUBLIC_HOST=10.0.0.5 sh"

ZONE="${TZ:-}"
[ -n "$ZONE" ] || ZONE="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
[ -n "$ZONE" ] || ZONE="$(cat /etc/timezone 2>/dev/null || true)"
[ -n "$ZONE" ] || ZONE="UTC"
case "$ZONE" in UTC|Etc/UTC) TZ_HINT=1 ;; *) TZ_HINT=0 ;; esac

say "Folder:      $DIR"
say "Version:     $VERSION"
say "Host names:  $PUBLIC_HOST"
say "Port:        $PORT"
say "Time zone:   $ZONE"
[ "$TZ_HINT" = 0 ] || say "             (report schedules run in UTC; for local time: ... | TZ=Europe/Berlin sh, or set TZ in .env)"
say "File owner:  $OWNER_UID:$OWNER_GID"

# --- 3. Files --------------------------------------------------------------------------------------
step "Creating $DIR"
if ! mkdir -p "$DIR" 2>/dev/null; then need_sudo; $SUDO mkdir -p "$DIR"; fi
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$REPO_RAW/compose.yaml" -o "$TMP/compose.yaml" || die "Download of compose.yaml failed."
curl -fsSL "$REPO_RAW/.env.example" -o "$TMP/env" || die "Download of .env.example failed."
sed -e "s|^WATCHPOST_VERSION=.*|WATCHPOST_VERSION=$VERSION|" \
    -e "s|^WATCHPOST_PUBLIC_HOST=.*|WATCHPOST_PUBLIC_HOST=$PUBLIC_HOST|" \
    -e "s|^WATCHPOST_PORT=.*|WATCHPOST_PORT=$PORT|" \
    -e "s|^TZ=.*|TZ=$ZONE|" \
    -e "s|^PUID=.*|PUID=$OWNER_UID|" \
    -e "s|^PGID=.*|PGID=$OWNER_GID|" "$TMP/env" > "$TMP/.env"
mkdir -p "$TMP/data" "$TMP/secrets"
if [ -w "$DIR" ]; then CP=""; else need_sudo; CP="$SUDO"; fi
$CP cp "$TMP/compose.yaml" "$TMP/.env" "$DIR/"
$CP mkdir -p "$DIR/data" "$DIR/secrets"
$CP chmod 600 "$DIR/.env"
$CP chmod 700 "$DIR/secrets"
if [ -n "$CP" ] || [ "$(id -u)" = 0 ]; then
    $CP chown -R "$OWNER_UID:$OWNER_GID" "$DIR"
fi

# --- 4. Start --------------------------------------------------------------------------------------
step "Downloading the image and starting Watchpost"
cd "$DIR"
$DOCKER compose pull --quiet web worker || die "Image download failed (network, proxy or version '$VERSION')."
$DOCKER compose up -d

FIRST_HOST="${PUBLIC_HOST%%,*}"
URL="http://$FIRST_HOST:$PORT"
i=0
until curl -fs -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 45 ]; then
        say "The console does not answer yet. Check the log:  cd $DIR && $DOCKER compose logs web"
        break
    fi
    sleep 2
done

TOKEN=""
for i in 1 2 3 4 5; do
    TOKEN="$($SUDO cat "$DIR/data/setup_token" 2>/dev/null || true)"
    [ -n "$TOKEN" ] && break
    sleep 1
done
[ -n "$TOKEN" ] || TOKEN="(none: users already exist, or see: cd $DIR && $DOCKER compose logs web)"

cat <<EOF

========================================================================
 Watchpost $VERSION is running.

 Console:     $URL
 Setup token: $TOKEN
              Enter it on the first visit to create the first admin.
 Folder:      $DIR
 Master key:  $DIR/secrets/master_key
              Copy it to a safe place NOW, apart from your data backup.
              Without it every stored password and API secret is lost.

 Keep port $PORT on an internal network or VPN (HTTPS: docs/INSTALL.md).
 Other host names: edit WATCHPOST_PUBLIC_HOST in $DIR/.env, then
                   cd $DIR && $DOCKER compose up -d
 Logs:             cd $DIR && $DOCKER compose logs -f web
========================================================================
EOF
