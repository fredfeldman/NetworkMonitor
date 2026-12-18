#!/usr/bin/env bash
# Install or update netmon on a Raspberry Pi (Raspberry Pi OS or another Debian).
#
#   sudo ./deploy/pi/install.sh                              install, or update in place
#   sudo ./deploy/pi/install.sh --import-devices FILE.db     also copy device names and
#                                                            decisions from another netmon.db
#
# What it sets up:
#   /opt/netmon            the code (replaced on every run)
#   /var/lib/netmon        data: netmon.db, vendor list (kept)
#   /etc/netmon            settings and the HTTPS certificate (kept)
#   netmon account         runs everything; no login, no sudo
#   netmon-scan.timer      network scan every 15 minutes
#   netmon-web.service     the dashboard, https://<pi>:8765, password protected
#   /usr/local/bin/netmon  command line (netmon devices, netmon trust ..., netmon password)
set -euo pipefail

APP=/opt/netmon
DATA=/var/lib/netmon
ETC=/etc/netmon
SVC_USER=netmon
UNITS=(netmon-scan.service netmon-scan.timer netmon-web.service)
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mWarning: %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }
as_netmon() { runuser -u "$SVC_USER" -- env NETMON_DATA_DIR="$DATA" NETMON_CONFIG="$ETC/netmon.toml" \
                PYTHONDONTWRITEBYTECODE=1 python3 "$@"; }

IMPORT_DB=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --import-devices) IMPORT_DB="${2:?--import-devices needs a file}"; shift 2 ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "Run it with sudo:  sudo $0"
[[ -f "$SRC/netmonitor/scan.py" ]] || die "Run this from a copy of the netmon project (couldn't find $SRC/netmonitor)."
[[ -z "$IMPORT_DB" || -f "$IMPORT_DB" ]] || die "No such file: $IMPORT_DB"
command -v systemctl >/dev/null || die "This installer needs systemd."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
  || die "netmon needs Python 3.11 or newer (Raspberry Pi OS Bookworm or later)."

# --- tools netmon calls (normally already installed)
missing=()
for pair in ip:iproute2 ss:iproute2 ping:iputils-ping openssl:openssl journalctl:systemd; do
  command -v "${pair%%:*}" >/dev/null || missing+=("${pair#*:}")
done
if [[ ${#missing[@]} -gt 0 ]]; then
  say "Installing ${missing[*]}"
  apt-get update -qq && apt-get install -y -qq --no-install-recommends "${missing[@]}"
fi

# --- account
if ! id -u "$SVC_USER" >/dev/null 2>&1; then
  say "Creating the $SVC_USER service account"
  useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi
for g in systemd-journal video; do
  getent group "$g" >/dev/null && usermod -aG "$g" "$SVC_USER"
done

# --- code
say "Installing the code in $APP"
install -d -o root -g root -m 755 "$APP"
rm -rf "$APP/netmonitor" "$APP/docs"
cp -r "$SRC/netmonitor" "$SRC/docs" "$APP/"
cp "$SRC"/{netmon.py,traffic.py,app.py,router.py,netmon.example.toml,README.md,UserManual.md,PLAN.md,LICENSE} "$APP/"
[[ -f "$SRC/netmon.ico" ]] && cp "$SRC/netmon.ico" "$APP/"
find "$APP" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$APP"
chmod -R u=rwX,go=rX "$APP"
install -o root -g root -m 755 "$SRC/deploy/pi/netmon" /usr/local/bin/netmon

# --- data and settings
install -d -o "$SVC_USER" -g "$SVC_USER" -m 750 "$DATA"
install -d -o root -g "$SVC_USER" -m 750 "$ETC" "$ETC/tls"
if [[ ! -f "$ETC/netmon.toml" ]]; then
  say "Writing $ETC/netmon.toml"
  cat > "$ETC/netmon.toml" <<EOF
# netmon settings on this Pi. Every option and its default: $APP/netmon.example.toml
# After changing anything:  sudo systemctl restart netmon-web

[dashboard]
host = "0.0.0.0"            # reachable from your network (sign-in required)
port = 8765
idle_shutdown = 0           # run all the time
tls_cert = "$ETC/tls/cert.pem"
tls_key = "$ETC/tls/key.pem"

[notify]
desktop = false             # no desktop on a Pi; phone alerts come in Phase 6
EOF
  chown root:"$SVC_USER" "$ETC/netmon.toml"
  chmod 640 "$ETC/netmon.toml"
fi

# --- HTTPS certificate (self-signed, for this Pi's names and addresses)
if [[ ! -f "$ETC/tls/cert.pem" ]]; then
  say "Creating an HTTPS certificate for the dashboard"
  host="$(hostname)"
  san="DNS:$host,DNS:$host.local,DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null); do san="$san,IP:$ip"; done
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=$host netmon" -addext "subjectAltName=$san" \
    -keyout "$ETC/tls/key.pem" -out "$ETC/tls/cert.pem" 2>/dev/null
  chown root:"$SVC_USER" "$ETC/tls/key.pem" "$ETC/tls/cert.pem"
  chmod 640 "$ETC/tls/key.pem"
  chmod 644 "$ETC/tls/cert.pem"
fi

# --- services
say "Installing the services"
for u in "${UNITS[@]}"; do
  install -o root -g root -m 644 "$SRC/deploy/pi/systemd/$u" "/etc/systemd/system/$u"
done
systemctl daemon-reload

# --- first-time data
if [[ ! -f "$DATA/manuf" ]]; then
  say "Downloading the device-maker list"
  as_netmon "$APP/netmon.py" update-vendors || warn "couldn't download it now; try later with: netmon update-vendors"
fi
if [[ -n "$IMPORT_DB" ]]; then
  say "Importing device names and decisions from $IMPORT_DB"
  tmp="$DATA/import-$$.db"
  install -o "$SVC_USER" -g "$SVC_USER" -m 600 "$IMPORT_DB" "$tmp"
  as_netmon "$APP/netmon.py" import-devices "$tmp" || warn "the import failed"
  rm -f "$tmp" "$tmp-wal" "$tmp-shm"
fi

# --- dashboard password
password_set() {
  as_netmon -c 'import sys; sys.path.insert(0, "/opt/netmon")
from netmonitor.web import auth; sys.exit(0 if auth.password_set() else 1)'
}
if ! password_set; then
  if [[ -t 0 ]]; then
    say "Choose a password for the dashboard (at least 8 characters)"
    as_netmon "$APP/app.py" set-password || true
  fi
fi

# --- start
systemctl enable --now netmon-scan.timer >/dev/null
if password_set; then
  systemctl enable netmon-web.service >/dev/null 2>&1
  systemctl restart netmon-web.service
  web_ok=1
else
  warn "No dashboard password yet, so the dashboard isn't started. Set one with:  netmon password"
  warn "then start it with:  sudo systemctl enable --now netmon-web"
  web_ok=0
fi
say "Running a first scan in the background (about a minute)"
systemctl start --no-block netmon-scan.service

# --- summary
ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
fp="$(openssl x509 -in "$ETC/tls/cert.pem" -noout -fingerprint -sha256 | cut -d= -f2)"
echo
say "netmon is installed."
if [[ $web_ok -eq 1 ]]; then
  echo "  Dashboard:  https://${ip:-$(hostname)}:8765   (or https://$(hostname).local:8765)"
  echo "  Your browser will warn that the certificate isn't trusted: it is this Pi's own."
  echo "  Check the fingerprint matches, then continue:"
  echo "    $fp"
fi
echo "  Command line:  netmon devices | netmon trust MAC --name \"...\" | netmon password | netmon status"
echo "  Logs:          netmon log -f"
