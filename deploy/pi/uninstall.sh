#!/usr/bin/env bash
# Remove netmon from the Pi.
#
#   sudo ./deploy/pi/uninstall.sh            remove the services and code; keep data and settings
#   sudo ./deploy/pi/uninstall.sh --purge    also delete the data, settings and netmon account
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run it with sudo: sudo $0" >&2; exit 1; }
PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1

for u in netmon-scan.timer netmon-scan.service netmon-web.service; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$u"
done
systemctl daemon-reload
rm -rf /opt/netmon /usr/local/bin/netmon
echo "netmon's services and code are removed."

if [[ $PURGE -eq 1 ]]; then
  rm -rf /var/lib/netmon /etc/netmon
  userdel netmon 2>/dev/null || true
  echo "Data, settings and the netmon account are deleted too."
else
  echo "Your data (/var/lib/netmon) and settings (/etc/netmon) are kept. Use --purge to delete them."
fi
