#!/usr/bin/env bash
set -euo pipefail

# Install Mord (GUI, CLI, mordd daemon, Polkit policy, GNOME/KDE desktop entry, and hicolor icons) on Linux.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "Please run with sudo: sudo $0" >&2
  exit 1
fi

echo "==> Installing Mord binaries to /usr/local/bin..."
install -Dm755 "$SCRIPT_DIR/bin/mord-gui" /usr/local/bin/mord-gui
install -Dm755 "$SCRIPT_DIR/bin/mord" /usr/local/bin/mord
install -Dm755 "$SCRIPT_DIR/bin/mordd" /usr/local/bin/mordd
if [[ -f "$SCRIPT_DIR/bin/amneziawg-go" ]]; then
  install -Dm755 "$SCRIPT_DIR/bin/amneziawg-go" /usr/local/lib/mord/amneziawg-go
fi
if [[ -f "$SCRIPT_DIR/lib/mord-tunnel-exec" ]]; then
  install -Dm755 "$SCRIPT_DIR/lib/mord-tunnel-exec" /usr/local/lib/mord/mord-tunnel-exec
fi

echo "==> Installing Polkit policy for GNOME / KDE authentication prompts..."
if [[ -f "$SCRIPT_DIR/share/polkit-1/actions/io.mord.jailer.policy" ]]; then
  install -Dm644 "$SCRIPT_DIR/share/polkit-1/actions/io.mord.jailer.policy" \
    /usr/share/polkit-1/actions/io.mord.jailer.policy
fi

echo "==> Installing GNOME / KDE desktop entry and hicolor icons..."
install -Dm644 "$SCRIPT_DIR/share/applications/io.mord.jailer.desktop" \
  /usr/share/applications/io.mord.jailer.desktop

for sz in 32 64 128 256 512; do
  install -Dm644 "$SCRIPT_DIR/share/icons/hicolor/${sz}x${sz}/apps/io.mord.jailer.png" \
    "/usr/share/icons/hicolor/${sz}x${sz}/apps/io.mord.jailer.png"
done

gtk-update-icon-cache -f /usr/share/icons/hicolor 2>/dev/null || true
update-desktop-database /usr/share/applications 2>/dev/null || true

echo "==> Installing and enabling mordd systemd socket + service..."
install -Dm644 "$SCRIPT_DIR/systemd/mordd.socket" /etc/systemd/system/mordd.socket
install -Dm644 "$SCRIPT_DIR/systemd/mordd.service" /etc/systemd/system/mordd.service
systemctl daemon-reload
systemctl enable --now mordd.socket mordd.service

echo ""
echo "==> Mord installed! Launch from GNOME/KDE app launcher or run: mord-gui"
echo "    Stream daemon logs: journalctl -u mordd -f"
echo "    Stream GUI logs:    journalctl -t mord-gui -f"
