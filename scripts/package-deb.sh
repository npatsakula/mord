#!/usr/bin/env bash
set -euo pipefail

# Build a native Debian/Ubuntu `.deb` package for Mord (GUI, CLI, mordd daemon, Polkit, systemd).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
UNAME_ARCH="$(uname -m)"
VERSION="${MORD_VERSION:-$(awk -F'"' '/^version *= *"/ { print $2; exit }' "$ROOT_DIR/Cargo.toml")}"

case "$UNAME_ARCH" in
  x86_64|amd64)
    DEB_ARCH="amd64"
    ASSET_ARCH="x86_64"
    ;;
  aarch64|arm64)
    DEB_ARCH="arm64"
    ASSET_ARCH="arm64"
    ;;
  *)
    echo "Unsupported architecture for .deb packaging: $UNAME_ARCH" >&2
    exit 1
    ;;
esac

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required to build .deb packages." >&2
  exit 1
fi

if [[ "${MORD_SKIP_BUILD:-0}" != "1" ]]; then
  echo "==> Building Mord v${VERSION} (${DEB_ARCH}) release binaries..."
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" -p mord-gui -p mord-cli -p mord-daemon
fi

STAGE_DIR="$DIST_DIR/deb-stage-${DEB_ARCH}"
DEB_PATH="$DIST_DIR/mord_${VERSION}_${DEB_ARCH}.deb"

rm -rf "$STAGE_DIR" "$DEB_PATH" "${DEB_PATH}.sha256"
mkdir -p \
  "$STAGE_DIR/DEBIAN" \
  "$STAGE_DIR/usr/bin" \
  "$STAGE_DIR/usr/lib/mord" \
  "$STAGE_DIR/usr/share/applications" \
  "$STAGE_DIR/usr/share/polkit-1/actions" \
  "$STAGE_DIR/lib/systemd/system"

BIN_DIR="${MORD_BIN_DIR:-$ROOT_DIR/target/release}"

install -Dm755 "$BIN_DIR/mord-gui" "$STAGE_DIR/usr/bin/mord-gui"
install -Dm755 "$BIN_DIR/mord" "$STAGE_DIR/usr/bin/mord"
install -Dm755 "$BIN_DIR/mordd" "$STAGE_DIR/usr/bin/mordd"
install -Dm755 "$ROOT_DIR/packaging/linux/mord-tunnel-exec" "$STAGE_DIR/usr/lib/mord/mord-tunnel-exec"

AWG_BIN="${MORD_BUNDLED_AMNEZIAWG_GO:-}"
if [[ -z "$AWG_BIN" && -x "$DIST_DIR/amneziawg-go-linux-${ASSET_ARCH}" ]]; then
  AWG_BIN="$DIST_DIR/amneziawg-go-linux-${ASSET_ARCH}"
fi
if [[ -n "$AWG_BIN" && -x "$AWG_BIN" ]]; then
  echo "==> Bundling amneziawg-go into .deb: $AWG_BIN"
  install -Dm755 "$AWG_BIN" "$STAGE_DIR/usr/lib/mord/amneziawg-go"
fi

install -Dm644 "$ROOT_DIR/packaging/linux/io.mord.jailer.policy" \
  "$STAGE_DIR/usr/share/polkit-1/actions/io.mord.jailer.policy"

# Rewrite /usr/local/bin -> /usr/bin for FHS Debian packaging
sed 's|/usr/local/bin/|/usr/bin/|g' "$ROOT_DIR/packaging/linux/io.mord.jailer.desktop" \
  > "$STAGE_DIR/usr/share/applications/io.mord.jailer.desktop"
chmod 644 "$STAGE_DIR/usr/share/applications/io.mord.jailer.desktop"

sed 's|/usr/local/bin/|/usr/bin/|g' "$ROOT_DIR/packaging/linux/mordd.service" \
  > "$STAGE_DIR/lib/systemd/system/mordd.service"
chmod 644 "$STAGE_DIR/lib/systemd/system/mordd.service"
install -Dm644 "$ROOT_DIR/packaging/linux/mordd.socket" \
  "$STAGE_DIR/lib/systemd/system/mordd.socket"

for sz in 32 64 128 256 512; do
  install -Dm644 "$ROOT_DIR/packaging/icons/linux/mord-${sz}.png" \
    "$STAGE_DIR/usr/share/icons/hicolor/${sz}x${sz}/apps/io.mord.jailer.png"
done

INSTALLED_SIZE="$(du -sk "$STAGE_DIR/usr" "$STAGE_DIR/lib" | awk '{ s += $1 } END { print s }')"

cat > "$STAGE_DIR/DEBIAN/control" <<EOF
Package: mord
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: Mord Maintainers <https://github.com/npatsakula/mord>
Homepage: https://github.com/npatsakula/mord
Depends: libc6, libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, libayatana-appindicator3-1 | libappindicator3-1, nftables, iproute2, polkitd | policykit-1
Recommends: systemd
Description: Per-application network interface, VPN, and proxy jailer for GNOME & KDE
 Mord cages individual desktop or CLI applications to specific network
 interfaces, WireGuard / AmneziaWG tunnels, or HTTP/SOCKS5 proxies with
 per-app split routing, kill-switch sealing, and interface-bound DNS
 via Linux cgroup v2 and nftables.
EOF

cat > "$STAGE_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  gtk-update-icon-cache -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now mordd.socket mordd.service >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF

cat > "$STAGE_DIR/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now mordd.service mordd.socket >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF

cat > "$STAGE_DIR/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
gtk-update-icon-cache -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF

chmod 755 "$STAGE_DIR/DEBIAN/postinst" "$STAGE_DIR/DEBIAN/prerm" "$STAGE_DIR/DEBIAN/postrm"

mkdir -p "$DIST_DIR"
dpkg-deb --build --root-owner-group "$STAGE_DIR" "$DEB_PATH"
rm -rf "$STAGE_DIR"

(cd "$DIST_DIR" && sha256sum "$(basename "$DEB_PATH")" > "$(basename "$DEB_PATH").sha256")
echo "==> Debian/Ubuntu package ready: $DEB_PATH"
