#!/usr/bin/env bash
set -euo pipefail

# Build a release tarball installer for Linux (GNOME & KDE).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
ARCH="$(uname -m)"
ASSET_ARCH="$ARCH"
if [[ "$ASSET_ARCH" == "aarch64" ]]; then
  ASSET_ARCH="arm64"
fi
VERSION="${MORD_VERSION:-$(awk -F'"' '/^version *= *"/ { print $2; exit }' "$ROOT_DIR/Cargo.toml")}"
PKG_NAME="mord-${VERSION}-linux-${ARCH}"
STAGE_DIR="$DIST_DIR/$PKG_NAME"
TARBALL="$DIST_DIR/${PKG_NAME}.tar.gz"

if [[ "${MORD_SKIP_BUILD:-0}" != "1" ]]; then
  echo "==> Building Mord v${VERSION} (${ARCH}) Linux release binaries..."
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" -p mord-gui -p mord-cli -p mord-daemon
fi

rm -rf "$STAGE_DIR" "$TARBALL" "${TARBALL}.sha256"
mkdir -p \
  "$STAGE_DIR/bin" \
  "$STAGE_DIR/lib" \
  "$STAGE_DIR/share/applications" \
  "$STAGE_DIR/share/polkit-1/actions" \
  "$STAGE_DIR/systemd"

cp "$ROOT_DIR/target/release/mord-gui" "$STAGE_DIR/bin/"
cp "$ROOT_DIR/target/release/mord" "$STAGE_DIR/bin/"
cp "$ROOT_DIR/target/release/mordd" "$STAGE_DIR/bin/"

# Bundle amneziawg-go helper (supports both AmneziaWG and standard WireGuard offline)
AWG_BIN="${MORD_BUNDLED_AMNEZIAWG_GO:-}"
if [[ -z "$AWG_BIN" && "${MORD_SKIP_AWG_BUILD:-0}" != "1" ]] && command -v go >/dev/null 2>&1; then
  AWG_BIN="$DIST_DIR/amneziawg-go-linux-${ASSET_ARCH}"
  if [[ ! -x "$AWG_BIN" ]]; then
    "$ROOT_DIR/scripts/build-amneziawg-go.sh" linux "$ASSET_ARCH" "$AWG_BIN" || AWG_BIN=""
  fi
fi
if [[ -n "$AWG_BIN" && -x "$AWG_BIN" ]]; then
  echo "==> Bundling amneziawg-go helper: $AWG_BIN"
  cp "$AWG_BIN" "$STAGE_DIR/bin/amneziawg-go"
  chmod +x "$STAGE_DIR/bin/amneziawg-go"
fi

cp "$ROOT_DIR/packaging/linux/mord-tunnel-exec" "$STAGE_DIR/lib/mord-tunnel-exec"
chmod +x "$STAGE_DIR/lib/mord-tunnel-exec"
cp "$ROOT_DIR/packaging/linux/io.mord.jailer.policy" "$STAGE_DIR/share/polkit-1/actions/"
cp "$ROOT_DIR/packaging/linux/io.mord.jailer.desktop" "$STAGE_DIR/share/applications/"
cp "$ROOT_DIR/packaging/linux/mordd.service" "$STAGE_DIR/systemd/"
cp "$ROOT_DIR/packaging/linux/mordd.socket" "$STAGE_DIR/systemd/"
cp "$ROOT_DIR/packaging/linux/install.sh" "$STAGE_DIR/install.sh"
chmod +x "$STAGE_DIR/install.sh"

for sz in 32 64 128 256 512; do
  mkdir -p "$STAGE_DIR/share/icons/hicolor/${sz}x${sz}/apps"
  cp "$ROOT_DIR/packaging/icons/linux/mord-${sz}.png" \
    "$STAGE_DIR/share/icons/hicolor/${sz}x${sz}/apps/io.mord.jailer.png"
done

tar -C "$DIST_DIR" -czf "$TARBALL" "$PKG_NAME"
rm -rf "$STAGE_DIR"
(cd "$DIST_DIR" && sha256sum "$(basename "$TARBALL")" > "$(basename "$TARBALL").sha256")

echo "==> Linux installer archive ready: $TARBALL"
