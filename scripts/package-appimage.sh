#!/usr/bin/env bash
set -euo pipefail

# Build a portable Linux AppImage for Mord (GNOME & KDE) with bundled `mord` CLI and `amneziawg-go`.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
ARCH="$(uname -m)"
ASSET_ARCH="$ARCH"
if [[ "$ASSET_ARCH" == "aarch64" ]]; then
  ASSET_ARCH="arm64"
fi
VERSION="${MORD_VERSION:-$(awk -F'"' '/^version *= *"/ { print $2; exit }' "$ROOT_DIR/Cargo.toml")}"

if [[ "${MORD_SKIP_BUILD:-0}" != "1" ]]; then
  echo "==> Building Mord v${VERSION} (${ARCH}) release binaries..."
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" -p mord-gui -p mord-cli -p mord-daemon
fi

APPDIR="$DIST_DIR/Mord-${ARCH}.AppDir"
OUT_APPIMAGE="$DIST_DIR/Mord-${VERSION}-${ARCH}.AppImage"

rm -rf "$APPDIR" "$OUT_APPIMAGE" "${OUT_APPIMAGE}.sha256"
mkdir -p \
  "$APPDIR/usr/bin" \
  "$APPDIR/usr/lib/mord" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/metainfo"

install -Dm755 "$ROOT_DIR/target/release/mord-gui" "$APPDIR/usr/bin/mord-gui"
install -Dm755 "$ROOT_DIR/target/release/mord" "$APPDIR/usr/bin/mord"
install -Dm755 "$ROOT_DIR/target/release/mordd" "$APPDIR/usr/bin/mordd"

AWG_BIN="${MORD_BUNDLED_AMNEZIAWG_GO:-}"
if [[ -z "$AWG_BIN" && -x "$DIST_DIR/amneziawg-go-linux-${ASSET_ARCH}" ]]; then
  AWG_BIN="$DIST_DIR/amneziawg-go-linux-${ASSET_ARCH}"
fi
if [[ -n "$AWG_BIN" && -x "$AWG_BIN" ]]; then
  echo "==> Bundling amneziawg-go into AppImage: $AWG_BIN"
  install -Dm755 "$AWG_BIN" "$APPDIR/usr/lib/mord/amneziawg-go"
fi

for sz in 32 64 128 256 512; do
  install -Dm644 "$ROOT_DIR/packaging/icons/linux/mord-${sz}.png" \
    "$APPDIR/usr/share/icons/hicolor/${sz}x${sz}/apps/io.mord.jailer.png"
done

cp "$ROOT_DIR/packaging/icons/linux/mord-256.png" "$APPDIR/io.mord.jailer.png"
ln -sf io.mord.jailer.png "$APPDIR/.DirIcon"

# AppImage desktop entry must use bare executable name (no /usr/local/bin prefix)
sed -e 's|/usr/local/bin/mord-gui|mord-gui|g' "$ROOT_DIR/packaging/linux/io.mord.jailer.desktop" \
  > "$APPDIR/io.mord.jailer.desktop"
cp "$APPDIR/io.mord.jailer.desktop" "$APPDIR/usr/share/applications/io.mord.jailer.desktop"

cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
set -eu
HERE="$(dirname "$(readlink -f "$0")")"
export APPDIR="$HERE"
export PATH="$HERE/usr/bin:$PATH"
export XDG_DATA_DIRS="$HERE/usr/share:${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
exec "$HERE/usr/bin/mord-gui" "$@"
EOF
chmod 755 "$APPDIR/AppRun"

APPIMAGETOOL="${APPIMAGETOOL_BIN:-$(command -v appimagetool || true)}"
if [[ -z "$APPIMAGETOOL" ]]; then
  TOOL_CACHE="$DIST_DIR/appimagetool-${ARCH}.AppImage"
  if [[ ! -x "$TOOL_CACHE" ]]; then
    TOOL_URL="https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH}.AppImage"
    echo "==> Fetching appimagetool from $TOOL_URL..."
    curl -fsSL "$TOOL_URL" -o "$TOOL_CACHE"
    chmod +x "$TOOL_CACHE"
  fi
  APPIMAGETOOL="$TOOL_CACHE"
fi

echo "==> Packing AppImage: $OUT_APPIMAGE"
ARCH="$ARCH" APPIMAGE_EXTRACT_AND_RUN=1 "$APPIMAGETOOL" --no-appstream "$APPDIR" "$OUT_APPIMAGE"
chmod +x "$OUT_APPIMAGE"
rm -rf "$APPDIR"

(cd "$DIST_DIR" && sha256sum "$(basename "$OUT_APPIMAGE")" > "$(basename "$OUT_APPIMAGE").sha256")
echo "==> Portable Linux AppImage ready: $OUT_APPIMAGE"
