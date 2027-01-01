#!/usr/bin/env bash
set -euo pipefail

# Build a production-ready macOS Mord.app bundle and styled DMG installer.
#
# Environment overrides:
#   MORD_TARGET_ARCH             Target macOS arch: arm64 or x86_64 (defaults to host `uname -m`)
#   MORD_CODESIGN_IDENTITY       Signing identity (defaults to "-" ad-hoc signing)
#   MORD_APP_ENTITLEMENTS        Optional entitlements plist for Mord.app (used with System Extension)
#   MORD_APP_PROVISIONING_PROFILE Optional .provisionprofile embedded into Mord.app/Contents/
#   MORD_EMBED_SYSEXT            Optional path to built MordNetworkExtension.systemextension
#   MORD_SKIP_DMG                Set to 1 to build Mord.app only
#   MORD_VERSION                 Override version string (defaults to Cargo.toml workspace version)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
HOST_ARCH="$(uname -m)"
ARCH="${MORD_TARGET_ARCH:-$HOST_ARCH}"
case "$ARCH" in
  arm64|aarch64)
    ARCH="arm64"
    RUST_TARGET="aarch64-apple-darwin"
    ;;
  x86_64)
    ARCH="x86_64"
    RUST_TARGET="x86_64-apple-darwin"
    ;;
  *)
    echo "ERROR: Unsupported MORD_TARGET_ARCH '$ARCH' (expected arm64 or x86_64)" >&2
    exit 1
    ;;
esac
VERSION="${MORD_VERSION:-$(awk -F'"' '/^version *= *"/ { print $2; exit }' "$ROOT_DIR/Cargo.toml")}"
SIGN_ID="${MORD_CODESIGN_IDENTITY:--}"

APP_DIR="$DIST_DIR/Mord.app"
DMG_NAME="Mord-${VERSION}-${ARCH}.dmg"
DMG_PATH="$DIST_DIR/$DMG_NAME"
STAGE_DIR="$DIST_DIR/.dmg-stage"
RW_DMG="$DIST_DIR/.Mord-rw.dmg"

echo "==> Building Mord v${VERSION} (${ARCH} / ${RUST_TARGET}) release binaries..."
if [[ "$ARCH" == "$HOST_ARCH" ]]; then
  (
    cd "$ROOT_DIR/crates/mord-gui"
    dx build --platform desktop --release
  )
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" -p mord-cli
  CLI_BIN="$ROOT_DIR/target/release/mord"
else
  (
    cd "$ROOT_DIR/crates/mord-gui"
    dx build --platform desktop --release --target "$RUST_TARGET"
  )
  cargo build --release --target "$RUST_TARGET" --manifest-path "$ROOT_DIR/Cargo.toml" -p mord-cli
  CLI_BIN="$ROOT_DIR/target/${RUST_TARGET}/release/mord"
fi

DX_APP_DIR="$ROOT_DIR/target/dx/mord-gui/release/macos/Mord.app"
if [[ ! -d "$DX_APP_DIR" ]]; then
  DX_APP_DIR="$(find "$ROOT_DIR/target/dx/mord-gui/release/macos" -maxdepth 1 -name '*.app' -print -quit)"
fi
if [[ -z "${DX_APP_DIR:-}" || ! -d "$DX_APP_DIR" ]]; then
  echo "ERROR: Could not locate built .app bundle under target/dx/mord-gui/release/macos" >&2
  exit 1
fi

echo "==> Assembling $APP_DIR..."
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Helpers" "$APP_DIR/Contents/Resources"

# Copy main GUI binary and bundled assets from dx output
DX_MAIN_BIN="$(find "$DX_APP_DIR/Contents/MacOS" -maxdepth 1 -type f -perm +111 -print -quit)"
cp "$DX_MAIN_BIN" "$APP_DIR/Contents/MacOS/Mord"
chmod +x "$APP_DIR/Contents/MacOS/Mord"

# Copy any dx web/asset resources if present
if [[ -d "$DX_APP_DIR/Contents/Resources" ]]; then
  cp -R "$DX_APP_DIR/Contents/Resources/." "$APP_DIR/Contents/Resources/" 2>/dev/null || true
fi

# Bundle CLI companion binary in Contents/Helpers/mord (avoids case-insensitive collision with MacOS/Mord on APFS)
cp "$CLI_BIN" "$APP_DIR/Contents/Helpers/mord"
chmod +x "$APP_DIR/Contents/Helpers/mord"

# Bundle amneziawg-go helper (supports both AmneziaWG and standard WireGuard offline)
AWG_BIN="${MORD_BUNDLED_AMNEZIAWG_GO:-}"
if [[ -z "$AWG_BIN" && "${MORD_SKIP_AWG_BUILD:-0}" != "1" ]] && command -v go >/dev/null 2>&1; then
  AWG_BIN="$DIST_DIR/amneziawg-go-darwin-${ARCH}"
  if [[ ! -x "$AWG_BIN" ]]; then
    "$ROOT_DIR/scripts/build-amneziawg-go.sh" darwin "$ARCH" "$AWG_BIN" || AWG_BIN=""
  fi
fi
if [[ -n "$AWG_BIN" && -x "$AWG_BIN" ]]; then
  echo "==> Bundling amneziawg-go helper: $AWG_BIN"
  cp "$AWG_BIN" "$APP_DIR/Contents/Helpers/amneziawg-go"
  chmod +x "$APP_DIR/Contents/Helpers/amneziawg-go"
else
  echo "    (amneziawg-go not bundled locally; Mord will lazily download it on first tunnel use)"
fi

# Install Mord.icns and Info.plist
cp "$ROOT_DIR/packaging/icons/Mord.icns" "$APP_DIR/Contents/Resources/Mord.icns"
sed "s/__VERSION__/${VERSION}/g" "$ROOT_DIR/packaging/macos/Info.plist" > "$APP_DIR/Contents/Info.plist"
printf 'APPL????' > "$APP_DIR/Contents/PkgInfo"

# Optional: embed signed MordNetworkExtension.systemextension + provisioning profile
if [[ -n "${MORD_EMBED_SYSEXT:-}" && -d "${MORD_EMBED_SYSEXT}" ]]; then
  echo "==> Embedding System Extension: ${MORD_EMBED_SYSEXT}"
  mkdir -p "$APP_DIR/Contents/Library/SystemExtensions"
  cp -R "$MORD_EMBED_SYSEXT" "$APP_DIR/Contents/Library/SystemExtensions/"
fi
if [[ -n "${MORD_APP_PROVISIONING_PROFILE:-}" && -f "${MORD_APP_PROVISIONING_PROFILE}" ]]; then
  cp "$MORD_APP_PROVISIONING_PROFILE" "$APP_DIR/Contents/embedded.provisionprofile"
fi

# Strip stray resource forks / quarantine attributes before signing
xattr -cr "$APP_DIR" 2>/dev/null || true

echo "==> Code-signing Mord.app (identity: ${SIGN_ID})..."
if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --deep --sign - "$APP_DIR"
else
  # Sign nested helpers and system extensions inside-out before signing the outer bundle
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_DIR/Contents/Helpers/mord"
  if [[ -f "$APP_DIR/Contents/Helpers/amneziawg-go" ]]; then
    codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_DIR/Contents/Helpers/amneziawg-go"
  fi
  if [[ -d "$APP_DIR/Contents/Library/SystemExtensions" ]]; then
    for sysext in "$APP_DIR/Contents/Library/SystemExtensions"/*.systemextension; do
      [[ -d "$sysext" ]] || continue
      codesign --force --options runtime --timestamp \
        --entitlements "$ROOT_DIR/macos/MordNetworkExtension/Entitlements/MordNetworkExtension.entitlements" \
        --sign "$SIGN_ID" "$sysext"
    done
  fi
  ENT_ARGS=()
  if [[ -n "${MORD_APP_ENTITLEMENTS:-}" && -f "${MORD_APP_ENTITLEMENTS}" ]]; then
    ENT_ARGS=(--entitlements "$MORD_APP_ENTITLEMENTS")
  fi
  codesign --force --options runtime --timestamp "${ENT_ARGS[@]}" --sign "$SIGN_ID" "$APP_DIR"
fi
codesign --verify --deep --strict "$APP_DIR"
echo "    Signature verified."

if [[ "${MORD_SKIP_DMG:-0}" == "1" ]]; then
  echo "==> Done: $APP_DIR"
  exit 0
fi

echo "==> Creating styled macOS DMG installer ($DMG_PATH)..."
rm -rf "$STAGE_DIR" "$RW_DMG" "$DMG_PATH" "${DMG_PATH}.sha256"
mkdir -p "$STAGE_DIR/.background"

cp -R "$APP_DIR" "$STAGE_DIR/Mord.app"
ln -s /Applications "$STAGE_DIR/Applications"
cp "$ROOT_DIR/packaging/macos/dmg-background.png" "$STAGE_DIR/.background/background.png"
if [[ -f "$ROOT_DIR/packaging/macos/dmg-background@2x.png" ]]; then
  cp "$ROOT_DIR/packaging/macos/dmg-background@2x.png" "$STAGE_DIR/.background/background@2x.png"
fi

# Create temporary read-write DMG so we can style the Finder window
hdiutil create \
  -volname "Install Mord" \
  -srcfolder "$STAGE_DIR" \
  -fs HFS+ \
  -fsargs "-c c=64,a=16,e=16" \
  -format UDRW \
  -ov \
  "$RW_DMG" >/dev/null

MOUNT_DIR="/Volumes/Install Mord"
# Detach any stale mount with the same name
if [[ -d "$MOUNT_DIR" ]]; then
  hdiutil detach "$MOUNT_DIR" -force >/dev/null 2>&1 || true
fi

ATTACH_OUT="$(hdiutil attach -readwrite -noverify -noautoopen "$RW_DMG")"
DEVICE="$(echo "$ATTACH_OUT" | awk '/\/Volumes\// { print $1; exit }')"
MOUNT_DIR="$(echo "$ATTACH_OUT" | awk -F'\t' '/\/Volumes\// { print $NF; exit }')"

# Set custom volume icon on the mounted DMG
cp "$ROOT_DIR/packaging/icons/Mord.icns" "$MOUNT_DIR/.VolumeIcon.icns"
SetFile -c icnC "$MOUNT_DIR/.VolumeIcon.icns" 2>/dev/null || true
SetFile -a C "$MOUNT_DIR" 2>/dev/null || true

# Apply polished Finder window layout (icon positions, 660x400 window, Eyrie background)
osascript <<APPLESCRIPT || echo "    (Finder styling skipped in headless session; DMG remains valid)"
tell application "Finder"
    tell disk "Install Mord"
        open
        set current view of container window to icon view
        set toolbar visible of container window to false
        set statusbar visible of container window to false
        set the bounds of container window to {180, 160, 840, 560}
        set viewOptions to the icon view options of container window
        set arrangement of viewOptions to not arranged
        set icon size of viewOptions to 112
        set text size of viewOptions to 13
        set background picture of viewOptions to file ".background:background.png"
        set position of item "Mord.app" of container window to {175, 195}
        set position of item "Applications" of container window to {485, 195}
        close
        open
        update without registering applications
        delay 1
        close
    end tell
end tell
APPLESCRIPT

sync
hdiutil detach "$DEVICE" >/dev/null 2>&1 || hdiutil detach "$MOUNT_DIR" -force >/dev/null

# Compress to final read-only UDZO DMG
hdiutil convert "$RW_DMG" -format UDZO -imagekey zlib-level=9 -ov -o "$DMG_PATH" >/dev/null
rm -rf "$STAGE_DIR" "$RW_DMG"

# Sign DMG when using a real Developer ID
if [[ "$SIGN_ID" != "-" ]]; then
  codesign --force --sign "$SIGN_ID" "$DMG_PATH"
fi

(cd "$DIST_DIR" && shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256")

echo ""
echo "==> macOS packaging complete!"
echo "    App Bundle: $APP_DIR"
echo "    Installer:  $DMG_PATH"
echo "    SHA-256:    $(cat "${DMG_PATH}.sha256")"
