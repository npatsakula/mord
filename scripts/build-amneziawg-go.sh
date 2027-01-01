#!/usr/bin/env bash
set -euo pipefail

# Build a static, zero-dependency `amneziawg-go` binary (supports BOTH standard WireGuard
# and AmneziaWG v1.x–v3.1) for a target OS/arch, plus a SHA-256 checksum file.
#
# Usage:
#   ./scripts/build-amneziawg-go.sh <darwin|linux> <arm64|x86_64|aarch64> <output-path>
#
# Environment overrides:
#   AMNEZIAWG_GO_REF   Git branch/tag/commit in amnezia-vpn/amneziawg-go (default: master)

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 <darwin|linux> <arm64|x86_64|aarch64> <output-path>" >&2
  exit 1
fi

TARGET_OS="$1"
TARGET_ARCH="$2"
OUT_PATH="$3"
REF="${AMNEZIAWG_GO_REF:-master}"

case "$TARGET_ARCH" in
  arm64|aarch64) GOARCH="arm64" ;;
  x86_64|amd64)  GOARCH="amd64" ;;
  *)
    echo "ERROR: Unsupported arch '$TARGET_ARCH'" >&2
    exit 1
    ;;
esac

case "$TARGET_OS" in
  darwin|macos) GOOS="darwin" ;;
  linux)        GOOS="linux" ;;
  *)
    echo "ERROR: Unsupported OS '$TARGET_OS'" >&2
    exit 1
    ;;
esac

if ! command -v go >/dev/null 2>&1; then
  echo "ERROR: Go toolchain ('go') is required to build amneziawg-go from source." >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_PATH")"
ABS_OUT="$(cd "$(dirname "$OUT_PATH")" && pwd)/$(basename "$OUT_PATH")"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mord-awg-build.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "==> Cloning amnezia-vpn/amneziawg-go (${REF})..."
git clone --depth 1 --branch "$REF" https://github.com/amnezia-vpn/amneziawg-go.git "$WORK_DIR/src"

echo "==> Building amneziawg-go (${GOOS}/${GOARCH}) -> ${ABS_OUT}..."
(
  cd "$WORK_DIR/src"
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
    go build -trimpath -ldflags="-s -w" -o "$ABS_OUT" .
)
chmod 755 "$ABS_OUT"

if command -v shasum >/dev/null 2>&1; then
  (cd "$(dirname "$ABS_OUT")" && shasum -a 256 "$(basename "$ABS_OUT")" > "$(basename "$ABS_OUT").sha256")
else
  (cd "$(dirname "$ABS_OUT")" && sha256sum "$(basename "$ABS_OUT")" > "$(basename "$ABS_OUT").sha256")
fi

echo "==> Built: $ABS_OUT ($(du -h "$ABS_OUT" | awk '{print $1}'))"
echo "    SHA-256: $(cat "${ABS_OUT}.sha256")"
