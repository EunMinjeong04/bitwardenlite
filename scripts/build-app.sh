#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/BitwardenLite.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"

ARCH_MODE="host"
for arg in "$@"; do
  case "$arg" in
    --universal)
      ARCH_MODE="universal"
      ;;
    --arm64)
      ARCH_MODE="arm64"
      ;;
    -h|--help)
      echo "Usage: $0 [--arm64 | --universal]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}"

if [[ "${ARCH_MODE}" == "universal" ]]; then
  echo "Building universal binary (arm64 + x86_64)..."
  swift build -c release --arch arm64 --arch x86_64 --package-path "${ROOT_DIR}"
  BIN_DIR="$(swift build -c release --arch arm64 --arch x86_64 --package-path "${ROOT_DIR}" --show-bin-path)"
elif [[ "${ARCH_MODE}" == "arm64" ]]; then
  echo "Building Apple Silicon (arm64) binary..."
  swift build -c release --arch arm64 --package-path "${ROOT_DIR}"
  BIN_DIR="$(swift build -c release --arch arm64 --package-path "${ROOT_DIR}" --show-bin-path)"
else
  echo "Building release binary for host architecture..."
  swift build -c release --package-path "${ROOT_DIR}"
  BIN_DIR="$(swift build -c release --package-path "${ROOT_DIR}" --show-bin-path)"
fi

cp "${BIN_DIR}/BitwardenLite" "${MACOS_DIR}/BitwardenLite"
cp "${BIN_DIR}/bitwarden-lite-host" "${MACOS_DIR}/bitwarden-lite-host"
cp "${ROOT_DIR}/Resources/Info.plist" "${CONTENTS_DIR}/Info.plist"

chmod 755 "${MACOS_DIR}/BitwardenLite" "${MACOS_DIR}/bitwarden-lite-host"

IDENTITY="${CODESIGN_IDENTITY:--}"
echo "Code signing ${APP_BUNDLE} with identity '${IDENTITY}'..."
codesign --force --deep --sign "${IDENTITY}" "${APP_BUNDLE}"

echo "Built ${APP_BUNDLE}"
ls -lh "${MACOS_DIR}"
