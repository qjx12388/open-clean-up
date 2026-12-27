#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_DIR="${1:-${REPO_ROOT}/target/bundle}"
APP_NAME="Open Clean Up.app"
APP_DIR="${OUT_DIR}/${APP_NAME}"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
BIN_SRC="${BIN_SRC:-${REPO_ROOT}/target/release/open-clean-up-gui}"
PLIST_SRC="${REPO_ROOT}/crates/ocu-gui/resources/Info.plist"

if [[ "${OCU_SKIP_BUILD:-0}" != "1" ]]; then
    echo "Building open-clean-up-gui (release)..."
    cargo build --release -p ocu-gui --manifest-path "${REPO_ROOT}/Cargo.toml"
fi

if [[ ! -x "${BIN_SRC}" ]]; then
    echo "ERROR: release binary not found at ${BIN_SRC}" >&2
    exit 1
fi

if [[ ! -f "${PLIST_SRC}" ]]; then
    echo "ERROR: Info.plist not found at ${PLIST_SRC}" >&2
    exit 1
fi

rm -rf "${APP_DIR}"
mkdir -p "${MACOS_DIR}"
cp "${BIN_SRC}" "${MACOS_DIR}/open-clean-up-gui"
chmod 755 "${MACOS_DIR}/open-clean-up-gui"
cp "${PLIST_SRC}" "${CONTENTS_DIR}/Info.plist"

echo "Packaged macOS app bundle at: ${APP_DIR}"
ls -lh "${MACOS_DIR}/open-clean-up-gui" "${CONTENTS_DIR}/Info.plist"
