#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0}"
ARCH="${2:-$(uname -m)}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="GitEasy"
APP_BUNDLE="${ROOT_DIR}/dist/${APP_NAME}.app"

cd "${ROOT_DIR}"
cargo build --release

rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

cp "${ROOT_DIR}/target/release/giteasy" "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
chmod +x "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleIdentifier</key>
    <string>com.giteasy.app</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleExecutable</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

mkdir -p "${ROOT_DIR}/dist"
ZIP_OUT="${ROOT_DIR}/dist/${APP_NAME}-v${VERSION}-macos-${ARCH}.zip"
rm -f "${ZIP_OUT}"
(cd "${ROOT_DIR}/dist" && zip -r "${ZIP_OUT}" "${APP_NAME}.app")

echo "Built macOS bundle: ${ZIP_OUT}"
