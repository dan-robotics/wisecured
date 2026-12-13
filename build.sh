#!/bin/zsh
# build.sh — builds WiSecured as an .app and a drag-to-install DMG.
#
# HOW TO RUN (from the project folder):
#   ./build.sh            → dist/<version>-<timestamp>/WiSecured.app + dist/WiSecured-<version>-<timestamp>.dmg
#   ./build.sh --help
#
# Builds one Universal app (Apple Silicon + Intel). Uses only built-in tools: swift, lipo, iconutil,
# codesign (ad-hoc, hardened runtime, not notarized), hdiutil.
# Never deletes anything: every build gets its own fresh folder and a uniquely named DMG.
# First open on another Mac: System Settings › Privacy & Security › Open Anyway.

set -euo pipefail

VERSION="0.6.0"
BUNDLE_ID="io.github.dan-robotics.WiSecured"
NAME="WiSecured"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

cd "$(dirname "$0")"
STAMP="$(date +%Y%m%d-%H%M%S)"
DIR="dist/${VERSION}-${STAMP}"
APP="${DIR}/${NAME}.app"
DMG="dist/${NAME}-${VERSION}-${STAMP}.dmg"
STAGING=".build/dmg-staging/${STAMP}"
mkdir -p "${DIR}" Resources

# App icon, redrawn only when the drawing code changes.
if [[ ! -f Resources/AppIcon.icns || tools/make-icon.swift -nt Resources/AppIcon.icns ]]; then
  echo "▶ drawing app icon"
  swift tools/make-icon.swift .build/icon/AppIcon.iconset
  iconutil -c icns .build/icon/AppIcon.iconset -o Resources/AppIcon.icns
fi

# Universal binary (0.5.1): Apple Silicon (arm64) + Intel (x86_64), joined with lipo.
echo "▶ 1/4  swift build (release, Apple Silicon + Intel)"
swift build -c release --product WiSecured --triple arm64-apple-macosx15.0 --scratch-path .build/arm64
swift build -c release --product WiSecured --triple x86_64-apple-macosx15.0 --scratch-path .build/x86_64
ARM="$(swift build -c release --product WiSecured --triple arm64-apple-macosx15.0 --scratch-path .build/arm64 --show-bin-path)/WiSecured"
INTEL="$(swift build -c release --product WiSecured --triple x86_64-apple-macosx15.0 --scratch-path .build/x86_64 --show-bin-path)/WiSecured"
[[ -f "${INTEL}" ]] || INTEL="$(find .build/x86_64 -type f -path '*Release/WiSecured' | head -1)"
[[ -f "${ARM}" ]] || ARM="$(find .build/arm64 -type f -path '*Release/WiSecured' | head -1)"
BIN=".build/universal-${STAMP}/WiSecured"
mkdir -p "$(dirname "${BIN}")"
lipo -create "${ARM}" "${INTEL}" -output "${BIN}"
lipo -info "${BIN}"

echo "▶ 2/4  assemble ${APP}"
mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Resources"
cp -f Resources/AppIcon.icns "${APP}/Contents/Resources/AppIcon.icns"
cp -f "${BIN}" "${APP}/Contents/MacOS/${NAME}"
cat > "${APP}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>${NAME}</string>
  <key>CFBundleDisplayName</key><string>${NAME}</string>
  <key>CFBundleIdentifier</key><string>${BUNDLE_ID}</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleExecutable</key><string>${NAME}</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${STAMP}</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>LSUIElement</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSLocationUsageDescription</key><string>macOS only shows Wi-Fi network names and security types to apps with Location permission. WiSecured never uses or stores your location.</string>
  <key>NSLocationWhenInUseUsageDescription</key><string>macOS only shows Wi-Fi network names and security types to apps with Location permission. WiSecured never uses or stores your location.</string>
  <key>NSLocalNetworkUsageDescription</key><string>WiSecured asks your network's own DNS server and reads your router's address to check that nothing is tampering with your connection. It never scans or contacts other devices.</string>
  <key>NSHumanReadableCopyright</key><string>Daniel Andries</string>
</dict>
</plist>
PLIST

echo "▶ 3/4  ad-hoc codesign"
# Hardened runtime (0.5.1): blocks code injection into the app; Location then needs an entitlement.
ENTS=".build/entitlements-${STAMP}.plist"
mkdir -p .build
cat > "${ENTS}" <<'ENTS_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.personal-information.location</key><true/>
</dict></plist>
ENTS_EOF
codesign --force --sign - --timestamp=none --options runtime --entitlements "${ENTS}" "${APP}"
codesign --verify --verbose=1 "${APP}"

echo "▶ 4/4  DMG → ${DMG}"
mkdir -p "${STAGING}"
ditto "${APP}" "${STAGING}/${NAME}.app"
ln -sf /Applications "${STAGING}/Applications"
hdiutil create -volname "${NAME}" -srcfolder "${STAGING}" -format UDZO -fs HFS+ "${DMG}" >/dev/null

echo ""
echo "✔ Built:"
echo "   App: ${APP}"
echo "   DMG: ${DMG}"
