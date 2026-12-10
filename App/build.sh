#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_ROOT="$ROOT/App"
SDK="$(xcrun --show-sdk-path)"
BUILD="$APP_ROOT/build"
APP="$BUILD/Locked Drive.app"
CONTENTS="$APP/Contents"
MACOS="$CONTENTS/MacOS"

echo "SDK: $SDK"
mkdir -p "$MACOS"

swiftc -parse-as-library -O -swift-version 5 \
  -target arm64-apple-macos13.0 \
  -sdk "$SDK" \
  -framework SwiftUI \
  -framework AppKit \
  -framework CryptoKit \
  -framework Security \
  -o "$MACOS/Locked Drive" \
  "$ROOT/LDFKeyFile.swift" \
  "$APP_ROOT"/Sources/*.swift

cp "$APP_ROOT/Info.plist" "$CONTENTS/Info.plist"

/usr/bin/xattr -cr "$APP" 2>/dev/null || true
/usr/sbin/dot_clean -m "$APP" 2>/dev/null || true
if command -v codesign >/dev/null; then
  codesign --force --deep --sign - \
    --identifier com.nickolas.LockedDrive \
    --requirements '=designated => identifier "com.nickolas.LockedDrive"' \
    "$APP"
fi

echo "Built $APP"
