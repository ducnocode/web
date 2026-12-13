#!/usr/bin/env bash
# build.sh — build .dylib bằng clang + iOS SDK (chạy trên macOS hoặc runner macOS)
# Không cần Theos. Kết quả: DeviceSpoof.dylib
set -euo pipefail

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT="${1:-libAppCore.dylib}"

xcrun --sdk iphoneos clang \
  -arch arm64 \
  -miphoneos-version-min=13.0 \
  -isysroot "$SDK" \
  -fobjc-arc -O2 -fvisibility=hidden \
  -dynamiclib \
  -framework Foundation -framework UIKit \
  -install_name @executable_path/DeviceSpoof.dylib \
  -o "$OUT" \
  DeviceSpoof.m fishhook_min.c

codesign -f -s - "$OUT" 2>/dev/null || true
echo "OK -> $OUT"
