#!/usr/bin/env bash
# inject_ipa.sh — chèn dylib vào IPA rồi ký lại (chạy trên macOS)
# Dùng: ./inject_ipa.sh TikTok_decrypted.ipa DeviceSpoof.dylib TikTok_spoof.ipa "iPhone Developer: xxx (TEAMID)"
set -euo pipefail

IPA_IN="${1:?input ipa}"
DYLIB="${2:?dylib}"
IPA_OUT="${3:?output ipa}"
IDENTITY="${4:--}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

unzip -qo "$IPA_IN" -d "$work/app"
APP="$(find "$work/app/Payload" -maxdepth 1 -name '*.app' | head -1)"
BIN="$APP/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"

cp "$DYLIB" "$APP/Frameworks/" 2>/dev/null || cp "$DYLIB" "$APP/"

# insert_dylib: brew install insert_dylib  (hoặc tự build)
if command -v insert_dylib >/dev/null; then
  insert_dylib --strip-codesig --inplace \
    "@executable_path/Frameworks/$(basename "$DYLIB")" "$BIN"
else
  echo "!! thiếu insert_dylib (brew install insert_dylib) — hoặc dùng ESign/Azule trên máy"
  exit 1
fi

find "$APP" -name '*.dylib' -exec codesign -f -s "$IDENTITY" {} \;
codesign -f -s "$IDENTITY" --entitlements <(codesign -d --entitlements :- "$BIN" 2>/dev/null) "$BIN" 2>/dev/null \
  || codesign -f -s "$IDENTITY" "$BIN"
codesign -f -s "$IDENTITY" "$APP"

(cd "$work/app" && zip -qr "$OLDPWD/$IPA_OUT" Payload)
echo "OK -> $IPA_OUT"
