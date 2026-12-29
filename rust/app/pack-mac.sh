#!/bin/bash
# Make "Helper Bot.app" and Helper-Bot-Mac.zip out of the finished program. Runs on a Mac.
# usage: pack-mac.sh PROGRAM VERSION OUT_FOLDER
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
app="$3/Helper Bot.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$3/icon.iconset"
cp "$1" "$app/Contents/MacOS/helperbot"
chmod 755 "$app/Contents/MacOS/helperbot"
for n in 16 32 128 256 512; do
  sips -z $n $n "$here/icon.png" --out "$3/icon.iconset/icon_${n}x${n}.png" >/dev/null
  sips -z $((n * 2)) $((n * 2)) "$here/icon.png" --out "$3/icon.iconset/icon_${n}x${n}@2x.png" >/dev/null
done
iconutil -c icns "$3/icon.iconset" -o "$app/Contents/Resources/icon.icns"
# LSUIElement: it opens in the browser, so it has no window or Dock icon of its own.
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Helper Bot</string>
<key>CFBundleDisplayName</key><string>Helper Bot</string>
<key>CFBundleIdentifier</key><string>com.onrender.helperbot-xe08</string>
<key>CFBundleExecutable</key><string>helperbot</string>
<key>CFBundleIconFile</key><string>icon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$2</string>
<key>CFBundleVersion</key><string>$2</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
# Signed without a paid certificate, so a Mac asks once before opening it.
codesign --force --sign - "$app"
codesign --verify --strict "$app"
ditto -c -k --keepParent "$app" "$3/Helper-Bot-Mac.zip"
