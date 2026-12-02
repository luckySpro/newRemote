#!/usr/bin/env bash
# 打 macOS 桌面安装包：rdesk.app 装进 .dmg（拖到“应用程序”即安装）
#   packaging/macos/build-dmg.sh <rdesk-agent 程序> <arm64|amd64> <版本号> <输出目录>
# 只能在 macOS 上运行（iconutil、codesign、hdiutil）。
# 没有 Developer ID 证书时做 ad-hoc 签名：首次打开需在“系统设置 → 隐私与安全性”点“仍要打开”。
set -euo pipefail
bin=$1; arch=$2; ver=$3; out=$4
here=$(cd "$(dirname "$0")" && pwd)
icons=$here/../icons
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

app=$work/stage/rdesk.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin" "$app/Contents/MacOS/rdesk-agent"
chmod 755 "$app/Contents/MacOS/rdesk-agent"

# 图标
set_=$work/rdesk.iconset
mkdir -p "$set_"
for s in 16 32 128 256 512; do
  sips -z $s $s "$icons/rdesk.png" --out "$set_/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) "$icons/rdesk.png" --out "$set_/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$set_" -o "$app/Contents/Resources/rdesk.icns"

# LSUIElement：不在程序坞显示图标。双击 rdesk.app → rdesk-agent 不带参数 → 桌面模式：
# 把自己放到后台并用浏览器打开本机界面，前台进程随即退出；再次双击 = 再次打开界面。
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>rdesk</string>
  <key>CFBundleDisplayName</key><string>rdesk</string>
  <key>CFBundleIdentifier</key><string>com.rdesk.desktop</string>
  <key>CFBundleExecutable</key><string>rdesk-agent</string>
  <key>CFBundleIconFile</key><string>rdesk</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$ver</string>
  <key>CFBundleVersion</key><string>$ver</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
</dict></plist>
PLIST

codesign --force --deep --sign - --identifier com.rdesk.desktop "$app"
codesign --verify --deep --strict "$app"
ln -s /Applications "$work/stage/Applications"
case $arch in amd64) name=x64 ;; *) name=$arch ;; esac
dmg=$out/rdesk-desktop-macos-$name.dmg
rm -f "$dmg"
hdiutil create -volname "rdesk $ver" -srcfolder "$work/stage" -fs HFS+ -format UDZO -ov "$dmg"
