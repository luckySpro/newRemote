#!/usr/bin/env bash
# 打 Linux 桌面安装包：.deb 与 .AppImage
#   packaging/linux/build.sh <rdesk-agent 程序> <amd64|arm64> <版本号> <输出目录>
# AppImage 需要 appimagetool（未安装时自动下载；设 SKIP_APPIMAGE=1 只打 .deb）。
set -euo pipefail
bin=$1; arch=$2; ver=$3; out=$4
here=$(cd "$(dirname "$0")" && pwd)
icons=$here/../icons
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# ---------- .deb ----------
root=$work/deb
install -Dm755 "$bin" "$root/usr/bin/rdesk-agent"
install -Dm644 "$here/rdesk.desktop" "$root/usr/share/applications/rdesk.desktop"
install -Dm644 "$icons/rdesk-256.png" "$root/usr/share/icons/hicolor/256x256/apps/rdesk.png"
install -Dm644 "$icons/rdesk.png" "$root/usr/share/icons/hicolor/1024x1024/apps/rdesk.png"
size=$(du -sk "$root/usr" | cut -f1)
mkdir -p "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<CTL
Package: rdesk
Version: $ver
Section: net
Priority: optional
Architecture: $arch
Installed-Size: $size
Recommends: xdg-utils, libnotify-bin
Maintainer: rdesk <noreply@rdesk.invalid>
Description: rdesk 远程管理客户端（桌面版）
 跨平台远程桌面与远程终端：本机可被远程管理，也可打开管理控制台远程其它设备。
 从应用菜单打开 rdesk，在浏览器里填写服务器地址与设备注册令牌即可使用。
CTL
# 卸载前结束正在运行的桌面版（只结束 desktop 模式的进程，不动 install 安装的服务）
cat > "$root/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -e
pkill -f '/usr/bin/rdesk-agent desktop' 2>/dev/null || true
exit 0
SH
chmod 755 "$root/DEBIAN/prerm"
dpkg-deb --build --root-owner-group "$root" "$out/rdesk-desktop-linux-$arch.deb"

# ---------- AppImage ----------
if [ "${SKIP_APPIMAGE:-}" = 1 ]; then exit 0; fi
case $arch in amd64) aarch=x86_64 ;; arm64) aarch=aarch64 ;; *) echo "不支持的架构 $arch"; exit 1 ;; esac
app=$work/rdesk.AppDir
install -Dm755 "$bin" "$app/usr/bin/rdesk-agent"
install -Dm644 "$here/rdesk.desktop" "$app/rdesk.desktop"
install -Dm644 "$icons/rdesk-256.png" "$app/rdesk.png"
install -Dm644 "$icons/rdesk-256.png" "$app/usr/share/icons/hicolor/256x256/apps/rdesk.png"
cp "$app/rdesk.png" "$app/.DirIcon"
# 双击 AppImage 不带参数 → rdesk-agent 进入桌面模式；带参数时原样转给 rdesk-agent（可当命令行用）
cat > "$app/AppRun" <<'SH'
#!/bin/sh
here=$(dirname "$(readlink -f "$0")")
exec "$here/usr/bin/rdesk-agent" "$@"
SH
chmod 755 "$app/AppRun"
tool=${APPIMAGETOOL:-}
if [ -z "$tool" ]; then
  tool=$work/appimagetool
  curl -fsSL -o "$tool" "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$aarch.AppImage"
  chmod +x "$tool"
fi
# CI 里通常没有 FUSE：解包后运行
APPIMAGE_EXTRACT_AND_RUN=1 ARCH=$aarch VERSION=$ver "$tool" --no-appstream "$app" "$out/rdesk-desktop-linux-$aarch.AppImage"
