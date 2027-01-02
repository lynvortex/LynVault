#!/usr/bin/env bash
# 组装 LynVault_<版本>_amd64.deb（在 WSL Ubuntu-22.04 内运行；3.2.0：wry+tao 壳）
# 3.2.0：Tauri bundler 已移除，结构沿用 2.8.2 手工组装；运行时仍依赖
# webkit2gtk-4.1 + gtk3（wry 的 Linux WebView 后端）
#
# 3.0.1（#39 修复）：
# - 版本号从 desktop/Cargo.toml 读取（3.2.0 起取代 tauri.conf.json）；
# - SRC 取脚本自身所在目录（旧实现指向旧检出 "LynVault 3.0.0"，产出自
#   过期源码）；
# - STAGE 改 mktemp -d（旧固定 /tmp/deb-stage 在多用户环境可被预置符号
#   链接/抢占），退出时自动清理；
# - BIN 可用环境变量 LYNVAULT_BIN 覆盖。
# 3.3.0：产物文件名、安装二进制与桌面项统一为 LynVault；Debian Policy 要求
# control 的 Package 字段只能小写，故保留 lyn-vault；补附许可证文件。
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${LYNVAULT_BIN:-/root/lynv-target/release/LynVault}"

# 3.2.0：版本号单一来源 = desktop/Cargo.toml 的 [package].version
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$SRC/desktop/Cargo.toml" | head -1)"
if [ -z "$VERSION" ]; then
    echo "错误：无法从 desktop/Cargo.toml 解析版本号" >&2
    exit 1
fi

STAGE="$(mktemp -d)"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

mkdir -p "$STAGE/DEBIAN" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/doc/lyn-vault" \
    "$STAGE/usr/share/mime/packages" \
    "$STAGE/usr/share/icons/hicolor/32x32/apps" \
    "$STAGE/usr/share/icons/hicolor/128x128/apps" \
    "$STAGE/usr/share/icons/hicolor/256x256@2/apps" \
    "$STAGE/usr/share/icons/hicolor/32x32/mimetypes" \
    "$STAGE/usr/share/icons/hicolor/128x128/mimetypes"

# 二进制
install -m 755 "$BIN" "$STAGE/usr/bin/LynVault"

# desktop / mime / 许可证
install -m 644 "$SRC/desktop/linux/lynvault.desktop" "$STAGE/usr/share/applications/LynVault.desktop"
install -m 644 "$SRC/desktop/linux/lynvault-mime.xml" "$STAGE/usr/share/mime/packages/lynvault.xml"
install -m 644 "$SRC/LICENSE" "$STAGE/usr/share/doc/lyn-vault/copyright"

# 图标
cp "$SRC/desktop/icons/32x32.png"       "$STAGE/usr/share/icons/hicolor/32x32/apps/LynVault.png"
cp "$SRC/desktop/icons/128x128.png"     "$STAGE/usr/share/icons/hicolor/128x128/apps/LynVault.png"
cp "$SRC/desktop/icons/128x128@2x.png"  "$STAGE/usr/share/icons/hicolor/256x256@2/apps/LynVault.png"
cp "$SRC/desktop/icons/32x32.png"       "$STAGE/usr/share/icons/hicolor/32x32/mimetypes/application-x-lynvault-vault.png"
cp "$SRC/desktop/icons/128x128.png"     "$STAGE/usr/share/icons/hicolor/128x128/mimetypes/application-x-lynvault-vault.png"

# control（3.2.0：wry Linux 后端仍需要 webkit2gtk-4.1 + gtk3；3.2.0 起文件密钥二因子无需 pcsclite）
INSTALLED_KB=$(du -sk "$STAGE/usr" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: lyn-vault
Version: $VERSION
Architecture: amd64
Installed-Size: $INSTALLED_KB
Maintainer: lynvortex
Priority: optional
Depends: libwebkit2gtk-4.1-0, libgtk-3-0
Description: LynVault - anti-forensic encrypted vault
 Anti-forensic encrypted file vault built with wry/tao and Rust.
EOF

# md5sums（dpkg-deb 惯例：相对包根的 usr/ 路径）
cd "$STAGE"
find usr -type f -exec md5sum {} \; > DEBIAN/md5sums

# 权限与构建
find "$STAGE" -type d -exec chmod 755 {} \;
chmod 644 "$STAGE/DEBIAN/control" "$STAGE/DEBIAN/md5sums" \
    "$STAGE/usr/share/applications/LynVault.desktop" \
    "$STAGE/usr/share/mime/packages/lynvault.xml" \
    "$STAGE/usr/share/doc/lyn-vault/copyright"

OUT="$SRC/LynVault_${VERSION}_amd64.deb"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT"
dpkg-deb --info "$OUT" | head -12
echo "=== DONE: $OUT ==="
