#!/usr/bin/env bash
# 组装 LynVault_<版本>_1.x86_64.rpm（在 WSL Ubuntu-22.04 内运行，需 `apt install rpm`）
# 与 build-deb.sh 同一套载荷：二进制 + 桌面项 + MIME + 图标，差异仅在于
# 目标包格式（Fedora / RHEL / openSUSE）。
#
# 3.2.0：Tauri bundler / tauri-cli 已彻底移除，统一由本脚本手工组装 rpm。
# 3.3.0：包名与安装路径统一为 LynVault（RPM Name 允许大写）。
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${LYNVAULT_BIN:-/root/lynv-target/release/LynVault}"

# 3.2.0：版本号单一来源 = desktop/Cargo.toml 的 [package].version
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$SRC/desktop/Cargo.toml" | head -1)"
if [ -z "$VERSION" ]; then
    echo "错误：无法从 desktop/Cargo.toml 解析版本号" >&2
    exit 1
fi
[ -x "$BIN" ] || { echo "错误：二进制不存在或不可执行：$BIN" >&2; exit 1; }

TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT
ROOT="$TOP/root"

install -d -m 755 \
    "$ROOT/usr/bin" \
    "$ROOT/usr/share/applications" \
    "$ROOT/usr/share/mime/packages" \
    "$ROOT/usr/share/licenses/LynVault" \
    "$ROOT/usr/share/icons/hicolor/32x32/apps" \
    "$ROOT/usr/share/icons/hicolor/128x128/apps" \
    "$ROOT/usr/share/icons/hicolor/256x256@2/apps" \
    "$ROOT/usr/share/icons/hicolor/32x32/mimetypes" \
    "$ROOT/usr/share/icons/hicolor/128x128/mimetypes"

install -m 755 "$BIN" "$ROOT/usr/bin/LynVault"
install -m 644 "$SRC/desktop/linux/lynvault.desktop" "$ROOT/usr/share/applications/LynVault.desktop"
install -m 644 "$SRC/desktop/linux/lynvault-mime.xml" "$ROOT/usr/share/mime/packages/lynvault.xml"
install -m 644 "$SRC/LICENSE" "$ROOT/usr/share/licenses/LynVault/LICENSE"
install -m 644 "$SRC/desktop/icons/32x32.png"      "$ROOT/usr/share/icons/hicolor/32x32/apps/LynVault.png"
install -m 644 "$SRC/desktop/icons/128x128.png"    "$ROOT/usr/share/icons/hicolor/128x128/apps/LynVault.png"
install -m 644 "$SRC/desktop/icons/128x128@2x.png" "$ROOT/usr/share/icons/hicolor/256x256@2/apps/LynVault.png"
install -m 644 "$SRC/desktop/icons/32x32.png"      "$ROOT/usr/share/icons/hicolor/32x32/mimetypes/application-x-lynvault-vault.png"
install -m 644 "$SRC/desktop/icons/128x128.png"    "$ROOT/usr/share/icons/hicolor/128x128/mimetypes/application-x-lynvault-vault.png"

# 运行时依赖不在此手写包名：rpm 的自动依赖生成器会按二进制的 NEEDED  soname
# 生成要求（libwebkit2gtk-4.1.so.0 / libgtk-3.so.0 等），
# 由各发行版自行解析提供者，比手写 webkit2gtk4.1 / gtk3 更不容易装错。
cat > "$TOP/LynVault.spec" <<EOF
%global debug_package %{nil}
%define buildroot %{_topdir}/BUILDROOT/%{name}-%{version}-%{release}.%{_arch}

Name:           LynVault
Version:        $VERSION
Release:        1
Summary:        LynVault - anti-forensic encrypted vault
License:        Apache-2.0
URL:            https://github.com/Lynvortex/LynVault

%description
Anti-forensic encrypted file vault built with wry/tao and Rust.
AES-256-GCM + Argon2id, plausible-deniability partitions, DoD 5220.22-M
7-pass secure deletion, in-vault preview without writing plaintext to disk.

%prep

%build

%install
mkdir -p "%{buildroot}"
cp -a "$ROOT/." "%{buildroot}/"

%files
%defattr(-,root,root,-)
/usr/bin/LynVault
/usr/share/applications/LynVault.desktop
/usr/share/mime/packages/lynvault.xml
/usr/share/licenses/LynVault/LICENSE
/usr/share/icons/hicolor/32x32/apps/LynVault.png
/usr/share/icons/hicolor/128x128/apps/LynVault.png
/usr/share/icons/hicolor/256x256@2/apps/LynVault.png
/usr/share/icons/hicolor/32x32/mimetypes/application-x-lynvault-vault.png
/usr/share/icons/hicolor/128x128/mimetypes/application-x-lynvault-vault.png
EOF

mkdir -p "$TOP/rpm"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
cp "$TOP/LynVault.spec" "$TOP/rpm/SPECS/LynVault.spec"
rpmbuild -bb --noclean "$TOP/rpm/SPECS/LynVault.spec" --define "_topdir $TOP/rpm" >/dev/null

RPM="$(find "$TOP/rpm/RPMS" -name "LynVault-*.rpm" | head -1)"
[ -n "$RPM" ] || { echo "错误：rpmbuild 未产出 .rpm" >&2; exit 1; }
OUT="$SRC/LynVault-${VERSION}-1.x86_64.rpm"
cp "$RPM" "$OUT"
echo "=== 包信息 ==="
rpm -qpi "$OUT"
echo "=== 依赖 ==="
rpm -qpR "$OUT" | grep -v "^rpmlib" || true
echo "=== DONE: $OUT ==="
