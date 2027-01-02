# LynVault 3.3.3

抗取证加密保险柜 —— 单文件 `.lyt`、伪装分区、零明文落盘的桌面端加密文件管理系统。

## 核心能力

- **加密**：AES-256-GCM + Argon2id（64 MiB / 3 轮）+ HKDF-SHA512；v6 按 4 MiB 分块流式加解密，单文件上限 1 TiB，内存恒定约 4 MiB
- **伪装分区**：单柜最多 8 个独立分区，不同密码进入不同分区，未使用条目随机填充；支持胁迫密码（不可逆元数据级销毁，含演练模式）
- **二因子**：可选文件密钥（任意本地文件，不依赖硬件密钥）；支持一键生成 64 字节随机密钥文件
- **文件管理**：虚拟目录、批量导入 / 提取、拖放、文件夹递归导入、移动 / 重命名、文件名与文本内容搜索（3.3.3 起支持 UTF-16 文本）、全库完整性体检、碎片整理；拖出到资源管理器前经独立原生确认框授权（3.3.3，每会话确认一次），临时明文在目标读取完成后安全擦除
- **零明文预览**：图片、文本（可编辑并原子写回）、Office / 加密 Office、音视频 Range 流式播放，全程不解密到磁盘
- **会话保护**：空闲自动锁定、锁屏 / 睡眠 / 注销自动关柜、防截屏、剪贴板来源精准清理（仅清理由本应用写入的内容，30 秒后自动清空；不影响其他软件复制）、托盘与 `Ctrl+Alt+L` 一键锁柜
- **双界面**：主界面（wry + tao + 原生 JS）与 egui 备用界面（`--gui` 或主窗口降级时接管）功能对齐

## 快速开始

| 平台 | 要求 | 运行 / 安装 |
|---|---|---|
| Windows | Win10 1803+，WebView2 Runtime | 直接运行 `LynVault-3.3.3-win64.exe`（或 `-win32.exe`），单文件免安装 |
| Linux | Debian/Ubuntu 或 Fedora/RHEL x86_64，安装后自动解析 `libwebkit2gtk-4.1-0` / `libgtk-3-0` | `sudo dpkg -i LynVault_3.3.3_amd64.deb` 或 `sudo rpm -Uvh LynVault-3.3.3-1.x86_64.rpm` |

源码构建（工具链由 `rust-toolchain.toml` 钉死，依赖由 `Cargo.lock` 锁定）：

```bash
cargo build --release --locked -p LynVault
cargo run -p LynVault --release            # 主界面
cargo run -p LynVault --release -- --gui   # egui 备用界面
```

完整构建、打包与发布说明见 [`details.md`](details.md#9-构建与打包)。

## 文档导航

| 文档 | 内容 |
|---|---|
| [`details.md`](details.md) | **技术详解**：程序构造原理、密码学与格式演进、攻击面防御矩阵、已知限制、RPC 命令表、源码地图、构建与维护 |
| [`updates.md`](updates.md) | **更新日志**：按版本记录变更；GitHub Release 正文由发布工作流从此文件提取 |

## 安全须知

- **导入后擦除源文件默认关闭**：开启后仅擦除成功导入的普通文件；SSD、写时复制文件系统（ZFS / Btrfs / APFS）与网络盘无法保证物理抹除，开启前会强警告确认。
- **胁迫密码不可逆**：用胁迫分区密码开柜成功会永久销毁其他分区数据，设置前请使用演练模式。
- **文件密钥丢失即不可恢复**：启用二因子的分区，密钥文件丢失或内容被改动后无法解锁。
- **旧版明文配置不再自动迁移**（3.3.3 起）：3.2.0 之前的明文 `settings.json` / `si.json` 会被按疑似篡改处理并回退安全默认值（防截屏开启、2 分钟自动锁、关闭源擦除）；如需保留旧设置，请解锁后在设置界面重新保存并启用持久化。3.3.3 为 54 项安全审计整改版，变更明细见 [`updates.md`](updates.md)。
- 更完整的威胁模型、攻击面防御与已知限制见 [`details.md`](details.md#43-已知限制)。

## 开发验证

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace               # 126 项通过（vault-core 78 + 桌面端 48）
node --check ui/app.js && node ui/smoke-check.js
cargo deny check licenses bans sources
```

## 许可

Apache-2.0，见 [`LICENSE`](LICENSE)；第三方依赖保留各自许可证。
