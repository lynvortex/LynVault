# LynVault 更新日志

按版本倒序记录。当前版本：**3.3.3**。

> **发布工作流约定**：`.github/workflows/release.yml` 在推送 `v*` tag 时，按 `## <版本号>` **精确匹配**本文件中的版本章节（例如 `## 3.3.3`），将该章节至下一个 `## ` 之间的内容作为 GitHub Release 正文。
> 新增版本时请在文件最上方追加一个只含版本号的 `## X.Y.Z` 标题，章节内部使用 `###` / `####` 与表格；不要把其他文字写进版本标题行，否则发布工作流无法提取。

---

## 3.3.3

本版本为**全面安全审计（54 项：高危 5 / 中危 23 / 低危 26）整改版**，**保险柜格式（v4/v5/v6）、加密参数与已保存数据完全兼容，无迁移**；配置容器 LYCFG 拒绝旧版明文（见首行）属唯一一次性交互变化。

| 类别 | 内容 |
|---|---|
| LYCFG 配置防线（H-01） | 删除「无魔数明文自动迁移」逻辑：`settings.json` / `si.json` 一律拒绝旧版明文并回退安全默认值（防截屏开、2 分钟自动锁、关闭源擦除）—— 旧实现会用正确密钥把攻击者植入的明文**重签成合法容器**（持久化 `wipe_source_after_import` / 替换单实例端口令牌）。si.json 明文按疑似篡改处理，重新随机生成（端口与令牌轮换） |
| 拖出明文全生命周期（H-03/H-04） | 首次拖出前经**原生**确认框授权并签发绑定本次拖出范围的短时令牌（`begin_drag_export`，脚本注入不再等价于免确认明文导出）；临时目录改放 `%LOCALAPPDATA%\LynVault`（128 位随机名，拒绝预置 junction）；清理统一收口 RAII 守卫，错误分支同样安全擦除；递归擦除复用 `wipe::dod_erase` 原语（不跟随链接/联接点 + 句柄级硬链接数校验）；放弃固定 1.2 秒擦除 —— 清理线程轮询「目标程序读完」（独占打开探测，上限 30s），并把在途目录登记进清扫表，启动 / 关柜 / 锁柜时统一清扫上次遗留明文 |
| XLSX/XLS 资源耗尽防线（H-05/M-18） | XLSX 提取改为**流式逐单元格**读取（`worksheet_cells_reader`）：不再让 calamine 物化稠密 Range（预扫描坐标/路径盲区曾可达 98M 格 ≈ 5GB+ 内存直接 abort），行数 / 列号（16384）/ 文本总量预算前移到流式过程；预扫描按 **OPC 包关系**解析真实 worksheet / sharedStrings 路径（不再硬编码 `xl/worksheets/` 前缀，非默认目录的工作表不再绕过预扫描）；`.xls` 用 `Xls::new_with_options` 设 8M 格全簿预算 + BIFF 预扫描新增跨表累计面积（64M 格）与表数量（200）上限 |
| 导入索引一致性（H-02/M-08/M-09/M-10） | 写入索引前强制校验「目标祖先链不得穿越文件」（dest_base 为文件同样拦截，阻断「孤儿条目 + 源文件已被擦除」数据丢失链）；`ensure_parent_folders` 遇文件前缀报错而非静默 break；子目录撞已有文件时 Skip/Overwrite 跳过整棵冲突子树（不再放任子文件落成不可达孤儿）；冲突预检与实际执行共用同一判定（只列可覆盖项 + 批内重复如实呈现，文件夹/根目录冲突不再漏报）；`add_folder` 多级路径自动补齐全部父目录；`save_index` 改「先写头部、成功后提交内存」范式（update_header 失败不再内存/磁盘分叉丢数据）；文件夹导入只新增空子目录时也落盘 |
| 导入冲突判定性能（M-21） | 批量导入用一次性「(父目录小写, 名字小写)」哈希索引替代逐文件全表扫描（10k×10k 场景从 O(N²) 堆分配降为 O(1) 查询）；批量删除的前缀匹配改为 O(depth) 祖先查询 |
| 会话生命周期（M-02/M-03/M-17） | 开新柜失败不再清空**当前仍打开**旧柜的会话文件密钥响应；新建二因子柜改为「同目录临时文件完整创建并启用 2FA → 原子替换」—— 失败自动擦除临时文件，不再遗留仅口令可开的孤儿柜；销毁失败也清空会话槽位（`vault_open()` 同步校验内部 `is_open()`）；`create_vault` 补上媒体令牌作废；会话收尾（剪贴板守护 / 文件密钥响应 / 媒体令牌 / 内容搜索代次）统一收敛为 `cleanup_session_extras`，主界面关柜/锁柜/销毁与 GUI 全部对齐 |
| 认证冷却（M-01） | 3 秒冷却改为**按用途独立、只由真正的口令认证失败触发**（开柜 / Office 文档密码分槽；成功认证不再刷新计时）；前端仅在确认是密码/二因子错误时才引导文件密钥重试，冷却错误明确提示等待 |
| 设置防线（M-04/M-05） | 开启「导入后擦除源文件」纳入降级判定，与关防截屏/禁用自动锁一样要求当前分区密码确认；降级确认补传传统 KDF 密钥文件数据（旧实现硬编码 None，使用密钥文件的分区永远无法降级设置） |
| 拖放载荷 / 令牌（M-07/L-17） | 一次性拖放载荷「比对 + 消费」收口同一锁临界区并确认取到载荷（双花竞态封死）；单实例令牌补 hex 字符集校验；前端就绪等待 60s → 15s |
| 媒体与代理（M-14/M-15） | 自定义媒体协议改用 **4 worker 有界线程池**（不再每请求裸 spawn 绕过并发闸；队列满回 429、执行 panic 也回执错误响应，deferral 必定释放）；GUI 媒体代理停止信号代际化（每个实例独立 flag + `join` 确认退出，旧端口/线程不再泄漏，也不再借旧端口读取新会话流） |
| IPC / 剪贴板健壮性（M-13/M-16） | 剪贴板清空任务在 `OpenClipboard` 被占用时保留重试（1s × 5 分钟预算），关柜 flush 有界短重试；获取剪贴板访问权后二次核对归属再清空（不误清他人内容）；IPC 超大/非法载荷尽力回执通用失败（前端 Promise 不再永久悬挂）；`invoke` 增加 60s 默认超时；冲突弹窗注册取消回调（Esc/遮罩/锁屏不再让导入 Promise 永久悬挂） |
| 提取安全（M-12/L-08） | `extract_all_files` 对拼接出的导出根目录做重解析点拒绝 + canonicalize 后二次保护目录复核（预置 junction 指向启动目录/系统目录的绕过封死）；Legacy 提取补打开后路径复核；覆盖提取改为「同目录临时文件 → 完整落盘 → 原子替换」（中途失败不再毁掉原文件，硬链接覆写面消除）；「提取全部」对清洗后同名文件自动追加序号去重（不再静默互相覆盖） |
| 空闲锁与关窗（M-06） | 后端空闲看门狗 / GUI 看门狗统一读 `load_effective()`（会话内设置即时生效）；到点先通知前端「保存脏编辑 → 关柜」（`auto-lock-requested`），8 秒未响应才强制关柜 —— 带未保存文本的编辑框不再被直接销毁；标题栏关闭 / Alt+F4 / 托盘退出同样先走保存流程（3 秒兜底）；删除 `__LYNV__.onCloseRequested` 死钩子；GUI 自动锁不再被模态框阻止 |
| 跨分区胁迫（M-11） | 目标分区启用自己的文件密钥二因子时：主界面支持显式选择目标分区的文件密钥（后端按**目标分区盐**现场派生响应）；GUI 胁迫管理新增「目标文件密钥」选择；演练误导性下拉框移除（副本按输入口令自动撞带标记分区） |
| 敏感内存零化（L-01~L-05） | 索引解密明文缓冲所有早退路径清零；`clear_secrets` 对索引键/文件名/AAD/审计事件逐条 zeroize；`AuditLog.auth_key` 与 Office Agile `key3` / Standard 派生密钥改 `Zeroizing`；分块解密块缓冲拷入即擦；`LockedKey` Drop 改「锁页状态下先清零再解锁」；GUI 口令/密钥缓冲统一 `Zeroizing` 与 `Drop` 清零；Unix 覆盖建柜收紧 0600 |
| 其他修复 | `.hdr.journal` 打开不跟随链接，头部被日志恢复事件写入审计（版本错配回滚可见）；胁迫标记写入后擦除旧索引区段；导入/删除等 O(N²)/O(n×m) 扫描收敛；`save_settings` 冷却与 GUI 侧同步；Windows 保留设备名判定修正（`NUL.tar.gz` 等多点名 + `CONIN$`/`CONOUT$`/`CLOCK$`，导入不再打开串口/空设备）；单实例降级分支补齐监听线程（WebView 降级不再产出第二实例）；图片解码 GUI 侧共用 8192²/256MiB 预算（主界面改只读头部预检，不再双倍解码）；剪贴板占用、`Waker::noop` 忙等（改 Condvar parking）、OLE HGLOBAL 泄漏 / `IEnumFORMATETC` 边界、`GetDIBits` 二次调用色深、文件密钥符号链接检查、外链白名单边界、`.lyt` 转发 token、GUI ellipsis O(n²) 排版（改二分）、内容搜索支持 UTF-16 BOM、错误分支清理遗漏等 — 全部逐项落地 |
| 工程门禁（L-24/L-26） | CI 新增 Ubuntu clippy（Unix 专属路径进门禁）；fuzz 显式 `-timeout=30`；全部过时/矛盾安全注释逐条修正（配置明文回退、审计链擦除承诺、`launch_gui_mode` 白名单、IPC 架构描述、编辑上限、`vault-locked` 发射语义等） |

**已知残余（如实说明）**
- 双前端平行实现的系统性下沉（M-23）以共享辅助函数（`cleanup_session_extras`、`image_safety`、同款创建事务）部分落地；完整单服务层重构留待后续版本。
- 主界面与 GUI 的导入目录树三次遍历、库内旧密文擦除仍在持锁期间执行（正确性不变，纯性能项）。
- `windows` 0.57 / 0.62 双栈与 `cfb` 双解析器维持现状（收敛需整体升级，已在 `desktop/Cargo.toml` 与依赖注释中如实记录）。
- 原生拖出仍以 CF_HDROP 提供路径（临时明文落盘为其固有代价）；已通过原生授权、句柄释放轮询与启动/关柜清扫把风险收敛到文档化残余。

## 3.3.2

本版本为**剪贴板、`.xls`、系统文件图标、文本编码与 GUI 设置交互修复版**，**保险柜格式（v4/v5/v6）、加密参数、配置文件格式与已保存数据完全兼容，无迁移**。

| 类别 | 内容 |
|---|---|
| 非 UTF-8 文本乱码且不可编辑修复 | 主界面与 egui 备用界面不再对非法 UTF-8 一律 `U+FFFD` 有损展示并强制只读：新增 `text_codec` 按 BOM → 严格 UTF-8 → 无 BOM UTF-16 → GB18030（含 GBK）/ Big5 / Shift_JIS / EUC-JP / windows-1252 探测（无解码错误 + 无控制字符污染 + 字节级往返一致 + 字符分布打分消歧）；预览显示原编码与 BOM，编辑后默认按原编码加密写回，也可切换保存编码（推荐 UTF-8）；目标编码无法表示字符时明确拒绝保存，避免固化替换字符。新增 `load_text_content` / `update_text_content` RPC，空闲自动锁定自动保存同步走编码感知写回；文本预览不再重复调用 `load_file_content` |
| 剪贴板按来源精准清理 | 开柜期间不再清空全系统剪贴板：仅当剪贴板带私有格式 `LynVault.Secret`，或 owner 为本进程 / Toolhelp32 父链上的后代进程（覆盖 WebView2）时才介入；识别后清一次 Win+V 历史并启动 30 秒尾沿定时器，到期仍属本应用才 `EmptyClipboard`，关柜 / 锁柜时立即清未到期内容；其他软件复制粘贴完全不受影响 |
| `.xls` 打开误报修复 | 修复 BIFF 预扫描对 `Dimensions`（0x0200）记录布局的误判：按 calamine 0.41 与 [MS-XLS] 2.4.37 精确区分 BIFF5（len 10，4×u16）与 BIFF8（len 14/16，u32 `rwMic`/`rwMac` + u16 `colMic`/`colMac`），不再把标准 BIFF8 表格误报为「Dimensions 记录 end < start（下溢攻击）」；Dimensions 声明不再并入单元格包围盒，按 BOF/EOF 跳过图表等嵌套子流并按工作表独立计量，保留原有资源耗尽向量拦截 |
| 系统文件图标修复 | 修复 `get_file_icon` 在 RPC 工作线程报「SHGetFileInfoW 未返回图标」：`SHGetFileInfoW` 属 Shell API，需在调用线程 `CoInitializeEx` 初始化 COM（RAII 配对 `CoUninitialize`，兼容已有 apartment）；同时改为以 `SHFILEINFOW.hIcon` 判定成败并支持默认尺寸图标回退；egui 备用界面窗口与任务栏图标改用内嵌应用图标（不再显示 eframe 默认 "e"） |
| egui 设置窗口交互修复 | 设置窗口限高并启用垂直滚动，标题栏 × 与底部按钮不再被屏幕裁切；关闭防截屏等降低安全等级的口令确认支持回车直接保存；保存成功后自动关闭设置窗口，结果落到状态栏（失败时保留窗口显示错误） |
| 禁用 HTML 右键菜单 | 主界面包括解锁页在内的未开柜界面不再弹出 WebView 默认右键菜单（含 debug 构建）：关闭 `with_default_context_menus` 并在前端全局拦截 `contextmenu`，仅保留开柜后文件列表与空白区的自定义菜单 |
| 提取单文件多出文件夹修复 | 批量提取输出路径改为相对所选条目的公共父目录：在子文件夹下提取单文件或同目录多文件直接落在目标目录根，不再重建保险柜内的上级文件夹；选中文件夹保留其自身名称与内部层级，跨目录多选保留相对层级避免同名冲突 |

## 3.3.1

本版本为**界面交互与启动检测修复版**，**保险柜格式（v4/v5/v6）、加密参数、配置文件格式与已保存数据完全兼容，无迁移**。

| 类别 | 内容 |
|---|---|
| 窗口自由缩放 | 主窗口设置 480-3840 × 360-2160 的最小/最大尺寸约束（与设置表单边界一致）；新增 `plugin:window|start_resize_drag` 与 8 个边缘拖拽手柄，绕过 WebView2 子窗口对非客户区命中测试的截获，实现无边框窗口四边四角拖动改尺寸；最大化时隐藏边缘手柄 |
| 防截屏开关修复 | `platform::apply_anti_screenshot` 调用后以 `GetWindowDisplayAffinity` 复核实际状态；关闭时强制 `WDA_NONE` 并在 DWM 缓存未刷新时切 `WDA_MONITOR` + `SWP_FRAMECHANGED` 重试；设置先应用并复核成功再落盘，避免「开关已关但窗口仍被排除在截屏之外」；非 Windows 不再误报保存失败 |
| 新建保险柜文件密钥 | 主界面新建密码框与启动弹窗新建流程、egui 新建页均新增「使用文件密钥」勾选框：勾选后经原生文件对话框选择二次密钥，复用既有 `enable_file_key_2fa` 头部重包与 IPC 令牌机制，零格式变更；同时补齐 `Vault::create` 未同步内存挑战盐的缺陷（新柜立即启用二因子时不再把头部随机盐覆写成全零） |
| 高级功能菜单 | 工具栏「添加伪装分区 / 删除伪装分区 / 胁迫密码… / 文件密钥…」合并进「高级功能 ▾」下拉菜单；保留原按钮 ID 与业务处理函数，禁用态与 Esc / 点击外部收起同步 |
| 圆角图标 | 应用图标（icon.png / icon.ico / Linux 各尺寸 PNG）统一处理为透明圆角抗锯齿样式；前端资源白名单新增 `/icon.png`，标题栏「LynVault」名称左侧放置 20×20 圆角图标，与 36px 标题栏视觉协调 |
| 启动检测支持 U 盘 | 新增 `$REMOVABLE` 扫描占位符白名单（后端枚举本机 `DRIVE_REMOVABLE` 盘符 / 非 Windows 常见挂载点），扫描 U 盘根目录及一层子目录（上限 64 个目录、跳过符号链接、保留 magic bytes 校验），主界面启动检测与 egui 启动扫描均纳入 U 盘 |

版本号统一为 `3.3.1`：`desktop/Cargo.toml`（唯一来源，打包脚本 / CI / Windows VERSIONINFO 由此派生）、`crates/vault-core/Cargo.toml`、`ui/index.html`（标题与状态栏）、`ui/app.js` 与 `ui/tauri-shim.js` 文件头、`README.md`、`details.md` 与 `Cargo.lock`。

**验证状态**
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`（159 项全部通过，含新增窗口缩放方向白名单、图标资源、`$REMOVABLE` 白名单与「带文件密钥新建保险柜」端到端回归）、`node --check` 与 `ui/smoke-check.js`：全部通过。
- 真实 Windows 桌面拖拽缩放 / 截屏开关 / U 盘插拔交互需人工确认。

## 3.3.0

本版本为**安全闭环 + 日常效率**更新，**保险柜格式、加密参数与 3.2.1 完全一致（零格式变更），可直接升级**。vault-core 新增的报告式导入与内容搜索均为内存/接口层能力，不改索引与头部格式。

| 模块 | 内容 |
|---|---|
| 导入后擦除源文件 | `settings.rs` 新增 `wipe_source_after_import`（默认关闭，LYCFG 防篡改）；`vault-core` 导入改为报告式（`import_files_batch_report` / `import_folder_report` 返回成功导入的源路径清单，原签名保留为兼容包装）；桌面层在导入成功并释放保险柜锁后，仅对成功项调用 `wipe.rs` 现有 DoD 7-pass（复用硬链接/符号链接拒绝与句柄级校验），文件夹导入后自底向上 `remove_dir` 仅移除空目录；结果返回 `wiped` / `wipeDirs` / `wipeWarnings`，双端 UI 展示。开启前主界面 `uiAsk` / egui 模态框强警告并说明 SSD / CoW / 网络盘局限 |
| 口令与密钥文件生成 | 主界面用 WebCrypto `crypto.getRandomValues`（拒绝采样避免取模偏差）生成 24 位随机口令，并在新建保险柜（含启动弹窗）/ 添加分区 / 新胁迫分区 / 修改密码处提供「生成强密码」与强度条（按字符集池估算熵：<60 弱 / 60–80 中 / ≥80 强）；egui 用 `OsRng` 同口径实现。后端新增 `dialog_pick_key_file_save` + `generate_key_file`：保存对话框令牌核验路径，`OsRng` 生成 64 字节，写入同目录随机名临时文件（`create_new`、Unix `O_NOFOLLOW` + 0600、Windows 不跟随重解析点）后 `fsync` + 原子重命名，返回新令牌可直接用于启用二因子；文件密钥管理新增「生成随机密钥文件…」入口（双端） |
| 主界面键盘快捷键 | `ui/app.js` 新增全局快捷键分发：Delete / F2 / Ctrl+F / Ctrl+A / Enter / Backspace / Esc，`Shift+点击` 范围选择；输入框、对话框、启动弹窗、批量操作期间屏蔽单键快捷键；egui 同步补 F2 重命名与 Ctrl+A 全选 |
| 系统托盘 + 全局锁柜热键 | 新增 `desktop/src/tray.rs`（Windows）：独立线程承载 tray-icon（显示主窗口 / 立即锁柜 / 退出）与 global-hotkey（Ctrl+Alt+L 立即锁柜），每 30ms 抽取 Win32 消息队列并轮询事件通道，与 tao / eframe 事件循环解耦；锁柜复用 `system_events::trigger_lock()` 回调（主界面 `system_lock_vault` / egui `emergency_lock`），托盘退出先 `lock_now()` 同步关柜再请求退出（egui 经 `platform::take_exit_request()` 在 update 中安全关柜并关闭窗口）；热键冲突/托盘失败只告警不阻塞启动，非 Windows 为空实现 |
| 文本内容搜索 | `vault-core` 新增 `content_search_candidates` / `search_file_content` / `search_contents` / `log_content_search` 与 `ContentSearchHit`；仅文本扩展名白名单且 ≤ 2 MiB，`Zeroizing` 缓冲按需解密，含 NUL / 非 UTF-8 跳过，Unicode 小写折叠并映射回原文字节位（正确处理 ß→ss 等扩展），返回行号与同行前后片段；桌面层 `search_contents` 每 8 个候选一批取锁、批间检查取消代次（新搜索 / `cancel_content_search` / 关柜递增），明文不落盘不入日志，审计只记扫描/命中数；主界面「搜内容」切换 + 片段高亮，egui 同步提供「搜内容」开关与片段行 |

版本号统一为 `3.3.0`：`desktop/Cargo.toml`（唯一来源）、`crates/vault-core/Cargo.toml`、`ui/index.html`（标题与状态栏）、`ui/tauri-shim.js` 与 `Cargo.lock`。

**验证状态（如实说明）**
- `cargo test --workspace`：156 项全部通过（vault-core 119 = lib 单元 44 + 集成 75，含内容搜索 / 导入报告 3 项与审查回归 2 项；desktop 37 = 原 32 + 密钥文件 / 源文件擦除辅助 3 项 + secure_fs 原子写 2 项）。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`node --check ui/app.js`、`node ui/smoke-check.js`：全部通过。
- `cargo deny check licenses bans sources`：通过（新增 tray-icon 0.25 / global-hotkey 0.11 依赖均 MIT / Apache-2.0 且在许可白名单内）；`cargo deny check` 的 advisories 部分因本机无法访问 RustSec advisory-db（`Empty reply from server`）未完成，需在有网络的环境复跑。
- 托盘 / 全局热键 / 内容搜索 / 导入擦除 / 密钥文件生成的真实桌面交互（Windows 真实桌面）待人工确认；本环境仅完成编译与自动化测试层验证。

### 代码审查修复（3.3.0 同版本补丁）

本轮对 `crates/vault-core`、`desktop/src`（含 `gui/`、`commands/`）与 `ui/` 做了逐文件多轮审查，共确认 **33 项问题（高危 2 / 中高 1 / 中 14 / 中低 13 / 低 3）**，以下为主要修复内容与审查后已知限制：

#### 主要修复

| 类别 | 主要修复 |
|---|---|
| 退出与会话收尾 | WebView 主界面在 OS 关闭请求 / 窗口关闭动作 / 退出事件前统一调用 `system_lock_vault`（落盘索引与审计、清剪贴板）；GUI `op_open`/`op_create` 顶替旧会话前先 `close()` 并清理会话文件密钥响应、媒体代理与令牌 |
| 安全设置口令确认 | egui 备用界面 `op_settings_save` 补齐与主界面同水位的校验：保险柜打开期间关闭防截屏 / 禁用自动锁必须输入当前分区密码（含二因子会话响应）；设置窗口新增确认密码输入框并全路径清零 |
| 输入 / 解析与拒绝服务面 | 主界面 IPC 增加 16 MiB 载荷上限与 32 并发工作线程上限（超限立即返回“系统繁忙”）；GUI 媒体代理并发连接上限 16 且启动/停止串行化、spawn 成功后才发布端口；托盘与全局热键独立降级；媒体非 Range 截断响应改回 206 + `Content-Range`；`MediaSlot` Drop 恢复中毒锁计数 |
| 长任务与自动锁定 | GUI 内容搜索改为每 8 候选一批取锁 + `GUI_SEARCH_GEN` 代次取消，`close`/`emergency_lock` 先递增代次，避免阻塞锁屏自动关柜；自动锁定前保存失败改为 60 秒后重试（不再逐帧重入）；搜索忙时输入挂起 `search_pending` 待空闲补搜；`refresh()` 在内容模式下不再错回退为文件名搜索 |
| 数据正确性与边界 | `create_vault` 先做密码长度与密钥文件加载再消费保存令牌（前端同步预检，短密码重试不再烧令牌）；文件夹 `add/rename/move` 补齐跨 files/folders 命名空间的大小写不敏感冲突检查；`delete_folder`/`remove_folder` 对不存在路径返回错误；空文件夹导入也清理空源目录；GUI 文件夹导入显示失败数与明细 |
| 内存清零与抗取证 | 索引加载/保存、v6 分块读取部分失败、胁迫标记索引 JSON、GUI 文本保存与预览、密钥文件读取错误路径均补齐 `Zeroizing`/清零；预览不再克隆整份明文 |
| 一致性与维护性 | 文本编辑后端上限统一为 4 MiB（与前端/GUI 一致）；键盘/前端内容搜索在清空、导航、切换模式时递增序号并取消后端扫描；未保存文本编辑在 Esc/遮罩关闭时受保护（显式“关闭”仍可放弃）；三处重复的加固原子写（配置 / 单实例 / 密钥文件）收敛到 `desktop/src/secure_fs.rs::write_atomic`；口令生成洗牌改用无偏随机；单实例聚焦同时兼容 egui 备用界面；`load_key_file`/`load_file_content` 等错误与性能细节修正 |

#### 审查后已知限制

- GUI 设置中“降低安全设置需口令确认”仅在保险柜处于打开状态时强制（与主界面一致）；关闭保险柜后可直接调整设置，重启后生效是设计语义。
- 托盘与全局热键仅 Windows 实现；托盘或热键初始化失败会降级为另一项可用，两者皆失败仅告警不影响主功能。
- 主界面退出前的安全关柜会等待正在进行的 RPC 命令释放会话锁（重建索引 / 体检 / 打开等极端长操作场景下退出可能稍有延迟，属数据一致性优先取舍）。
- IPC 并发上限（32）与载荷上限（16 MiB）下，极端并发请求会收到“系统繁忙”；文本内容搜索仍受单文件 ≤ 2 MiB、扩展名白名单与 UTF-8 限制，且为按需解密（大库较慢，可 Esc 取消）。
- 导入后擦除源文件在 SSD / 写时复制文件系统 / 网络盘上无法保证物理抹除，硬链接/符号链接/特殊文件会拒绝并告警；默认关闭，首次开启需强警告确认。
- 三处加固原子写统一到 `secure_fs::write_atomic` 后，临时文件命名为 `.<目标名>.tmp.<16hex>`；崩溃残留的临时文件需人工清理（不影响正确性，故障排查时可见）。
- `cargo deny check` 的 advisories 检查依赖外网拉取 RustSec advisory-db，离线/受限网络环境可能失败；本地已通过 licenses / bans / sources 门禁。

### 许可证变更（同版本补丁）

项目许可证由 **MIT** 变更为 **Apache-2.0**（补齐明确专利授权与专利报复条款），已同步 `LICENSE`、两个 crate 的 `license` 字段、RPM 元数据、Windows 资源版权声明与文档；此前按 MIT 分发的副本仍按原 MIT 授权有效，保险柜格式与功能不变。

### Linux 打包命名统一（同版本补丁）

Linux 产物文件名与安装命令统一为 `LynVault`：`LynVault_<版本>_amd64.deb`、`LynVault-<版本>-1.x86_64.rpm`，安装后命令 `/usr/bin/LynVault`、桌面项 `LynVault.desktop`、图标 `LynVault.png`。Debian Policy 要求 `control` 的 `Package` 字段只能小写，故 deb 元数据保留 `lyn-vault`，RPM 的 `Name` 改为 `LynVault`。同时修复 3.2.0 移除 Tauri bundler 后 `.desktop` 模板占位符（`{{exec}}` / `{{icon}}` / `{{name}}` / `{{categories}}`）未替换的问题，并补齐 deb 的 `/usr/share/doc/lyn-vault/copyright` 许可证文件。发布工作流同步新增 Windows 便携 zip、Linux 便携 tar.gz 与 `SHA256SUMS`，共六份产物。

## 3.2.1

本版本为 **egui 备用界面功能对齐版**，功能改动集中在 `desktop/` 与界面资源（另同步各 crate 的版本号声明），**保险柜格式版本（v4/v5/v6）与加密参数均与 3.2.0 一致，可直接升级，无需迁移数据**。

| 模块 | 内容 |
|---|---|
| 平台安全加固 | `--gui` 路径参与单实例与 `.lyt` 文件关联转发；从 eframe 窗口取 HWND 接入防截屏（`SetWindowDisplayAffinity`）；开柜启动剪贴板即时清空、关柜/退出/自动锁定停止；`system_events` 改为回调式 `spawn_with_lock`，接入锁屏/睡眠/注销自动关柜；新增系统级 `GetLastInputInfo` 空闲看门狗，统一清理会话文件密钥与媒体令牌 |
| 胁迫密码全套 | 新增状态查询、标记 / 解除标记、演练、物理清理 5 个 `op_*` 后台操作；管理窗口补「胁迫密码」分组（分区下拉、目标密码、可选密钥文件，口令与密钥字节全路径 `zeroize`；清理含进度与两步确认） |
| 音视频流式预览 | 新增 `desktop/src/gui/media_proxy.rs`：`127.0.0.1` 随机端口迷你 HTTP 服务，复用 `commands::media` 抽出的令牌签发与 Range 解密核心，URL 附扩展名白名单以关联系统播放器，`Cache-Control: no-store`，关柜即停服清令牌；按扩展名分流，不走 64 MiB 整文件读取上限，支持 v6 大文件 |
| 设置与交互 | 补齐设置持久化（自动锁定时长 / 窗口尺寸 / 防截屏开关，保存后立即生效）与**会话级内存设置**（原版与 egui 均不再要求先启用持久化，未持久化时直接调整、即时生效、重启回默认），纯白单一风格背景（不设主题切换、标题栏不设 L 徽标）；工具栏按双行分组补齐与主界面对齐的「分区管理 / 整理保险柜 / 销毁保险箱 / 修改密码 / 完整性体检 / 胁迫密码 / 文件密钥」直达按钮（直达管理窗口对应分组）；原版设置弹窗同步采用分组卡片 + 冷灰分层视觉；拖放按文件/文件夹分类入队与 `.lyt` 打开、实时搜索 + Esc 恢复、图片滚轮缩放、Windows 系统文件图标纹理缓存、添加分区选密钥文件、空闲自动锁定前先加密保存未保存编辑 |

说明：单文件提取的同名冲突经核对与主界面一致（默认拒绝覆盖并列出失败明细），未引入额外的覆盖确认逻辑。

版本号统一为 `3.2.1`：`desktop/Cargo.toml`（唯一来源，打包脚本与 exe VERSIONINFO 由此派生）、`crates/vault-core/Cargo.toml`、`ui/index.html`（标题与状态栏）、`ui/tauri-shim.js` 与 `Cargo.lock`。

**验证状态（如实说明）**
- `cargo fmt --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`node --check ui/app.js`：全部通过。
- `cargo test --workspace`：101 项全部通过（desktop 31 + vault-core 70，含会话设置单测）。
- 真实 Windows 桌面（WebView2 Runtime 可用）实测：主界面 `LynVault 3.2.1` 与 `--gui` 备用界面均可正常启动，主窗口 `GetWindowDisplayAffinity` 均为 `WDA_EXCLUDEFROMCAPTURE (0x11)`；`--gui` 置为前台后桌面抓屏完全不含窗口内容，仅透出背后窗口；`WM_CLOSE` 正常退出无残留。
- 主界面「GUI启动」切换到 `--gui` 时带 `--switch-to-gui` 标记，等待主实例退出释放单实例端口后再抢占，避免被当作第二实例转发导致双窗口消失。
- 系统播放器对本地流代理的 Range 关联播放仍需在真实 Windows 桌面运行 `--gui` 确认，暂无自动化覆盖。
- 3.2.1 Windows 发布产物已按命名约定放在仓库根目录：`LynVault-3.2.1-win64.exe`（x64，PE `0x8664`）与 `LynVault-3.2.1-win32.exe`（x86，PE `0x14C`），均由原生 MSVC 工具链 `--release --locked` 构建，VERSIONINFO 为 `3.2.1`；Linux `.deb` / `.rpm` 由新增的 `.github/workflows/release.yml` 在推 `v*` tag 时自动构建发布。

## 3.2.0

**Tauri 2 彻底移除 + 文件密钥二因子取代硬件密钥**，保险柜格式保持不变，可直接升级。

| 模块 | 内容 |
|---|---|
| 壳层重构 | `desktop/` 直接用 **wry + tao** 承载原有 `ui/` HTML/CSS/JS 前端；新增 `ui/tauri-shim.js` 提供 `window.__TAURI__` 兼容子集，底层走自写 IPC 白名单分发器与 `lynvault://` 自定义协议；无 Tauri 插件与 capabilities，CSP 经协议响应头下发 |
| 二因子改造 | 可选二因子由 YubiKey 硬件密钥改为**文件密钥**：用户选择任意本地文件作为第二因子，经流式 SHA-256 + 挑战盐 HMAC 派生 20 字节响应，不再依赖 PC/SC 与 `libpcsclite`；沿用原 20 字节响应槽与域分离 KEK 混合，头部无「已启用」标志位，与普通分区共存 |
| 打包 | Windows 由 `desktop/build.rs` 调 `rc.exe` 嵌入图标 / manifest / VERSIONINFO；Linux 由 `build-deb.sh` / `build-rpm.sh` 手工组装，不再使用 Tauri bundler |
| 迁移提示 | 3.1.1 中以 YubiKey 启用二因子的分区须先用 3.1.1 解除硬件密钥二因子，再升级到 3.2.0 重新设置文件密钥 |

## 3.1.1

本轮依据漏洞审计报告（4 中危 + 3 低危 + 6 个失维护依赖；OSV 查询覆盖 733 个依赖版本对）逐项修复 LV-01 ~ LV-07，改动全部相对 3.1.0 基线（提交 `4a73eeb`）。

| 编号 | 级别 | 位置 | 修复内容 |
|---|---|---|---|
| LV-01 | 中危 | `desktop/src/commands.rs` | 「保存设置」的安全降级口令校验补上 `check_auth_cooldown()`，与其余口令校验入口同一水位，消除该入口缺少认证冷却的暴力尝试窗口。 |
| LV-02 | 中危 | `desktop/src/config_codec.rs` | DPAPI 输出缓冲改按 DPAPI 合约用 `LocalFree` 释放（原 `CoTaskMemFree` 属 COM 分配器，分配器不匹配可造成堆损坏）；解密明文在释放前显式清零。windows 0.57 的 `LocalFree` 形参为 `Param<HLOCAL>`，`Some(HLOCAL(..))` 写法在 MSVC 目标无法编译（Linux 交叉检查覆盖不到 `cfg(windows)` 路径），本版一并修正，x64 / x86 两个 Windows 目标实测编译通过。 |
| LV-03 | 中危 | `crates/vault-core/src/wipe.rs` | 新增 `ensure_single_file_link`：擦除全程基于同一个已打开的文件句柄，Unix 校验 `nlink == 1`、Windows 校验 `NumberOfLinks == 1`，硬链接指向的文件直接拒绝擦除，避免「覆写链接目标」的攻击；配套回归测试覆盖「拒绝擦除硬链接且不破坏共享内容」。 |
| LV-04 | 中危 | `desktop/src/main.rs` | Linux 日志加固：日志目录要求非符号链接、属主为当前用户且权限收敛到 `0700`；会话日志以 `O_NOFOLLOW` + `0600` 打开，并校验 `is_file() && nlink == 1` 后才写入。首选 `$XDG_STATE_HOME/LynVault/logs`，次选 `~/.local/state/LynVault/logs`，用户目录不可用才回退临时目录 —— 防止日志轮转被符号链接引导去覆写任意文件。 |
| LV-05 | 低危 | `desktop/src/image_safety.rs`（新增） | 图片预览资源上限：单边 ≤ 8192 像素、解码预算 ≤ 256 MiB；主 WebView 与备用 GUI 共用同一模块，超大图在解码前即被拒绝，避免解码期 OOM。 |
| LV-06 | 低危 | `vendor/glib` + 根 `Cargo.toml` + `deny.toml` | RUSTSEC-2024-0429 / GHSA-wrw7-89jp-8q8g（glib `variant_iter` 未定义行为）：wry/tao 在 Linux 侧仍使用 gtk-rs 0.18，没有 glib ≥ 0.20 的兼容升级路径，改为在 `vendor/glib` 回移植上游 0.20 修复（`variant_iter.rs` 两行：可变指针 + `&mut` 输出参数），经 `[patch.crates-io]` 生效，`deny.toml` 记录带原因的豁免。**构建时勿删除 `vendor/glib`**。 |
| LV-07 | 低危 | `desktop/src/commands.rs`、`file_key.rs`、`gui/mod.rs` | 口令、文件密钥摘要与挑战-响应缓冲统一用 `zeroize::Zeroizing` 包裹，离开作用域即清零，不留未零化的秘密副本（3.2.0 文件密钥沿用同一纪律）。 |

3.1.1 发布时版本号曾统一为 `3.1.1`；`3.2.0` 起 `desktop/Cargo.toml` 成为唯一版本来源（打包脚本与 exe 资源由此派生），后续版本记录见本文件上方。

**验证状态（如实说明）**
- `cargo check --workspace --all-targets`：通过。
- `cargo clippy --workspace --all-targets --locked -- -D warnings`：通过。
- `cargo test -p vault-core --lib`：44 项通过（含 LV-03 新增回归测试）。
- `cargo test --workspace`（含 70 项集成测试）：中断前依次通过，未跑完，**不视为完整通过**。
- 3.1.1 交付时未产出任何安装包；本次发布构建补齐 Windows x64 / x86 与 Linux `.deb` / `.rpm` 四份产物（构建命令见下节），Windows 侧 DPAPI 与 Win32 文件句柄路径由此获得实际编译验证，**运行时行为仍未在真机逐项验证**。

## 3.1.0

- 新增 `desktop/src/commands/media.rs`（媒体 Range 解析 / 令牌表）与 `desktop/src/commands/icon.rs`（Windows 系统文件图标，GDI 句柄 RAII 守卫）。
- 新增 `crates/vault-core/src/chunk.rs`：分块布局几何的单一来源与单元测试。
- 引入 egui 备用前端（`desktop/src/gui/`）；媒体令牌语义调整为**闲置 15 分钟滑动过期**（播放中每次 Range 请求续期）。
- 头部日志边车读取改为有界：超过 2048 字节的日志不再读入内存，直接按撕裂日志清理（此前 `std::fs::read` 无上限，超大边车可让打开路径 OOM）。

## 3.0.1

安全更正与修复（对应 3.0.0 上线后的复核）：

- 取消「开柜轮换挑战盐」：3.0.0 中启用二因子并再次成功开柜后，data_key 仍包裹在旧盐响应之下，导致下次打开永久 `AuthFailed`；3.0.1 挑战盐终生不变并新增连续重开回归测试（已受损的柜不可逆，需从备份恢复）。
- 如实更正审计链头部锚点的安全强度：锚点位于保留区规范化置零范围、多分区头部签名只校验不强制，本质为尽力而为的告警提示。
- 新增胁迫「物理清理死密文」（显式调用、需当前分区口令与双重确认，绝不自动执行）；复核开柜失败递增锁定计数等已知风险并如实记录。

## 3.0.0

**v6 流式分块格式大版本**：单文件上限从 256 MiB 提升至 1 TiB，加解密内存恒定约 4 MiB；核心库模块化重构。

| 模块 | 内容 |
|---|---|
| v6 分块格式 | 文件按 4 MiB 明文分块，每块独立 `nonce(12)‖密文‖tag(16)`，块 AAD 绑定「冻结虚拟路径 + 块序号 + 总块数」；导入 / 提取采用读 / 加解密 / 写流水线与有界通道，恒定内存；新建柜一律 v6，v5 改密即升 v6（仅头部重写），v4 改密直达 v6（全库重加密） |
| 胁迫密码 | 将任一分区设为胁迫分区；用胁迫密码开柜即在返回会话前随机覆写其他全部分区头部条目（fail-closed，覆写失败则开柜失败）；标记存于胁迫分区自身的加密索引，设置 / 触发不写审计，提供临时副本演练模式 |
| 音视频流式预览 | 基于 v6 分块随机访问解密，主界面经 `lynvault-media://` 发 Range 请求，只解密所需片段（窗口 ≤ 16 MiB），凭会话级令牌，`Cache-Control: no-store` |
| 读 / 加密流水线与进度 | 批量导入、文件夹导入、提取全程发节流进度事件 |
| 性能与内存加固 | Argon2id 并行派生上限 4 → 8；会话密钥 `VirtualLock` / `mlock` 驻留；头部保留区新增审计计数锚点（3.0.1 如实更正为尽力而为告警）；密钥驻留内存、cargo-fuzz 持续模糊测试 |
