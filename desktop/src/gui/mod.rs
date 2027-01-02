// ───────────────── 3.1.0 新增：备用 GUI（egui 版）─────────────────
//
// 背景：主界面前端运行在系统 WebView（Windows WebView2 / Linux webkit2gtk）
// 之上，WebView Runtime 损坏 / 缺失 / 数据目录故障时主窗口无法创建，
// 用户的保险柜明明完好却完全无法访问。本模块提供一套**不依赖 WebView**
// 的完整备用前端（egui 直接 GPU 渲染），两种触发方式：
//
// 1. `LynVault.exe --gui` —— 显式使用备用界面（日常可用）；
// 2. 主窗口创建全部降级重试失败后自动切换（main.rs）。
//
// 架构差异（相对 Tauri 主界面）：
// - 同一进程内直接调用 vault-core，**无 IPC 层** —— 主界面 commands.rs 中
//   防御被攻陷 WebView 的机制（认证冷却、对话框令牌表、拖放载荷核验、
//   错误信息泛化）在此**有意省略**：egui 是进程内可信 UI，不存在不可信
//   调用方；口令安全依靠「用后即清 + 不落日志」与主界面同一水位。
// - 功能按分期交付：一期为文件管理主链路（开柜/浏览/导入/提取/预览/编辑）；
//   3.1.1 补齐管理面（修改密码 / 分区增删 / 操作记录 / 完整性体检 / 整理 /
//   销毁）；3.2.0 补齐文件密钥二因子开关；3.2.1 与主界面全面对齐：
//   胁迫密码全套（标记 / 解除 / 状态 / 演练 / 物理清理）、平台安全加固
//   （防截屏 / 剪贴板即时清空 / 锁屏睡眠注销自动关柜 / 系统级空闲看门狗 /
//   单实例与 .lyt 转发）、设置持久化（自动锁定 / 窗口尺寸 / 防截屏开关，
//   纯白单一风格不做主题切换）、音视频本地流代理预览（media_proxy.rs，
//   复用 commands::media 的 Range 解密核心并交系统播放器）以及拖放 / 实时
//   搜索 / 图片滚轮缩放 / 系统图标 / 空闲锁前保存等交互细节。
// - 主界面启动检测弹窗提供「GUI启动」入口：拉起 `--gui` 子进程后主窗口退出
//   （commands::launch_gui_mode），两条前端路径共用同一份 vault-core 逻辑。
//
// 借用规则：vault 会话放在 `Arc<Mutex<Option<Vault>>>` 中，**只有后台
// 工作线程持锁**，UI 线程每帧仅 `try_lock` 探测存在性 —— 避免阻塞渲染。

pub mod app;
pub mod media_proxy;
pub mod theme;

use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use vault_core::Vault;
use zeroize::Zeroize;

/// 预览加载上限（与主界面 MAX_PREVIEW_SIZE 一致：64 MiB）
pub const PREVIEW_MAX: u64 = 64 * 1024 * 1024;
/// 文本编辑上限（与主界面一致：4 MB，超过只读）
pub const EDIT_MAX: usize = 4 * 1024 * 1024;

/// 共享保险柜会话 —— 只被后台操作线程持有/修改
pub type SharedVault = Arc<Mutex<Option<Vault>>>;

/// 3.3.0（V-04）：GUI 内容搜索代次 —— 新搜索 / close / emergency_lock 递增；
/// 搜索批间检查代次实现可取消，避免长扫描阻塞锁屏自动关柜。
static GUI_SEARCH_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

// ───────────────── 数据类型 ─────────────────

/// 文件列表条目（与主界面 ListItem 对齐）
#[derive(Clone, Debug)]
pub struct Item {
    pub name: String,
    pub vpath: String,
    pub is_folder: bool,
    pub size: Option<u64>,
    /// 3.3.0：内容搜索命中时的行号 + 片段（目录列表 / 文件名搜索为 None）
    pub snippet: Option<String>,
}

/// 启动扫描命中（与主界面 scan_vault_files 对齐）
#[derive(Clone, Debug)]
pub struct ScannedVault {
    pub path: String,
    pub name: String,
    pub mtime: i64,
    pub size: u64,
}

/// 预览载荷（后台线程解码/解密，UI 线程只做渲染）
pub enum PreviewData {
    /// 已解码 RGBA（在线程内完成解码，避免 UI 线程卡顿）
    Image {
        name: String,
        rgba: Vec<u8>,
        size: [usize; 2],
    },
    Text {
        name: String,
        vpath: String,
        content: String,
        /// false = 无法可靠识别编码 / 超过编辑上限，仅可读
        editable: bool,
        note: Option<String>,
        /// 探测到的原编码（如 UTF-8 / GB18030 / UTF-16LE）
        encoding: String,
        bom: bool,
    },
    Office {
        name: String,
        text: String,
    },
    /// 无法内置预览的类型（音视频 / 压缩包 / 可执行文件等）—— 只给提示
    Notice {
        name: String,
        text: String,
    },
}

/// 分区条目（管理窗口用）
#[derive(Clone, Debug)]
pub struct PartitionRow {
    pub alias: String,
    /// 是否为当前会话所在分区（不可删除）
    pub active: bool,
    /// 是否为主分区（不可删除）
    pub primary: bool,
}

/// 操作记录条目（ts 为 epoch 秒）
#[derive(Clone, Debug)]
pub struct AuditRow {
    pub ts: f64,
    pub event: String,
}

/// 设置视图（GUI 设置窗口用；与 `settings::Settings` 的可见项对齐）
#[derive(Clone, Debug)]
pub struct SettingsView {
    pub autolock_minutes: u32,
    pub anti_screenshot: bool,
    pub window_width: u32,
    pub window_height: u32,
    pub enabled: bool,
    pub location: Option<String>,
    /// 3.3.0：导入成功后 DoD 7-pass 擦除源文件（默认关闭）
    pub wipe_source_after_import: bool,
}

/// 后台操作完成后的结构化载荷
pub enum OpPayload {
    Summary(String),
    Listing(Vec<Item>),
    Search(Vec<vault_core::SearchHit>),
    /// 3.3.0：文本内容搜索结果
    ContentSearch(Vec<vault_core::ContentSearchHit>),
    Preview(PreviewData),
    Partitions(Vec<PartitionRow>),
    Audit(Vec<AuditRow>),
    /// 完整性体检结果（只读）
    Verify {
        total: usize,
        broken: usize,
    },
    /// 当前分区全部文件夹（移动目标选择用）
    Folders(Vec<String>),
    /// 保险柜头部锁定信息（开锁前提示）
    LockInfo {
        failed: u32,
        locked: bool,
        until: f64,
    },
    /// 文件密钥二因子状态：(当前分区是否启用, 会话响应是否就绪)
    FileKey {
        enabled: bool,
        ready: bool,
    },
    Settings(SettingsView),
    /// 胁迫状态：(当前分区是否带标记, 当前分区别名, 全部分区别名)
    DuressStatus {
        marked: bool,
        active: Option<String>,
        partitions: Vec<String>,
    },
    /// 已把带令牌的本地流 URL 交给系统播放器（不在界面回显令牌）
    MediaUrl,
}

/// UI 每帧轮询的操作消息
pub enum OpMsg {
    /// 文件级进度（第 done 个 / 共 total 个）
    Progress(usize, usize),
    /// 字节级进度（分块流水线）
    Bytes(u64, u64),
    Finished(Result<OpPayload, String>),
}

/// 操作类别 —— Finished 后 UI 按此路由结果处理
#[derive(Clone, Copy, PartialEq)]
pub enum OpKind {
    Open,
    Create,
    Close,
    List,
    Search,
    /// 3.3.0：文本内容搜索
    ContentSearch,
    Import,
    NewFolder,
    Rename,
    Delete,
    Extract,
    Preview,
    SaveText,
    // 3.1.1：管理功能（改密 / 分区 / 整理 / 销毁 / 记录 / 体检）
    ChangePassword,
    ListPartitions,
    AddPartition,
    RemovePartition,
    Defrag,
    Destroy,
    Audit,
    Verify,
    // 3.1.2：补齐常用功能（移动 / 锁定提示 / 硬件密钥 / 设置）
    Move,
    ListFolders,
    LockInfo,
    FileKeyEnable,
    FileKeyDisable,
    FileKeyStatus,
    SettingsLoad,
    SettingsSave,
    // 3.2.1：胁迫密码全套
    DuressStatus,
    DuressSetMark,
    DuressClearMark,
    DuressRehearsal,
    DuressScrub,
    // 3.2.1：音视频本地流代理预览
    MediaPreview,
}

/// 进行中的后台操作句柄（UI 每帧 poll）
pub struct BusyOp {
    pub kind: OpKind,
    pub label: String,
    pub rx: Receiver<OpMsg>,
}

/// 把闭包丢到后台线程执行（UI 不阻塞；进度/结果经 channel 回传）
pub fn spawn_busy<F>(kind: OpKind, label: &str, f: F) -> BusyOp
where
    F: FnOnce(Sender<OpMsg>) + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || f(tx));
    BusyOp {
        kind,
        label: label.to_string(),
        rx,
    }
}

// ───────────────── 错误映射 ─────────────────

/// VaultError → 用户可读消息。备用 GUI 是进程内可信 UI，非口令类错误
/// 直接展示细节（主界面的泛化是防被攻陷 WebView 的枚举 oracle，此处无该威胁面）。
pub fn vault_err(e: &vault_core::VaultError) -> String {
    match e {
        vault_core::VaultError::AuthFailed => "密码或密钥文件不正确".to_string(),
        vault_core::VaultError::Locked => {
            "保险柜已锁定（连续失败次数过多），请稍后再试".to_string()
        }
        vault_core::VaultError::AlreadyOpen => "保险柜已打开".to_string(),
        other => format!("操作失败：{}", other),
    }
}

// ───────────────── 启动扫描 ─────────────────

/// 常见目录（桌面/文档/下载/用户主目录）。Windows 用 SHGetKnownFolderPath
/// 拿真实路径（可能是本地化的「桌面」），其他平台用 home + 固定英文目录名启发式。
pub fn scan_candidate_dirs() -> Vec<PathBufAlias> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        use windows::Win32::System::Com::CoTaskMemFree;
        use windows::Win32::UI::Shell::{
            FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Profile,
            SHGetKnownFolderPath, KNOWN_FOLDER_FLAG,
        };
        for fid in [
            &FOLDERID_Desktop,
            &FOLDERID_Documents,
            &FOLDERID_Downloads,
            &FOLDERID_Profile,
        ] {
            // windows 0.57：三参签名，成功返回 Result<PWSTR>（调用方负责 CoTaskMemFree）
            unsafe {
                if let Ok(pwstr) = SHGetKnownFolderPath(fid, KNOWN_FOLDER_FLAG(0), None) {
                    let s = pwstr.to_string().unwrap_or_default();
                    CoTaskMemFree(Some(pwstr.as_ptr() as _));
                    if !s.is_empty() {
                        dirs.push(PathBufAlias(std::path::PathBuf::from(s)));
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let home = std::path::PathBuf::from(home);
            for sub in ["Desktop", "Documents", "Downloads", ""] {
                let d = if sub.is_empty() {
                    home.clone()
                } else {
                    home.join(sub)
                };
                dirs.push(PathBufAlias(d));
            }
        }
    }
    dirs
}

/// PathBuf 的薄包装（仅为让上面的函数签名简洁）
pub struct PathBufAlias(pub std::path::PathBuf);

/// 扫描目录下的 .lyt / .vault 文件（magic bytes 校验，过滤其他工具的同后缀文件）。
/// 与主界面 scan_vault_files 同语义：仅普通文件、跳过符号链接、修改时间倒序。
pub fn scan_vaults_in(dir: &Path) -> Vec<ScannedVault> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        if ext != "lyt" && ext != "vault" {
            continue;
        }
        if !vault_core::is_vault_file(&path) {
            continue;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push(ScannedVault {
            path: path.to_string_lossy().into_owned(),
            name: path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string(),
            mtime,
            size: meta.len(),
        });
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.mtime));
    out
}

// ───────────────── 后台操作（一期：文件管理主链路）─────────────────

/// 打开保险柜（密码 + 可选口令密钥文件 + 可选文件密钥二因子）。
/// egui 是可信进程内 UI：文件密钥直接由用户通过原生对话框选定，
/// 20 字节响应在后台线程现场派生（不经任何 IPC）。
pub fn op_open(
    shared: SharedVault,
    path: String,
    mut password: String,
    key_file: Option<String>,
    file_key: Option<String>,
    use_file_key: bool,
) -> BusyOp {
    spawn_busy(OpKind::Open, "正在打开保险柜", move |tx| {
        let result = (|| -> Result<usize, String> {
            crate::commands::ensure_local_path(&path)?;
            let lower = path.to_ascii_lowercase();
            if !lower.ends_with(".lyt") && !lower.ends_with(".vault") {
                return Err("请选择 .lyt / .vault 保险柜文件".into());
            }
            // 3.3.3（L-05）：口令密钥文件字节用 Zeroizing 自动擦除（旧实现普通
            // drop，错误路径残留）
            let key_data = crate::commands::load_key_file(&key_file)?.map(zeroize::Zeroizing::new);
            // 二因子：响应只在后端从用户选定的文件内容派生（不经 UI 传递）
            let fk = if use_file_key {
                let fk_path = file_key.as_deref().ok_or("请先选择文件密钥")?;
                let salt = vault_core::read_vault_file_key_salt(Path::new(&path))
                    .map_err(|e| format!("读取文件密钥挑战盐失败：{}", e))?;
                Some(crate::commands::compute_file_key_response(fk_path, &salt)?)
            } else {
                None
            };
            let mut vault = Vault::default();
            match vault.open_and_authenticate(
                Path::new(&path),
                &password,
                key_data.as_ref().map(|v| v.as_slice()),
                fk.as_deref(),
            ) {
                Ok(idx) => {
                    {
                        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                        // 3.3.0（V-27）：顶替会话前先安全关闭旧会话（审计落盘）
                        if let Some(old) = guard.as_mut() {
                            old.close();
                        }
                        *guard = Some(vault);
                    }
                    match fk {
                        Some(resp) => crate::commands::set_session_file_key_response(resp),
                        None => crate::commands::clear_session_file_key_response(),
                    }
                    media_proxy::stop();
                    crate::commands::media::clear_media_tokens();
                    crate::clipboard_guard::start();
                    Ok(idx)
                }
                Err(e) => {
                    // 3.3.3（M-02 修复）：失败分支不再清空会话文件密钥响应 ——
                    // 此处 `*guard` 尚未被替换，旧柜 A 的会话响应被清空会让
                    // 用户此后对柜 A 的改密/二因子操作全部报错
                    Err(vault_err(&e))
                }
            }
        })();
        // 3.3.3（L-05）：口令在唯一出口清零（普通 drop 会把明文归还堆分配器）
        password.zeroize();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("保险柜已打开".into())),
        ));
    })
}

/// 新建保险柜（3.3.3 M-03：临时文件原子化「创建 + 启用二因子」后建立会话）
pub fn op_create(
    shared: SharedVault,
    path: String,
    password: String,
    key_file: Option<String>,
    use_file_key: bool,
    file_key: Option<String>,
) -> BusyOp {
    spawn_busy(OpKind::Create, "正在创建保险柜", move |tx| {
        let result = (|| -> Result<(), String> {
            crate::commands::ensure_local_path(&path)?;
            if !path.to_ascii_lowercase().ends_with(".lyt") {
                return Err("新保险柜请使用 .lyt 后缀".into());
            }
            // 3.3.3（L-05）：口令密钥文件字节用 Zeroizing 自动擦除
            let key_data = crate::commands::load_key_file(&key_file)?.map(zeroize::Zeroizing::new);
            // 3.3.3（M-03 修复）：与主界面 create_vault 同款原子化「创建 +
            // 启用二因子」—— 先在同目录随机临时文件中完整创建并启用 2FA，
            // 全部成功落盘后再替换到目标路径；任何失败路径擦除并删除临时
            // 文件，磁盘上不再遗留仅口令可开的孤儿柜。
            let dest = Path::new(&path);
            if dest.exists() && vault_core::is_vault_file(dest) {
                return Err(
                    "目标路径已存在一个保险柜文件，拒绝覆盖（请选择其他位置或先手动删除）".into(),
                );
            }
            use rand::RngCore;
            let mut nb = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut nb);
            let hex: String = nb.iter().map(|b| format!("{:02x}", b)).collect();
            let tmp_path = dest
                .parent()
                .unwrap_or(Path::new("."))
                .join(format!(".lynvault-new-{}.lyt", hex));
            let mut vault = Vault::default();
            let setup: Result<Option<zeroize::Zeroizing<[u8; 20]>>, String> = (|| {
                vault
                    .create(
                        &tmp_path,
                        &password,
                        key_data.as_ref().map(|v| v.as_slice()),
                    )
                    .map_err(|e| vault_err(&e))?;
                let fk_resp = if use_file_key {
                    let fk_path = file_key.as_deref().ok_or("请先选择文件密钥")?;
                    let meta =
                        std::fs::metadata(fk_path).map_err(|e| format!("文件密钥不可读: {}", e))?;
                    if !meta.is_file() {
                        return Err("文件密钥不可用（不是普通文件）".into());
                    }
                    let salt = vault.file_key_challenge_salt().map_err(|e| e.to_string())?;
                    let resp = crate::commands::compute_file_key_response(fk_path, &salt)?;
                    vault
                        .enable_file_key_2fa(
                            &password,
                            key_data.as_ref().map(|v| v.as_slice()),
                            &resp,
                        )
                        .map_err(|e| e.to_string())?;
                    Some(resp)
                } else {
                    None
                };
                // 完整落盘并释放临时文件句柄，才能 rename
                vault.close();
                Ok(fk_resp)
            })();
            if let Err(e) = setup {
                let _ = vault_core::wipe::dod_erase(&tmp_path, None);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
            let fk_resp = setup.unwrap();
            if dest.exists() {
                if let Err(e) = std::fs::remove_file(dest) {
                    let _ = vault_core::wipe::dod_erase(&tmp_path, None);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!("替换目标文件失败: {}", e));
                }
            }
            if let Err(e) = std::fs::rename(&tmp_path, dest) {
                let _ = vault_core::wipe::dod_erase(&tmp_path, None);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!("保险柜文件落位失败: {}", e));
            }
            // 以最终路径重新打开会话（顺带验证成品柜完整可开）
            let mut vault = Vault::default();
            vault
                .open_and_authenticate(
                    dest,
                    &password,
                    key_data.as_ref().map(|v| v.as_slice()),
                    fk_resp.as_deref(),
                )
                .map_err(|e| vault_err(&e))?;
            {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                // 3.3.0（V-27）：替换旧会话前安全关闭（审计落盘 + 密钥清零）
                if let Some(old) = guard.as_mut() {
                    old.close();
                }
                *guard = Some(vault);
            }
            match fk_resp {
                Some(resp) => crate::commands::set_session_file_key_response(resp),
                None => crate::commands::clear_session_file_key_response(),
            }
            media_proxy::stop();
            crate::commands::media::clear_media_tokens();
            crate::clipboard_guard::start();
            Ok(())
        })();
        // 3.3.3（L-05）：口令在唯一出口清零
        let mut password = password;
        password.zeroize();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("保险柜已创建".into())),
        ));
    })
}

/// 关闭保险柜（审计补落盘 + 密钥清零）
pub fn op_close(shared: SharedVault) -> BusyOp {
    spawn_busy(OpKind::Close, "正在关闭保险柜", move |tx| {
        // 3.3.0（V-04）：先取消进行中的内容搜索，再取会话锁
        GUI_SEARCH_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(v) = guard.as_mut() {
                v.close();
            }
            *guard = None;
        }
        crate::clipboard_guard::stop();
        crate::commands::clear_session_file_key_response();
        media_proxy::stop();
        crate::commands::media::clear_media_tokens();
        let _ = tx.send(OpMsg::Finished(Ok(OpPayload::Summary(
            "保险柜已关闭".into(),
        ))));
    })
}

/// 列出目录内容（与 commands::list_folder 同逻辑：文件夹在前，同名典排序）
pub fn op_list(shared: SharedVault, cwd: String) -> BusyOp {
    spawn_busy(OpKind::List, "正在读取目录", move |tx| {
        let result = (|| -> Result<Vec<Item>, String> {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            let folder = vault_core::Index::normalize_vpath(&cwd)
                .filter(|p| vault_core::Index::validate_vpath(p))
                .ok_or("无效的目录路径")?;
            let index = vault.index_ref().map_err(|e| vault_err(&e))?;
            let mut items: Vec<Item> = Vec::new();
            for vpath in index.folders.keys() {
                if vpath.is_empty() || vpath == "/" {
                    continue;
                }
                let parent = vpath.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let display_parent = if parent.is_empty() { "/" } else { parent };
                if display_parent == folder {
                    let name = vpath.rsplit_once('/').map(|(_, n)| n).unwrap_or(vpath);
                    if !name.is_empty() {
                        items.push(Item {
                            name: name.to_string(),
                            vpath: vpath.clone(),
                            is_folder: true,
                            size: None,
                            snippet: None,
                        });
                    }
                }
            }
            for (vpath, meta) in &index.files {
                let dir = vpath.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let display_dir = if dir.is_empty() { "/" } else { dir };
                if display_dir == folder {
                    items.push(Item {
                        name: meta.name.clone(),
                        vpath: vpath.clone(),
                        is_folder: false,
                        size: Some(meta.size),
                        snippet: None,
                    });
                }
            }
            items.sort_by(|a, b| {
                if a.is_folder != b.is_folder {
                    // 文件夹在前（is_folder=true 排前）
                    b.is_folder.cmp(&a.is_folder)
                } else {
                    a.name.to_lowercase().cmp(&b.name.to_lowercase())
                }
            });
            Ok(items)
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Listing)));
    })
}

/// 全库文件名搜索（大小写不敏感子串，与 commands::search_files 同语义）
pub fn op_search(shared: SharedVault, query: String) -> BusyOp {
    spawn_busy(OpKind::Search, "正在搜索", move |tx| {
        let result = (|| -> Result<Vec<vault_core::SearchHit>, String> {
            if query.chars().count() > 256 {
                return Err("搜索词过长（上限 256 字符）".into());
            }
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            Ok(vault.search_files(&query, 200))
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Search)));
    })
}

/// 3.3.0：文本内容搜索（按需解密、不落盘）。批次取锁 + 代次取消：
/// 每 8 个候选一批获取会话锁，批间检查 GUI_SEARCH_GEN —— 锁屏/睡眠触发的
/// emergency_lock 与 close 会先递增代次，使长扫描尽快让出会话锁。
pub fn op_search_content(shared: SharedVault, query: String) -> BusyOp {
    spawn_busy(
        OpKind::ContentSearch,
        "正在搜索文件内容",
        move |tx| {
            let result = (|| -> Result<Vec<vault_core::ContentSearchHit>, String> {
                let q = query.trim().to_string();
                if q.is_empty() {
                    return Ok(Vec::new());
                }
                if q.chars().count() > 256 {
                    return Err("搜索词过长（上限 256 字符）".into());
                }
                let my_gen = GUI_SEARCH_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                // 候选快照在短锁内完成
                let candidates: Vec<String> = {
                    let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                    let vault = guard.as_ref().ok_or("保险柜未打开")?;
                    vault
                        .content_search_candidates()
                        .into_iter()
                        .map(|(vp, _, _)| vp)
                        .collect()
                };
                let limit = 200usize;
                let mut scanned = 0usize;
                let mut hits: Vec<vault_core::ContentSearchHit> = Vec::new();
                for chunk in candidates.chunks(8) {
                    if GUI_SEARCH_GEN.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
                        return Err("搜索已取消".into());
                    }
                    {
                        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                        let vault = match guard.as_mut() {
                            Some(v) => v,
                            None => return Err("保险柜未打开".into()),
                        };
                        for vp in chunk {
                            if hits.len() >= limit {
                                break;
                            }
                            scanned += 1;
                            match vault.search_file_content(vp, &q) {
                                Ok(Some(h)) => hits.push(h),
                                Ok(None) => {}
                                Err(_) => {}
                            }
                        }
                    }
                    if hits.len() >= limit {
                        break;
                    }
                }
                // 仅当仍为当前搜索时记录审计（只记扫描/命中数，不记查询词）
                if GUI_SEARCH_GEN.load(std::sync::atomic::Ordering::SeqCst) == my_gen {
                    if let Ok(mut guard) = shared.lock() {
                        if let Some(vault) = guard.as_mut() {
                            vault.log_content_search(scanned, hits.len());
                        }
                    }
                }
                Ok(hits)
            })();
            let _ = tx.send(OpMsg::Finished(result.map(OpPayload::ContentSearch)));
        },
    )
}

/// 批量导入文件到当前目录
pub fn op_import_files(shared: SharedVault, cwd: String, paths: Vec<String>) -> BusyOp {
    spawn_busy(OpKind::Import, "正在导入文件", move |tx| {
        let result = (|| -> Result<String, String> {
            let base = vault_core::Index::normalize_vpath(&cwd)
                .filter(|p| vault_core::Index::validate_vpath(p))
                .ok_or("无效的目录路径")?;
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let file_cb = |done: usize, total: usize| {
                let _ = tx.send(OpMsg::Progress(done, total));
            };
            let chunk_cb = |done: u64, total: u64| {
                let _ = tx.send(OpMsg::Bytes(done, total));
            };
            let report = vault
                .import_files_batch_report(&paths, &base, Some(&file_cb), Some(&chunk_cb))
                .map_err(|e| vault_err(&e))?;
            // 3.3.0：释放保险柜锁后再擦除源文件（默认关闭）
            drop(guard);
            let mut msg = format!("导入完成：成功 {} 个，失败 {} 个", report.ok, report.fail);
            if crate::settings::load_effective().wipe_source_after_import
                && !report.imported.is_empty()
            {
                let (wiped, dirs, warns) =
                    crate::commands::wipe_after_import(&report.imported, &[]);
                msg.push_str(&format!(
                    "；已擦除源文件 {} 个{}",
                    wiped,
                    if dirs > 0 {
                        format!("、移除空目录 {} 个", dirs)
                    } else {
                        String::new()
                    }
                ));
                if !warns.is_empty() {
                    msg.push_str("\n擦除告警：\n");
                    msg.push_str(&warns.join("\n"));
                }
            }
            if !report.errors.is_empty() {
                msg.push_str("\n失败明细：\n");
                msg.push_str(&report.errors.join("\n"));
            }
            Ok(msg)
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Summary)));
    })
}

/// 递归导入文件夹到当前目录
pub fn op_import_folder(shared: SharedVault, cwd: String, src: String) -> BusyOp {
    spawn_busy(OpKind::Import, "正在导入文件夹", move |tx| {
        let result = (|| -> Result<String, String> {
            let base = vault_core::Index::normalize_vpath(&cwd)
                .filter(|p| vault_core::Index::validate_vpath(p))
                .ok_or("无效的目录路径")?;
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let file_cb = |done: usize, total: usize| {
                let _ = tx.send(OpMsg::Progress(done, total));
            };
            let report = vault
                .import_folder_report(Path::new(&src), &base, Some(&file_cb))
                .map_err(|e| vault_err(&e))?;
            drop(guard);
            // 3.3.0（V-25）：补充失败数与失败明细，避免部分失败被静默吞掉
            let mut msg = format!(
                "文件夹导入完成：成功 {} 个文件，失败 {} 个，跳过 {} 项",
                report.ok, report.fail, report.skipped
            );
            // 3.3.0（V-26）：空文件夹也执行源空目录清理
            if crate::settings::load_effective().wipe_source_after_import {
                let roots = vec![src.clone()];
                let (wiped, dirs, warns) =
                    crate::commands::wipe_after_import(&report.imported_files, &roots);
                msg.push_str(&format!(
                    "；已擦除源文件 {} 个{}",
                    wiped,
                    if dirs > 0 {
                        format!("、移除空目录 {} 个", dirs)
                    } else {
                        String::new()
                    }
                ));
                if !warns.is_empty() {
                    msg.push_str("\n擦除告警：\n");
                    msg.push_str(&warns.join("\n"));
                }
            }
            if !report.errors.is_empty() {
                msg.push_str("\n失败明细：\n");
                let shown = report.errors.len().min(50);
                msg.push_str(&report.errors[..shown].join("\n"));
                if report.errors.len() > shown {
                    msg.push_str(&format!("\n…… 其余 {} 条省略", report.errors.len() - shown));
                }
            }
            Ok(msg)
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Summary)));
    })
}

/// 新建文件夹
pub fn op_new_folder(shared: SharedVault, cwd: String, name: String) -> BusyOp {
    spawn_busy(OpKind::NewFolder, "正在创建文件夹", move |tx| {
        let result = (|| -> Result<(), String> {
            let base = vault_core::Index::normalize_vpath(&cwd)
                .filter(|p| vault_core::Index::validate_vpath(p))
                .ok_or("无效的目录路径")?;
            let vpath = if base == "/" {
                format!("/{}", name)
            } else {
                format!("{}/{}", base, name)
            };
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let mut im = vault.get_index_manager().map_err(|e| vault_err(&e))?;
            im.add_folder(&vpath).map_err(|e| vault_err(&e))
        })();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("文件夹已创建".into())),
        ));
    })
}

/// 重命名文件 / 文件夹（只改索引，不重加密）
pub fn op_rename(shared: SharedVault, vpath: String, new_name: String, is_folder: bool) -> BusyOp {
    spawn_busy(OpKind::Rename, "正在重命名", move |tx| {
        let result = (|| -> Result<(), String> {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let mut im = vault.get_index_manager().map_err(|e| vault_err(&e))?;
            let r = if is_folder {
                im.rename_folder(&vpath, &new_name)
            } else {
                im.rename_file(&vpath, &new_name)
            };
            r.map_err(|e| vault_err(&e))
        })();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("重命名完成".into())),
        ));
    })
}

/// 批量安全删除（先索引落盘再 DoD 7-pass 覆写；文件夹自动展开去重）
pub fn op_delete(shared: SharedVault, vpaths: Vec<String>) -> BusyOp {
    spawn_busy(OpKind::Delete, "正在安全删除", move |tx| {
        let result = (|| -> Result<String, String> {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let (files, folders, reclaimed) = vault
                .secure_delete_files_batch(&vpaths)
                .map_err(|e| vault_err(&e))?;
            let mut msg = format!("删除完成：{} 个文件，{} 个文件夹", files, folders);
            if let Some(bytes) = reclaimed {
                msg.push_str(&format!("，自动整理回收 {}", human_size(bytes)));
            }
            Ok(msg)
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Summary)));
    })
}

/// 批量提取选中项（同名文件默认拒绝覆盖，与主界面提取一致）
pub fn op_extract(shared: SharedVault, vpaths: Vec<String>, dest: String) -> BusyOp {
    spawn_busy(OpKind::Extract, "正在提取", move |tx| {
        let result = (|| -> Result<String, String> {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let file_cb = |done: usize, total: usize| {
                let _ = tx.send(OpMsg::Progress(done, total));
            };
            let chunk_cb = |done: u64, total: u64| {
                let _ = tx.send(OpMsg::Bytes(done, total));
            };
            let (ok, fail, errors) = vault
                .extract_files_batch(&vpaths, Path::new(&dest), Some(&file_cb), Some(&chunk_cb))
                .map_err(|e| vault_err(&e))?;
            let mut msg = format!("提取完成：成功 {} 个，失败 {} 个", ok, fail);
            if !errors.is_empty() {
                msg.push_str("\n失败明细（同名文件默认拒绝覆盖）：\n");
                msg.push_str(&errors.join("\n"));
            }
            Ok(msg)
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Summary)));
    })
}

/// 提取全部（目标父目录下自动创建「保险柜文件名」子文件夹，保留内部结构）
pub fn op_extract_all(shared: SharedVault, dest_parent: String, overwrite: bool) -> BusyOp {
    spawn_busy(OpKind::Extract, "正在提取全部文件", move |tx| {
        let result = (|| -> Result<String, String> {
            let vault_path = {
                let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                let vault = guard.as_ref().ok_or("保险柜未打开")?;
                vault
                    .get_path()
                    .map(|p| p.to_path_buf())
                    .ok_or("保险柜路径不可用")?
            };
            let dest = Path::new(&dest_parent).join(export_stem(&vault_path));
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let file_cb = |done: usize, total: usize| {
                let _ = tx.send(OpMsg::Progress(done, total));
            };
            let chunk_cb = |done: u64, total: u64| {
                let _ = tx.send(OpMsg::Bytes(done, total));
            };
            let (ok, fail, errors) = vault
                .extract_all_files(&dest, overwrite, Some(&file_cb), Some(&chunk_cb))
                .map_err(|e| vault_err(&e))?;
            let mut msg = format!(
                "提取完成（{}）：成功 {} 个，失败 {} 个",
                dest.display(),
                ok,
                fail
            );
            if !errors.is_empty() {
                msg.push_str("\n失败明细：\n");
                msg.push_str(&errors.join("\n"));
            }
            Ok(msg)
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Summary)));
    })
}

/// 安全预览：图片（解码为 RGBA）/ 文本（UTF-8 校验 + 编辑上限）/ Office 文本。
/// 数据全程在内存，不落盘。
pub fn op_preview(shared: SharedVault, vpath: String, office_password: Option<String>) -> BusyOp {
    spawn_busy(OpKind::Preview, "正在加载预览", move |tx| {
        let result = (|| -> Result<PreviewData, String> {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let size = {
                let index = vault.index_ref().map_err(|e| vault_err(&e))?;
                let meta = index.files.get(&vpath).ok_or("文件不存在")?;
                meta.size
            };
            if size > PREVIEW_MAX {
                return Err(format!(
                    "文件过大（{}），预览上限 64 MB，请提取后查看",
                    human_size(size)
                ));
            }
            let data = vault.load_file_data(&vpath).map_err(|e| vault_err(&e))?;
            let filename = vpath.rsplit('/').next().unwrap_or(&vpath).to_string();
            let ext = filename
                .rsplit('.')
                .next()
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();

            let preview = if is_image_ext(&ext) {
                let decoded = decode_image(&data, &filename);
                vault_core::wipe::secure_wipe_vec(data);
                decoded?
            } else if matches!(ext.as_str(), "docx" | "xlsx" | "xls" | "doc") {
                let r = vault_core::office::extract_office_text(
                    &data,
                    &filename,
                    office_password.as_deref(),
                );
                vault_core::wipe::secure_wipe_vec(data);
                let text = r.map_err(|e| {
                    if e == "OFFICE_ENCRYPTED" {
                        "OFFICE_ENCRYPTED".to_string()
                    } else {
                        e
                    }
                })?;
                PreviewData::Office {
                    name: filename,
                    text,
                }
            } else if is_media_ext(&ext) || is_binary_ext(&ext) {
                // 音视频 / 压缩包 / 可执行文件：不解码也不按文本展示（避免乱码噪音）
                vault_core::wipe::secure_wipe_vec(data);
                let what = if is_media_ext(&ext) {
                    "音视频"
                } else if matches!(ext.as_str(), "zip" | "rar" | "7z" | "tar" | "gz") {
                    "压缩包"
                } else {
                    "该二进制文件"
                };
                PreviewData::Notice {
                    name: filename,
                    text: format!(
                        "{} 不支持内置预览。\n\n如需查看，请选中后「提取…」到本地，再用系统程序打开。\n（预览全程在内存解密，不落盘）",
                        what
                    ),
                }
            } else {
                // 3.3.2：与主界面共用编码探测与双向编解码（BOM / UTF-16 / GB18030 等）
                let d = crate::text_codec::decode_text(&data, EDIT_MAX);
                vault_core::wipe::secure_wipe_vec(data);
                PreviewData::Text {
                    name: filename,
                    vpath,
                    content: d.text,
                    editable: d.editable,
                    note: d.note,
                    encoding: d.encoding,
                    bom: d.bom,
                }
            };
            Ok(preview)
        })();
        // 3.3.3（L-05）：Office 文档口令在唯一出口清零
        let mut office_password = office_password;
        if let Some(ref mut p) = office_password {
            p.zeroize();
        }
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Preview)));
    })
}

/// 文本编辑保存（按指定编码编码 → 加密追加 → 索引先落盘 → DoD 7-pass 覆写旧密文）
pub fn op_save_text(
    shared: SharedVault,
    vpath: String,
    content: String,
    encoding: String,
    bom: bool,
) -> BusyOp {
    spawn_busy(OpKind::SaveText, "正在保存", move |tx| {
        let result = (|| -> Result<(), String> {
            let content = zeroize::Zeroizing::new(content);
            if content.len() > EDIT_MAX {
                return Err("内容过大：文本编辑上限 4 MB".into());
            }
            let data =
                zeroize::Zeroizing::new(crate::text_codec::encode_text(&content, &encoding, bom)?);
            if data.len() > EDIT_MAX {
                return Err("按所选编码保存后超过 4 MB 上限，请改选 UTF-8 或精简内容".into());
            }
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            vault
                .update_file_content(&vpath, &data)
                .map_err(|e| vault_err(&e))
        })();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("已保存到保险柜".into())),
        ));
    })
}

// ───────────────── 3.1.1：管理功能（改密 / 分区 / 整理 / 销毁 / 记录 / 体检）─────────────────

/// 会话内二因子响应：当前分区启用文件密钥二因子时复用会话响应。
/// 与 commands::session_file_key_response 共享进程级会话槽位。
fn session_file_key_response(
    vault: &Vault,
) -> Result<Option<zeroize::Zeroizing<[u8; 20]>>, String> {
    crate::commands::session_file_key_response(vault)
}

/// 修改当前分区密码（v5/v6 头部级秒完成；v4 一次性升级为 v6 全库重加密）。
/// 必须验证当前密码，防止他人在已解锁的机器上改密锁死主人；口令用后即清。
pub fn op_change_password(
    shared: SharedVault,
    mut current: String,
    mut new: String,
    key_file: Option<String>,
) -> BusyOp {
    spawn_busy(OpKind::ChangePassword, "正在修改密码", move |tx| {
        let result = (|| -> Result<(), String> {
            let key_data = crate::commands::load_key_file(&key_file)?;
            let changed: Result<(), String> = (|| {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                // 二因子分区的验证响应由后台复用会话内文件密钥
                let fk = session_file_key_response(vault)?;
                vault
                    .change_password(
                        &current,
                        &new,
                        key_data.as_deref(),
                        None::<fn(usize)>,
                        fk.as_deref(),
                    )
                    .map_err(|e| vault_err(&e))
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            changed
        })();
        current.zeroize();
        new.zeroize();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("密码已修改".into())),
        ));
    })
}

/// 列出全部分区（标记当前分区）
pub fn op_list_partitions(shared: SharedVault) -> BusyOp {
    spawn_busy(OpKind::ListPartitions, "正在读取分区", move |tx| {
        let result = (|| -> Result<Vec<PartitionRow>, String> {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            let active = vault.get_active_partition().map(|p| p.alias.clone());
            Ok(vault
                .get_partitions()
                .iter()
                .enumerate()
                .map(|(i, p)| PartitionRow {
                    alias: p.alias.clone(),
                    active: active.as_deref() == Some(p.alias.as_str()),
                    primary: i == 0,
                })
                .collect())
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Partitions)));
    })
}

/// 添加伪装分区（别名与口令强度校验与主界面一致）
pub fn op_add_partition(
    shared: SharedVault,
    alias: String,
    mut password: String,
    key_file: Option<String>,
) -> BusyOp {
    spawn_busy(OpKind::AddPartition, "正在添加分区", move |tx| {
        let result = (|| -> Result<(), String> {
            if alias.is_empty()
                || alias.chars().count() > 16
                || !alias
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ')
            {
                return Err(
                    "分区别名只能包含 ASCII 字母、数字、下划线、短横线和空格，长度 1-16 字符"
                        .into(),
                );
            }
            if password.chars().count() < 12 {
                return Err("分区密码长度至少 12 位".into());
            }
            let key_data = crate::commands::load_key_file(&key_file)?;
            let added: Result<(), String> = (|| {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                vault
                    .add_partition(&alias, &password, key_data.as_deref())
                    .map_err(|e| vault_err(&e))
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            added
        })();
        password.zeroize();
        let _ =
            tx.send(OpMsg::Finished(result.map(|_| {
                OpPayload::Summary(format!("分区 '{}' 已添加", alias))
            })));
    })
}

/// 删除非活跃、非主分区
pub fn op_remove_partition(shared: SharedVault, alias: String) -> BusyOp {
    spawn_busy(OpKind::RemovePartition, "正在删除分区", move |tx| {
        let result = (|| -> Result<(), String> {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            vault.remove_partition(&alias).map_err(|e| vault_err(&e))
        })();
        let _ =
            tx.send(OpMsg::Finished(result.map(|_| {
                OpPayload::Summary(format!("分区 '{}' 已删除", alias))
            })));
    })
}

/// 碎片整理（后台线程执行，进度按百分比回传）
pub fn op_defragment(shared: SharedVault) -> BusyOp {
    spawn_busy(OpKind::Defrag, "正在整理保险柜", move |tx| {
        let result = (|| -> Result<(), String> {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            vault
                .defragment_vault(Some(|p: usize| {
                    let _ = tx.send(OpMsg::Progress(p, 100));
                }))
                .map_err(|e| vault_err(&e))
        })();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("碎片整理完成".into())),
        ));
    })
}

/// 销毁保险柜（不可恢复；成功后会话清空）。
/// 3.3.3（M-17 修复）：无论底层擦除成败都清空会话槽位并做**全部**全局收尾
/// —— 旧实现成功后只做 `*guard = None`，剪贴板守护、文件密钥响应、媒体
/// 代理、媒体令牌、内容搜索全部漏清。
#[allow(clippy::redundant_closure_call)]
pub fn op_destroy(shared: SharedVault) -> BusyOp {
    spawn_busy(OpKind::Destroy, "正在销毁保险柜", move |tx| {
        let result = (|| -> Result<(), String> {
            let outcome = (|| -> Result<(), String> {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                let (r, residual): (Result<(), String>, Option<String>) = match guard.as_mut() {
                    Some(vault) => {
                        let r = vault.destroy().map_err(|e| vault_err(&e));
                        let residual = if r.is_err() {
                            vault.get_path().map(|p| p.to_string_lossy().into_owned())
                        } else {
                            None
                        };
                        (r, residual)
                    }
                    None => return Err("保险柜未打开".into()),
                };
                *guard = None;
                r.map_err(|e| match residual {
                    Some(p) => format!("{}（请手动删除残留文件：{}）", e, p),
                    None => e,
                })
            })();
            // 统一会话收尾（与主界面 cleanup_session_extras 同水位）
            GUI_SEARCH_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            crate::clipboard_guard::stop();
            crate::commands::clear_session_file_key_response();
            media_proxy::stop();
            crate::commands::media::clear_media_tokens();
            outcome
        })();
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary("保险柜已销毁".into())),
        ));
    })
}

/// 读取操作记录（最新在前）
pub fn op_audit(shared: SharedVault, limit: usize) -> BusyOp {
    spawn_busy(OpKind::Audit, "正在读取操作记录", move |tx| {
        let result = (|| -> Result<Vec<AuditRow>, String> {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            let limit = limit.clamp(1, 5000);
            Ok(vault
                .get_audit_entries()
                .iter()
                .rev()
                .take(limit)
                .map(|e| AuditRow {
                    ts: e.ts,
                    event: e.event.clone(),
                })
                .collect())
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Audit)));
    })
}

/// 全库完整性体检（只读，逐文件校验 GCM 认证标签）
pub fn op_verify(shared: SharedVault) -> BusyOp {
    spawn_busy(OpKind::Verify, "正在完整性体检", move |tx| {
        let result = (|| -> Result<(usize, usize), String> {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            // 3.3.3（L-25 修复）：进度消息 100ms 节流 —— 旧实现逐文件无条件
            // send，大保险柜全量校验时无界消息队列瞬时积压数万条
            let last_emit = std::cell::Cell::new(
                std::time::Instant::now() - std::time::Duration::from_millis(200),
            );
            let (total, broken) = vault
                .verify_integrity(Some(|done: usize, total: usize, _current: &str| {
                    if last_emit.get().elapsed() >= std::time::Duration::from_millis(100) {
                        last_emit.set(std::time::Instant::now());
                        let _ = tx.send(OpMsg::Progress(done, total));
                    }
                }))
                .map_err(|e| vault_err(&e))?;
            Ok((total, broken.len()))
        })();
        let _ = tx.send(OpMsg::Finished(
            result.map(|(total, broken)| OpPayload::Verify { total, broken }),
        ));
    })
}

// ───────────────── 3.1.2：移动 / 锁定提示 / 硬件密钥 / 设置 ─────────────────

/// 移动文件/文件夹到目标目录（只改索引，不重加密）
pub fn op_move(shared: SharedVault, vpaths: Vec<String>, dest: String) -> BusyOp {
    spawn_busy(OpKind::Move, "正在移动", move |tx| {
        let result = (|| -> Result<String, String> {
            let dest_norm = vault_core::Index::normalize_vpath(&dest)
                .filter(|p| vault_core::Index::validate_vpath(p))
                .ok_or("目标目录非法")?;
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            let mut mgr = vault.get_index_manager().map_err(|e| vault_err(&e))?;
            let (ok, fail, errors) = mgr
                .move_items(&vpaths, &dest_norm)
                .map_err(|e| vault_err(&e))?;
            let mut msg = format!("移动完成：成功 {} 个，失败 {} 个", ok, fail);
            if !errors.is_empty() {
                msg.push_str("\n失败明细：\n");
                msg.push_str(&errors.join("\n"));
            }
            Ok(msg)
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Summary)));
    })
}

/// 列出当前分区全部文件夹（移动目标选择）
pub fn op_list_folders(shared: SharedVault) -> BusyOp {
    spawn_busy(OpKind::ListFolders, "正在读取文件夹", move |tx| {
        let result = (|| -> Result<Vec<String>, String> {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            vault.list_all_folders().map_err(|e| vault_err(&e))
        })();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Folders)));
    })
}

/// 读取保险柜头部锁定信息（无需密码；用于解锁页提示失败次数 / 锁定到期）
pub fn op_lock_info(path: String) -> BusyOp {
    spawn_busy(OpKind::LockInfo, "正在读取锁定信息", move |tx| {
        let result = (|| -> Result<(u32, bool, f64), String> {
            crate::commands::ensure_local_path(&path)?;
            let info = vault_core::read_lock_info(Path::new(&path))
                .map_err(|_| "无法读取保险柜信息".to_string())?;
            Ok((info.failed_count as u32, info.locked, info.lock_until_epoch))
        })();
        let _ = tx.send(OpMsg::Finished(result.map(|(failed, locked, until)| {
            OpPayload::LockInfo {
                failed,
                locked,
                until,
            }
        })));
    })
}

/// 读取文件密钥二因子状态（是否启用 + 会话响应是否就绪）
pub fn op_file_key_status(shared: SharedVault) -> BusyOp {
    spawn_busy(
        OpKind::FileKeyStatus,
        "正在读取文件密钥状态",
        move |tx| {
            let result = (|| -> Result<(bool, bool), String> {
                let enabled = {
                    let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                    let vault = guard.as_ref().ok_or("保险柜未打开")?;
                    vault.is_file_key_2fa_active().map_err(|e| vault_err(&e))?
                };
                Ok((enabled, crate::commands::session_file_key_ready()))
            })();
            let _ = tx.send(OpMsg::Finished(
                result.map(|(enabled, ready)| OpPayload::FileKey { enabled, ready }),
            ));
        },
    )
}

/// 启用 / 解除当前分区的文件密钥二因子（启用需选择文件，口令用后即清）
pub fn op_file_key_set(
    shared: SharedVault,
    enable: bool,
    mut password: String,
    key_file: Option<String>,
    file_key: Option<String>,
) -> BusyOp {
    let (kind, label) = if enable {
        (OpKind::FileKeyEnable, "正在启用文件密钥二因子")
    } else {
        (OpKind::FileKeyDisable, "正在解除文件密钥二因子")
    };
    spawn_busy(kind, label, move |tx| {
        let result = (|| -> Result<(), String> {
            if password.is_empty() {
                return Err("请输入当前分区密码".into());
            }
            let key_data = crate::commands::load_key_file(&key_file)?;
            let changed: Result<zeroize::Zeroizing<[u8; 20]>, String> = (|| {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                let resp = if enable {
                    let fk_path = file_key.as_deref().ok_or("请先选择文件密钥")?;
                    let salt = vault.file_key_challenge_salt().map_err(|e| vault_err(&e))?;
                    crate::commands::compute_file_key_response(fk_path, &salt)?
                } else {
                    crate::commands::session_file_key_response(vault)?
                        .ok_or("会话内没有文件密钥响应")?
                };
                let r = if enable {
                    vault.enable_file_key_2fa(&password, key_data.as_deref(), &resp)
                } else {
                    vault.disable_file_key_2fa(&password, key_data.as_deref(), &resp)
                };
                r.map_err(|e| vault_err(&e))?;
                Ok(resp)
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            let resp = changed?;
            if enable {
                crate::commands::set_session_file_key_response(resp);
            } else {
                crate::commands::clear_session_file_key_response();
            }
            Ok(())
        })();
        password.zeroize();
        let msg = if enable {
            "文件密钥二因子已启用"
        } else {
            "文件密钥二因子已解除"
        };
        let _ = tx.send(OpMsg::Finished(
            result.map(|_| OpPayload::Summary(msg.into())),
        ));
    })
}

/// 读取设置（自动锁定 + 持久化状态）
pub fn op_settings_load() -> BusyOp {
    spawn_busy(OpKind::SettingsLoad, "正在读取设置", move |tx| {
        // 3.1.1：去掉「定义后立即调用」的零捕获闭包（clippy::redundant_closure_call）
        let result: Result<SettingsView, String> = match crate::settings::load_active() {
            Some((path, s)) => {
                let portable = crate::settings::portable_config_path()
                    .map(|p| p == path)
                    .unwrap_or(false);
                Ok(SettingsView {
                    autolock_minutes: s.autolock_minutes,
                    anti_screenshot: s.anti_screenshot,
                    window_width: s.window_width.round() as u32,
                    window_height: s.window_height.round() as u32,
                    enabled: true,
                    location: Some(if portable {
                        "便携模式（程序所在目录）".into()
                    } else {
                        "固定安装（用户配置目录）".into()
                    }),
                    wipe_source_after_import: s.wipe_source_after_import,
                })
            }
            None => {
                let s = crate::settings::load_effective();
                Ok(SettingsView {
                    autolock_minutes: s.autolock_minutes,
                    anti_screenshot: s.anti_screenshot,
                    window_width: s.window_width.round() as u32,
                    window_height: s.window_height.round() as u32,
                    enabled: false,
                    location: None,
                    wipe_source_after_import: s.wipe_source_after_import,
                })
            }
        };
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Settings)));
    })
}

/// 保存设置。`enable_at` 非空表示同时启用持久化；为空时若未启用持久化则仅更新
/// 进程内会话设置（本次运行有效，不写盘），与「保存设置」按钮语义一致。
/// 3.3.3（M-05 修复）：`key_file` 为当前分区使用的传统 KDF 密钥文件 ——
/// 降级确认需要把 key_file_data 传给 verify_current_password（旧实现硬编码
/// None，密码正确也永远报错）。
/// 3.3.3（M-04 修复）：开启「导入后擦除源文件」同样纳入降级判定。
#[allow(clippy::too_many_arguments)]
pub fn op_settings_save(
    shared: SharedVault,
    autolock_minutes: u32,
    anti_screenshot: bool,
    window_width: u32,
    window_height: u32,
    wipe_source_after_import: bool,
    mut confirm_password: String,
    enable_at: Option<crate::settings::ConfigLocation>,
    key_file: Option<String>,
) -> BusyOp {
    spawn_busy(OpKind::SettingsSave, "正在保存设置", move |tx| {
        let result = (|| -> Result<SettingsView, String> {
            let mut s = crate::settings::load_active()
                .map(|(_, s)| s)
                .unwrap_or_default();
            // 3.3.0（V-02）：保险柜打开期间降低安全等级（关防截屏 / 禁用自动锁）
            // 必须验证当前分区口令 —— 与主界面 commands::save_settings 同一水位。
            let current = crate::settings::load_effective();
            let lowered = (current.anti_screenshot && !anti_screenshot)
                || (current.autolock_minutes > 0 && autolock_minutes == 0)
                || (!current.wipe_source_after_import && wipe_source_after_import);
            if lowered {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(vault) = guard.as_mut() {
                    if vault.is_open() {
                        if confirm_password.is_empty() {
                            return Err(
                                "降低安全设置（关闭防截屏 / 禁用自动锁 / 开启导入后擦除源文件）需要输入当前分区密码确认"
                                    .into(),
                            );
                        }
                        let key_data = crate::commands::load_key_file(&key_file)?;
                        let fk = session_file_key_response(vault)?;
                        let verify = vault.verify_current_password(
                            &confirm_password,
                            key_data.as_deref(),
                            fk.as_deref(),
                        );
                        if let Some(mut kd) = key_data {
                            kd.zeroize();
                        }
                        if verify.is_err() {
                            return Err("当前分区密码不正确，安全设置未更改".to_string());
                        }
                    }
                }
            }
            s.autolock_minutes = autolock_minutes.min(240);
            s.anti_screenshot = anti_screenshot;
            s.window_width = window_width as f64;
            s.window_height = window_height as f64;
            s.wipe_source_after_import = wipe_source_after_import;
            let s = s.sanitized();
            // 3.3.1：先应用并复核防截屏状态再落盘（与主界面 save_settings 同语义）
            #[cfg(windows)]
            if !crate::platform::apply_anti_screenshot(s.anti_screenshot) {
                return Err(if s.anti_screenshot {
                    "防截屏保护开启失败（系统不支持或窗口句柄异常），设置未保存"
                } else {
                    "关闭防截屏失败：窗口仍受截屏保护，设置未保存（可重试或重启程序）"
                }
                .into());
            }
            match enable_at {
                Some(loc) => {
                    crate::settings::save_to(loc, &s)?;
                    crate::settings::clear_session_settings();
                }
                None => match crate::settings::active_config_path() {
                    Some(path) => crate::settings::save_at(&path, &s)?,
                    None => crate::settings::set_session_settings(s.clone()),
                },
            }
            let view = match crate::settings::load_active() {
                Some((path, saved)) => {
                    let portable = crate::settings::portable_config_path()
                        .map(|p| p == path)
                        .unwrap_or(false);
                    SettingsView {
                        autolock_minutes: saved.autolock_minutes,
                        anti_screenshot: saved.anti_screenshot,
                        window_width: saved.window_width.round() as u32,
                        window_height: saved.window_height.round() as u32,
                        enabled: true,
                        location: Some(if portable {
                            "便携模式（程序所在目录）".into()
                        } else {
                            "固定安装（用户配置目录）".into()
                        }),
                        wipe_source_after_import: saved.wipe_source_after_import,
                    }
                }
                None => SettingsView {
                    autolock_minutes: s.autolock_minutes,
                    anti_screenshot: s.anti_screenshot,
                    window_width: s.window_width.round() as u32,
                    window_height: s.window_height.round() as u32,
                    enabled: false,
                    location: None,
                    wipe_source_after_import: s.wipe_source_after_import,
                },
            };
            Ok(view)
        })();
        confirm_password.zeroize();
        let _ = tx.send(OpMsg::Finished(result.map(OpPayload::Settings)));
    })
}

// ───────────────── 3.2.1：胁迫密码全套 ─────────────────

/// 查询当前分区胁迫标记状态与全部分区列表（不触碰标记本身，不写审计）。
pub fn op_duress_status(shared: SharedVault) -> BusyOp {
    spawn_busy(OpKind::DuressStatus, "正在查询胁迫状态", move |tx| {
        let result = (|| -> Result<OpPayload, String> {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            Ok(OpPayload::DuressStatus {
                marked: vault.is_duress_marked().map_err(|e| vault_err(&e))?,
                active: vault.get_active_partition().map(|p| p.alias.clone()),
                partitions: vault
                    .get_partitions()
                    .iter()
                    .map(|p| p.alias.clone())
                    .collect(),
            })
        })();
        let _ = tx.send(OpMsg::Finished(result));
    })
}

/// 设置 / 解除胁迫标记的共同后端（口令与密钥文件字节在所有路径上清零）。
/// 3.3.3（M-11 修复）：目标分区启用自己的文件密钥二因子时，其 wrapped_key
/// 用**目标分区盐**派生的混合 KEK 加密 —— 目标 == 当前分区复用会话响应；
/// 否则需要显式提供目标分区的文件密钥（GUI 进程内可信 UI 直接选文件）。
#[allow(clippy::too_many_arguments)]
fn duress_mark_op(
    shared: SharedVault,
    kind: OpKind,
    label: &str,
    target_alias: String,
    mut target_password: String,
    key_file: Option<String>,
    target_file_key: Option<String>,
    set_mark: bool,
) -> BusyOp {
    spawn_busy(kind, label, move |tx| {
        let result = (|| -> Result<OpPayload, String> {
            let key_data = crate::commands::load_key_file(&key_file)?;
            let done = (|| -> Result<(), String> {
                let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                let fk: Option<zeroize::Zeroizing<[u8; 20]>> = if target_alias
                    == vault
                        .get_active_partition()
                        .map(|p| p.alias.clone())
                        .unwrap_or_default()
                {
                    crate::commands::session_file_key_response(vault)?
                } else if let Some(p) = target_file_key.as_deref() {
                    let salt = vault
                        .file_key_challenge_salt_for(&target_alias)
                        .map_err(|e| vault_err(&e))?;
                    Some(crate::commands::compute_file_key_response(p, &salt)?)
                } else {
                    None
                };
                let fk_bytes = fk.as_ref().map(|z| **z);
                if set_mark {
                    vault.set_duress_mark_on(
                        &target_alias,
                        &target_password,
                        key_data.as_deref(),
                        fk_bytes.as_ref(),
                    )
                } else {
                    vault.clear_duress_mark_on(
                        &target_alias,
                        &target_password,
                        key_data.as_deref(),
                        fk_bytes.as_ref(),
                    )
                }
                .map_err(|e| vault_err(&e))
            })();
            if let Some(mut kd) = key_data {
                kd.zeroize();
            }
            done.map(|_| {
                OpPayload::Summary(
                    if set_mark {
                        "胁迫分区标记已设置（用该分区密码开柜将触发其他分区销毁）"
                    } else {
                        "胁迫分区标记已解除"
                    }
                    .into(),
                )
            })
        })();
        target_password.zeroize();
        let _ = tx.send(OpMsg::Finished(result));
    })
}

pub fn op_duress_set_mark(
    shared: SharedVault,
    target_alias: String,
    target_password: String,
    key_file: Option<String>,
    target_file_key: Option<String>,
) -> BusyOp {
    duress_mark_op(
        shared,
        OpKind::DuressSetMark,
        "正在设置胁迫标记",
        target_alias,
        target_password,
        key_file,
        target_file_key,
        true,
    )
}

pub fn op_duress_clear_mark(
    shared: SharedVault,
    target_alias: String,
    target_password: String,
    key_file: Option<String>,
    target_file_key: Option<String>,
) -> BusyOp {
    duress_mark_op(
        shared,
        OpKind::DuressClearMark,
        "正在解除胁迫标记",
        target_alias,
        target_password,
        key_file,
        target_file_key,
        false,
    )
}

/// 胁迫演练：在临时副本上真实触发，原件零接触。
pub fn op_duress_rehearsal(
    shared: SharedVault,
    mut duress_password: String,
    key_file: Option<String>,
) -> BusyOp {
    spawn_busy(
        OpKind::DuressRehearsal,
        "正在演练胁迫触发",
        move |tx| {
            let result = (|| -> Result<OpPayload, String> {
                let key_data = crate::commands::load_key_file(&key_file)?;
                let done = (|| -> Result<usize, String> {
                    let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                    let vault = guard.as_mut().ok_or("保险柜未打开")?;
                    let fk = crate::commands::session_file_key_response(vault)?;
                    let fk_bytes = fk.as_ref().map(|z| **z);
                    vault
                        .duress_rehearsal(&duress_password, key_data.as_deref(), fk_bytes.as_ref())
                        .map_err(|e| vault_err(&e))
                })();
                if let Some(mut kd) = key_data {
                    kd.zeroize();
                }
                done.map(|wiped| {
                    OpPayload::Summary(format!(
                        "演练通过：临时副本上 {} 个其他分区已被覆写，原件零接触",
                        wiped
                    ))
                })
            })();
            duress_password.zeroize();
            let _ = tx.send(OpMsg::Finished(result));
        },
    )
}

/// 胁迫物理清理：随机化其他分区头部条目并覆写密文残留（不可逆）。
pub fn op_duress_scrub(
    shared: SharedVault,
    mut confirm_password: String,
    key_file: Option<String>,
) -> BusyOp {
    spawn_busy(
        OpKind::DuressScrub,
        "正在物理清理其他分区",
        move |tx| {
            let result = (|| -> Result<OpPayload, String> {
                let key_data = crate::commands::load_key_file(&key_file)?;
                let done = (|| -> Result<u64, String> {
                    let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                    let vault = guard.as_mut().ok_or("保险柜未打开")?;
                    let fk = crate::commands::session_file_key_response(vault)?;
                    let fk_bytes = fk.as_ref().map(|z| **z);
                    vault
                        .verify_current_password(
                            &confirm_password,
                            key_data.as_deref(),
                            fk_bytes.as_ref(),
                        )
                        .map_err(|_| "当前分区密码不正确，未执行清理".to_string())?;
                    let last = std::cell::Cell::new(
                        std::time::Instant::now() - std::time::Duration::from_millis(200),
                    );
                    vault
                        .scrub_other_partitions_data(Some(&|done: u64, total: u64| {
                            if last.get().elapsed() >= std::time::Duration::from_millis(100) {
                                last.set(std::time::Instant::now());
                                let _ = tx.send(OpMsg::Progress(done as usize, total as usize));
                            }
                        }))
                        .map_err(|e| vault_err(&e))
                })();
                if let Some(mut kd) = key_data {
                    kd.zeroize();
                }
                done.map(|n| {
                    OpPayload::Summary(format!(
                        "已物理清理 {} 个其他分区的头部与密文残留（不可恢复）",
                        n
                    ))
                })
            })();
            confirm_password.zeroize();
            let _ = tx.send(OpMsg::Finished(result));
        },
    )
}

/// 3.2.1：音视频流式预览 —— 签发会话令牌、启动本地流代理并交给系统播放器。
/// 不经过 `op_preview` 的 64 MiB 整文件读取上限，支持 v6 大文件按需解密。
pub fn op_media_preview(shared: SharedVault, vpath: String) -> BusyOp {
    spawn_busy(OpKind::MediaPreview, "正在启动媒体预览", move |tx| {
        let result = (|| -> Result<OpPayload, String> {
            let port = media_proxy::ensure_started(shared.clone())?;
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            let token = crate::commands::media::issue_media_token(vault, &vpath)?;
            let ext = vpath.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            use base64::Engine;
            let b64 = base64::engine::general_purpose::STANDARD
                .encode(vpath.as_bytes())
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_string();
            let url = format!("http://127.0.0.1:{}/{}/{}.{}", port, token, b64, ext);
            crate::platform::open_local_media_url(&url)?;
            Ok(OpPayload::MediaUrl)
        })();
        let _ = tx.send(OpMsg::Finished(result));
    })
}

// ───────────────── 辅助 ─────────────────

pub fn is_image_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "tiff" | "tif"
    )
}

/// 音视频（GUI 不内置解码播放，提示提取后播放）
/// 3.3.3（L-10 修复）：对齐主界面媒体扩展名列表（补 m4v / oga / opus）——
/// 旧实现少这三个扩展名，双击会被当普通文本解析
pub fn is_media_ext(ext: &str) -> bool {
    matches!(
        ext,
        "mp4"
            | "webm"
            | "mkv"
            | "mov"
            | "avi"
            | "mp3"
            | "ogg"
            | "oga"
            | "opus"
            | "wav"
            | "flac"
            | "m4a"
            | "m4v"
            | "aac"
    )
}

/// 无法按文本展示的二进制类型（压缩包 / 可执行文件 / 镜像等）
pub fn is_binary_ext(ext: &str) -> bool {
    matches!(
        ext,
        "zip" | "rar" | "7z" | "tar" | "gz" | "exe" | "dll" | "bin" | "iso" | "apk" | "msi" | "pdf"
    )
}

/// 解码图片为 RGBA（image crate，已启用 png/jpeg/gif/bmp/webp/tiff feature）。
/// 3.3.3（M-19 修复）：改用与主界面**共用**的 `image_safety::limited_reader`
/// —— 8192×8192 像素上限 + 256MiB 解码分配预算（模块注释一直宣称共用，
/// 旧实现实际未调用；超大像素炸弹在 GUI 中可直接 OOM abort）。
fn decode_image(data: &[u8], name: &str) -> Result<PreviewData, String> {
    let reader = crate::image_safety::limited_reader(data)
        .map_err(|e| format!("图片格式识别失败（{}）：{}", name, e))?;
    let img = reader
        .decode()
        .map_err(|e| format!("图片解码失败（{}）：{}", name, e))?;
    let rgba = img.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    Ok(PreviewData::Image {
        name: name.to_string(),
        rgba: rgba.into_raw(),
        size,
    })
}

/// 与 commands::export_stem 同逻辑：保险柜文件名 → 安全的导出子文件夹名
pub fn export_stem(vault_path: &Path) -> String {
    let stem = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("LynVault_Export")
        .to_string();
    let safe: String = stem
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        })
        .collect();
    if safe.trim().is_empty() {
        "LynVault_Export".to_string()
    } else {
        safe
    }
}

pub fn human_size(n: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if n >= GB {
        format!("{:.2} GB", n as f64 / GB as f64)
    } else if n >= MB {
        format!("{:.1} MB", n as f64 / MB as f64)
    } else if n >= KB {
        format!("{:.1} KB", n as f64 / KB as f64)
    } else {
        format!("{} B", n)
    }
}

/// 文件类型标签（内置图标兜底，与主界面 Linux 行为一致）
#[allow(dead_code)]
pub fn type_tag(item: &Item) -> String {
    if item.is_folder {
        return "[目录]".into();
    }
    let ext = item
        .name
        .rsplit('.')
        .next()
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if is_image_ext(&ext) {
        "[图片]".into()
    } else if matches!(ext.as_str(), "docx" | "xlsx" | "xls" | "doc") {
        "[文档]".into()
    } else if matches!(
        ext.as_str(),
        "mp4" | "webm" | "mkv" | "mov" | "mp3" | "ogg" | "wav" | "flac" | "m4a"
    ) {
        "[音视频]".into()
    } else if matches!(
        ext.as_str(),
        "txt"
            | "md"
            | "json"
            | "csv"
            | "xml"
            | "ini"
            | "yaml"
            | "yml"
            | "log"
            | "rs"
            | "js"
            | "ts"
            | "go"
            | "py"
            | "c"
            | "cpp"
            | "h"
            | "java"
            | "sh"
            | "bat"
            | "ps1"
            | "toml"
            | "html"
            | "css"
    ) {
        "[文本]".into()
    } else if ext == "lyt" || ext == "vault" {
        "[保险柜]".into()
    } else {
        "[文件]".into()
    }
}

// ───────────────── 字体 ─────────────────

/// 安装 CJK 字体 —— egui 默认字库不含中日韩字形，直接用会满屏豆腐块。
/// 策略：运行时加载系统字体（Windows 微软雅黑 / 宋体，Linux Noto CJK /
/// 文泉驿，macOS 苹方），追加为 fallback（拉丁仍用 egui 默认字库）。
/// 找不到 CJK 字体时不阻塞启动（界面退化为豆腐块 + 可用）。
fn install_cjk_fonts(ctx: egui::Context) {
    let candidates: &[&str] = &[
        // Windows
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\simsun.ttc",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\Deng.ttf",
        // Linux
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        // macOS
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
    ];
    for p in candidates {
        if let Ok(bytes) = std::fs::read(p) {
            let mut fonts = egui::FontDefinitions::default();
            fonts
                .font_data
                .insert("cjk_fallback".to_owned(), egui::FontData::from_owned(bytes));
            // 3.1.1：中文字体放首位 —— 微软雅黑 / Noto Sans CJK 自带西文字形，
            // 与原版 Segoe UI 观感一致（egui 默认拉丁字体明显偏细偏窄）
            if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                fam.insert(0, "cjk_fallback".to_owned());
            }
            if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                fam.push("cjk_fallback".to_owned());
            }
            // 等宽西文优先 Consolas（Windows），命中不到时沿用默认等宽
            for mono in [
                "C:\\Windows\\Fonts\\consola.ttf",
                "C:\\Windows\\Fonts\\consolab.ttf",
            ] {
                if let Ok(mbytes) = std::fs::read(mono) {
                    fonts
                        .font_data
                        .insert("mono_latin".to_owned(), egui::FontData::from_owned(mbytes));
                    if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                        fam.insert(0, "mono_latin".to_owned());
                    }
                    break;
                }
            }
            ctx.set_fonts(fonts);
            log::info!("备用界面已加载系统 CJK 字体");
            return;
        }
    }
    log::warn!("未找到系统 CJK 字体，备用界面中文可能显示为方块");
}

// ───────────────── 平台安全加固 ─────────────────

/// 紧急关柜（系统锁屏 / 睡眠 / 注销 / 系统级空闲触发）：
/// 停止剪贴板保护、清理会话内文件密钥与媒体令牌、落盘审计并清零密钥，
/// 再通知 UI 线程回到解锁页。可在任意后台线程调用，不阻塞渲染。
pub fn emergency_lock(shared: &SharedVault, force_lock_tx: &Sender<()>) {
    // 3.3.0（V-04）：先取消进行中的内容搜索，再取会话锁，避免锁屏关柜被长扫描阻塞
    GUI_SEARCH_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    {
        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(v) = guard.as_mut() {
            v.close();
        }
        *guard = None;
    }
    crate::clipboard_guard::stop();
    crate::commands::clear_session_file_key_response();
    media_proxy::stop();
    crate::commands::media::clear_media_tokens();
    let _ = force_lock_tx.send(());
}

/// 安装备用 GUI 的平台安全加固：系统事件自动关柜 + 系统级空闲看门狗。
/// 防截屏与剪贴板保护分别在窗口创建 / 开柜成功时启用（见 `run` 与 `app.rs`）。
fn install_platform_guards(shared: SharedVault, force_lock_tx: Sender<()>) {
    #[cfg(windows)]
    {
        let lock_cb = {
            let shared = shared.clone();
            let tx = force_lock_tx.clone();
            Arc::new(move || emergency_lock(&shared, &tx))
        };
        crate::system_events::spawn_with_lock(lock_cb);
        // 3.3.0：托盘 + 全局热键（幂等；egui 下同样走 emergency_lock 回调）
        crate::tray::spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = &force_lock_tx;
    }
    // 系统级空闲看门狗：GetLastInputInfo 在 WebView/窗口消息节流时仍可靠，
    // 与前端帧内 track_activity 形成双层防护。
    // 3.3.3（M-06 修复）：统一读 `load_effective()`（磁盘配置优先、否则进程内
    // 会话设置）—— 旧实现读 load_active()，未启用持久化时用户在设置里改的
    // 自动锁时长不生效。
    std::thread::Builder::new()
        .name("gui-idle-watchdog".into())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            let open = shared.lock().map(|g| g.is_some()).unwrap_or(false);
            if !open {
                continue;
            }
            let minutes = crate::settings::load_effective().autolock_minutes;
            if minutes == 0 {
                continue; // 用户显式禁用自动锁定
            }
            if crate::platform::last_input_idle_ms() >= minutes as u64 * 60 * 1000 {
                emergency_lock(&shared, &force_lock_tx);
            }
        })
        .map_err(|e| log::warn!("备用界面空闲看门狗启动失败: {:?}", e))
        .ok();
}

// ───────────────── 入口 ─────────────────

/// 备用 GUI 窗口 / 任务栏图标（与主界面 `main.rs::app_icon` 同源，
/// 避免 eframe/winit 显示默认 "e" 图标）。缩至 64×64 以适配 Windows HICON。
fn egui_app_icon() -> egui::IconData {
    let img = image::load_from_memory(include_bytes!("../../icons/icon.png"))
        .map(|i| i.resize_exact(64, 64, image::imageops::FilterType::Lanczos3))
        .ok();
    match img {
        Some(img) => {
            let rgba = img.to_rgba8();
            egui::IconData {
                rgba: rgba.into_raw(),
                width: 64,
                height: 64,
            }
        }
        None => Default::default(),
    }
}

/// 启动备用 GUI（阻塞至窗口关闭）。
/// `launch_vault`：命令行传入的 .lyt 路径（双击关联 / --gui <路径>），直达解锁页。
pub fn run(
    launch_vault: Option<String>,
    forwarded_vault_rx: mpsc::Receiver<String>,
) -> Result<(), String> {
    let initial = crate::settings::load_active().map(|(_, s)| s);
    let (init_w, init_h) = match &initial {
        Some(s) => (s.window_width as f32, s.window_height as f32),
        None => (1024.0, 660.0),
    };
    let anti_screenshot = initial.as_ref().map(|s| s.anti_screenshot).unwrap_or(true);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("LynVault")
            .with_icon(egui_app_icon())
            .with_inner_size([init_w, init_h])
            .with_min_inner_size([720.0, 460.0])
            // 3.1.1：与原版一致的无边框窗口 —— 标题栏与窗口按钮由 egui 自绘
            .with_decorations(false)
            .with_resizable(true),
        ..Default::default()
    };
    eframe::run_native(
        "LynVault",
        options,
        // eframe 0.29 起 AppCreator 返回 Result<Box<dyn App>, _>
        Box::new(move |cc| {
            #[cfg(windows)]
            {
                use raw_window_handle::HasWindowHandle;
                if let Ok(handle) = cc.window_handle() {
                    if let raw_window_handle::RawWindowHandle::Win32(wh) = handle.as_raw() {
                        crate::platform::set_main_hwnd(windows::Win32::Foundation::HWND(
                            wh.hwnd.get(),
                        ));
                        let applied = crate::platform::apply_anti_screenshot(anti_screenshot);
                        if anti_screenshot && !applied {
                            log::warn!("备用界面防截屏保护未生效（系统不支持或窗口句柄异常）");
                        }
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = anti_screenshot;
            }
            install_cjk_fonts(cc.egui_ctx.clone());
            // 与 ui/styles.css（theme-blue）对齐的配色 / 圆角 / 字号 / 控件视觉
            theme::apply(&cc.egui_ctx);
            let shared: SharedVault = Arc::new(Mutex::new(None));
            let (force_lock_tx, force_lock_rx) = mpsc::channel();
            install_platform_guards(shared.clone(), force_lock_tx);
            Ok(Box::new(app::LynVaultApp::new(
                cc,
                launch_vault,
                shared,
                force_lock_rx,
                forwarded_vault_rx,
            )))
        }),
    )
    .map_err(|e| e.to_string())
}
