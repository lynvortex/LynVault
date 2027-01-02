// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// 3.3.3：windows::core::implement! 宏生成的代码在 crate 根查找 windows_core
#[cfg(windows)]
extern crate windows_core;

mod assets;
mod bridge;
// 2.8.0：剪贴板保护 —— 模块本身跨平台（start/stop 在非 Windows 为空实现）
mod clipboard_guard;
mod commands;
// 3.2.0：持久化配置的 LYCFG 容器（加密 + 防伪造），settings / single_instance 共用
mod config_codec;
#[cfg(windows)]
mod file_assoc;
// 3.1.0：备用 GUI（egui 直染，不依赖 WebView）—— --gui 显式启用，
// 主窗口创建全部降级重试失败后自动切换（见 main 的 created 分支）
mod gui;
mod image_safety;
// 3.3.3：Windows 原生拖出（CF_HDROP / DoDragDrop）
#[cfg(windows)]
mod drag_out;
// 3.2.0：平台能力薄层（防截屏 / MessageBox / ShellExecuteW / 已知目录）
mod platform;
mod secure_fs;
mod settings;
mod single_instance;
// 3.2.0：可选文件密钥二因子 —— 由用户指定文件确定性派生 20 字节响应
mod file_key;
#[cfg(windows)]
mod system_events;
// 3.3.0：系统托盘与全局锁柜热键（Windows 实现；其它平台空实现）
mod tray;
// 3.3.2：文本编码探测与双向编解码（修复 GBK/UTF-16 等非 UTF-8 文本乱码且不可编辑）
mod text_codec;

use std::borrow::Cow;
use std::fs::OpenOptions;
use std::sync::{Arc, Mutex, OnceLock};

use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopBuilder};
use tao::window::{ResizeDirection, Window, WindowBuilder};
#[cfg(windows)]
use wry::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use wry::{WebContext, WebView, WebViewBuilder};

/// 窗口标题版本号 —— 从 Cargo.toml 派生（单一来源）
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// 日志文件体积上限（1 MB）
const LOG_FILE_MAX: u64 = 1024 * 1024;

struct FileLogger {
    path: std::path::PathBuf,
    /// 2.6.1：轮转需要覆写文件头部，因此必须去掉 O_APPEND ——
    /// 旧实现依赖 append 模式提供的原子追加语义，现在改为自行串行化。
    lock: std::sync::Mutex<()>,
}

impl log::Log for FileLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!(
            "[{}] {:5} {}\n",
            utc_timestamp(),
            record.level(),
            record.args()
        );
        #[cfg(debug_assertions)]
        eprint!("[LynVault] {}", line);
        let _guard = self.lock.lock();

        // 2.8.2（M5）：每次写入都以 FILE_FLAG_OPEN_REPARSE_POINT 打开
        //（符号链接不跟随），并用句柄元数据校验「非重解析点 + 硬链接数 1」
        // —— 校验失败放弃本次写入（防硬链接注入 / 轮转覆写用户文件）。
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&self.path)
            {
                // 硬链接数须为 1（std 的 number_of_links 在 stable 不可用，
                // 走 GetFileInformationByHandle）；重解析点拒绝
                use std::os::windows::fs::MetadataExt;
                use std::os::windows::io::AsRawHandle;
                use windows::Win32::Foundation::HANDLE;
                use windows::Win32::Storage::FileSystem::{
                    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
                };
                let mut info = BY_HANDLE_FILE_INFORMATION::default();
                let links_ok = unsafe {
                    GetFileInformationByHandle(HANDLE(f.as_raw_handle() as isize), &mut info)
                }
                .map(|_| info.nNumberOfLinks == 1)
                .unwrap_or(false);
                let attrs = f.metadata().map(|m| m.file_attributes()).unwrap_or(0xFFFF);
                if !links_ok || attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return; // 目标被做了手脚：宁可不写日志也不注入/覆写他人文件
                }
                rotate_and_write(&mut f, &line);
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            // 3.1.1（LV-04）：与 Windows 同一水位，拒绝符号链接和
            // 多硬链接；否则日志轮转会把链接目标写零并截断。
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&self.path)
            {
                let safe = f
                    .metadata()
                    .map(|m| m.is_file() && m.nlink() == 1)
                    .unwrap_or(false);
                if safe {
                    rotate_and_write(&mut f, &line);
                }
            }
        }
    }

    fn flush(&self) {}
}

/// 2.6.1 安全轮转：先整体覆写再截断（从 FileLogger::log 抽出）。
#[cfg(windows)]
fn rotate_and_write(f: &mut std::fs::File, line: &str) {
    rotate_and_write_inner(f, line)
}

#[cfg(not(windows))]
fn rotate_and_write(f: &mut std::fs::File, line: &str) {
    rotate_and_write_inner(f, line)
}

fn rotate_and_write_inner(f: &mut std::fs::File, line: &str) {
    use std::io::{Seek, SeekFrom, Write};
    // 2.6.1 安全轮转：先整体覆写再截断。
    // 旧实现直接 set_len(0)，只是把旧内容标记为可复用，磁盘上仍可恢复 ——
    // 对一个把「擦除」当卖点的产品，这种残留不能留。
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > LOG_FILE_MAX {
        let zeros = [0u8; 8192];
        if f.seek(SeekFrom::Start(0)).is_ok() {
            let mut left = len;
            while left > 0 {
                let n = std::cmp::min(left, zeros.len() as u64) as usize;
                if f.write_all(&zeros[..n]).is_err() {
                    break;
                }
                left -= n as u64;
            }
            let _ = f.sync_all();
        }
        let _ = f.set_len(0);
    }
    if f.seek(SeekFrom::End(0)).is_ok() {
        let _ = f.write_all(line.as_bytes());
    }
}

/// 2.8.2（M5）：日志目录候选 —— 优先 `%LOCALAPPDATA%\LynVault\logs`，
/// 不可用回退 `%TEMP%\LynVault\logs`（不再直接落在公开可预测的
/// `%TEMP%\LynVault.log`）。
#[cfg(windows)]
fn secure_log_dir(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    // 3.3.3（L-20 修复）：拒绝目录联接 / 重解析点 —— TEMP 被重定向到共享
    // 可写目录时，目录可被预置 junction 重定向日志落点（与 Unix 分支的
    // 严格 symlink_metadata 校验对齐）
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    std::fs::symlink_metadata(dir)
        .map(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn secure_log_dir(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } {
        return false;
    }
    if std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).is_err() {
        return false;
    }
    std::fs::metadata(dir)
        .map(|m| m.mode() & 0o077 == 0)
        .unwrap_or(false)
}

fn log_file_candidates() -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(std::path::PathBuf::from(base).join("LynVault").join("logs"));
    }
    #[cfg(not(windows))]
    {
        if let Some(base) = std::env::var_os("XDG_STATE_HOME") {
            dirs.push(std::path::PathBuf::from(base).join("LynVault").join("logs"));
        }
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(std::path::PathBuf::from(home).join(".local/state/LynVault/logs"));
        }
    }
    // 仅当用户目录不可用时才回退；secure_log_dir 会要求目录归当前
    // 用户所有且权限为 0700，日志打开还会单独拒绝链接。
    dirs.push(std::env::temp_dir().join("LynVault").join("logs"));
    dirs.into_iter()
        .filter(|dir| secure_log_dir(dir))
        .map(|dir| dir.join("LynVault.log"))
        .collect()
}

fn init_logging() {
    let path = log_file_candidates()
        .into_iter()
        .next()
        .unwrap_or_else(|| std::env::temp_dir().join("LynVault.log"));
    let _ = log::set_boxed_logger(Box::new(FileLogger {
        path,
        lock: std::sync::Mutex::new(()),
    }));
    log::set_max_level(log::LevelFilter::Warn);
}

/// epoch 秒 → UTC 时间戳（手写 civil-from-days，避免引入 chrono）
fn utc_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant 的 days→(y,m,d) 算法（公历，UTC）
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// WebView2 数据目录候选列表（按优先级）：
/// 不再直接用 %LOCALAPPDATA%\<bundle identifier>（该目录被残留进程持有句柄 /
/// 处于删除挂起态时无法恢复），改为 %LOCALAPPDATA%\LynVault\WebView2Data；
/// 不可用时回退临时目录。两个目录都创建失败时返回空表（使用系统默认位置）。
/// 3.3.3（L-20 修复）：候选目录必须通过「非链接 / 非重解析点」属性校验。
fn webview2_data_dir_candidates() -> Vec<std::path::PathBuf> {
    fn dir_usable(dir: &std::path::Path) -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            std::fs::symlink_metadata(dir)
                .map(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            std::fs::symlink_metadata(dir)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
        }
    }
    let mut dirs = Vec::new();
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        let dir = std::path::PathBuf::from(base)
            .join("LynVault")
            .join("WebView2Data");
        if std::fs::create_dir_all(&dir).is_ok() && dir_usable(&dir) {
            dirs.push(dir);
        }
    }
    let fallback = std::env::temp_dir().join("LynVault").join("WebView2Data");
    if std::fs::create_dir_all(&fallback).is_ok()
        && dir_usable(&fallback)
        && !dirs.contains(&fallback)
    {
        dirs.push(fallback);
    }
    dirs
}

/// 2.8.2：空闲自动锁定的后端兜底（仅 Windows）。
///
/// 前端的空闲锁定依赖 JS setTimeout —— WebView2 后台计时器节流（最小化窗口
/// 的 intensive throttling 下定时器可被拖延数分钟）或渲染进程挂起/崩溃期间，
/// 保险柜保持解锁。本线程每 5 秒检查一次**系统级**空闲时间
///（GetLastInputInfo：任何键鼠输入都会重置），超过设置的 autolock_minutes 且
/// 保险柜处于打开状态时执行锁定流程。
///
/// 3.2.0：不再持有 AppHandle —— 只持有共享 AppState 与 bridge 事件队列。
/// 3.3.3（M-06 修复）：
/// - 读 `settings::load_effective()`（磁盘配置优先、否则进程内会话设置）——
///   旧实现读 load_active()，未启用持久化时用户在设置里改的自动锁时长不生效；
/// - 到点先向前端发 `auto-lock-requested` 事件，让前端执行「保存脏编辑 →
///   成功再关柜」流程；8 秒未响应（卡死/最小化挂起）才由后端强制关柜兜底 ——
///   旧实现直接关柜，带未保存内容的编辑框被前端直接销毁。
#[cfg(windows)]
fn idle_lock_watchdog(state: Arc<commands::AppState>) {
    loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        if !state.vault_open() {
            continue;
        }
        let minutes = settings::load_effective().autolock_minutes;
        if minutes == 0 {
            continue; // 用户显式禁用自动锁定
        }
        let idle_ms = platform::last_input_idle_ms();
        if idle_ms >= minutes as u64 * 60 * 1000 {
            // 1. 先让前端走「保存脏编辑 → 关柜」流程（前端 autoLockVault 同款）
            let _ = bridge::emit("auto-lock-requested", ());
            // 2. 8 秒兜底：前端仍未关柜（卡死 / 挂起）→ 强制执行系统锁定流程
            std::thread::sleep(std::time::Duration::from_secs(8));
            if state.vault_open() {
                let _ = commands::system_lock_vault(&state);
            }
        }
    }
}

/// 应用图标（与 exe 内嵌资源同一张 PNG）
fn app_icon() -> Option<tao::window::Icon> {
    let img = image::load_from_memory(include_bytes!("../icons/icon.png")).ok()?;
    let rgba = img.to_rgba8();
    let (w, h) = (rgba.width(), rgba.height());
    tao::window::Icon::from_rgba(rgba.into_raw(), w, h).ok()
}

/// 拖放：wry 原生回调（Windows 上替代 WebView2 默认 HTML5 拖放）。
/// - 主进程侧记录真实拖放载荷（H2：导入命令据此逐条核验，WebView 伪造的字符串不被信任）
/// - 通过事件队列向前端派发 enter / over / drop / leave（与 Tauri 2 DragDrop 载荷同构）
fn handle_drag_drop(event: wry::DragDropEvent) -> bool {
    let payload = match event {
        wry::DragDropEvent::Enter { paths, position } => {
            let list: Vec<String> = paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            serde_json::json!({
                "type": "enter",
                "paths": list,
                "position": { "x": position.0, "y": position.1 },
            })
        }
        wry::DragDropEvent::Over { position } => serde_json::json!({
            "type": "over",
            "position": { "x": position.0, "y": position.1 },
        }),
        wry::DragDropEvent::Drop { paths, position } => {
            let list: Vec<String> = paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            // 先记录真实载荷，再派发前端事件
            commands::record_dropped_paths(list.clone());
            serde_json::json!({
                "type": "drop",
                "paths": list,
                "position": { "x": position.0, "y": position.1 },
            })
        }
        wry::DragDropEvent::Leave => serde_json::json!({ "type": "leave" }),
        _ => return true,
    };
    let _ = bridge::emit("lynvault://drag-drop", payload);
    true
}

/// 3.3.3（M-14 修复）：媒体协议专用**有界**工作线程池 —— 旧实现每个媒体
/// Range/流请求裸 `thread::spawn`，既绕过 bridge 的 MAX_IPC_WORKERS=32 上限，
/// 也不受 MEDIA_INFLIGHT=4 在线程创建前拦截；线程创建失败时 responder 被按值
/// drop，wry 的 deferral 永不 Complete，请求永久挂起。现在 4 个长期复用的
/// worker + 有界队列：满队列立即回 429，执行 panic 也保证回执错误响应。
struct MediaJob {
    state: Arc<commands::AppState>,
    request: http::Request<Vec<u8>>,
    responder: wry::RequestAsyncResponder,
}

static MEDIA_POOL: OnceLock<MediaPool> = OnceLock::new();

struct MediaPool {
    tx: std::sync::mpsc::SyncSender<MediaJob>,
}

const MEDIA_POOL_WORKERS: usize = 4;
const MEDIA_POOL_QUEUE: usize = 32;

fn media_pool(state: Arc<commands::AppState>) -> &'static MediaPool {
    MEDIA_POOL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<MediaJob>(MEDIA_POOL_QUEUE);
        let rx = Arc::new(Mutex::new(rx));
        for i in 0..MEDIA_POOL_WORKERS {
            let rx = rx.clone();
            let spawned = std::thread::Builder::new()
                .name(format!("media-stream-{}", i))
                .spawn(move || loop {
                    let job = {
                        let guard = match rx.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        guard.recv()
                    };
                    match job {
                        Ok(job) => {
                            let MediaJob {
                                state,
                                request,
                                responder,
                            } = job;
                            let result =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    commands::media::media_stream_response(&state, &request)
                                }));
                            match result {
                                Ok(resp) => responder.respond(resp),
                                Err(_) => {
                                    log::error!("媒体流处理 panic（已捕获并回执错误响应）");
                                    responder.respond(media_error_response(500, "media error"));
                                }
                            }
                        }
                        Err(_) => return, // 发送端全部关闭：worker 退出
                    }
                });
            if let Err(e) = spawned {
                log::warn!("媒体流 worker {} 创建失败: {}", i, e);
            }
        }
        let _ = state; // 池创建时不需要会话状态；任务自带 state
        MediaPool { tx }
    })
}

/// 媒体协议错误响应（队列满 / worker 失败时回执，保证 deferral 释放）
fn media_error_response(code: u16, msg: &str) -> http::Response<Vec<u8>> {
    http::Response::builder()
        .status(code)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(msg.as_bytes().to_vec())
        .unwrap_or_else(|_| http::Response::new(b"media error".to_vec()))
}

/// 创建 wry WebView（内嵌 UI 自定义协议 + 媒体流式异步协议 + IPC）。
fn create_webview(
    window: &Window,
    transparent: bool,
    data_dir: Option<&std::path::Path>,
    state: Arc<commands::AppState>,
) -> Result<WebView, String> {
    let mut web_context = WebContext::new(data_dir.map(|p| p.to_path_buf()));
    let ipc_state = state.clone();
    let pool_state = state.clone();
    let builder = WebViewBuilder::new_with_web_context(&mut web_context)
        // 自定义协议名 lynvault；Windows 下 wry 将其映射为
        // http://lynvault.localhost/...，与 assets::navigation_allowed 一致
        .with_url("lynvault://localhost/index.html")
        .with_transparent(transparent)
        .with_custom_protocol("lynvault".into(), |_id, request| {
            assets::ui_response(&request).map(Cow::<'static, [u8]>::Owned)
        })
        .with_asynchronous_custom_protocol(
            "lynvault-media".into(),
            move |_id, request, responder| {
                // 3.3.3（M-14）：投递到有界线程池；满队列立即回 429（保证
                // deferral Complete），绝不丢弃 responder 造成请求永久挂起
                let pool = media_pool(pool_state.clone());
                let job = MediaJob {
                    state: pool_state.clone(),
                    request,
                    responder,
                };
                if let Err(e) = pool.tx.try_send(job) {
                    // 满队列 / 池不可用：取回 job 回执 429，保证 deferral 释放
                    log::warn!("媒体流队列不可用，回执 429");
                    let job = match e {
                        std::sync::mpsc::TrySendError::Full(j) => j,
                        std::sync::mpsc::TrySendError::Disconnected(j) => j,
                    };
                    job.responder.respond(media_error_response(429, "busy"));
                }
            },
        )
        .with_ipc_handler(move |request: http::Request<String>| {
            bridge::handle_ipc(ipc_state.clone(), request.into_body());
        })
        .with_navigation_handler(|url| assets::navigation_allowed(&url))
        .with_drag_drop_handler(handle_drag_drop)
        .with_devtools(cfg!(debug_assertions));
    #[cfg(windows)]
    let builder = {
        use wry::WebViewBuilderExtWindows;
        // 浏览器快捷键（F5 刷新 / Ctrl+P 打印等）与默认右键菜单（含「查看源代码」/
        // 「检查」）：WebView 视为不可信渲染层，包括未开柜界面在内一律关闭，
        // debug 下也不弹出 HTML 右键菜单；自定义菜单由前端实现
        builder
            .with_browser_accelerator_keys(false)
            .with_default_context_menus(false)
    };
    builder.build(window).map_err(|e| e.to_string())
}

/// 尝试创建窗口 + WebView（失败由调用方按 透明→不透明、数据目录 降级重试）
fn create_main_window(
    event_loop: &EventLoop<bridge::UiEvent>,
    transparent: bool,
    width: f64,
    height: f64,
    data_dir: Option<&std::path::Path>,
    state: Arc<commands::AppState>,
) -> Result<(Window, WebView), String> {
    // mut 仅在 Windows 分支调整无边框阴影时使用
    #[cfg_attr(not(windows), allow(unused_mut))]
    // 3.3.1：无边框窗口同样允许在合理范围内自由拖动缩放 —— 与
    // settings::Settings::sanitized / 前端设置表单的 480-3840 × 360-2160 边界一致，
    // 保证既有配置文件中的窗口尺寸不会被启动时的约束截断。
    let mut builder = WindowBuilder::new()
        .with_title(format!("LynVault {}", APP_VERSION))
        .with_inner_size(LogicalSize::new(width, height))
        .with_min_inner_size(LogicalSize::new(480.0, 360.0))
        .with_max_inner_size(LogicalSize::new(3840.0, 2160.0))
        .with_resizable(true)
        .with_decorations(false)
        .with_transparent(transparent)
        .with_window_icon(app_icon());
    #[cfg(windows)]
    {
        use tao::platform::windows::WindowBuilderExtWindows;
        // 3.0.0：必须关闭 DWM 阴影 —— Windows 对无边框窗口默认保留 1px 非客户区
        // 描边，它不参与透明，会作为一圈白/灰线悬在圆角卡片外（实测顶边呈白线）
        builder = builder.with_undecorated_shadow(false);
    }
    let window = builder.build(event_loop).map_err(|e| e.to_string())?;
    let webview = create_webview(&window, transparent, data_dir, state)?;
    Ok((window, webview))
}

fn center_window(window: &Window) {
    if let Some(m) = window
        .current_monitor()
        .or_else(|| window.primary_monitor())
    {
        let ms = m.size();
        let mp = m.position();
        let ws = window.outer_size();
        let x = mp.x + (ms.width as i32 - ws.width as i32) / 2;
        let y = mp.y + (ms.height as i32 - ws.height as i32) / 2;
        window.set_outer_position(PhysicalPosition::new(x, y));
    }
}

fn focus_main_window(window: &Window) {
    window.set_visible(true);
    window.set_minimized(false);
    #[cfg(windows)]
    {
        // Windows 下 SetForegroundWindow 对非前台进程有限制：先短暂置顶再聚焦后
        // 取消，避免只闪任务栏图标。
        window.set_always_on_top(true);
        window.set_focus();
        window.set_always_on_top(false);
    }
    #[cfg(not(windows))]
    {
        window.set_focus();
    }
}

/// 执行窗口动作；返回 true 表示应退出事件循环。
#[allow(clippy::too_many_arguments, unused_variables)]
fn handle_window_op(
    window: &Window,
    webview: &WebView,
    state: &Arc<commands::AppState>,
    id: u64,
    op: bridge::WindowOp,
    close_deadline: &Mutex<Option<std::time::Instant>>,
) -> bool {
    use bridge::WindowOp;
    match op {
        WindowOp::Minimize => {
            window.set_minimized(true);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::Maximize => {
            window.set_maximized(true);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::Unmaximize => {
            window.set_maximized(false);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::Close => {
            bridge::respond(id, Ok(serde_json::Value::Null));
            // 3.3.3（L-26 / M-06 修复）：`__LYNV__.onCloseRequested` 是从未在
            // 前端定义的死钩子（静默 no-op，误导读者以为关窗前有前端清理）——
            // 已删除。改为发 `close-requested` 事件让前端执行「保存脏编辑 →
            // 关柜」流程，事件循环 3 秒兜底后强制关柜退出。
            let _ = bridge::emit("close-requested", ());
            if let Ok(mut d) = close_deadline.lock() {
                *d = Some(std::time::Instant::now() + std::time::Duration::from_secs(3));
            }
            return false; // 不立即退出：给前端保存脏编辑的窗口期
        }
        WindowOp::Center => {
            center_window(window);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::SetSize { width, height } => {
            window.set_inner_size(LogicalSize::new(width, height));
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::StartDragging => {
            let _ = window.drag_window();
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        // 3.3.1：WebView2 子窗口截获了 Windows 的非客户区命中测试，
        // 无边框窗口单靠 WS_THICKFRAME 无法拖动改尺寸；由前端边缘手柄
        // 发起本命令，直接让 tao 对顶层 HWND 启动系统级缩放拖拽。
        WindowOp::StartResizeDrag(direction) => {
            let dir = match direction.as_str() {
                "n" => ResizeDirection::North,
                "s" => ResizeDirection::South,
                "e" => ResizeDirection::East,
                "w" => ResizeDirection::West,
                "nw" => ResizeDirection::NorthWest,
                "ne" => ResizeDirection::NorthEast,
                "sw" => ResizeDirection::SouthWest,
                "se" => ResizeDirection::SouthEast,
                _ => ResizeDirection::SouthEast,
            };
            let _ = window.drag_resize_window(dir);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::Show => {
            window.set_visible(true);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::Unminimize => {
            window.set_minimized(false);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::SetFocus => {
            window.set_focus();
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::SetAlwaysOnTop(v) => {
            window.set_always_on_top(v);
            bridge::respond(id, Ok(serde_json::Value::Null));
        }
        WindowOp::IsMaximized => {
            bridge::respond(id, Ok(serde_json::json!(window.is_maximized())));
        }
    }
    false
}

fn main() {
    // 2.5.1 修复：必须在一切可能产生告警的逻辑（单实例、命令线程）之前初始化
    init_logging();

    // 2.8.2（M6）：改用 args_os —— 旧实现 std::env::args() 遇到无法转 UTF-8
    // 的参数（如带未配对代理项的 .lyt 文件名）直接 panic。
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let launch_vault = single_instance::extract_vault_arg(argv.iter().cloned());
    commands::set_launch_vault_arg(launch_vault.clone());

    // 3.1.0：--gui 显式使用备用界面（日常可用的完整文件管理前端，非应急通道）。
    // 3.2.1：参与单实例竞争 —— 双击 .lyt 时转发到已运行的 --gui 实例；
    // 仍不启动 WebView，但共用防截屏 / 剪贴板保护 / 系统事件 / 空闲看门狗。
    if argv.iter().any(|a| a == "--gui") {
        let forward_rx = single_instance::init_gui_forward_channel();
        let acquired = if argv.iter().any(|a| a == "--switch-to-gui") {
            single_instance::acquire_after_gui_switch()
        } else {
            single_instance::acquire_or_forward(argv.clone())
        };
        if !acquired {
            return;
        }
        std::thread::Builder::new()
            .name("single-instance".into())
            .spawn(single_instance::server_loop)
            .map_err(|e| log::warn!("备用界面单实例监听线程启动失败: {:?}", e))
            .ok();
        #[cfg(windows)]
        std::thread::Builder::new()
            .name("file-assoc".into())
            .spawn(file_assoc::register_if_absent)
            .map_err(|e| log::warn!(".lyt 文件关联注册线程启动失败: {:?}", e))
            .ok();
        if let Err(e) = gui::run(launch_vault, forward_rx) {
            log::error!("备用界面异常退出: {}", e);
            platform::fatal_startup_error("LynVault 备用界面", &format!("备用界面异常退出：{}", e));
        }
        return;
    }

    // 单实例竞争：非首实例在此转发参数并退出（不创建窗口，无闪烁）
    if !single_instance::acquire_or_forward(argv) {
        return;
    }

    let event_loop: EventLoop<bridge::UiEvent> = EventLoopBuilder::with_user_event().build();
    bridge::init_event_proxy(event_loop.create_proxy());

    // 主显示器逻辑尺寸（未启用设置持久化时用于自适应窗口大小，并供
    // enable_persistence 写入新配置时复用）
    let monitor_logical: Option<(f64, f64)> = event_loop.primary_monitor().map(|m| {
        let scale = m.scale_factor();
        (
            m.size().width as f64 / scale,
            m.size().height as f64 / scale,
        )
    });
    if let Some((mw, mh)) = monitor_logical {
        platform::set_primary_monitor_logical(mw, mh);
    }

    // 2.8.0：窗口尺寸 / 防截屏从设置持久化读取；无持久化时按主显示器自适应
    let (cfg_w, cfg_h, anti_screenshot) = match settings::load_active() {
        Some((_, s)) => (s.window_width, s.window_height, s.anti_screenshot),
        None => {
            let (w, h) = monitor_logical
                .map(|(mw, mh)| settings::adaptive_window_size(mw, mh))
                .unwrap_or((1024.0, 675.0));
            (w, h, true)
        }
    };

    let state = Arc::new(commands::AppState::new());
    let data_dirs = webview2_data_dir_candidates();
    let attempts: Vec<Option<std::path::PathBuf>> = if data_dirs.is_empty() {
        vec![None]
    } else {
        data_dirs.into_iter().map(Some).collect()
    };

    let mut last_err: Option<String> = None;
    let mut created: Option<(Window, WebView)> = None;
    'outer: for dir in &attempts {
        for &transparent in &[true, false] {
            match create_main_window(
                &event_loop,
                transparent,
                cfg_w,
                cfg_h,
                dir.as_deref(),
                state.clone(),
            ) {
                Ok(pair) => {
                    created = Some(pair);
                    break 'outer;
                }
                Err(e) => {
                    log::warn!(
                        "主窗口创建失败（transparent={}，降级重试）: {}",
                        transparent,
                        e
                    );
                    last_err = Some(e);
                }
            }
        }
    }

    let Some((window, webview)) = created else {
        let err = last_err.unwrap_or_default();
        log::error!("主窗口创建失败（含全部降级重试）: {}", err);
        // 3.2.0：WebView2 缺失/损坏时用原生 MessageBox 给出原因与 Evergreen Runtime 安装指引
        platform::fatal_startup_error(
            "LynVault 启动失败",
            &platform::webview2_missing_message(&err),
        );
        // 3.1.0：主界面彻底无法启动时自动切换到不依赖 WebView 的备用 GUI，
        // 用户仍可完成开柜 / 浏览 / 导入 / 提取 / 预览 / 编辑全链路。
        // 3.3.3（M-22 修复）：降级分支与显式 --gui 分支共用同一套单实例初始化
        // —— 旧实现传入 dummy_rx 且从不 spawn server_loop：本进程已绑定
        // si.json 端口但无人 accept，第二实例握手读超时后降级为普通启动，
        // 直接产出第二个完整实例（UI 重叠 / 配置互踩）。
        let forward_rx = single_instance::init_gui_forward_channel();
        std::thread::Builder::new()
            .name("single-instance".into())
            .spawn(single_instance::server_loop)
            .map_err(|e| log::warn!("备用界面单实例监听线程启动失败: {:?}", e))
            .ok();
        if let Err(e) = gui::run(launch_vault, forward_rx) {
            log::error!("备用界面异常退出: {}", e);
            platform::fatal_startup_error("LynVault 备用界面", &format!("备用界面异常退出：{}", e));
        }
        return;
    };

    // 2.8.0：按设置应用防截屏（默认开启）。HWND 从 raw-window-handle 取。
    #[cfg(windows)]
    {
        match window.window_handle() {
            Ok(h) => {
                if let RawWindowHandle::Win32(wh) = h.as_raw() {
                    platform::set_main_hwnd(windows::Win32::Foundation::HWND(wh.hwnd.get()));
                }
            }
            Err(e) => log::warn!("无法获取主窗口 HWND: {:?}", e),
        }
    }
    let applied = platform::apply_anti_screenshot(anti_screenshot);
    if anti_screenshot && !applied {
        log::warn!("防截屏保护未生效（系统不支持或窗口句柄异常）");
    }

    // 首实例：启动单实例监听线程（持有端口监听器直到进程退出）
    std::thread::Builder::new()
        .name("single-instance".into())
        .spawn(single_instance::server_loop)
        .map_err(|e| log::warn!("单实例监听线程启动失败: {}", e))
        .ok();
    // 2.8.0：启动系统事件监听（锁屏 / 睡眠 / 注销 → 自动关闭保险柜）
    #[cfg(windows)]
    {
        system_events::spawn(state.clone());
        // 3.3.0：托盘 + 全局热键 Ctrl+Alt+L（主界面与备用界面共用）
        tray::spawn();
        let watchdog_state = state.clone();
        std::thread::Builder::new()
            .name("idle-watchdog".into())
            .spawn(move || idle_lock_watchdog(watchdog_state))
            .map_err(|e| log::warn!("空闲锁定看门狗线程启动失败: {}", e))
            .ok();
        // 2.4.1：后台注册 .lyt 用户级文件关联（best-effort，不阻塞启动）
        std::thread::Builder::new()
            .name("file-assoc".into())
            .spawn(file_assoc::register_if_absent)
            .map_err(|e| log::warn!(".lyt 文件关联注册线程启动失败: {}", e))
            .ok();
    }
    // 3.3.3（M-06）：关窗宽限期 —— 前端收到 `close-requested` 后保存脏编辑并
    // 调 close_vault，3 秒后端兜底强制关柜退出（前端卡死 / 挂起也不丢数据）。
    let close_deadline: Arc<Mutex<Option<std::time::Instant>>> = Arc::new(Mutex::new(None));
    let close_deadline_loop = close_deadline.clone();
    event_loop.run(move |event, _event_loop_target, control_flow| {
        *control_flow = ControlFlow::Wait;
        // 关窗宽限期检查：到点兜底强制关柜退出
        if let Ok(d) = close_deadline_loop.lock() {
            if let Some(deadline) = *d {
                if std::time::Instant::now() >= deadline {
                    drop(d);
                    if let Err(e) = commands::system_lock_vault(&state) {
                        log::warn!("关窗兜底安全关柜失败（仍将退出）: {}", e);
                    }
                    *control_flow = ControlFlow::Exit;
                    return;
                }
                *control_flow = ControlFlow::WaitUntil(deadline);
            }
        }
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // 3.3.0（V-01）：OS 关闭（Alt+F4 / 任务栏关闭）与按钮关闭同一收尾。
                // 3.3.3（M-06）：先让前端保存脏编辑，3 秒兜底强制关柜退出。
                let _ = bridge::emit("close-requested", ());
                if let Ok(mut d) = close_deadline_loop.lock() {
                    *d = Some(std::time::Instant::now() + std::time::Duration::from_secs(3));
                }
            }
            Event::UserEvent(ui) => match ui {
                bridge::UiEvent::Respond { id, result } => {
                    let _ = webview.evaluate_script(&bridge::respond_script(id, &result));
                }
                bridge::UiEvent::Emit { event, payload } => {
                    let _ = webview.evaluate_script(&bridge::emit_script(&event, &payload));
                }
                bridge::UiEvent::Window { id, op } => {
                    if handle_window_op(&window, &webview, &state, id, op, &close_deadline_loop) {
                        *control_flow = ControlFlow::Exit;
                    }
                }
                bridge::UiEvent::FocusWindow => focus_main_window(&window),
                bridge::UiEvent::Exit => {
                    // 3.3.0（V-01）：托盘退出 / 切 GUI 等退出事件同样先安全关柜（幂等）
                    if let Err(e) = commands::system_lock_vault(&state) {
                        log::warn!("退出事件前安全关柜失败（仍将退出）: {}", e);
                    }
                    *control_flow = ControlFlow::Exit;
                }
            },
            _ => {}
        }
    });
}
