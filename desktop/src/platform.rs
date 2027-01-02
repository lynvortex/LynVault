//! 3.2.0：平台能力薄层（替代 Tauri 的窗口 / 路径 / 对话框 / 外链能力）。
//!
//! 仅承载与 WebView 无关的平台调用：
//! - Windows：防截屏（SetWindowDisplayAffinity，HWND 由 raw-window-handle 取得）、
//!   原生 MessageBox、ShellExecuteW 打开受白名单约束的 GitHub 仓库链接、
//!   已知目录（桌面 / 文档 / 下载 / 主目录）；
//! - 非 Windows：给出安全降级（防截屏 false；外链走 xdg-open/open；目录走 $HOME）。

use std::path::PathBuf;

#[cfg(windows)]
static MAIN_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// 3.3.0：托盘「退出」请求。备用 GUI（eframe）的 update 每帧轮询该标志，
/// 先正常关柜再关闭窗口；WebView 主界面由 bridge::exit_app 直接投递退出事件。
static EXIT_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 3.3.0：请求进程退出（托盘「退出」使用）
pub fn request_exit() {
    EXIT_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// 3.3.0：消费退出请求（读到即清零）
pub fn take_exit_request() -> bool {
    EXIT_REQUESTED.swap(false, std::sync::atomic::Ordering::SeqCst)
}

/// 主窗口创建成功后登记 HWND（防截屏 / 关闭等命令跨线程使用）
#[cfg(windows)]
pub fn set_main_hwnd(hwnd: windows::Win32::Foundation::HWND) {
    MAIN_HWND.store(hwnd.0, std::sync::atomic::Ordering::SeqCst);
}

/// 把已登记的主窗口带到前台（备用 GUI 模式下接收 .lyt 转发时使用）。
pub fn focus_main_window() {
    #[cfg(windows)]
    {
        let raw = MAIN_HWND.load(std::sync::atomic::Ordering::SeqCst);
        if raw != 0 {
            use windows::Win32::UI::WindowsAndMessaging::{
                SetForegroundWindow, ShowWindow, SW_RESTORE,
            };
            let hwnd = windows::Win32::Foundation::HWND(raw);
            unsafe {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            }
        }
    }
}

/// 读取窗口当前显示相关性（0 = WDA_NONE，即不防截屏）。
#[cfg(windows)]
fn current_affinity(hwnd: windows::Win32::Foundation::HWND) -> Option<u32> {
    use windows::Win32::UI::WindowsAndMessaging::GetWindowDisplayAffinity;
    let mut v = 0u32;
    unsafe { GetWindowDisplayAffinity(hwnd, &mut v) }
        .ok()
        .map(|_| v)
}

/// 强制 DWM 重建窗口合成缓存 —— 某些 Win10/11 + WebView2 组合下，
/// 仅调用 SetWindowDisplayAffinity(WDA_NONE) 返回成功但 DWM 仍沿用旧的
/// 排除捕获状态，导致用户关闭防截屏后依然无法截屏。
#[cfg(windows)]
fn refresh_window_composition(hwnd: windows::Win32::Foundation::HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{
        SetWindowPos, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

/// 从设置启用/关闭防截屏。返回值语义与 2.8.1 一致：
/// 「请求的保护状态是否实际生效」。未创建窗口 / 非 Windows → false。
/// 3.3.1 修复：调用后以 GetWindowDisplayAffinity 复核实际状态 —— 关闭时
/// 必须是 WDA_NONE 才算成功，否则强制刷新 DWM 合成并重试，杜绝「开关已关
/// 但窗口仍被排除在截屏之外」。
pub fn apply_anti_screenshot(enable: bool) -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{
            SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE,
        };
        let raw = MAIN_HWND.load(std::sync::atomic::Ordering::SeqCst);
        if raw == 0 {
            return false;
        }
        let hwnd = HWND(raw);
        if !enable {
            // 先直接清除；若 DWM 缓存未刷新，先切 WDA_MONITOR 再清 WDA_NONE
            // 并触发 SWP_FRAMECHANGED，最后以 GetWindowDisplayAffinity 复核。
            for attempt in 0..2 {
                if attempt == 1 {
                    let _ = unsafe { SetWindowDisplayAffinity(hwnd, WDA_MONITOR) };
                    refresh_window_composition(hwnd);
                }
                let _ = unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) };
                if current_affinity(hwnd) == Some(WDA_NONE.0) {
                    return true;
                }
                refresh_window_composition(hwnd);
                let _ = unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) };
                if current_affinity(hwnd) == Some(WDA_NONE.0) {
                    return true;
                }
            }
            log::warn!("关闭防截屏失败：窗口显示相关性仍非 WDA_NONE");
            return false;
        }
        // 启用：优先 WDA_EXCLUDEFROMCAPTURE，旧系统退化为 WDA_MONITOR
        let want = if unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) }.is_ok()
            && current_affinity(hwnd) == Some(WDA_EXCLUDEFROMCAPTURE.0)
        {
            WDA_EXCLUDEFROMCAPTURE
        } else {
            WDA_MONITOR
        };
        if want == WDA_MONITOR {
            let _ = unsafe { SetWindowDisplayAffinity(hwnd, WDA_MONITOR) };
            refresh_window_composition(hwnd);
        }
        current_affinity(hwnd) == Some(want.0)
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        false
    }
}

/// 枚举本机可移动磁盘根目录（U 盘），供启动检测扫描 `.lyt` 使用。
/// Windows：GetLogicalDrives 位图 + GetDriveTypeW == DRIVE_REMOVABLE；
/// 非 Windows：检查常见的外置挂载点（`/media/<user>`、`/run/media/<user>`、`/mnt`、`/Volumes`）。
pub fn removable_drive_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        use windows::Win32::System::WindowsProgramming::DRIVE_REMOVABLE;
        let mut roots = Vec::new();
        let mask = unsafe { GetLogicalDrives() };
        for bit in 2..26 {
            // 跳过 A: / B: 软驱位
            if mask & (1u32 << bit) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let wide: Vec<u16> = format!("{}:\\\0", letter).encode_utf16().collect();
            if unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) } != DRIVE_REMOVABLE {
                continue;
            }
            let path = PathBuf::from(format!("{}:\\", letter));
            if path.is_dir() {
                roots.push(path);
            }
        }
        roots
    }
    #[cfg(not(windows))]
    {
        let mut roots = Vec::new();
        let home = home_dir();
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(ref h) = home {
            candidates.push(PathBuf::from("/media").join(h.file_name().unwrap_or_default()));
            candidates.push(PathBuf::from("/run/media").join(h.file_name().unwrap_or_default()));
        }
        candidates.push(PathBuf::from("/mnt"));
        candidates.push(PathBuf::from("/Volumes"));
        for base in candidates {
            let Ok(rd) = std::fs::read_dir(&base) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    roots.push(path);
                }
            }
        }
        roots
    }
}

/// 启动失败的最终出口：日志已由调用方落盘，这里弹系统消息框告知原因。
/// 发布版（windows_subsystem="windows"）没有控制台，弹窗是用户唯一能看到的线索。
pub fn fatal_startup_error(title: &str, msg: &str) {
    #[cfg(windows)]
    {
        fn to_wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }
        use windows::core::PCWSTR;
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let t = to_wide(title);
        let m = to_wide(msg);
        unsafe {
            MessageBoxW(
                None,
                PCWSTR(m.as_ptr()),
                PCWSTR(t.as_ptr()),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = title;
        eprintln!("[LynVault] {}", msg);
    }
}

/// 3.3.3（H-04）：拖出导出前的**原生**确认框（不经过 WebView）。
/// 返回 true = 用户确认。这是「把保险柜明文解密到临时目录供系统拖拽」的
/// 用户授权点 —— 被攻陷的 WebView 无法伪造原生框的确认。
pub fn confirm_drag_export(item_count: usize) -> bool {
    #[cfg(windows)]
    {
        fn to_wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }
        use windows::core::PCWSTR;
        use windows::Win32::UI::WindowsAndMessaging::{
            MessageBoxW, IDOK, MB_ICONWARNING, MB_OKCANCEL, MB_SETFOREGROUND,
        };
        let title = to_wide("拖出确认");
        let msg = to_wide(&format!(
            "将把所选 {} 项临时解密到本机私有目录供拖拽，拖拽结束后自动安全擦除。\n\
             继续拖出前请确认没有他人在观看屏幕。",
            item_count
        ));
        let r = unsafe {
            MessageBoxW(
                None,
                PCWSTR(msg.as_ptr()),
                PCWSTR(title.as_ptr()),
                MB_OKCANCEL | MB_ICONWARNING | MB_SETFOREGROUND,
            )
        };
        r == IDOK
    }
    #[cfg(not(windows))]
    {
        let _ = item_count;
        false
    }
}

/// 打开外部链接。原 Tauri capabilities 的 opener 白名单：
/// 仅允许 `https://github.com/lynvortex/LynVault*`，此处逐字保留。
/// 3.3.3（L-16 修复）：前缀之后必须紧跟 `/`、`?` 或 `#`（或恰好等于前缀对应
/// 的仓库主页）—— 旧实现纯字符串 starts_with 会放行
/// `https://github.com/lynvortex/LynVault-evil` 这类同名前缀钓鱼仓库。
pub fn open_external_url(url: &str) -> Result<(), String> {
    const ALLOWED_PREFIX: &str = "https://github.com/lynvortex/LynVault";
    if !url.starts_with(ALLOWED_PREFIX) {
        return Err("不允许打开该链接".into());
    }
    // L-16：前缀边界检查 —— 前缀后的第一个字符必须是路径/查询/片段分隔符，
    // 或 URL 恰好结束（仓库主页本身）。`LynVault-evil` / `LynVaultX` 被拒绝。
    let rest = &url[ALLOWED_PREFIX.len()..];
    if !(rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#'))
    {
        return Err("不允许打开该链接".into());
    }
    // 拒绝控制字符 / 空白，避免参数注入到 shell 类打开器
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("链接格式无效".into());
    }
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        let r = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
        if (r.0 as isize) <= 32 {
            return Err("无法启动系统浏览器".into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let opener = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        std::process::Command::new(opener)
            .arg(url)
            .spawn()
            .map_err(|e| format!("无法启动系统浏览器: {}", e))?;
        Ok(())
    }
}

/// 打开备用 GUI 本地媒体流 URL（严格限制为本进程回环地址 + 令牌 + b64url + 扩展名）。
/// 与 `open_external_url` 的外部链接白名单分开，避免媒体 URL 被误拒。
pub fn open_local_media_url(url: &str) -> Result<(), String> {
    const PREFIX: &str = "http://127.0.0.1:";
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("媒体地址格式无效".into());
    }
    let rest = url.strip_prefix(PREFIX).ok_or("无效的本地媒体地址")?;
    let (port, path) = rest.split_once('/').ok_or("无效的本地媒体地址")?;
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("无效的本地媒体端口".into());
    }
    let port_num: u16 = port.parse().map_err(|_| "无效的本地媒体端口")?;
    if port_num == 0 {
        return Err("无效的本地媒体端口".into());
    }
    let (token, tail) = path.split_once('/').ok_or("无效的本地媒体路径")?;
    if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("无效的媒体令牌".into());
    }
    let (b64, ext) = tail.rsplit_once('.').ok_or("缺少媒体扩展名")?;
    if b64.is_empty()
        || !b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("无效的媒体路径".into());
    }
    if !matches!(
        ext.to_ascii_lowercase().as_str(),
        "mp4"
            | "m4v"
            | "webm"
            | "mkv"
            | "mov"
            | "mp3"
            | "ogg"
            | "oga"
            | "opus"
            | "wav"
            | "flac"
            | "m4a"
            | "aac"
    ) {
        return Err("不支持的媒体扩展名".into());
    }
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        let r = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
        if (r.0 as isize) <= 32 {
            return Err("无法启动系统播放器（未找到关联的播放程序）".into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let opener = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        std::process::Command::new(opener)
            .arg(url)
            .spawn()
            .map_err(|e| format!("无法启动系统播放器: {}", e))?;
        Ok(())
    }
}

/// 解析启动检测允许的四个目录占位符（白名单语义与 Tauri 路径 API 一致）。
pub fn known_dir(tag: &str) -> Option<PathBuf> {
    match tag {
        "$DESKTOP" => desktop_dir(),
        "$DOCUMENT" => document_dir(),
        "$DOWNLOAD" => download_dir(),
        "$HOME" => home_dir(),
        _ => None,
    }
}

pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

#[cfg(windows)]
fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    // windows 0.57：返回 PWSTR（内部已分配），失败为 Err
    let p = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.ok()?;
    if p.is_null() {
        return None;
    }
    let s = unsafe { p.to_string() }.ok();
    unsafe { CoTaskMemFree(Some(p.0 as *const _)) };
    s.map(PathBuf::from)
}

#[cfg(windows)]
fn desktop_dir() -> Option<PathBuf> {
    known_folder(&windows::Win32::UI::Shell::FOLDERID_Desktop)
}
#[cfg(windows)]
fn document_dir() -> Option<PathBuf> {
    known_folder(&windows::Win32::UI::Shell::FOLDERID_Documents)
}
#[cfg(windows)]
fn download_dir() -> Option<PathBuf> {
    known_folder(&windows::Win32::UI::Shell::FOLDERID_Downloads)
}

#[cfg(not(windows))]
fn desktop_dir() -> Option<PathBuf> {
    let home = home_dir()?;
    let p = home.join("Desktop");
    p.is_dir().then_some(p)
}
#[cfg(not(windows))]
fn document_dir() -> Option<PathBuf> {
    let home = home_dir()?;
    let p = home.join("Documents");
    p.is_dir().then_some(p)
}
#[cfg(not(windows))]
fn download_dir() -> Option<PathBuf> {
    let home = home_dir()?;
    let p = home.join("Downloads");
    p.is_dir().then_some(p)
}

/// 主显示器逻辑尺寸（启动时由事件循环记录，供 enable_persistence 自适应窗口尺寸）。
static PRIMARY_MONITOR: std::sync::Mutex<Option<(f64, f64)>> = std::sync::Mutex::new(None);

pub fn set_primary_monitor_logical(w: f64, h: f64) {
    if let Ok(mut g) = PRIMARY_MONITOR.lock() {
        *g = Some((w, h));
    }
}

pub fn primary_monitor_logical() -> Option<(f64, f64)> {
    PRIMARY_MONITOR.lock().ok().and_then(|g| *g)
}

/// 启动失败时的 WebView2 指引文案（主窗口全部降级重试失败后展示）。
pub fn webview2_missing_message(err: &str) -> String {
    format!(
        "主窗口创建失败：{}\n\n\
         LynVault 需要 Microsoft Edge WebView2 Runtime 才能显示界面。\n\
         Windows 10/11 通常已自带 WebView2；若缺失或损坏：\n\
         1. 打开 https://developer.microsoft.com/microsoft-edge/webview2/\n\
         2. 下载并安装 Evergreen Runtime（推荐 x64 / 系统对应架构）\n\
         3. 安装完成后重新启动 LynVault\n\n\
         也可检查：设置 → 应用 → 已安装的应用 中是否存在 Microsoft Edge WebView2 Runtime。",
        err
    )
}

/// 系统级空闲毫秒数（距最后一次键鼠输入），主界面与备用 GUI 的空闲看门狗共用。
/// 3.0.0（L-5 审计修复）：GetTickCount → GetTickCount64 —— 32 位 tick 在系统
/// 连续运行 49.7 天后回绕，回绕点附近 `saturating_sub` 会算出接近 u32::MAX 的
/// 假空闲时长，触发用户正在使用时的误关柜（每 49.7 天一次、持续约 2 分钟窗口）。
/// GetTickCount64 的 64 位时基在实用时间内不回绕；dwTime（32 位）与 64 位
/// 现值的差按 u32 回绕语义正确折算。
pub fn last_input_idle_ms() -> u64 {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::GetTickCount64;
        use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
        unsafe {
            let mut info = LASTINPUTINFO {
                cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if GetLastInputInfo(&mut info).as_bool() {
                // dwTime 是 32 位时基：先取模对齐到同一回绕窗口再作差（u32 减法
                // 的回绕语义天然正确，结果落在 0..2^32 毫秒 ≈ 49.7 天内 ——
                // 真实空闲不可能超过它，误判方向只会是「已回绕的新输入」→ 0 附近）
                let now32 = (GetTickCount64() & 0xFFFF_FFFF) as u32;
                now32.wrapping_sub(info.dwTime) as u64
            } else {
                0 // 查询失败不触发锁定（前端定时器仍在）
            }
        }
    }
    #[cfg(not(windows))]
    {
        0
    }
}
