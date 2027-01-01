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

/// 主窗口创建成功后登记 HWND（防截屏 / 关闭等命令跨线程使用）
#[cfg(windows)]
pub fn set_main_hwnd(hwnd: windows::Win32::Foundation::HWND) {
    MAIN_HWND.store(hwnd.0, std::sync::atomic::Ordering::SeqCst);
}

/// 从设置启用/关闭防截屏。返回值语义与 2.8.1 一致：
/// 「请求的保护状态是否实际生效」。未创建窗口 / 非 Windows → false。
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
        let want = if enable {
            WDA_EXCLUDEFROMCAPTURE
        } else {
            WDA_NONE
        };
        if unsafe { SetWindowDisplayAffinity(hwnd, want) }.is_ok() {
            return true;
        }
        if enable {
            // WDA_EXCLUDEFROMCAPTURE 需 Win10 2004+：退化为 WDA_MONITOR（截屏中变黑块）
            unsafe { SetWindowDisplayAffinity(hwnd, WDA_MONITOR) }.is_ok()
        } else {
            false
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        false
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

/// 打开外部链接。原 Tauri capabilities 的 opener 白名单：
/// 仅允许 `https://github.com/lynvortex/LynVault*`，此处逐字保留。
pub fn open_external_url(url: &str) -> Result<(), String> {
    const ALLOWED_PREFIX: &str = "https://github.com/lynvortex/LynVault";
    if !url.starts_with(ALLOWED_PREFIX) {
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
