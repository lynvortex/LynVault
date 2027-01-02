//! 3.3.0：系统托盘与全局锁柜热键（Windows）。
//!
//! 设计：
//! - 独立线程承载 tray-icon + global-hotkey —— 两者在 Windows 上都要求
//!   创建线程上跑消息循环，因此本线程每 30ms 抽一次 Win32 消息队列并轮询
//!   菜单 / 热键事件通道，避免与 tao（WebView 主界面）或 eframe（备用界面）
//!   的事件循环耦合；主界面与备用界面启动时各调用一次 `spawn()`（幂等）。
//! - 托盘菜单：显示主窗口 / 立即锁柜 / 退出。
//! - 全局热键 Ctrl+Alt+L：立即锁柜（与锁屏 / 睡眠触发同一锁回调路径）。
//! - 「立即锁柜」调用 `system_events::trigger_lock()` —— 按当前前端
//!   （WebView 的 system_lock_vault 或 egui 的 emergency_lock）关柜、清空
//!   剪贴板、通知前端回到锁定态。
//! - 「退出」先同步锁柜（`lock_now`）再请求退出：WebView 走 bridge::UiEvent::Exit；
//!   egui 由 platform::take_exit_request 接管（窗口关闭前同样安全关柜）。
//! - 3.3.0（V-09）：托盘与全局热键相互独立降级 —— 托盘创建失败不影响热键
//!   注册，热键冲突/管理器失败也不影响托盘菜单；两者皆失败才结束线程。
//! - 非 Windows 平台 `spawn()` 为空实现。

#[cfg(windows)]
pub fn spawn() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Err(e) = std::thread::Builder::new()
        .name("tray-hotkey".into())
        .spawn(|| {
            if let Err(e) = run() {
                log::warn!("系统托盘 / 全局热键启动失败（不影响其余功能）: {}", e);
            }
        })
    {
        log::warn!("系统托盘线程启动失败: {:?}", e);
    }
}

#[cfg(windows)]
fn run() -> Result<(), String> {
    use std::time::Duration;
    use tray_icon::menu::MenuEvent;

    // ── 托盘图标（失败不阻断热键：两者独立降级）──
    // TrayIcon 必须存活到线程结束（drop 即移除图标）
    let _tray = match build_tray() {
        Ok(t) => Some(t),
        Err(e) => {
            log::warn!("系统托盘不可用（继续注册全局热键）: {}", e);
            None
        }
    };

    // ── 全局热键 Ctrl+Alt+L（独立于托盘初始化）──
    use global_hotkey::hotkey::{Code, HotKey, Modifiers};
    use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
    let hotkey_manager = match GlobalHotKeyManager::new() {
        Ok(m) => Some(m),
        Err(e) => {
            log::warn!("全局热键管理器创建失败（托盘仍可用）: {}", e);
            None
        }
    };
    if let Some(mgr) = &hotkey_manager {
        let hotkey = HotKey::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::KeyL);
        if let Err(e) = mgr.register(hotkey) {
            // 注册冲突（被其他程序占用）只告警，不阻塞启动
            log::warn!("全局热键 Ctrl+Alt+L 注册失败（可能已被占用）: {}", e);
        }
    }
    if _tray.is_none() && hotkey_manager.is_none() {
        return Err("托盘与全局热键均不可用".into());
    }

    let menu_rx = MenuEvent::receiver();
    let hk_rx = GlobalHotKeyEvent::receiver();
    loop {
        pump_messages();
        while let Ok(ev) = menu_rx.try_recv() {
            match ev.id.0.as_str() {
                "show" => crate::platform::focus_main_window(),
                "lock" => crate::system_events::trigger_lock(),
                "quit" => {
                    // 先同步安全关柜（落盘索引 / 审计、清空剪贴板），再请求退出
                    crate::system_events::lock_now();
                    crate::bridge::exit_app();
                    crate::platform::request_exit();
                    return Ok(());
                }
                _ => {}
            }
        }
        while let Ok(ev) = hk_rx.try_recv() {
            if ev.state == HotKeyState::Pressed {
                crate::system_events::trigger_lock();
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// 构建托盘图标与菜单（3.3.0：独立函数，失败由调用方决定是否继续）
#[cfg(windows)]
fn build_tray() -> Result<tray_icon::TrayIcon, String> {
    use tray_icon::menu::{Menu, MenuItem};
    use tray_icon::TrayIconBuilder;
    let icon = load_icon()?;
    let show_item = MenuItem::with_id("show", "显示主窗口", true, None);
    let lock_item = MenuItem::with_id("lock", "立即锁柜", true, None);
    let quit_item = MenuItem::with_id("quit", "退出", true, None);
    let menu = Menu::new();
    menu.append_items(&[&show_item, &lock_item, &quit_item])
        .map_err(|e| format!("创建托盘菜单失败: {}", e))?;
    TrayIconBuilder::new()
        .with_id("lynvault-tray")
        .with_menu(Box::new(menu))
        .with_tooltip("LynVault")
        .with_icon(icon)
        .build()
        .map_err(|e| format!("创建托盘图标失败: {}", e))
}

/// 抽取当前线程的 Win32 消息队列（托盘图标与右键菜单消息由内部窗口过程处理）
#[cfg(windows)]
fn pump_messages() {
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
    };
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(windows)]
fn load_icon() -> Result<tray_icon::Icon, String> {
    let img = image::load_from_memory(include_bytes!("../icons/icon.png"))
        .map_err(|e| format!("解码托盘图标失败: {}", e))?;
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    tray_icon::Icon::from_rgba(rgba.into_raw(), w, h)
        .map_err(|e| format!("托盘图标格式无效: {}", e))
}

#[cfg(not(windows))]
pub fn spawn() {}
