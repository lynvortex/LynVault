//! 3.3.2：剪贴板保护 —— 按来源精准清理（仅清理由本应用写入的内容）。
//!
//! 工作方式：专用线程创建 message-only 窗口并 `AddClipboardFormatListener`；
//! `WM_CLIPBOARDUPDATE` 到达时先判定剪贴板内容是否来源于本应用：
//! 1. 私有格式 `LynVault.Secret`（`RegisterClipboardFormatW`）存在；
//! 2. 剪贴板 owner 窗口所属进程是本进程，或是本进程派生的子进程/孙进程
//!    （WebView2 的 `msedgewebview2.exe` 渲染/浏览器进程由宿主拉起，属后代进程）。
//!
//! 仅当判定为「本应用来源」时：清一次 Win+V 历史（Windows 无选择性删除 API，
//! 因此这一次会连带清掉历史中的其他条目），并启动 30 秒尾沿定时器；到期后若
//! 剪贴板仍属于本应用则 `EmptyClipboard`。这样既给用户留出复制到目标应用粘贴
//! 的时间，又避免明文长期滞留在剪贴板里。关柜/锁柜时 `stop()` 立即清掉尚未到期
//! 的本应用内容。
//!
//! 其他来源（其他软件复制的任何内容）：取消本应用待清空计时并直接返回 ——
//! 不调用 `EmptyClipboard`，不调用 `ClearHistory`，系统剪贴板完全不受影响。
//!
//! 私有格式接口 `mark_clipboard_secret()` 供后续显式「复制机密」命令打标使用。
//! start() 非阻塞（只启动线程，不等待窗口就绪），保证开柜路径零延迟；
//! stop() 发退出消息并 join 线程。非 Windows 平台为空实现。
//!
//! 保留 2.8.2（M4）加固 —— message-only 窗口此前可被同会话恶意进程用固定类名
//! 定位后杀死（发 `WM_APP+1` 冒充停止、发 `WM_CLOSE` 经 DefWindowProcW 销毁，
//! 线程死亡后 start() 永久 no-op，防护全程静默失效）：
//! 1. `WM_STOP` 处理加 `STOP_REQUESTED` 前置条件 —— 外部伪造消息按普通消息忽略；
//! 2. `wnd_proc` 拦截 `WM_CLOSE` 返回 0，阻止销毁；
//! 3. `GetMessageW` 三态区分：-1/0 跳出内层循环，外层**重建监听窗口继续**
//!    （sleep 250ms，上限 60 次防风暴，超限放弃，下个开柜周期 start() 重新武装）；
//! 4. 类名随机化（pid + 启动纳秒 + 序号），退出时 `UnregisterClassW` 防类泄漏；
//! 5. `start()` 检测死亡线程并重新武装。

// 以下状态仅 Windows 实现使用；非 Windows 平台 start/stop 为空实现，静默即可
#[cfg_attr(not(windows), allow(unused_imports, dead_code))]
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};

#[cfg_attr(not(windows), allow(dead_code))]
static LAST_CLEARED_SEQ: AtomicU32 = AtomicU32::new(0);
#[cfg_attr(not(windows), allow(dead_code))]
static GUARD_HWND: AtomicIsize = AtomicIsize::new(0);
#[cfg_attr(not(windows), allow(dead_code))]
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
#[cfg_attr(not(windows), allow(dead_code))]
static THREAD: std::sync::Mutex<Option<std::thread::JoinHandle<()>>> = std::sync::Mutex::new(None);
#[cfg_attr(not(windows), allow(dead_code))]
static CLASS_SEQ: AtomicU32 = AtomicU32::new(0);
/// 本应用私有剪贴板格式 ID（RegisterClipboardFormatW 的返回值）
#[cfg_attr(not(windows), allow(dead_code))]
static SECRET_FORMAT: AtomicU32 = AtomicU32::new(0);
/// 是否有本应用写入的剪贴板内容等待到期清空
#[cfg_attr(not(windows), allow(dead_code))]
static SECRET_PENDING: AtomicBool = AtomicBool::new(false);

/// 本应用内容在剪贴板中的最长留存时间（毫秒）
#[cfg(windows)]
const SECRET_CLEAR_DELAY_MS: u32 = 30_000;
/// 尾沿清空定时器 ID（SetTimer 的 nIDEvent，与 WM_TIMER 的 wparam 匹配）
#[cfg(windows)]
const CLEAR_TIMER_ID: usize = 1;
/// 后代进程链最大回溯深度（覆盖 WebView2 宿主 → 浏览器进程 → 渲染进程）
#[cfg(windows)]
const MAX_ANCESTOR_DEPTH: u32 = 8;
/// 启动剪贴板保护（幂等；2.8.2/M4：线程已死亡时重新武装）。
/// 失败仅记日志 —— 剪贴板保护是尽力而为的附加防线，不阻塞开柜。
pub fn start() {
    #[cfg(windows)]
    {
        let mut guard = match THREAD.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(h) = guard.as_ref() {
            if !h.is_finished() {
                return;
            }
            // 监听线程已死亡（窗口创建失败 / 消息循环异常退出）：
            // 清掉死句柄重新武装 —— 旧实现 is_some() 直接 return，本会话
            // 剪贴板保护静默失效
            log::warn!("剪贴板保护线程已死亡，重新武装");
        }
        STOP_REQUESTED.store(false, Ordering::Relaxed);
        GUARD_HWND.store(0, Ordering::Relaxed);
        SECRET_PENDING.store(false, Ordering::Relaxed);
        match std::thread::Builder::new()
            .name("clipboard-guard".into())
            .spawn(event_loop)
        {
            Ok(h) => *guard = Some(h),
            Err(e) => log::warn!("剪贴板保护线程启动失败: {:?}", e),
        }
    }
}

/// 停止剪贴板保护（幂等）。向监听线程发退出消息并回收线程；
/// 退出前若仍有本应用来源的剪贴板内容，立即清空。
pub fn stop() {
    #[cfg(windows)]
    {
        let mut guard = match THREAD.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(handle) = guard.take() {
            STOP_REQUESTED.store(true, Ordering::Relaxed);
            let hwnd = GUARD_HWND.swap(0, Ordering::Relaxed);
            if hwnd != 0 {
                unsafe { post_message_w(hwnd, WM_STOP) };
            }
            let _ = handle.join();
        }
    }
}

/// 给当前剪贴板打上本应用私有格式标记。
/// 供后续显式「复制机密到剪贴板」的命令在写完 `SetClipboardData` 后调用，
/// 使守护线程即便在 owner 归属变化的情况下也能精准识别本应用内容。
#[cfg_attr(not(windows), allow(dead_code))]
#[allow(dead_code)] // 预留给后续显式「复制机密」命令调用
pub fn mark_clipboard_secret() {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::System::DataExchange::{
            CloseClipboard, OpenClipboard, SetClipboardData,
        };
        let fmt = SECRET_FORMAT.load(Ordering::Relaxed);
        if fmt == 0 {
            return;
        }
        unsafe {
            if OpenClipboard(HWND::default()).is_err() {
                return;
            }
            // 私有格式允许 hMem = NULL（仅作为来源标记，不携带数据）
            let _ = SetClipboardData(fmt, None);
            let _ = CloseClipboard();
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
const WM_STOP: u32 = 0x8000 + 1; // WM_APP + 1：监听线程的自定义退出消息

#[cfg(windows)]
fn event_loop() {
    const WM_CLIPBOARDUPDATE: u32 = 0x031D;
    const WM_TIMER: u32 = 0x0113;

    // WinRT Clipboard::ClearHistory 需要已初始化的 COM 单元
    unsafe {
        let _ = windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
        );
    }
    SECRET_FORMAT.store(
        unsafe {
            windows::Win32::System::DataExchange::RegisterClipboardFormatW(windows::core::w!(
                "LynVault.Secret"
            ))
        },
        Ordering::Relaxed,
    );

    // 2.8.2（M4）：外层重建循环 —— 内层消息循环因 GetMessageW 出错（-1）或
    // 窗口被销毁（0）退出时，重建监听窗口继续；上限 60 次防风暴。
    let mut rebuilds = 0u32;
    'rebuild: loop {
        let hwnd = match create_message_window() {
            Ok(h) => h,
            Err(e) => {
                log::warn!("剪贴板监听窗口创建失败: {}", e);
                return;
            }
        };
        // 2.8.1（竞态修复）：先发布句柄、再检查停止标志。
        GUARD_HWND.store(hwnd.0 as isize, Ordering::Release);
        if STOP_REQUESTED.load(Ordering::Acquire) {
            destroy_guard_window(hwnd);
            return;
        }
        if unsafe { windows::Win32::System::DataExchange::AddClipboardFormatListener(hwnd) }
            .is_err()
        {
            log::warn!("AddClipboardFormatListener 失败，剪贴板保护未生效");
            destroy_guard_window(hwnd);
            return;
        }

        let mut msg = windows::Win32::UI::WindowsAndMessaging::MSG::default();
        let mut stop = false;
        loop {
            let r = unsafe {
                windows::Win32::UI::WindowsAndMessaging::GetMessageW(&mut msg, hwnd, 0, 0)
            };
            // 2.8.2（M4）三态区分：-1 = 错误（重建），0 = WM_DESTROY（重建），
            // >0 = 正常消息（含 WM_QUIT 以外的所有投递消息）
            if r.0 <= 0 {
                break;
            }
            if STOP_REQUESTED.load(Ordering::Acquire) {
                // 仅 STOP_REQUESTED 置位后才是合法停止信号；
                // 外部伪造的 WM_APP+1 落到 else 分支按普通消息忽略
                flush_secret();
                stop = true;
                break;
            }
            if msg.message == WM_CLIPBOARDUPDATE {
                on_clipboard_update();
            } else if msg.message == WM_TIMER && msg.wParam.0 == CLEAR_TIMER_ID {
                on_clear_timer();
            }
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::TranslateMessage(&msg);
                windows::Win32::UI::WindowsAndMessaging::DispatchMessageW(&msg);
            }
        }
        // 清理当前窗口（2.8.1：销毁监听窗口，防句柄跨 start/stop 泄漏）
        unsafe {
            let _ = windows::Win32::System::DataExchange::RemoveClipboardFormatListener(hwnd);
        }
        destroy_guard_window(hwnd);
        GUARD_HWND.store(0, Ordering::Release);
        SECRET_PENDING.store(false, Ordering::Relaxed);
        if stop {
            return;
        }
        // 异常退出 → 重建（sleep 250ms 防风暴；超限放弃，等下个开柜周期
        // start() 的死亡检测重新武装）
        rebuilds += 1;
        if rebuilds > 60 {
            log::error!(
                "剪贴板监听窗口反复异常退出（{} 次），放弃本会话重建",
                rebuilds
            );
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
        continue 'rebuild;
    }
}

/// 2.8.2（M4）：销毁窗口 + 反注册随机类名（防类表泄漏）
#[cfg(windows)]
fn destroy_guard_window(hwnd: windows::Win32::Foundation::HWND) {
    unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd);
        // 类名随机化后每个窗口一个类，必须反注册
        let _ = windows::Win32::UI::WindowsAndMessaging::UnregisterClassW(
            windows::core::PCWSTR(guard_class_name().as_ptr()),
            windows::Win32::Foundation::HMODULE::default(),
        );
    }
}

/// 2.8.2（M4）：返回当前 guard 窗口的随机类名（宽字符，NUL 结尾）。
/// 销毁时用同名反注册，因此类名由确定性算法生成并可复算。
#[cfg(windows)]
fn guard_class_name() -> Vec<u16> {
    // 单线程使用（监听线程），用静态缓存保证 create/destroy 用同一名字
    use std::sync::Mutex;
    static NAME: Mutex<Option<Vec<u16>>> = Mutex::new(None);
    let mut guard = match NAME.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(n) = guard.as_ref() {
        return n.clone();
    }
    let seq = CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let name = format!("LVC-{}-{}-{}\0", std::process::id(), nanos, seq);
    let wide: Vec<u16> = name.encode_utf16().collect();
    *guard = Some(wide.clone());
    wide
}

/// `WM_CLIPBOARDUPDATE`：先识别来源，只有本应用写入才介入。
#[cfg(windows)]
fn on_clipboard_update() {
    use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;
    // 回声检查：序列号未变说明仍是我们自己上次清空后的状态
    let seq = unsafe { GetClipboardSequenceNumber() };
    if seq != 0 && seq == LAST_CLEARED_SEQ.load(Ordering::Relaxed) {
        return;
    }

    if is_vault_clipboard() {
        SECRET_PENDING.store(true, Ordering::Relaxed);
        arm_clear_timer();
        // 仅在本应用写入时清一次 Win+V 历史（Windows 不提供选择性删除）
        let _ = windows::ApplicationModel::DataTransfer::Clipboard::ClearHistory();
    } else {
        // 其他软件的内容：取消计时，完全不碰剪贴板
        cancel_clear_timer();
        SECRET_PENDING.store(false, Ordering::Relaxed);
    }
}

/// `WM_TIMER` 尾沿：到期后若剪贴板仍属于本应用才清空。
/// 3.3.3（M-13 修复）：`OpenClipboard` 失败不再丢失清空任务 —— 旧实现先
/// `swap(false)` 再清空，被剪贴板历史工具/输入法短暂占用时任务被静默丢弃，
/// 机密可无限期留在剪贴板（关柜 flush 也救不回来）。现在仅当清空真正完成
/// 才清除 pending；失败则保留 pending 并重排 1 秒重试定时器（5 分钟预算）。
#[cfg(windows)]
fn on_clear_timer() {
    cancel_clear_timer();
    if !SECRET_PENDING.load(Ordering::Relaxed) {
        return;
    }
    if wipe_if_vault_clipboard() {
        SECRET_PENDING.store(false, Ordering::Relaxed);
        CLEAR_RETRIES.store(0, Ordering::Relaxed);
        return;
    }
    let n = CLEAR_RETRIES.fetch_add(1, Ordering::Relaxed);
    if n >= CLEAR_MAX_RETRIES {
        log::warn!("剪贴板清空任务重试超出预算，放弃本次（内容可能仍为本应用机密）");
        SECRET_PENDING.store(false, Ordering::Relaxed);
        return;
    }
    arm_clear_timer_with(CLEAR_RETRY_DELAY_MS);
}

/// 关柜/锁柜前的即时收尾：若仍有本应用内容未到期，立即清空。
/// 3.3.3（M-13 修复）：失败不再静默吞掉任务 —— 有界短重试后仍失败则保留
/// pending 并重排重试定时器（pending 为 false 时旧实现直接跳过，机密残留）。
#[cfg(windows)]
fn flush_secret() {
    cancel_clear_timer();
    if !SECRET_PENDING.load(Ordering::Relaxed) {
        return;
    }
    for _ in 0..3 {
        if wipe_if_vault_clipboard() {
            SECRET_PENDING.store(false, Ordering::Relaxed);
            CLEAR_RETRIES.store(0, Ordering::Relaxed);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    log::warn!("关柜剪贴板清空未完成（剪贴板被占用），已保留重试任务");
    arm_clear_timer_with(CLEAR_RETRY_DELAY_MS);
}

/// 3.3.3（M-13）：重试预算（1 秒 × 300 ≈ 5 分钟）
#[cfg(windows)]
const CLEAR_MAX_RETRIES: u32 = 300;
#[cfg(windows)]
const CLEAR_RETRY_DELAY_MS: u32 = 1000;
#[cfg(windows)]
static CLEAR_RETRIES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(windows)]
fn arm_clear_timer() {
    arm_clear_timer_with(SECRET_CLEAR_DELAY_MS);
}

#[cfg(windows)]
fn arm_clear_timer_with(delay_ms: u32) {
    let hwnd = GUARD_HWND.load(Ordering::Relaxed);
    if hwnd != 0 {
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::SetTimer(
                windows::Win32::Foundation::HWND(hwnd),
                CLEAR_TIMER_ID,
                delay_ms,
                None,
            );
        }
    }
}

#[cfg(windows)]
fn cancel_clear_timer() {
    let hwnd = GUARD_HWND.load(Ordering::Relaxed);
    if hwnd != 0 {
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(
                windows::Win32::Foundation::HWND(hwnd),
                CLEAR_TIMER_ID,
            );
        }
    }
}

/// 判定当前剪贴板内容是否来自本应用（私有格式标记 / owner 进程为本进程或其后代）。
#[cfg(windows)]
fn is_vault_clipboard() -> bool {
    use windows::Win32::System::DataExchange::{GetClipboardOwner, IsClipboardFormatAvailable};
    use windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;

    let fmt = SECRET_FORMAT.load(Ordering::Relaxed);
    if fmt != 0 && unsafe { IsClipboardFormatAvailable(fmt) }.is_ok() {
        return true;
    }
    let owner = unsafe { GetClipboardOwner() };
    if owner.0 == 0 {
        return false;
    }
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(owner, Some(&mut pid)) };
    if pid == 0 {
        return false;
    }
    let self_pid = std::process::id();
    if pid == self_pid {
        return true;
    }
    is_descendant_of(pid, self_pid)
}

/// 沿 Toolhelp32 进程快照的父进程链向上回溯，判断 `pid` 是否为 `root_pid` 的后代。
/// WebView2 的浏览器/渲染进程由本应用进程拉起，Ctrl+C 时剪贴板 owner 属于它们。
#[cfg(windows)]
fn is_descendant_of(mut pid: u32, root_pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return false;
    };
    let mut entries = Vec::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            entries.push((entry.th32ProcessID, entry.th32ParentProcessID));
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    let _ = unsafe { CloseHandle(snap) };

    for _ in 0..MAX_ANCESTOR_DEPTH {
        let Some((_, parent)) = entries.iter().find(|(p, _)| *p == pid) else {
            return false;
        };
        if *parent == root_pid {
            return true;
        }
        if *parent == 0 || *parent == pid {
            return false;
        }
        pid = *parent;
    }
    false
}

/// 仅在剪贴板仍属于本应用时清空当前剪贴板；带 2.8.2 的 S0/S1 回声序列号保护。
/// 3.3.3（M-13 修复）：
/// - 返回 true = 清空完成（或确认剪贴板已不属于本应用）；false = 剪贴板被
///   占用/内容变化，本次未完成 —— 调用方据此保留重试任务；
/// - 归属判断（OpenClipboard 之前）与真正清空之间存在窗口，期间其他应用
///   可能放入新内容 —— 成功获取剪贴板访问权**之后**二次核对归属再清空，
///   绝不误清他人内容（对齐「其他软件内容完全不碰」的承诺）。
#[cfg(windows)]
fn wipe_if_vault_clipboard() -> bool {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    };

    if !is_vault_clipboard() {
        return true; // 已不属于本应用：任务完成（不误清他人内容）
    }
    unsafe {
        // OpenClipboard 被其他程序短暂持有时最多重试 3 次（每次间隔 30ms）
        let mut opened = false;
        for _ in 0..3 {
            if OpenClipboard(HWND::default()).is_ok() {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        if !opened {
            return false; // 被占用：保留任务重试（不再直接放弃）
        }
        // 打开后二次核对归属：内容已换成其他应用的新内容 → 不清空
        if !is_vault_clipboard() {
            let _ = CloseClipboard();
            return true;
        }
        let seq_before = GetClipboardSequenceNumber();
        let emptied = EmptyClipboard();
        let _ = CloseClipboard();
        if emptied.is_ok() {
            let seq_after = GetClipboardSequenceNumber();
            if seq_after == seq_before.wrapping_add(1) {
                LAST_CLEARED_SEQ.store(seq_after, Ordering::Relaxed);
            }
            return true;
        }
        false
    }
}

/// 创建 message-only 窗口（HWND_MESSAGE，永不可见）。
/// 2.8.2（M4）：类名随机化 —— 固定类名 "LVC" 可被同会话恶意进程
/// `FindWindowExW` 定位后杀死监听窗口。
#[cfg(windows)]
fn create_message_window() -> Result<windows::Win32::Foundation::HWND, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, RegisterClassW, HWND_MESSAGE, WNDCLASSW,
    };

    const WM_CLOSE: u32 = 0x0010;

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            // 2.8.2（M4）：拦截 WM_CLOSE —— DefWindowProcW 会销毁窗口，
            // 监听线程随之死亡，防护全程静默失效
            WM_CLOSE => LRESULT(0),
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    // 类名随机化（pid + 启动纳秒 + 序号），销毁时按同名反注册
    let class_name = guard_class_name(); // Vec<u16>，NUL 结尾
    let class_name = PCWSTR(class_name.as_ptr());
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wnd_proc),
        lpszClassName: class_name,
        ..Default::default()
    };
    // 随机类名几乎不可能已存在；仍保留 ERROR_CLASS_ALREADY_EXISTS 容错
    if unsafe { RegisterClassW(&wc) } == 0 {
        let err = unsafe { windows::Win32::Foundation::GetLastError() };
        if err != windows::Win32::Foundation::ERROR_CLASS_ALREADY_EXISTS {
            return Err(format!("RegisterClassW 失败: {:?}", err));
        }
    }
    let hwnd = unsafe {
        CreateWindowExW(
            windows::Win32::UI::WindowsAndMessaging::WINDOW_EX_STYLE::default(),
            class_name,
            PCWSTR::null(),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE::default(),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            None,
            None,
        )
    };
    // windows 0.57 的 CreateWindowExW 直接返回 HWND（失败为 0），而非 Result
    if hwnd.0 == 0 {
        return Err("CreateWindowExW 失败".into());
    }
    Ok(hwnd)
}

// 只用到 PostMessageW（停止信号），独立声明避免引入更多 feature
#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
}

#[cfg(windows)]
unsafe fn post_message_w(hwnd: isize, msg: u32) {
    let _ = PostMessageW(hwnd, msg, 0, 0);
}
