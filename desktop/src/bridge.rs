//! 3.2.0：自写 RPC 分发器 + 事件队列（替代 Tauri IPC / Emitter / EventLoop）。
//!
//! 安全模型（WebView 视为不可信）：
//! - **显式白名单** `is_allowed_command`：未知命令直接拒绝，不进入分发器；
//! - 入参经 `serde_json` 强类型反序列化（字段名 camelCase 对齐前端），出参 `serde_json`；
//! - 每条命令在工作线程执行（`std::thread`），绝不占用 tao 事件循环 / UI 线程；
//! - 命令 panic 被 `catch_unwind` 捕获，仅回传泛化错误（详情只进后端日志）；
//! - 窗口操作 / 事件 / 响应统一经 `UiEvent` 回到 UI 线程，由 UI 线程调用
//!   `WebView::evaluate_script` 派发给 `ui/tauri-shim.js` 的 `window.__LYNV__`。
//!
//! 前端兼容层（tauri-shim.js）只暴露实际用到的 `__TAURI__` 子集：
//!   core.invoke / event.listen / window.getCurrentWindow / dialog.open|save /
//!   opener.openUrl。

use std::future::Future;
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use serde::Serialize;
use serde_json::{json, Value};
use tao::event_loop::EventLoopProxy;

use crate::commands::AppState;

// ───────────────── UI 线程事件队列 ─────────────────

/// 窗口动作（由 shim 的 getCurrentWindow() 方法发起）
#[derive(Debug, Clone)]
pub enum WindowOp {
    Minimize,
    Maximize,
    Unmaximize,
    Close,
    Center,
    SetSize {
        width: f64,
        height: f64,
    },
    StartDragging,
    /// 无边框窗口边缘拖拽缩放（direction: n/s/e/w/nw/ne/sw/se）
    StartResizeDrag(String),
    Show,
    Unminimize,
    SetFocus,
    IsMaximized,
    SetAlwaysOnTop(bool),
}

/// 发往 tao 事件循环的用户事件（全线程可投递）
#[derive(Debug)]
pub enum UiEvent {
    /// 向 WebView 派发事件：window.__LYNV__.onEvent(name, payload)
    Emit { event: String, payload: Value },
    /// 命令结果：window.__LYNV__.onResponse(id, ok, payload)
    Respond {
        id: u64,
        result: Result<Value, String>,
    },
    /// 窗口动作（id 用于回执）
    Window { id: u64, op: WindowOp },
    /// 聚焦主窗口（单实例转发 / 二次启动）
    FocusWindow,
    /// 退出事件循环
    Exit,
}

static PROXY: OnceLock<Mutex<Option<EventLoopProxy<UiEvent>>>> = OnceLock::new();

fn proxy_slot() -> &'static Mutex<Option<EventLoopProxy<UiEvent>>> {
    PROXY.get_or_init(|| Mutex::new(None))
}

/// 主线程创建事件循环后登记代理
pub fn init_event_proxy(proxy: EventLoopProxy<UiEvent>) {
    if let Ok(mut g) = proxy_slot().lock() {
        *g = Some(proxy);
    }
}

fn send_event(ev: UiEvent) -> Result<(), String> {
    let guard = match proxy_slot().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match guard.as_ref() {
        Some(proxy) => proxy
            .send_event(ev)
            .map_err(|_| "应用事件循环已关闭".to_string()),
        None => Err("事件循环尚未初始化".to_string()),
    }
}

/// 命令 / 平台线程向 UI 派发事件（原 Tauri `app.emit`）
pub fn emit<T: Serialize>(event: &str, payload: T) -> Result<(), String> {
    let payload = serde_json::to_value(payload).unwrap_or(Value::Null);
    send_event(UiEvent::Emit {
        event: event.to_string(),
        payload,
    })
}

/// 回送命令结果到 JS（Promise resolve / reject）
pub fn respond(id: u64, result: Result<Value, String>) {
    let _ = send_event(UiEvent::Respond { id, result });
}

/// 请求 UI 线程聚焦主窗口（on top 闪一下再取消，Windows 下绕开前台锁限制）
pub fn focus_window() {
    let _ = send_event(UiEvent::FocusWindow);
}

pub fn exit_app() {
    let _ = send_event(UiEvent::Exit);
}

// ───────────────── JS 求值辅助（UI 线程调用） ─────────────────

/// 把 serde_json 值转成可安全嵌入 JS 源码的字面量
pub fn js_literal(v: &Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_else(|_| "null".into());
    // 行分隔符在旧 JS 字符串字面量中非法；现代引擎允许，仍显式转义以稳妥
    s.replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

pub fn respond_script(id: u64, result: &Result<Value, String>) -> String {
    let (ok, payload) = match result {
        Ok(v) => (true, v),
        Err(e) => (false, &Value::String(e.clone())),
    };
    format!(
        "window.__LYNV__ && window.__LYNV__.onResponse({}, {}, {})",
        id,
        ok,
        js_literal(payload)
    )
}

pub fn emit_script(event: &str, payload: &Value) -> String {
    format!(
        "window.__LYNV__ && window.__LYNV__.onEvent({}, {})",
        js_literal(&Value::String(event.to_string())),
        js_literal(payload)
    )
}

// ───────────────── IPC 入口与白名单 ─────────────────

#[derive(serde::Deserialize)]
struct RpcRequest {
    id: u64,
    cmd: String,
    #[serde(default)]
    args: Value,
}

/// 业务命令白名单（与旧 main.rs `generate_handler!` 清单一一对应；
/// 3.3.3：launch_gui_mode 仍在白名单内 —— ui/app.js 的 #sd-gui「GUI启动」
/// 按钮确实调用它，仅注释曾描述错误（L-26 已修正））
const COMMANDS: &[&str] = &[
    "create_vault",
    "open_vault",
    "close_vault",
    "list_folder",
    "import_files_batch",
    "import_folder",
    "import_dropped_paths",
    "check_import_conflicts",
    "begin_drag_export",
    "start_extract_drag",
    "extract_files",
    "delete_files",
    "delete_folder",
    "new_folder",
    "rename_item",
    "add_partition",
    "remove_partition",
    "list_partitions",
    "defragment_vault",
    "destroy_vault",
    "get_file_info",
    "load_file_content",
    "load_text_content",
    "preview_office_file",
    "update_file_content",
    "update_text_content",
    "scan_vault_files",
    "check_extract_all_dest",
    "extract_all_files",
    "get_file_icon",
    "check_vault_file",
    "get_launch_vault_arg",
    "frontend_ready",
    "launch_gui_mode",
    "change_password",
    "move_items",
    "list_all_folders",
    "search_files",
    "get_audit_log",
    "verify_vault_integrity",
    "get_lock_info",
    "get_settings",
    "enable_persistence",
    "disable_persistence",
    "save_settings",
    "dialog_pick_files",
    "dialog_pick_folder",
    "dialog_pick_save",
    "dialog_pick_file_key",
    "set_duress_mark",
    "clear_duress_mark",
    "get_duress_status",
    "duress_rehearsal",
    "duress_scrub_partitions",
    "enable_file_key_2fa",
    "disable_file_key_2fa",
    "file_key_status",
    "dialog_pick_key_file_save",
    "generate_key_file",
    "search_contents",
    "cancel_content_search",
    "mint_media_token",
];

/// 内部插件命令（兼容层专用：对话框 / 外链 / 窗口控制）
const PLUGIN_COMMANDS: &[&str] = &[
    "plugin:dialog|open",
    "plugin:dialog|save",
    "plugin:opener|open_url",
    "plugin:window|minimize",
    "plugin:window|maximize",
    "plugin:window|unmaximize",
    "plugin:window|close",
    "plugin:window|center",
    "plugin:window|set_size",
    "plugin:window|start_dragging",
    "plugin:window|start_resize_drag",
    "plugin:window|show",
    "plugin:window|unminimize",
    "plugin:window|set_focus",
    "plugin:window|is_maximized",
    "plugin:window|set_always_on_top",
];

fn is_allowed_command(cmd: &str) -> bool {
    COMMANDS.contains(&cmd) || PLUGIN_COMMANDS.contains(&cmd)
}

/// 3.3.0（V-08）：单条 IPC JSON 最大字节数 —— 文本编辑上限 4 MiB（base64
/// 膨胀约 5.4 MiB）+ JSON 包装留余量；超过直接丢弃，避免无界解析分配。
const MAX_IPC_PAYLOAD: usize = 16 * 1024 * 1024;
/// 3.3.0（V-08）：并发 RPC 工作线程上限 —— 防止被攻陷 WebView 高频 invoke
/// 创建无界线程耗尽本机资源；超限立即返回“系统繁忙”。
const MAX_IPC_WORKERS: usize = 32;
static IPC_INFLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct InflightGuard;
impl Drop for InflightGuard {
    fn drop(&mut self) {
        IPC_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// 3.3.3（M-16 修复）：尽力从原始请求头部提取数值 id —— 超大/非法载荷不再
/// 静默丢弃（旧实现直接 return，前端 pending Map 里的 Promise 永久悬挂、
/// 界面一直转圈），而是回执一个可解析的通用失败让调用方 reject。
/// RpcRequest 的 id 位于 JSON 头部，扫描前 128 字节足够且不构成解析 oracle。
fn extract_ipc_id(raw: &str) -> Option<u64> {
    let head = &raw[..raw.len().min(128)];
    let idx = head.find("\"id\"")?;
    let rest = head[idx + 4..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() || digits.len() > 19 {
        return None;
    }
    digits.parse().ok()
}

/// wry IPC 回调（UI 线程）入口：解析请求 → 白名单校验 → 窗口动作直接入队 /
/// 其余在工作线程执行。未知命令立即拒绝。
pub fn handle_ipc(state: Arc<AppState>, raw: String) {
    // 3.3.0（V-08）：超大载荷在 JSON 解析前拒绝（避免无界解析分配）。
    // 3.3.3（M-16 修复）：尽力回执通用失败，不让前端 Promise 永久悬挂。
    if raw.len() > MAX_IPC_PAYLOAD {
        log::warn!("IPC 请求载荷过大（{} 字节），已拒绝", raw.len());
        if let Some(id) = extract_ipc_id(&raw) {
            respond(id, Err("请求载荷过大，已拒绝".into()));
        }
        return;
    }
    let req: RpcRequest = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            log::warn!("IPC 请求格式无效（已拒绝）: {}", e);
            if let Some(id) = extract_ipc_id(&raw) {
                respond(id, Err("请求格式无效".into()));
            }
            return;
        }
    };
    let RpcRequest { id, cmd, args } = req;
    if !is_allowed_command(&cmd) {
        // 不记录未知命令名（可能含 WebView 注入的超长/敏感字符串）
        log::warn!("拒绝未知 IPC 命令");
        respond(id, Err("未知命令".into()));
        return;
    }

    if cmd.starts_with("plugin:window|") {
        match parse_window_op(&cmd, &args) {
            Ok(op) => {
                if let Err(e) = send_event(UiEvent::Window { id, op }) {
                    respond(id, Err(e));
                }
            }
            Err(e) => respond(id, Err(e)),
        }
        return;
    }

    let args = if args.is_null() { json!({}) } else { args };
    // 3.3.0（V-08）：并发工作线程有界；先占位再 spawn，失败时归还计数
    let inflight = IPC_INFLIGHT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if inflight >= MAX_IPC_WORKERS {
        IPC_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        respond(id, Err("系统繁忙，请稍后再试".into()));
        return;
    }
    let spawn = std::thread::Builder::new()
        .name("lynvault-rpc".into())
        .spawn(move || {
            let _guard = InflightGuard;
            let cmd_for_log = cmd.clone();
            let result = match panic::catch_unwind(AssertUnwindSafe(|| {
                block_on(dispatch(&cmd, args, state))
            })) {
                Ok(r) => r,
                Err(_) => {
                    log::error!("IPC 命令 {} 发生 panic（已捕获）", cmd_for_log);
                    Err(format!(
                        "内部错误 ({}): 操作失败，详情已记录日志",
                        cmd_for_log
                    ))
                }
            };
            respond(id, result);
        });
    if let Err(e) = spawn {
        IPC_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        log::warn!("IPC 工作线程创建失败: {}", e);
        respond(id, Err("后台任务失败".into()));
    }
}

fn parse_window_op(cmd: &str, args: &Value) -> Result<WindowOp, String> {
    Ok(match cmd {
        "plugin:window|minimize" => WindowOp::Minimize,
        "plugin:window|maximize" => WindowOp::Maximize,
        "plugin:window|unmaximize" => WindowOp::Unmaximize,
        "plugin:window|close" => WindowOp::Close,
        "plugin:window|center" => WindowOp::Center,
        "plugin:window|start_dragging" => WindowOp::StartDragging,
        "plugin:window|start_resize_drag" => {
            let direction = args
                .get("direction")
                .and_then(Value::as_str)
                .ok_or("参数无效: direction")?;
            if !matches!(direction, "n" | "s" | "e" | "w" | "nw" | "ne" | "sw" | "se") {
                return Err("无效的缩放方向".into());
            }
            WindowOp::StartResizeDrag(direction.to_string())
        }
        "plugin:window|show" => WindowOp::Show,
        "plugin:window|unminimize" => WindowOp::Unminimize,
        "plugin:window|set_focus" => WindowOp::SetFocus,
        "plugin:window|is_maximized" => WindowOp::IsMaximized,
        "plugin:window|set_always_on_top" => {
            let v = args
                .get("value")
                .and_then(Value::as_bool)
                .ok_or("参数无效: value")?;
            WindowOp::SetAlwaysOnTop(v)
        }
        "plugin:window|set_size" => {
            let width = args
                .get("width")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .ok_or("参数无效: width")?;
            let height = args
                .get("height")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .ok_or("参数无效: height")?;
            WindowOp::SetSize {
                width: width.clamp(1.0, 16384.0),
                height: height.clamp(1.0, 16384.0),
            }
        }
        _ => return Err("未知窗口命令".into()),
    })
}

/// 无 await 点的小型 executor：命令函数体在 RPC 工作线程同步完成。
/// （所有命令均为「async fn + 同步 body」，保留 async 签名以对齐原命令层。）
/// 3.3.3（L-21 修复）：Pending 分支改为基于 Condvar 的 parking waker ——
/// 旧实现 `Waker::noop()` + `yield_now()` 忙等自旋，当前命令都立即 Ready
/// 故未暴露；一旦未来在命令 future 中引入真正异步等待，worker 线程将
/// 100% 占核空转。parking 版本 Pending 时阻塞在 Condvar 上，wake 唤醒重
/// poll，CPU 占用为零。
fn block_on<F: Future>(future: F) -> F::Output {
    use std::sync::{Arc, Condvar, Mutex};

    struct Parker {
        signaled: Mutex<bool>,
        cv: Condvar,
    }
    impl Parker {
        fn park(&self) {
            let mut g = self.signaled.lock().unwrap_or_else(|p| p.into_inner());
            while !*g {
                g = self.cv.wait(g).unwrap_or_else(|p| p.into_inner());
            }
            *g = false;
        }
        fn wake(&self) {
            let mut g = self.signaled.lock().unwrap_or_else(|p| p.into_inner());
            *g = true;
            self.cv.notify_one();
        }
    }
    struct ParkerWaker(Arc<Parker>);
    impl std::task::Wake for ParkerWaker {
        fn wake(self: Arc<Self>) {
            self.0.wake();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.wake();
        }
    }

    let parker = Arc::new(Parker {
        signaled: Mutex::new(false),
        cv: Condvar::new(),
    });
    let waker = Waker::from(Arc::new(ParkerWaker(parker.clone())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(future);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => parker.park(),
        }
    }
}

fn parse_args<T: serde::de::DeserializeOwned>(cmd: &str, args: Value) -> Result<T, String> {
    serde_json::from_value(args).map_err(|e| format!("{} 参数错误: {}", cmd, e))
}

fn to_value<T: Serialize>(v: T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| format!("结果序列化失败: {}", e))
}

// ───────────────── 核心分发（白名单内命令） ─────────────────

async fn dispatch(cmd: &str, args: Value, state: Arc<AppState>) -> Result<Value, String> {
    match cmd {
        // ── 保险柜生命周期 ──
        "create_vault" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                path: String,
                password: String,
                #[serde(default)]
                key_file_path: Option<String>,
                #[serde(default)]
                token: Option<String>,
                #[serde(default)]
                file_key_path: Option<String>,
                #[serde(default)]
                file_key_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::create_vault(
                state,
                a.path,
                a.password,
                a.key_file_path,
                a.token,
                a.file_key_path,
                a.file_key_token,
            )
            .await?;
            Ok(Value::Null)
        }
        "open_vault" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                path: String,
                password: String,
                #[serde(default)]
                key_file_path: Option<String>,
                #[serde(default)]
                use_file_key: Option<bool>,
                #[serde(default)]
                file_key_path: Option<String>,
                #[serde(default)]
                file_key_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(
                crate::commands::open_vault(
                    state,
                    a.path,
                    a.password,
                    a.key_file_path,
                    a.use_file_key,
                    a.file_key_path,
                    a.file_key_token,
                )
                .await?,
            )
        }
        "close_vault" => {
            crate::commands::close_vault(state).await?;
            Ok(Value::Null)
        }
        "list_folder" => {
            #[derive(serde::Deserialize)]
            struct A {
                folder: String,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(crate::commands::list_folder(state, a.folder).await?)
        }
        // ── 导入 / 提取 / 拖放 ──
        "import_files_batch" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                #[serde(default)]
                token: Option<String>,
                src_paths: Vec<String>,
                dest_base: String,
                #[serde(default)]
                conflict_action: Option<String>,
                #[serde(default)]
                overwrite_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::import_files_batch(
                state,
                a.token,
                a.src_paths,
                a.dest_base,
                a.conflict_action,
                a.overwrite_token,
            )
            .await
        }
        "import_folder" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                #[serde(default)]
                token: Option<String>,
                src_folder: String,
                dest_base: String,
                #[serde(default)]
                conflict_action: Option<String>,
                #[serde(default)]
                overwrite_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::import_folder(
                state,
                a.token,
                a.src_folder,
                a.dest_base,
                a.conflict_action,
                a.overwrite_token,
            )
            .await
        }
        "import_dropped_paths" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                paths: Vec<String>,
                dest_base: String,
                #[serde(default)]
                conflict_action: Option<String>,
                #[serde(default)]
                overwrite_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::import_dropped_paths(
                state,
                a.paths,
                a.dest_base,
                a.conflict_action,
                a.overwrite_token,
            )
            .await
        }
        "check_import_conflicts" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                paths: Vec<String>,
                dest_base: String,
                mode: String,
                #[serde(default)]
                token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::check_import_conflicts(state, a.paths, a.dest_base, a.mode, a.token)
                .await
        }
        "start_extract_drag" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                vpaths: Vec<String>,
                #[serde(default)]
                token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::start_extract_drag(state, a.token, a.vpaths).await
        }
        // 3.3.3（H-04）：拖出前的原生授权确认 + 短时令牌签发
        "begin_drag_export" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpaths: Vec<String>,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(crate::commands::begin_drag_export(a.vpaths).await?)
        }
        "extract_files" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                vpaths: Vec<String>,
                #[serde(default)]
                token: Option<String>,
                dest_folder: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::extract_files(state, a.vpaths, a.token, a.dest_folder).await
        }
        "check_extract_all_dest" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                dest_parent_folder: String,
                #[serde(default)]
                token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::check_extract_all_dest(state, a.dest_parent_folder, a.token).await
        }
        "extract_all_files" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                dest_parent_folder: String,
                #[serde(default)]
                token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::extract_all_files(state, a.dest_parent_folder, a.token).await
        }
        // ── 文件 / 文件夹管理 ──
        "delete_files" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpaths: Vec<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::delete_files(state, a.vpaths).await
        }
        "delete_folder" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpath: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::delete_folder(state, a.vpath).await
        }
        "new_folder" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpath: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::new_folder(state, a.vpath).await?;
            Ok(Value::Null)
        }
        "rename_item" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                old_vpath: String,
                new_name: String,
                is_folder: bool,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::rename_item(state, a.old_vpath, a.new_name, a.is_folder).await?;
            Ok(Value::Null)
        }
        "move_items" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                vpaths: Vec<String>,
                dest_folder: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::move_items(state, a.vpaths, a.dest_folder).await
        }
        "list_all_folders" => to_value(crate::commands::list_all_folders(state).await?),
        "search_files" => {
            #[derive(serde::Deserialize)]
            struct A {
                query: String,
                #[serde(default)]
                limit: Option<u32>,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(crate::commands::search_files(state, a.query, a.limit).await?)
        }
        // ── 3.3.0：内容搜索 / 文本检索 ──
        "search_contents" => {
            #[derive(serde::Deserialize)]
            struct A {
                query: String,
                #[serde(default)]
                limit: Option<u32>,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(crate::commands::search_contents(state, a.query, a.limit).await?)
        }
        "cancel_content_search" => {
            crate::commands::cancel_content_search().await?;
            Ok(Value::Null)
        }
        // ── 3.3.0：随机密钥文件生成 ──
        "dialog_pick_key_file_save" => crate::commands::dialog_pick_key_file_save().await,
        "generate_key_file" => {
            #[derive(serde::Deserialize)]
            struct A {
                #[serde(default)]
                token: Option<String>,
                path: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::generate_key_file(a.token, a.path).await
        }
        // ── 分区 / 威胁模型 ──
        "add_partition" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                alias: String,
                password: String,
                #[serde(default)]
                key_file_path: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::add_partition(state, a.alias, a.password, a.key_file_path).await?;
            Ok(Value::Null)
        }
        "remove_partition" => {
            #[derive(serde::Deserialize)]
            struct A {
                alias: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::remove_partition(state, a.alias).await?;
            Ok(Value::Null)
        }
        "list_partitions" => to_value(crate::commands::list_partitions(state).await?),
        "defragment_vault" => to_value(crate::commands::defragment_vault(state).await?),
        "destroy_vault" => {
            crate::commands::destroy_vault(state).await?;
            Ok(Value::Null)
        }
        // ── 预览 / 编辑 ──
        "get_file_info" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpath: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::get_file_info(state, a.vpath).await
        }
        "load_file_content" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpath: String,
            }
            let a: A = parse_args(cmd, args)?;
            Ok(Value::String(
                crate::commands::load_file_content(state, a.vpath).await?,
            ))
        }
        "load_text_content" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpath: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::load_text_content(state, a.vpath).await
        }
        "preview_office_file" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpath: String,
                #[serde(default)]
                password: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            Ok(Value::String(
                crate::commands::preview_office_file(state, a.vpath, a.password).await?,
            ))
        }
        "update_file_content" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                vpath: String,
                content_b64: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::update_file_content(state, a.vpath, a.content_b64).await?;
            Ok(Value::Null)
        }
        "update_text_content" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                vpath: String,
                content_b64: String,
                encoding: String,
                #[serde(default)]
                bom: bool,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::update_text_content(state, a.vpath, a.content_b64, a.encoding, a.bom)
                .await?;
            Ok(Value::Null)
        }
        "get_file_icon" => {
            #[derive(serde::Deserialize)]
            struct A {
                ext: String,
            }
            let a: A = parse_args(cmd, args)?;
            Ok(Value::String(
                crate::commands::icon::get_file_icon(a.ext).await?,
            ))
        }
        "mint_media_token" => {
            #[derive(serde::Deserialize)]
            struct A {
                vpath: String,
            }
            let a: A = parse_args(cmd, args)?;
            Ok(Value::String(
                crate::commands::media::mint_media_token(state, a.vpath).await?,
            ))
        }
        // ── .lyt 启动 / 扫描 / 设置 ──
        "check_vault_file" => {
            #[derive(serde::Deserialize)]
            struct A {
                path: String,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(crate::commands::check_vault_file(a.path).await?)
        }
        "get_launch_vault_arg" => to_value(crate::commands::get_launch_vault_arg()?),
        "frontend_ready" => {
            crate::commands::frontend_ready()?;
            Ok(Value::Null)
        }
        "launch_gui_mode" => {
            crate::commands::launch_gui_mode(state).await?;
            Ok(Value::Null)
        }
        "scan_vault_files" => {
            #[derive(serde::Deserialize)]
            struct A {
                dir: String,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(crate::commands::scan_vault_files(a.dir).await?)
        }
        "get_lock_info" => {
            #[derive(serde::Deserialize)]
            struct A {
                path: String,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::get_lock_info(a.path).await
        }
        "get_settings" => crate::commands::get_settings().await,
        "enable_persistence" => {
            #[derive(serde::Deserialize)]
            struct A {
                location: String,
            }
            let a: A = parse_args(cmd, args)?;
            Ok(Value::String(
                crate::commands::enable_persistence(a.location).await?,
            ))
        }
        "disable_persistence" => Ok(Value::String(crate::commands::disable_persistence().await?)),
        "save_settings" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                settings: Value,
                #[serde(default)]
                confirm_password: Option<String>,
                // 3.3.3（M-05 修复）：传统 KDF 密钥文件分区的降级确认需要把
                // key_file_data 传给 verify_current_password
                #[serde(default)]
                key_file_path: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::save_settings(state, a.settings, a.confirm_password, a.key_file_path)
                .await?;
            Ok(Value::Null)
        }
        // ── 改密 / 审计 / 体检 ──
        "change_password" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                current_password: String,
                new_password: String,
                #[serde(default)]
                key_file_path: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::change_password(
                state,
                a.current_password,
                a.new_password,
                a.key_file_path,
            )
            .await?;
            Ok(Value::Null)
        }
        "get_audit_log" => {
            #[derive(serde::Deserialize)]
            struct A {
                #[serde(default)]
                limit: Option<u32>,
            }
            let a: A = parse_args(cmd, args)?;
            to_value(crate::commands::get_audit_log(state, a.limit).await?)
        }
        "verify_vault_integrity" => crate::commands::verify_vault_integrity(state).await,
        // ── 对话框（后端令牌化） ──
        "dialog_pick_files" => crate::commands::dialog_pick_files().await,
        "dialog_pick_folder" => crate::commands::dialog_pick_folder().await,
        "dialog_pick_save" => crate::commands::dialog_pick_save().await,
        "dialog_pick_file_key" => crate::commands::dialog_pick_file_key().await,
        // ── 胁迫密码 ──
        "set_duress_mark" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                target_alias: String,
                target_password: String,
                #[serde(default)]
                key_file_path: Option<String>,
                // 3.3.3（M-11 修复）：目标分区启用自己的文件密钥二因子时，
                // 其 wrapped_key 用目标分区盐派生的混合 KEK 加密 —— 必须提供
                // 目标分区的文件密钥（经对话框令牌核验），会话内响应解不开
                #[serde(default)]
                target_file_key_path: Option<String>,
                #[serde(default)]
                target_file_key_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::set_duress_mark(
                state,
                a.target_alias,
                a.target_password,
                a.key_file_path,
                a.target_file_key_path,
                a.target_file_key_token,
            )
            .await?;
            Ok(Value::Null)
        }
        "clear_duress_mark" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                target_alias: String,
                target_password: String,
                #[serde(default)]
                key_file_path: Option<String>,
                #[serde(default)]
                target_file_key_path: Option<String>,
                #[serde(default)]
                target_file_key_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::clear_duress_mark(
                state,
                a.target_alias,
                a.target_password,
                a.key_file_path,
                a.target_file_key_path,
                a.target_file_key_token,
            )
            .await?;
            Ok(Value::Null)
        }
        "get_duress_status" => crate::commands::get_duress_status(state).await,
        "duress_rehearsal" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                duress_password: String,
                #[serde(default)]
                key_file_path: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::duress_rehearsal(state, a.duress_password, a.key_file_path).await
        }
        "duress_scrub_partitions" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                confirm_password: String,
                #[serde(default)]
                key_file_path: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::duress_scrub_partitions(state, a.confirm_password, a.key_file_path)
                .await
        }
        // ── 文件密钥二因子 ──
        "enable_file_key_2fa" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                confirm_password: String,
                #[serde(default)]
                key_file_path: Option<String>,
                #[serde(default)]
                file_key_path: Option<String>,
                #[serde(default)]
                file_key_token: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::enable_file_key_2fa(
                state,
                a.confirm_password,
                a.key_file_path,
                a.file_key_path,
                a.file_key_token,
            )
            .await?;
            Ok(Value::Null)
        }
        "disable_file_key_2fa" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct A {
                confirm_password: String,
                #[serde(default)]
                key_file_path: Option<String>,
            }
            let a: A = parse_args(cmd, args)?;
            crate::commands::disable_file_key_2fa(state, a.confirm_password, a.key_file_path)
                .await?;
            Ok(Value::Null)
        }
        "file_key_status" => crate::commands::file_key_status(state).await,
        // ── 插件兼容命令 ──
        "plugin:dialog|open" => {
            let options = args.get("options").cloned().unwrap_or(Value::Null);
            plugin_dialog_open(&options)
        }
        "plugin:dialog|save" => {
            let options = args.get("options").cloned().unwrap_or(Value::Null);
            plugin_dialog_save(&options)
        }
        "plugin:opener|open_url" => {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or("参数无效: url")?;
            crate::platform::open_external_url(url)?;
            Ok(Value::Null)
        }
        _ => Err("未知命令".into()),
    }
}

// ───────────────── 对话框插件兼容（rfd 阻塞 API，运行于工作线程） ─────────────────

fn apply_filters(mut d: rfd::FileDialog, opts: &Value) -> rfd::FileDialog {
    if let Some(title) = opts.get("title").and_then(Value::as_str) {
        d = d.set_title(title);
    }
    if let Some(default_path) = opts.get("defaultPath").and_then(Value::as_str) {
        let p = std::path::Path::new(default_path);
        if let Some(dir) = p.parent() {
            if !dir.as_os_str().is_empty() {
                d = d.set_directory(dir);
            }
        }
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            d = d.set_file_name(name);
        }
    }
    if let Some(filters) = opts.get("filters").and_then(Value::as_array) {
        for f in filters {
            let name = f.get("name").and_then(Value::as_str).unwrap_or("文件");
            let exts: Vec<String> = f
                .get("extensions")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if !exts.is_empty() {
                d = d.add_filter(name, &exts);
            }
        }
    }
    d
}

fn plugin_dialog_open(opts: &Value) -> Result<Value, String> {
    let multiple = opts
        .get("multiple")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let directory = opts
        .get("directory")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let d = apply_filters(rfd::FileDialog::new(), opts);
    if directory {
        if multiple {
            Ok(match d.pick_folders() {
                Some(v) => Value::Array(
                    v.into_iter()
                        .map(|p| Value::String(p.to_string_lossy().into_owned()))
                        .collect(),
                ),
                None => Value::Null,
            })
        } else {
            Ok(match d.pick_folder() {
                Some(p) => Value::String(p.to_string_lossy().into_owned()),
                None => Value::Null,
            })
        }
    } else if multiple {
        Ok(match d.pick_files() {
            Some(v) => Value::Array(
                v.into_iter()
                    .map(|p| Value::String(p.to_string_lossy().into_owned()))
                    .collect(),
            ),
            None => Value::Null,
        })
    } else {
        Ok(match d.pick_file() {
            Some(p) => Value::String(p.to_string_lossy().into_owned()),
            None => Value::Null,
        })
    }
}

fn plugin_dialog_save(opts: &Value) -> Result<Value, String> {
    let d = apply_filters(rfd::FileDialog::new(), opts);
    Ok(match d.save_file() {
        Some(p) => Value::String(p.to_string_lossy().into_owned()),
        None => Value::Null,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_rejects_unknown_commands() {
        assert!(is_allowed_command("open_vault"));
        assert!(is_allowed_command("mint_media_token"));
        assert!(is_allowed_command("plugin:window|is_maximized"));
        assert!(!is_allowed_command("plugin:shell|open"));
        assert!(!is_allowed_command("import_file"));
        assert!(!is_allowed_command("__proto__"));
        assert!(!is_allowed_command(""));
    }

    #[test]
    fn js_literal_escapes_line_separators() {
        let v = Value::String("a\u{2028}b".into());
        assert_eq!(js_literal(&v), "\"a\\u2028b\"");
    }

    #[test]
    fn window_set_size_validates_and_clamps() {
        let op = parse_window_op(
            "plugin:window|set_size",
            &json!({"width": 1024, "height": 675}),
        )
        .unwrap();
        assert!(matches!(
            op,
            WindowOp::SetSize {
                width: 1024.0,
                height: 675.0
            }
        ));
        assert!(parse_window_op("plugin:window|set_size", &json!({"width": "x"})).is_err());
    }

    #[test]
    fn window_resize_drag_whitelists_directions() {
        assert!(is_allowed_command("plugin:window|start_resize_drag"));
        let op = parse_window_op(
            "plugin:window|start_resize_drag",
            &json!({"direction": "se"}),
        )
        .unwrap();
        assert!(matches!(op, WindowOp::StartResizeDrag(ref d) if d == "se"));
        assert!(parse_window_op(
            "plugin:window|start_resize_drag",
            &json!({"direction": "all"})
        )
        .is_err());
    }
}
