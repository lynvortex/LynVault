use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vault_core::Vault;
use zeroize::{Zeroize, Zeroizing};

// ───────────────── 3.1.1（审计修复）：按领域拆分的子模块 ─────────────────
//
// commands.rs 曾是 2796 行 / 45 个命令的单文件，媒体协议与 Windows GDI 句柄
// 守卫都与命令挤在一起 —— 协议层无法单测，review 面也无法收敛。现把两块
// **零耦合**的自洽子系统移出，并对 main.rs 保持原有可见性。
// 3.3.3（L-26 修正）：项目 3.2.0 起已改用自写 bridge.rs RPC 分发器（不再有
// Tauri 命令宏 / generate_handler!）—— bridge.rs 按完整路径引用这里的命令
// 函数；两个子模块对 crate 可见，非命令的协议入口按原路径 re-export。
pub(crate) mod icon;
pub(crate) mod media;

/// 会话结束点（开柜顶替 / 关柜 / 销毁 / 系统锁定）统一作废媒体令牌
pub(crate) use media::clear_media_tokens;

// ───────────────── 全局状态 ─────────────────

/// 全局状态：保险柜实例 + 认证失败限速
pub struct AppState {
    vault: Mutex<Option<Vault>>,
    /// 3.3.3（M-01 修复）：认证冷却改为「按用途分类的失败时间戳」——
    /// 旧实现是所有敏感命令共用的单槽位且每次调用（哪怕成功）都刷新 3 秒
    /// 计时，导致开柜成功后 3 秒内改密/启用二因子、连续给两个 Office 输密码
    /// 预览等正常流程互相拒绝。现在只有**真正的口令认证失败**才记录时间戳，
    /// 成功的认证/派生不刷新冷却；不同业务（开柜 vs Office 文档密码 vs 设置
    /// 降级确认）使用独立槽位。
    auth_failures: Mutex<Vec<(&'static str, Instant)>>,
}

/// 2.8.2（H2）：对话框令牌表 —— dialog_pick_files / dialog_pick_folder 弹出
/// 原生对话框后，把所选路径登记进该表并签发一次性 128 位随机令牌。
/// 导入/提取命令必须凭令牌取路径，且要求 IPC 传入路径与登记**逐条完全一致**，
/// 令牌用后即焚 —— 被攻陷的 WebView 无法再直接 `invoke('import_files_batch',
/// { src_paths: [...] })` 读取任意用户文件（渲染层任意文件读取等价物）。
/// 用 Vec<(token, paths, 签发时刻)> 而非 HashMap（static 初始化须为 const，
/// 条目数 ≤ 64）。
/// 3.0.1（F16 修复）：条目带签发时刻，登记时清理超过 10 分钟的旧令牌 ——
/// peek 不消费令牌，旧表会无限期保留「已选但未验证」的路径。
static DIALOG_TOKENS: Mutex<Vec<(String, Vec<String>, Instant)>> = Mutex::new(Vec::new());

/// 3.2.0：当前会话的文件密钥响应（20 字节，由用户选定的文件 + 保险柜挑战盐派生）。
/// 仅在开柜 / 启用二因子成功时由后端写入，关柜/锁定时立即清零；
/// 会话内需要二因子的操作（改密 / 胁迫标记 / 解除二因子）复用它 ——
/// 与硬件密钥「钥匙保持插入」语义等价，同时避免中途替换文件内容造成 TOCTOU。
/// 主界面与 egui 备用界面共享这一进程级会话槽位。
static SESSION_FILE_KEY_RESPONSE: Mutex<Option<Zeroizing<[u8; 20]>>> = Mutex::new(None);

/// 写入会话文件密钥响应（覆盖旧值，旧值由 Zeroizing 自动清零）
pub(crate) fn set_session_file_key_response(resp: Zeroizing<[u8; 20]>) {
    if let Ok(mut guard) = SESSION_FILE_KEY_RESPONSE.lock() {
        *guard = Some(resp);
    }
}

/// 清零会话文件密钥响应（所有关柜 / 锁屏 / 切换会话出口必调）
pub(crate) fn clear_session_file_key_response() {
    if let Ok(mut guard) = SESSION_FILE_KEY_RESPONSE.lock() {
        *guard = None;
    }
}

/// 会话是否已持有文件密钥响应（仅用于 UI 状态提示，不暴露响应字节）
pub(crate) fn session_file_key_ready() -> bool {
    SESSION_FILE_KEY_RESPONSE
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false)
}

/// 会话内命令的响应获取：当前分区启用了文件密钥二因子时返回会话响应；
/// 普通分区返回 None（不做任何文件读取）。
pub(crate) fn session_file_key_response(
    vault: &Vault,
) -> Result<Option<Zeroizing<[u8; 20]>>, String> {
    if vault.is_file_key_2fa_active().map_err(|e| e.to_string())? {
        let guard = SESSION_FILE_KEY_RESPONSE
            .lock()
            .map_err(|_| "会话密钥状态不可用".to_string())?;
        match guard.as_ref() {
            Some(resp) => Ok(Some(Zeroizing::new(**resp))),
            None => Err("当前分区启用了文件密钥二因子：请重新选择文件密钥打开保险柜".into()),
        }
    } else {
        Ok(None)
    }
}

/// 3.0.1（F16）：对话框令牌有效期 —— 正常流程（选完即导入/提取）远短于此
const DIALOG_TOKEN_TTL: Duration = Duration::from_secs(600);

/// 3.3.3：重复文件覆盖确认令牌条目 —— 绑定「源路径 + 目标目录 + 冲突虚拟路径」
type ConflictApproval = (String, Vec<String>, String, Vec<String>, Instant);

/// 3.3.3：重复文件覆盖确认令牌 —— 前端弹窗展示冲突清单后才签发，
/// 导入命令凭令牌启用 Overwrite 策略。
static CONFLICT_TOKENS: Mutex<Vec<ConflictApproval>> = Mutex::new(Vec::new());

fn register_conflict_approval(
    paths: Vec<String>,
    dest_base: String,
    conflicts: Vec<String>,
) -> Result<String, String> {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let token: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    let mut guard = CONFLICT_TOKENS
        .lock()
        .map_err(|_| "内部状态不可用".to_string())?;
    guard.retain(|(_, _, _, _, issued)| issued.elapsed() < DIALOG_TOKEN_TTL);
    // 3.3.3（M-07 附带修复）：边界统一为 >= 64
    if guard.len() >= 64 {
        guard.remove(0);
    }
    guard.push((token.clone(), paths, dest_base, conflicts, Instant::now()));
    Ok(token)
}

/// 消费式核验覆盖确认令牌：路径、目标目录与冲突清单须完全一致
fn verify_conflict_approval(
    token: &str,
    paths: &[String],
    dest_base: &str,
    conflicts: &[String],
) -> Result<(), String> {
    let mut guard = CONFLICT_TOKENS
        .lock()
        .map_err(|_| "内部状态不可用".to_string())?;
    let pos = guard
        .iter()
        .position(|(t, _, _, _, _)| ct_eq_str(t, token))
        .ok_or_else(|| "覆盖确认令牌无效或已使用，请重新确认".to_string())?;
    let (registered_paths, registered_base, registered_conflicts, issued) = {
        let (_, p, b, c, i) = &guard[pos];
        (p.clone(), b.clone(), c.clone(), *i)
    };
    if issued.elapsed() >= DIALOG_TOKEN_TTL {
        guard.remove(pos);
        return Err("覆盖确认令牌无效或已使用，请重新确认".to_string());
    }
    if registered_paths != paths
        || registered_base != dest_base
        || registered_conflicts != conflicts
    {
        return Err("覆盖确认与目标不一致，请重新确认".to_string());
    }
    guard.remove(pos);
    Ok(())
}

/// 2.8.2（H2）：主进程侧记录的真实拖放载荷（main.rs 的 on_window_event 写入）。
/// 拖放导入不再信任 WebView 字符串 —— 命令要求传入路径与该载荷排序后完全一致。
static DROPPED_PATHS: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// main.rs 的 on_window_event 调用：记录真实拖放载荷（覆盖式 —— 每次新的
/// drop 事件刷新；消费后清空）
pub fn record_dropped_paths(paths: Vec<String>) {
    if let Ok(mut guard) = DROPPED_PATHS.lock() {
        *guard = Some(paths);
    }
}

/// 3.0.0（M-1 审计修复）：本地路径守卫 —— 一处实现全命令复用。
/// 路径若是 UNC / 设备命名空间，任何文件打开都会无提示发起 SMB 访问，
/// 构成免交互 NTLM 凭据外泄/中继触发原语（2.8.2 H1 确立的原则）。
/// 此前守卫只覆盖 check_vault_file / 硬件密钥挑战，本次统一收口
///（open_vault / create_vault / get_lock_info / scan_vault_files / load_key_file / file_key）。
/// 3.1.0：pub(crate) —— 备用 GUI（gui/mod.rs）进程内直调，与主界面同一守卫
pub(crate) fn ensure_local_path(path: &str) -> Result<(), String> {
    if crate::single_instance::is_remote_or_device_path(path) {
        return Err("不支持的保险柜路径（远程或设备路径）".into());
    }
    Ok(())
}

/// 核验拖放载荷：与传入路径做「排序后完全一致」比较，不符或缺失即拒绝
fn dropped_paths_match(paths: &[String]) -> Result<(), String> {
    let guard = match DROPPED_PATHS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let recorded = match guard.as_ref() {
        Some(r) => r,
        None => return Err("没有已记录的拖放操作（请通过窗口拖放触发导入）".to_string()),
    };
    let mut a = recorded.clone();
    let mut b = paths.to_vec();
    a.sort();
    b.sort();
    if a != b {
        return Err("拖放路径与主进程记录不一致（请求可能被伪造）".to_string());
    }
    Ok(())
}

/// 消费拖放载荷：3.3.3（M-07 修复）在同一次 `DROPPED_PATHS.lock()` 临界区内
/// 完成「比对路径一致 → take 并确认确实消费到载荷」—— 旧实现先释放锁再重新
/// 加锁 `guard.take()` 且丢弃返回值：两个并发请求同时通过比对后，第二个
/// take() 拿到 None 仍返回 Ok，同一载荷被导入两次（并发源擦除风险）。
fn take_dropped_paths_matches(paths: &[String]) -> Result<(), String> {
    let mut guard = match DROPPED_PATHS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let recorded = guard
        .as_ref()
        .ok_or_else(|| "没有已记录的拖放操作（请通过窗口拖放触发导入）".to_string())?;
    let mut a = recorded.clone();
    let mut b = paths.to_vec();
    a.sort();
    b.sort();
    if a != b {
        return Err("拖放路径与主进程记录不一致（请求可能被伪造）".to_string());
    }
    guard.take().ok_or_else(|| "拖放载荷已被消费".to_string())?;
    Ok(())
}

/// 3.3.3：不消费的拖放载荷核验（冲突预检用 —— 弹窗确认后仍需真正导入）
fn peek_dropped_paths_matches(paths: &[String]) -> Result<(), String> {
    dropped_paths_match(paths)
}

/// 登记路径并签发一次性令牌
fn register_dialog_paths(paths: Vec<String>) -> Result<String, String> {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let token: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    let mut guard = match DIALOG_TOKENS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    // 3.0.1（F16）：先清理过期令牌（peek 不消费，旧条目否则无限期滞留）
    guard.retain(|(_, _, issued)| issued.elapsed() < DIALOG_TOKEN_TTL);
    // 防御：令牌表无限膨胀（恶意高频调用对话框命令），超限时最旧条目淘汰
    // 3.3.3（M-07 附带修复）：边界统一为 >= 64（旧实现 > 64 可存到 65 条）
    if guard.len() >= 64 {
        guard.remove(0);
    }
    guard.push((token.clone(), paths, Instant::now()));
    Ok(token)
}

/// 核验令牌并要求传入路径与登记逐条完全一致（消费式 —— 用后即焚）
/// 3.0.0（L-7 审计修复）：恒定时间字符串比较 —— 令牌核对不再用短路 `==`
///（与 HMAC/标签/密码路径的 ct_eq 纪律对齐；实际可利用性趋近零，一致性整理）。
pub(crate) fn ct_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_dialog_paths(token: &str, paths: &[String]) -> Result<(), String> {
    let mut guard = match DIALOG_TOKENS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let pos = guard
        .iter()
        .position(|(t, _, _)| ct_eq_str(t, token))
        .ok_or_else(|| "对话框令牌无效或已使用".to_string())?;
    // 3.1.1（审计修复）：先校验、通过后才消费 —— 旧实现先 remove 再比对，
    // 一次路径不符的请求（含被攻陷 WebView 的探测）会把用户正当选择的令牌
    // 焚毁，用户必须重新打开对话框。与 take_dropped_paths_matches 同一纪律。
    let (registered, issued) = {
        let (_, r, i) = &guard[pos];
        (r.clone(), *i)
    };
    // 3.0.1（F16）：过期令牌视为无效（并顺手清理）
    if issued.elapsed() >= DIALOG_TOKEN_TTL {
        guard.remove(pos);
        return Err("对话框令牌无效或已使用".to_string());
    }
    if registered.len() != paths.len() || registered.iter().zip(paths.iter()).any(|(a, b)| a != b) {
        return Err("传入路径与对话框登记不一致（请求可能被伪造）".to_string());
    }
    guard.remove(pos);
    Ok(())
}

/// 核验令牌但**不消费**（两段式流程的预检用 —— check_extract_all_dest
/// 预检不焚令牌，最终提取才焚）
/// 3.0.1（#18 修复）：补齐与 verify_dialog_paths 同一 TTL 检查 —— 3.0.1 只
/// 给消费式核验加了过期判定，peek 漏了，过期令牌仍可通过预检形成
/// 「过期令牌 + 任意路径」的窗口
fn peek_dialog_paths(token: &str) -> Result<Vec<String>, String> {
    let guard = match DIALOG_TOKENS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    // I2（审计整理）：与 verify_dialog_paths 同一恒定时间纪律
    let (_, paths, issued) = guard
        .iter()
        .find(|(t, _, _)| ct_eq_str(t, token))
        .ok_or_else(|| "对话框令牌无效或已使用".to_string())?;
    if issued.elapsed() >= DIALOG_TOKEN_TTL {
        return Err("对话框令牌无效或已使用".to_string());
    }
    Ok(paths.clone())
}

/// 2.4.1 新增：通过启动参数 / 文件关联传入的保险柜路径。
/// main() 启动时解析 argv 写入，前端就绪后用 `get_launch_vault_arg` 读取。
static LAUNCH_VAULT_ARG: Mutex<Option<String>> = Mutex::new(None);

/// 写入启动参数中的保险柜路径（main.rs 调用）
pub fn set_launch_vault_arg(path: Option<String>) {
    if let Ok(mut guard) = LAUNCH_VAULT_ARG.lock() {
        *guard = path;
    }
}

/// 2.3.0 修复（Mutex 中毒恢复）：任何命令在持有锁期间 panic 会使锁永久中毒，
/// 后续所有命令都返回「内部错误」直到重启。这里从中毒锁中恢复出 guard 继续使用
/// （锁内的 Vault 值本身并未损坏，panic 只发生在操作执行中）。
fn lock_vault<'a>(state: &'a AppState) -> Result<std::sync::MutexGuard<'a, Option<Vault>>, String> {
    match state.vault.lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => Ok(poisoned.into_inner()),
    }
}

fn lock_cooldown<'a>(
    state: &'a AppState,
) -> Result<std::sync::MutexGuard<'a, Vec<(&'static str, Instant)>>, String> {
    match state.auth_failures.lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => Ok(poisoned.into_inner()),
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            vault: Mutex::new(None),
            auth_failures: Mutex::new(Vec::new()),
        }
    }

    /// 2.8.2：轻量查询保险柜是否打开（空闲锁看门狗用，锁中毒可恢复）
    ///（空闲锁看门狗目前仅 Windows；非 Windows 平台允许 dead_code）
    /// 3.3.3（L-22 修复）：同时校验内部 is_open() —— 改密升级/碎片整理回滚
    /// 失败时 Vault 内部 file=None 而 guard 仍是 Some，旧实现会谎报「已打开」。
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn vault_open(&self) -> bool {
        let open = |g: &Option<Vault>| g.as_ref().is_some_and(|v| v.is_open());
        match self.vault.lock() {
            Ok(g) => open(&g),
            Err(p) => open(&p.into_inner()),
        }
    }

    /// 检查认证冷却（3.3.3 M-01：按用途独立、只针对真正的失败记录）
    fn check_auth_cooldown(&self, purpose: &'static str) -> Result<(), String> {
        let guard = lock_cooldown(self)?;
        if let Some((_, t)) = guard.iter().rev().find(|(p, _)| *p == purpose) {
            if t.elapsed() < Duration::from_secs(3) {
                return Err("请稍后再试（冷却中）".into());
            }
        }
        Ok(())
    }

    /// 记录一次真正的口令认证失败（3.3.3 M-01：仅失败路径调用）
    fn record_auth_failure(&self, purpose: &'static str) {
        if let Ok(mut guard) = lock_cooldown(self) {
            guard.push((purpose, Instant::now()));
            if guard.len() > 64 {
                guard.remove(0);
            }
        }
    }
}

/// 包装闭包，捕获 panic 防止闪退
fn catch<R, F: FnOnce() -> Result<R, String>>(label: &str, f: F) -> Result<R, String> {
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(e) => {
            let msg = if let Some(s) = e.downcast_ref::<String>() {
                s.clone()
            } else if let Some(s) = e.downcast_ref::<&str>() {
                s.to_string()
            } else {
                format!("{:?}", e)
            };
            // 2.8.2（I1）：panic 载荷只写日志（落文件日志），不回传 WebView ——
            // 内部路径等细节不再直达渲染层
            log::error!("[LynVault] PANIC in {}: {}", label, msg);
            Err(format!("内部错误 ({}): 操作失败，详情已记录日志", label))
        }
    }
}

/// 2.4.1 新增（P0-1）：把重 I/O 命令丢到阻塞线程池执行，避免冻结 UI 主线程。
/// 闭包在阻塞线程中拿到 AppState 引用（锁语义与旧同步命令完全一致）。
/// 3.0.0（优化1）：构造节流（≥100ms 一次）的文件级进度回调 ——
/// 闭包内直接向 WebView 发事件；复用完整性体检的节流策略。
fn make_progress_fn(
    event: &'static str,
    done_key: &'static str,
    total_key: &'static str,
) -> impl Fn(usize, usize) {
    let last = std::cell::Cell::new(Instant::now() - Duration::from_millis(200));
    move |done: usize, total: usize| {
        if last.get().elapsed() >= Duration::from_millis(100) {
            last.set(Instant::now());
            // json! 的键用括号表达式 —— 裸标识符会被当作字段名简写
            let _ = crate::bridge::emit(
                event,
                serde_json::json!({ (done_key): done, (total_key): total }),
            );
        }
    }
}

/// 3.2.0：Tauri 的 async_runtime::spawn_blocking 由自封 RPC 分发器替代 ——
/// 每条命令在工作线程执行（不占 UI 线程），此处保留原 catch 包装与签名形状。
async fn run_blocking<T, F>(state: &Arc<AppState>, label: &str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&AppState) -> Result<T, String> + Send + 'static,
{
    catch(label, || f(state))
}

// ───────────────── 保险柜生命周期 ─────────────────

pub async fn create_vault(
    state: Arc<AppState>,
    path: String,
    mut password: String,
    key_file_path: Option<String>,
    token: Option<String>,
    // 3.3.1：新建时勾选「使用文件密钥」选中的二次密钥文件（可选）
    file_key_path: Option<String>,
    file_key_token: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "create_vault", move |state| {
        // 2.8.1：冷却检查移入内层闭包 —— 旧实现它在零化作用域之外 `?` 提前返回，
        // 密码未经 zeroize 就被丢弃
        let result: Result<(), String> = (|| {
            state.check_auth_cooldown("vault")?;
            // 3.0.0（M-1）：UNC / 设备路径守卫
            ensure_local_path(&path)?;
            // 3.0.0（H-1 审计修复）：必须凭后端对话框令牌 —— 被攻陷的 WebView
            // 此前可绕过保存对话框的确认直接清零任意可写文件（与「读任意文件
            // 进柜」对称的破坏性原语）。
            // 3.0.1（F12 修复）：令牌要求**无条件** —— 旧实现只对「目标已存在」
            // 分支核验，WebView 可在无原生确认的情况下于任意可写路径创建新文件
            //（新文件走 create_new 不会覆盖，但属于免确认的文件创建原语）。
            // 前端本就总是先经 dialog_pick_save 取令牌，对正常流程零影响。
            // 3.3.0（V-03）：密码长度与密钥文件加载先于令牌消费 —— 短密码/密钥
            // 文件错误时前端保留密码框重试，不得把用户亲手选择的保存令牌烧掉
            if password.chars().count() < 12 {
                return Err("密码长度至少 12 位".into());
            }
            let key_data = load_key_file(&key_file_path)?;
            // 3.3.1：勾选「使用文件密钥」时，先核验文件密钥的原生对话框令牌，
            // 再消费保险柜保存令牌 —— 避免令牌错误留下未启用二因子的孤儿柜。
            let fk_path = match file_key_path {
                Some(p) => {
                    let fk_token = file_key_token.as_deref().ok_or("缺少文件密钥对话框令牌")?;
                    verify_dialog_paths(fk_token, std::slice::from_ref(&p))?;
                    Some(p)
                }
                None => None,
            };
            let created: Result<(), String> = (|| {
                let token = token
                    .as_deref()
                    .ok_or("缺少对话框令牌（请通过「新建保险柜」对话框选择位置）")?;
                verify_dialog_paths(token, std::slice::from_ref(&path))?;
                let dest = Path::new(&path);
                // 3.3.3（M-03 修复）：目标已是保险柜文件时提前拒绝（与
                // Vault::create 的覆盖防线一致）
                if dest.exists() && vault_core::is_vault_file(dest) {
                    return Err(
                        "目标路径已存在一个保险柜文件，拒绝覆盖（请选择其他位置或先手动删除）"
                            .into(),
                    );
                }
                // 3.3.3（M-03 修复）：原子化「创建 + 启用二因子」—— 先在**同目录
                // 随机临时文件**中完整创建并启用 2FA，全部成功落盘后再替换到用户
                // 选定路径；任何失败路径都擦除并删除临时文件，磁盘上不再遗留
                // 「仅口令可开、完全未启用二因子」的孤儿柜。文件密钥响应在启用前
                // 先做可读性预检，减少进入创建流程后的失败面。
                use rand::RngCore;
                let mut nb = [0u8; 8];
                rand::rngs::OsRng.fill_bytes(&mut nb);
                let hex: String = nb.iter().map(|b| format!("{:02x}", b)).collect();
                let tmp_path = dest
                    .parent()
                    .unwrap_or(Path::new("."))
                    .join(format!(".lynvault-new-{}.lyt", hex));
                let mut vault = Vault::default();
                let setup: Result<Option<Zeroizing<[u8; 20]>>, String> = (|| {
                    vault
                        .create(&tmp_path, &password, key_data.as_deref())
                        .map_err(|e| e.to_string())?;
                    let fk_resp = match fk_path {
                        Some(ref p) => {
                            let meta = std::fs::metadata(p)
                                .map_err(|e| format!("文件密钥不可读: {}", e))?;
                            if !meta.is_file() {
                                return Err("文件密钥不可用（不是普通文件）".into());
                            }
                            let salt =
                                vault.file_key_challenge_salt().map_err(|e| e.to_string())?;
                            let resp = compute_file_key_response(p, &salt)?;
                            // 3.3.1：复用既有 enable_file_key_2fa 头部重包机制启用二因子
                            vault
                                .enable_file_key_2fa(&password, key_data.as_deref(), &resp)
                                .map_err(|e| e.to_string())?;
                            Some(resp)
                        }
                        None => None,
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
                // 替换到用户选定路径（覆盖已在保存对话框确认过的旧文件）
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
                    .open_and_authenticate(dest, &password, key_data.as_deref(), fk_resp.as_deref())
                    .map_err(|e| e.to_string())?;
                let mut guard = lock_vault(state)?;
                // 3.0.1（#11 修复）：顶替已打开会话前先正常关闭旧会话并作废
                // 媒体令牌 —— 与 open_vault 的 L-10/F16 不变量对齐（旧实现直接
                // 覆盖：缓冲审计丢失、媒体令牌串会话）
                if let Some(ref mut old) = *guard {
                    old.close();
                }
                *guard = Some(vault);
                match fk_resp {
                    Some(resp) => set_session_file_key_response(resp),
                    None => clear_session_file_key_response(),
                }
                // 2.8.0：保险柜已打开 → 启动剪贴板保护（开柜期间即时清空）
                crate::clipboard_guard::start();
                // 3.3.3（M-17 修复）：新会话作废旧媒体令牌 —— 旧实现只有注释
                // 没有调用，旧令牌在 15 分钟有效期内可跨柜读取同名 vpath
                clear_media_tokens();
                Ok(())
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            created
        })();
        password.as_mut_str().zeroize();
        result
    })
    .await
}

/// 3.2.0：从用户通过原生对话框选定的文件派生 20 字节二次密钥响应。
/// 响应一律由后端在用点现场计算 —— WebView 不接触响应字节，也不可直接指定
/// 任意文件路径（必须携带对话框一次性令牌，见 verify_dialog_paths）。
/// 3.2.0：pub(crate) —— 备用 GUI 解锁流程进程内直调（响应仍不出后端）
pub(crate) fn compute_file_key_response(
    path: &str,
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 20]>, String> {
    crate::file_key::file_key_response(path, salt)
}

pub async fn open_vault(
    state: Arc<AppState>,
    path: String,
    mut password: String,
    key_file_path: Option<String>,
    use_file_key: Option<bool>,
    file_key_path: Option<String>,
    file_key_token: Option<String>,
) -> Result<usize, String> {
    run_blocking(&state, "open_vault", move |state| {
        // 2.8.1：冷却检查移入内层（同 create_vault，覆盖密码零化）
        let result: Result<usize, String> = (|| {
            state.check_auth_cooldown("vault")?;
            // 3.0.0（M-1）：UNC / 设备路径守卫
            ensure_local_path(&path)?;
            // 3.0.1（#7 修复，对齐 get_lock_info 的 F9）：扩展名门 —— 非法
            // 扩展名直接拒绝，与「口令错误」不可区分
            let lower = path.to_ascii_lowercase();
            if !lower.ends_with(".lyt") && !lower.ends_with(".vault") {
                return Err("密码或密钥文件不正确，或保险柜文件不可用".into());
            }
            let key_data = load_key_file(&key_file_path)?;
            // 3.2.0：前端只声明意图（useFileKey）+ 对话框令牌选中的文件路径，
            // 20 字节响应由后端现场从文件内容派生，不经 WebView 传输
            let opened: Result<usize, String> = (|| {
                // 3.0.1（#7 修复）：非口令类错误统一泛化 —— 旧实现可区分
                // 「不存在 / 坏 magic / 过短 / 版本不支持」，是被攻陷 WebView
                // 的免认证本地文件枚举 oracle。口令类结果（密码错误 / 锁定）
                // 保持可区分；具体失败原因只进后端日志。
                let fk_resp = match use_file_key {
                    Some(true) => {
                        let fk_path = file_key_path.as_deref().ok_or("未选择文件密钥")?;
                        let fk_token = file_key_token.as_deref().ok_or("缺少文件密钥对话框令牌")?;
                        verify_dialog_paths(fk_token, &[fk_path.to_string()])?;
                        let salt = vault_core::read_vault_file_key_salt(Path::new(&path))
                            .map_err(|e| format!("读取文件密钥挑战盐失败：{}", e))?;
                        Some(compute_file_key_response(fk_path, &salt)?)
                    }
                    _ => None,
                };
                let mut vault = Vault::default();
                let idx = match vault.open_and_authenticate(
                    Path::new(&path),
                    &password,
                    key_data.as_deref(),
                    fk_resp.as_deref(),
                ) {
                    Ok(i) => i,
                    Err(e) => {
                        let (generic, is_auth_failure) = match e {
                            vault_core::VaultError::AuthFailed => {
                                ("密码或密钥文件不正确".to_string(), true)
                            }
                            vault_core::VaultError::Locked => (
                                "保险柜已锁定（连续失败次数过多），请稍后再试".to_string(),
                                true,
                            ),
                            vault_core::VaultError::AlreadyOpen => {
                                ("保险柜已打开".to_string(), false)
                            }
                            _ => (
                                "密码或密钥文件不正确，或保险柜文件不可用".to_string(),
                                false,
                            ),
                        };
                        log::warn!("open_vault 失败（细节仅入日志）: {}", e);
                        // 3.3.3（M-01 修复）：只有真正的口令认证失败才触发冷却；
                        // 3.3.3（M-02 修复）：失败分支不再清空会话文件密钥响应 ——
                        // 此处 `state.vault` 尚未被替换，旧柜 A 的会话响应被清空
                        // 会让用户此后对柜 A 的改密/二因子操作全部报错。
                        if is_auth_failure {
                            state.record_auth_failure("vault");
                        }
                        return Err(generic);
                    }
                };
                let mut guard = lock_vault(state)?;
                // 3.0.0（L-10 审计修复）：顶替已打开会话前先正常关闭旧会话 ——
                // 旧实现直接覆盖，旧 Vault 走 Drop 只清密钥不落盘，
                // 自上次 save_index 之后的审计条目静默丢失
                if let Some(ref mut old) = *guard {
                    old.close();
                }
                *guard = Some(vault);
                // 3.2.0：仅当本次确实提供了文件密钥时保留会话响应；否则清零
                match fk_resp {
                    Some(resp) => set_session_file_key_response(resp),
                    None => clear_session_file_key_response(),
                }
                // 2.8.0：保险柜已打开 → 启动剪贴板保护（开柜期间即时清空）
                crate::clipboard_guard::start();
                // 3.0.0（优化2）：新会话作废旧媒体令牌
                clear_media_tokens();
                Ok(idx)
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            opened
        })();
        password.as_mut_str().zeroize();
        result
    })
    .await
}

pub async fn close_vault(state: Arc<AppState>) -> Result<(), String> {
    run_blocking(&state, "close_vault", move |state| {
        let mut guard = lock_vault(state)?;
        if let Some(v) = guard.as_mut() {
            v.close(); // 2.4.1：清理索引缓存 + 审计补落盘，再释放会话
        }
        *guard = None;
        // 3.3.3（M-17）：统一会话收尾（剪贴板守护 / 文件密钥响应 / 媒体令牌 /
        // 内容搜索代次）
        cleanup_session_extras();
        // 3.3.3（H-04）：关柜时清扫遗留的拖出临时明文目录
        sweep_drag_dirs();
        Ok(())
    })
    .await
}

// ───────────────── 文件浏览 ─────────────────

/// 2.4.1（P1-16）：返回结构化数组而非手工序列化的 JSON 字符串。
/// 2.8.1（性能）：改用 vault-core 的只读索引借用（免整索引克隆）+ 类型化
/// struct 序列化（比逐项 serde_json::json! 构造 Map 便宜一个量级）。
#[derive(serde::Serialize)]
pub struct ListItem {
    pub name: String,
    pub vpath: String,
    #[serde(rename = "type")]
    pub item_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

pub async fn list_folder(state: Arc<AppState>, folder: String) -> Result<Vec<ListItem>, String> {
    run_blocking(&state, "list_folder", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;

        // 2.3.0 修复：归一化目录参数（去掉结尾 '/'，根目录保持 "/"），
        // 避免用户在路径框输入 "dir/" 时返回空列表
        // 2.5.1 修复：改用 Index::normalize_vpath 统一归一化 —— 旧实现只去掉
        // 结尾 '/'，路径框输入 "foo//bar"、"///" 等仍会因不匹配返回空列表，
        // 与其他模块（导入/删除/提取）的归一化规则不一致
        let folder_norm = vault_core::Index::normalize_vpath(&folder)
            .filter(|p| vault_core::Index::validate_vpath(p))
            .ok_or_else(|| "无效的目录路径".to_string())?;

        let index = vault.index_ref().map_err(|e| e.to_string())?;

        let mut items: Vec<ListItem> = Vec::new();

        for vpath in index.folders.keys() {
            if vpath.is_empty() || *vpath == "/" {
                continue;
            }
            let parent = vpath.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            let display_parent = if parent.is_empty() { "/" } else { parent };
            if display_parent == folder_norm {
                let name = vpath.rsplit_once('/').map(|(_, n)| n).unwrap_or(vpath);
                if !name.is_empty() {
                    items.push(ListItem {
                        name: name.to_string(),
                        vpath: vpath.clone(),
                        item_type: "folder",
                        size: None,
                    });
                }
            }
        }

        for (vpath, meta) in &index.files {
            let dir = vpath.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            let display_dir = if dir.is_empty() { "/" } else { dir };
            if display_dir == folder_norm {
                items.push(ListItem {
                    name: meta.name.clone(),
                    vpath: vpath.clone(),
                    item_type: "file",
                    size: Some(meta.size),
                });
            }
        }

        items.sort_by(|a, b| {
            if a.item_type == b.item_type {
                a.name.cmp(&b.name)
            } else if a.item_type == "folder" {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        });

        Ok(items)
    })
    .await
}

// ───────────────── 3.3.0：随机密钥文件生成 ─────────────────

/// 3.3.0：弹出原生「保存随机密钥文件」对话框，路径登记为一次性令牌。
pub async fn dialog_pick_key_file_save() -> Result<serde_json::Value, String> {
    catch("dialog_pick_key_file_save", || {
        let picked = rfd::FileDialog::new()
            .set_title("保存随机文件密钥（二次密钥）")
            .add_filter("密钥文件", &["key"])
            .set_file_name("lynvault-key.key")
            .save_file();
        match picked {
            Some(p) => {
                let s = p.to_string_lossy().into_owned();
                let token = register_dialog_paths(vec![s.clone()])?;
                Ok(serde_json::json!({ "token": token, "paths": [s] }))
            }
            None => Ok(serde_json::json!({ "token": serde_json::Value::Null, "paths": [] })),
        }
    })
}

/// 3.3.0：用 OsRng 生成 64 字节随机文件密钥并原子写入目标路径。
/// 目标路径必须来自对话框令牌（`dialog_pick_key_file_save`）；写临时文件 →
/// fsync → rename，临时名随机且独占创建；Unix 权限 0600；文件夹不落日志。
pub(crate) fn write_key_file(path: &str) -> Result<(), String> {
    use rand::RngCore;
    ensure_local_path(path)?;
    let target = Path::new(path);
    if target.is_dir() {
        return Err("目标路径是目录，无法写入密钥文件".into());
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("无效的密钥文件路径")?;
    if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
        if name.is_empty() {
            return Err("无效的密钥文件路径".into());
        }
    } else {
        return Err("无效的密钥文件路径".into());
    }
    if !parent.is_dir() {
        return Err("目标目录不存在".into());
    }
    let mut key = zeroize::Zeroizing::new([0u8; 64]);
    rand::rngs::OsRng.fill_bytes(key.as_mut());
    // 3.3.0（V-32）：复用共享加固原子写入（临时文件 + fsync + rename）
    crate::secure_fs::write_atomic(target, key.as_ref())
        .map_err(|e| format!("保存密钥文件失败: {}", e))
}

/// 3.3.0：核验保存令牌后生成随机密钥文件；返回 { path, token }（新令牌可直接
/// 传给 enable_file_key_2fa，免去用户再次手工选择刚生成的文件）。
pub async fn generate_key_file(
    token: Option<String>,
    path: String,
) -> Result<serde_json::Value, String> {
    catch("generate_key_file", || {
        let token = token.ok_or("缺少对话框令牌（请通过保存对话框选择位置）")?;
        verify_dialog_paths(&token, std::slice::from_ref(&path))?;
        write_key_file(&path)?;
        let fresh = register_dialog_paths(vec![path.clone()])?;
        Ok(serde_json::json!({ "path": path, "token": fresh }))
    })
}

// ───────────────── 3.3.0：导入后擦除源文件 ─────────────────

/// 仅对「成功导入并已落盘」的源路径调用 DoD 7-pass 擦除。
/// 仅普通文件：符号链接 / 目录 / 特殊文件 / 远程路径一律跳过并给出告警；
/// 擦除失败只返回告警，不影响已入库数据。
pub(crate) fn wipe_imported_files(paths: &[String]) -> (usize, Vec<String>) {
    let mut wiped = 0usize;
    let mut warnings: Vec<String> = Vec::new();
    for p in paths {
        if crate::single_instance::is_remote_or_device_path(p) {
            warnings.push(format!("跳过远程/设备路径: {}", p));
            continue;
        }
        let path = Path::new(p);
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_file() => {}
            Ok(_) => {
                warnings.push(format!("跳过非普通文件: {}", p));
                continue;
            }
            Err(e) => {
                warnings.push(format!("无法读取源文件状态 {}: {}", p, e));
                continue;
            }
        }
        match vault_core::wipe::dod_erase(path, None) {
            Ok(()) => wiped += 1,
            Err(e) => warnings.push(format!("擦除失败 {}: {}", p, e)),
        }
    }
    (wiped, warnings)
}

/// 自底向上移除源目录树中的空目录（仅 `remove_dir`，目录非空即失败保留；
/// 不跟随符号链接、不删除任何文件）。返回移除的目录数。
pub(crate) fn cleanup_empty_source_dirs(root: &Path) -> usize {
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return 0;
    };
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
        return 0;
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        dirs.push(d);
        for ent in rd.flatten() {
            let p = ent.path();
            if let Ok(m) = std::fs::symlink_metadata(&p) {
                if m.file_type().is_dir() && !m.file_type().is_symlink() {
                    stack.push(p);
                }
            }
        }
    }
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    let mut removed = 0usize;
    for d in dirs {
        if std::fs::remove_dir(&d).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 导入后擦除的总入口：文件擦除 + 源目录空目录清理（仅设置开启时调用）。
pub(crate) fn wipe_after_import(
    files: &[String],
    folder_roots: &[String],
) -> (usize, usize, Vec<String>) {
    let (wiped, mut warnings) = wipe_imported_files(files);
    let mut removed_dirs = 0usize;
    for root in folder_roots {
        if crate::single_instance::is_remote_or_device_path(root) {
            continue;
        }
        removed_dirs += cleanup_empty_source_dirs(Path::new(root));
    }
    if !warnings.is_empty() && warnings.len() > 20 {
        let extra = warnings.len() - 20;
        warnings.truncate(20);
        warnings.push(format!("…… 其余 {} 条告警已省略", extra));
    }
    (wiped, removed_dirs, warnings)
}

// ───────────────── 文件导入 ─────────────────

// 2.7.1：移除死命令 `import_file` / `extract_file` —— 自 2.4.1 批量路径上线后
// 无前端调用方，且后者硬编码 overwrite=true（静默覆盖语义），留着是无调用方
// 约束的危险默认值。批量入口：import_files_batch / extract_files。
//
// 2.8.2（H2）：导入类命令的路径必须来自后端对话框令牌 —— 命令同时接收
// `token` 与路径列表，核验「令牌有效 + 逐条一致」后消费令牌。被 XSS 攻陷的
// WebView 直接 invoke 导入命令并把任意用户可读文件（.ssh、浏览器 Cookies）
// 灌进已解锁保险柜的路径已被封死。

/// 2.8.2（H2）：弹出原生多选文件对话框，所选路径登记为一次性令牌。
/// 3.2.0：改走 rfd 阻塞 API，由 RPC 分发器的工作线程调用（不占 UI 线程）。
pub async fn dialog_pick_files() -> Result<serde_json::Value, String> {
    catch("dialog_pick_files", || {
        let picked = rfd::FileDialog::new()
            .add_filter("所有文件", &["*"])
            .pick_files();
        match picked {
            Some(paths) if !paths.is_empty() => {
                let strs: Vec<String> = paths
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                let token = register_dialog_paths(strs.clone())?;
                Ok(serde_json::json!({ "token": token, "paths": strs }))
            }
            _ => Ok(serde_json::json!({ "token": serde_json::Value::Null, "paths": [] })),
        }
    })
}

/// 2.8.2（H2）：弹出原生目录对话框，所选目录登记为一次性令牌
pub async fn dialog_pick_folder() -> Result<serde_json::Value, String> {
    catch("dialog_pick_folder", || {
        let picked = rfd::FileDialog::new().set_title("选择文件夹").pick_folder();
        match picked {
            Some(p) => {
                let s = p.to_string_lossy().into_owned();
                let token = register_dialog_paths(vec![s.clone()])?;
                Ok(serde_json::json!({ "token": token, "paths": [s] }))
            }
            None => Ok(serde_json::json!({ "token": serde_json::Value::Null, "paths": [] })),
        }
    })
}

/// 3.0.0（H-1 审计修复）：后端弹出「保存保险柜」对话框，所选路径登记为
/// 一次性令牌 —— create_vault 的覆盖分支（目标已存在）必须凭此令牌放行，
/// 封死「被攻陷的 WebView 直接 invoke create_vault 清零任意可写文件」的
/// 破坏性原语（保存对话框的用户确认因此不可绕过）。
pub async fn dialog_pick_save() -> Result<serde_json::Value, String> {
    catch("dialog_pick_save", || {
        let picked = rfd::FileDialog::new()
            .add_filter("LynVault 保险柜", &["lyt"])
            .add_filter("LynVault 保险柜（旧版）", &["vault"])
            .set_file_name("新建保险柜.lyt")
            .save_file();
        match picked {
            Some(p) => {
                let p = p.to_string_lossy().into_owned();
                let token = register_dialog_paths(vec![p.clone()])?;
                Ok(serde_json::json!({ "token": token, "paths": [p] }))
            }
            None => Ok(serde_json::json!({ "token": serde_json::Value::Null, "paths": [] })),
        }
    })
}

/// 3.2.0：弹出原生「选择文件密钥」对话框，所选文件路径登记为一次性令牌。
/// 开柜与启用二因子均须凭此令牌使用路径，防止被攻陷的 WebView 直接指定
/// 任意本地文件作为二次密钥（任意文件读取 / 离线猜测预言机）。
pub async fn dialog_pick_file_key() -> Result<serde_json::Value, String> {
    catch("dialog_pick_file_key", || {
        let picked = rfd::FileDialog::new()
            .set_title("选择文件密钥（二次密钥）")
            .add_filter("所有文件", &["*"])
            .pick_file();
        match picked {
            Some(p) => {
                let s = p.to_string_lossy().into_owned();
                let token = register_dialog_paths(vec![s.clone()])?;
                Ok(serde_json::json!({ "token": token, "paths": [s] }))
            }
            None => Ok(serde_json::json!({ "token": serde_json::Value::Null, "paths": [] })),
        }
    })
}

/// 3.3.3：把拖放路径分流为 (普通文件, 目录, 错误, 保险柜文件)。
/// check_import_conflicts（预检）与 import_dropped_paths（实际导入）共用同一分流，
/// 保证弹窗列出的冲突与真正导入的目标集合一致。
fn split_dropped_paths(paths: Vec<String>) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let (vault_files, normal_paths): (Vec<String>, Vec<String>) =
        paths.into_iter().partition(|p| {
            let path = Path::new(p);
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.eq_ignore_ascii_case("lyt") || s.eq_ignore_ascii_case("vault"))
                .unwrap_or(false);
            ext && !crate::single_instance::is_remote_or_device_path(p)
                && vault_core::is_vault_file(path)
        });
    let mut dir_paths = Vec::new();
    let mut file_paths = Vec::new();
    let mut errors = Vec::new();
    for p in normal_paths {
        let path = Path::new(&p);
        if path.is_dir() {
            dir_paths.push(p);
        } else if path.is_file() {
            file_paths.push(p);
        } else {
            errors.push(format!("跳过 '{}': 不是有效文件或目录", p));
        }
    }
    (file_paths, dir_paths, errors, vault_files)
}

/// 3.3.3：导入前预检重复文件冲突，供前端弹窗询问「覆盖 / 跳过 / 取消」。
/// 预检不消费对话框 / 拖放令牌；仅当确有冲突时签发一次性覆盖确认令牌，
/// 与后续导入命令的 source_paths + dest_base + conflicts 逐条绑定。
pub async fn check_import_conflicts(
    state: Arc<AppState>,
    paths: Vec<String>,
    dest_base: String,
    mode: String,
    token: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "check_import_conflicts", move |state| {
        let guard = lock_vault(state)?;
        let vault = guard.as_ref().ok_or("保险柜未打开")?;
        let conflicts = match mode.as_str() {
            "files" => {
                let t = token.ok_or("缺少对话框令牌")?;
                let registered = peek_dialog_paths(&t)?;
                if paths.is_empty() || registered != paths {
                    return Err("传入路径与对话框登记不一致".to_string());
                }
                vault
                    .import_files_conflicts(&paths, &dest_base)
                    .map_err(|e| e.to_string())?
            }
            "folder" => {
                let t = token.ok_or("缺少对话框令牌")?;
                let registered = peek_dialog_paths(&t)?;
                if paths.len() != 1 || registered != paths {
                    return Err("传入路径与对话框登记不一致".to_string());
                }
                vault
                    .import_folder_conflicts(Path::new(&paths[0]), &dest_base)
                    .map_err(|e| e.to_string())?
            }
            "dropped" => {
                peek_dropped_paths_matches(&paths)?;
                let (file_paths, dir_paths, _errors, _vault_files) =
                    split_dropped_paths(paths.clone());
                let mut all = vault
                    .import_files_conflicts(&file_paths, &dest_base)
                    .map_err(|e| e.to_string())?;
                for d in &dir_paths {
                    all.extend(
                        vault
                            .import_folder_conflicts(Path::new(d), &dest_base)
                            .map_err(|e| e.to_string())?,
                    );
                }
                all.sort();
                all.dedup();
                all
            }
            _ => return Err("无效的冲突预检模式".into()),
        };
        let overwrite_token = if conflicts.is_empty() {
            None
        } else {
            Some(register_conflict_approval(
                paths.clone(),
                dest_base.clone(),
                conflicts.clone(),
            )?)
        };
        Ok(serde_json::json!({
            "conflicts": conflicts,
            "overwriteToken": overwrite_token,
        }))
    })
    .await
}

/// 解析导入命令的冲突处理策略并按需核验一次性覆盖确认令牌
fn resolve_import_policy(
    conflict_action: Option<&str>,
    overwrite_token: Option<&str>,
    paths: &[String],
    dest_base: &str,
    conflicts: &[String],
) -> Result<vault_core::ImportConflictPolicy, String> {
    match conflict_action {
        Some("skip") => Ok(vault_core::ImportConflictPolicy::Skip),
        Some("overwrite") => {
            let token = overwrite_token.ok_or("缺少覆盖确认令牌")?;
            verify_conflict_approval(token, paths, dest_base, conflicts)?;
            Ok(vault_core::ImportConflictPolicy::Overwrite)
        }
        None | Some("reject") => Ok(vault_core::ImportConflictPolicy::Reject),
        _ => Err("无效的冲突处理策略".into()),
    }
}

/// 2.4.1 新增（P0-2）：批量导入文件。
/// 单次索引加密落盘替代 N 次（旧版前端循环 import_file 时每个文件都全量重写索引 + 10 次 fsync）。
/// 返回 { ok, fail, errors } 供前端展示结果（2.8.2：失败明细真实可达）。
pub async fn import_files_batch(
    state: Arc<AppState>,
    token: Option<String>,
    src_paths: Vec<String>,
    dest_base: String,
    conflict_action: Option<String>,
    overwrite_token: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "import_files_batch", move |state| {
        // 2.8.2（H2）：令牌核验（消费式）
        let token = token.ok_or("缺少对话框令牌（请通过「导入文件」对话框选择）")?;
        verify_dialog_paths(&token, &src_paths)?;
        let policy = {
            let guard = lock_vault(state)?;
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            let conflicts = vault
                .import_files_conflicts(&src_paths, &dest_base)
                .map_err(|e| e.to_string())?;
            resolve_import_policy(
                conflict_action.as_deref(),
                overwrite_token.as_deref(),
                &src_paths,
                &dest_base,
                &conflicts,
            )?
        };
        // 3.3.0：导入期间持锁，擦除源文件放到释放保险柜锁之后（7-pass 可能很慢，
        // 不能阻塞其他命令）；仅擦除成功导入的普通文件。
        let report = {
            let mut guard = lock_vault(state)?;
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            vault
                .import_files_batch_report_with_policy(
                    &src_paths,
                    &dest_base,
                    Some(&make_progress_fn(
                        "import-progress",
                        "filesDone",
                        "filesTotal",
                    )),
                    None,
                    policy,
                )
                .map_err(|e| e.to_string())?
        };
        let mut wiped = 0usize;
        let mut wipe_dirs = 0usize;
        let mut wipe_warnings: Vec<String> = Vec::new();
        if crate::settings::load_effective().wipe_source_after_import && !report.imported.is_empty()
        {
            let (w, d, warns) = wipe_after_import(&report.imported, &[]);
            wiped = w;
            wipe_dirs = d;
            wipe_warnings = warns;
        }
        Ok(serde_json::json!({
            "ok": report.ok,
            "fail": report.fail,
            "skippedConflicts": report.skipped_conflicts,
            "errors": report.errors,
            "wiped": wiped,
            "wipeDirs": wipe_dirs,
            "wipeWarnings": wipe_warnings,
        }))
    })
    .await
}

pub async fn import_folder(
    state: Arc<AppState>,
    token: Option<String>,
    src_folder: String,
    dest_base: String,
    conflict_action: Option<String>,
    overwrite_token: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "import_folder", move |state| {
        let token = token.ok_or("缺少对话框令牌（请通过「导入文件夹」对话框选择）")?;
        verify_dialog_paths(&token, std::slice::from_ref(&src_folder))?;
        let policy = {
            let guard = lock_vault(state)?;
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            let conflicts = vault
                .import_folder_conflicts(Path::new(&src_folder), &dest_base)
                .map_err(|e| e.to_string())?;
            resolve_import_policy(
                conflict_action.as_deref(),
                overwrite_token.as_deref(),
                std::slice::from_ref(&src_folder),
                &dest_base,
                &conflicts,
            )?
        };
        let report = {
            let mut guard = lock_vault(state)?;
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            vault
                .import_folder_report_with_policy(
                    Path::new(&src_folder),
                    &dest_base,
                    Some(&make_progress_fn(
                        "import-progress",
                        "filesDone",
                        "filesTotal",
                    )),
                    policy,
                )
                .map_err(|e| e.to_string())?
        };
        let mut wiped = 0usize;
        let mut wipe_dirs = 0usize;
        let mut wipe_warnings: Vec<String> = Vec::new();
        // 3.3.0（V-26）：即使导入的是空文件夹 / 仅空目录，也执行空源目录清理
        if crate::settings::load_effective().wipe_source_after_import {
            let roots = vec![src_folder.clone()];
            let (w, d, warns) = wipe_after_import(&report.imported_files, &roots);
            wiped = w;
            wipe_dirs = d;
            wipe_warnings = warns;
        }
        Ok(serde_json::json!({
            "ok": report.ok,
            "fail": report.fail,
            "skippedSymlinks": report.skipped,
            "skippedConflicts": report.skipped_conflicts,
            "errors": report.errors,
            "wiped": wiped,
            "wipeDirs": wipe_dirs,
            "wipeWarnings": wipe_warnings,
        }))
    })
    .await
}

/// 拖放导入：自动判断路径是文件还是文件夹，批量导入到 dest_base 下
/// 2.4.1（P1-16）：返回结构化对象 { summary, files, folders, errors? } 供前端提示安全删除源文件
/// 2.8.2（H2）：路径必须与主进程 on_window_event 记录的真实拖放载荷排序后
/// 完全一致 —— WebView 伪造的字符串不再被信任。
pub async fn import_dropped_paths(
    state: Arc<AppState>,
    paths: Vec<String>,
    dest_base: String,
    conflict_action: Option<String>,
    overwrite_token: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "import_dropped_paths", move |state| {
        // 3.0.0（R4）：先确认柜已打开再消费拖放载荷 —— 旧顺序在柜未开时白白
        // 焚毁一次性载荷，用户需要重新拖一次
        {
            let guard = lock_vault(state)?;
            if guard.is_none() {
                return Err("保险柜未打开".into());
            }
        }
        // 2.8.2（H2）：先核验再消费拖放载荷（冲突弹窗期间不焚毁）
        dropped_paths_match(&paths)?;
        let (file_paths, dir_paths, mut errors, vault_files) = split_dropped_paths(paths.clone());
        let policy = {
            let guard = lock_vault(state)?;
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            let mut conflicts = vault
                .import_files_conflicts(&file_paths, &dest_base)
                .map_err(|e| e.to_string())?;
            for d in &dir_paths {
                conflicts.extend(
                    vault
                        .import_folder_conflicts(Path::new(d), &dest_base)
                        .map_err(|e| e.to_string())?,
                );
            }
            conflicts.sort();
            conflicts.dedup();
            resolve_import_policy(
                conflict_action.as_deref(),
                overwrite_token.as_deref(),
                &paths,
                &dest_base,
                &conflicts,
            )?
        };
        take_dropped_paths_matches(&paths)?;
        let (imported_files, imported_folders, files_to_wipe, skipped_conflicts) = {
            let mut guard = lock_vault(state)?;
            let vault = guard.as_mut().ok_or("保险柜未打开")?;

            let mut imported_files: Vec<String> = Vec::new();
            let mut imported_folders: Vec<String> = Vec::new();
            let mut files_to_wipe: Vec<String> = Vec::new();
            let mut skipped_conflicts = 0usize;

            // 3.3.0：使用带成功清单的报告式导入 —— 擦除源文件仅针对成功项
            if !file_paths.is_empty() {
                match vault.import_files_batch_report_with_policy(
                    &file_paths,
                    &dest_base,
                    None,
                    None,
                    policy,
                ) {
                    Ok(report) => {
                        // 3.3.3（L-12 修复）：始终使用 report.imported 作为真实
                        // 导入清单 —— 旧实现 `if report.fail == 0 { imported_files
                        // = file_paths }` 在「全部因重名被 Skip（ok=0, fail=0）」
                        // 时把全部源路径当成已导入，前端提示「导入完成：N 个文件」
                        // 实际一个都没进柜。跳过数量由 skippedConflicts 单独反馈。
                        imported_files = report.imported.clone();
                        if report.fail > 0 {
                            errors.push(format!(
                                "文件批量导入：成功 {} 个，失败 {} 个",
                                report.ok, report.fail
                            ));
                            for e in &report.errors {
                                errors.push(format!("  {}", e));
                            }
                        }
                        skipped_conflicts += report.skipped_conflicts;
                        files_to_wipe.extend(report.imported);
                    }
                    Err(e) => errors.push(format!("文件批量导入失败: {}", e)),
                }
            }
            for p in &dir_paths {
                match vault.import_folder_report_with_policy(Path::new(p), &dest_base, None, policy)
                {
                    Ok(report) => {
                        imported_folders.push(p.clone());
                        files_to_wipe.extend(report.imported_files);
                        skipped_conflicts += report.skipped_conflicts;
                        if report.fail > 0 {
                            errors.push(format!("文件夹 '{}'：{} 个文件导入失败", p, report.fail));
                        }
                        if report.skipped > 0 {
                            errors.push(format!(
                                "文件夹 '{}'：跳过 {} 个符号链接（成功 {} 个）",
                                p, report.skipped, report.ok
                            ));
                        }
                    }
                    Err(e) => errors.push(format!("文件夹 '{}': {}", p, e)),
                }
            }
            (
                imported_files,
                imported_folders,
                files_to_wipe,
                skipped_conflicts,
            )
        };

        // 3.3.0：擦除源文件（默认关闭）—— 保险柜锁已释放，7-pass 不阻塞其他操作
        let mut wipe_dirs = 0usize;
        let mut wipe_warnings: Vec<String> = Vec::new();
        let mut wiped = 0usize;
        if crate::settings::load_effective().wipe_source_after_import
            && (!files_to_wipe.is_empty() || !imported_folders.is_empty())
        {
            let (w, d, warns) = wipe_after_import(&files_to_wipe, &imported_folders);
            wiped = w;
            wipe_dirs = d;
            wipe_warnings = warns;
        }

        let mut parts = Vec::new();
        if !imported_files.is_empty() {
            parts.push(format!("{} 个文件", imported_files.len()));
        }
        if !imported_folders.is_empty() {
            parts.push(format!("{} 个文件夹", imported_folders.len()));
        }
        let summary = if parts.is_empty() {
            "未导入任何内容".into()
        } else {
            format!("拖放导入完成：{}", parts.join("，"))
        };

        let mut result = serde_json::json!({
            "summary": summary,
            "files": imported_files,
            "folders": imported_folders,
            "skippedConflicts": skipped_conflicts,
            "wiped": wiped,
            "wipeDirs": wipe_dirs,
            "wipeWarnings": wipe_warnings,
        });
        // 2.4.1：把识别出的保险柜文件带回给前端（触发打开流程）
        if !vault_files.is_empty() {
            result["vault_files"] = serde_json::json!(vault_files);
        }
        if !errors.is_empty() {
            result["errors"] = serde_json::json!(errors);
            result["summary"] = serde_json::json!(format!(
                "{}\n以下项目导入失败：\n{}",
                summary,
                errors.join("\n")
            ));
        }
        Ok(result)
    })
    .await
}

// ───────────────── 文件提取 ─────────────────

/// 2.8.2（M7）：提取目标目录保护 —— 拒绝 Windows 目录、Program Files、
/// ProgramData、开始菜单子树（覆盖「启动文件夹持久化」原语）。
/// 目标先 canonicalize（剥 `\\?\`），再做大小写不敏感的带分隔符边界比较。
#[cfg(windows)]
fn reject_protected_dest(dest_folder: &Path) -> Result<(), String> {
    let canon = std::fs::canonicalize(dest_folder).map_err(|_| "目标目录无法访问".to_string())?;
    let s = canon
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase();

    // 系统级保护目录（含环境变量解析出的实际位置，避免系统盘非 C: 时漏判）
    let mut protected: Vec<String> = vec![r"c:\windows".to_string()];
    for var in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Ok(v) = std::env::var(var) {
            protected.push(v.trim_end_matches('\\').to_ascii_lowercase());
        }
    }
    // 开始菜单（当前用户 + 全用户）—— 覆盖「往启动文件夹放东西」的持久化原语
    if let Ok(appdata) = std::env::var("APPDATA") {
        protected.push(
            PathBuf::from(appdata)
                .join(r"Microsoft\Windows\Start Menu")
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_ascii_lowercase(),
        );
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        protected.push(
            PathBuf::from(pd)
                .join(r"Microsoft\Windows\Start Menu")
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_ascii_lowercase(),
        );
    }

    let within = |base: &str| s == base || s.starts_with(&format!("{}\\", base));
    for p in &protected {
        if within(p) {
            return Err(format!("目标目录位于受保护的系统位置（{}），已拒绝提取", p));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn reject_protected_dest(_dest_folder: &Path) -> Result<(), String> {
    Ok(())
}

/// 2.8.2：与保险柜同名的导出根目录名（check_extract_all_dest / extract_all_files
/// 共用，消除逐行复制的清洗逻辑）
fn export_stem(vault_path: &Path) -> String {
    let stem = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("LynVault_Export")
        .to_string();
    let safe_stem: String = stem
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        })
        .collect();
    if safe_stem.trim().is_empty() {
        "LynVault_Export".to_string()
    } else {
        safe_stem
    }
}

pub async fn extract_files(
    state: Arc<AppState>,
    vpaths: Vec<String>,
    token: Option<String>,
    dest_folder: String,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "extract_files", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        // 2.8.2（H2/M7）：目标目录必须来自后端对话框令牌 + 保护目录拒绝
        let token = token.ok_or("缺少对话框令牌（请通过「提取」对话框选择目标）")?;
        verify_dialog_paths(&token, std::slice::from_ref(&dest_folder))?;
        reject_protected_dest(Path::new(&dest_folder))?;
        // 2.3.0 修复：委托给 vault-core 批量提取（单次 load_index + extract_file_inner，
        // 避免对每个文件重复 load_index 的 O(n²) 退化）
        // 2.7.1 修复：失败数不再被静默丢弃 —— 旧实现只回传成功数且前端连它都
        // 不用，默认拒绝覆盖同名文件时整批失败也报「提取完成」
        let (ok, fail, errors) = vault
            .extract_files_batch(
                &vpaths,
                Path::new(&dest_folder),
                Some(&make_progress_fn(
                    "extract-progress",
                    "filesDone",
                    "filesTotal",
                )),
                None,
            )
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "ok": ok, "fail": fail, "errors": errors }))
    })
    .await
}

/// 3.3.3：从列表直接拖拽文件 / 文件夹到系统资源管理器等目标。
/// 把所选条目提取到独立私有临时目录后，调用 Windows 原生 OLE 拖放（CF_HDROP）。
///
/// 3.3.3（H-04 修复）：
/// - **授权**：必须先经 `begin_drag_export` 的**原生**确认框（不经过 WebView）
///   签发绑定本次拖出范围的短时令牌 —— 旧实现只凭 WebView 发来一组 vpaths
///   就静默把保险柜明文解密落盘，脚本注入等价于免确认明文导出原语；
/// - **清理**：全部收口到 RAII 清理守卫，错误分支同样走安全擦除（旧实现部分
///   错误分支只 remove_dir_all、read_dir 失败甚至完全不清理，已解密明文残留
///   可被取证恢复）；
/// - **存活窗口**：放弃「固定 1.2 秒后擦除」—— 目标程序延迟读取/后台复制时
///   明文会被半路覆写损坏。清理线程轮询「无外部句柄占用」后再擦除（上限 30s），
///   并把在途目录登记进 PENDING_DRAG_ROOTS，启动 / 关柜 / 锁柜时统一清扫
///   上次遗留（`sweep_drag_dirs`）。
#[cfg(windows)]
pub async fn start_extract_drag(
    state: Arc<AppState>,
    token: Option<String>,
    vpaths: Vec<String>,
) -> Result<serde_json::Value, String> {
    use std::sync::atomic::{AtomicBool, Ordering};

    static DRAG_ACTIVE: AtomicBool = AtomicBool::new(false);

    if vpaths.is_empty() || vpaths.len() > 256 {
        return Err("拖出项目数量无效（最多 256 项）".into());
    }
    // 3.3.3（H-04）：消费式核验原生确认令牌，且与本次拖出范围逐条绑定
    let token = token.ok_or("缺少拖出授权令牌（请先经原生确认框授权）")?;
    verify_drag_export_token(&token, &vpaths)?;
    if DRAG_ACTIVE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("上一次拖出尚未结束，请稍后再试".into());
    }
    struct ActiveGuard;
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            DRAG_ACTIVE.store(false, Ordering::SeqCst);
        }
    }
    let _active = ActiveGuard;

    use rand::RngCore;
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let suffix: String = nonce.iter().map(|x| format!("{:02x}", x)).collect();
    // 3.3.3（H-03 修复）：临时目录放在 %LOCALAPPDATA%\LynVault（用户私有 ACL
    // 域）而非可被重定向的 %TEMP%，目录名 128 位随机；创建后检查属性拒绝
    // 预置的目录重解析点。
    let base = drag_base_dir()?;
    std::fs::create_dir_all(&base).map_err(|e| format!("创建拖出基目录失败: {}", e))?;
    let root = base.join(format!("drag-{}-{}", std::process::id(), suffix));
    if root.exists() {
        return Err("临时拖出目录已存在（随机名冲突概率极低，请重试）".into());
    }
    std::fs::create_dir(&root).map_err(|e| format!("创建临时拖出目录失败: {}", e))?;
    if let Ok(meta) = std::fs::symlink_metadata(&root) {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                let _ = std::fs::remove_dir(&root);
                return Err("临时拖出目录被预置为链接/联接点，已拒绝".into());
            }
        }
        #[cfg(not(windows))]
        let _ = meta;
    }

    // 3.3.3（H-04）：RAII 清理守卫 —— 错误分支不再有「只删除不覆写」或
    // 「完全不清理」；panic unwind 同样被覆盖。成功路径在拖出返回后把清理
    // 责任移交后台线程（std::mem::forget 跳过 guard 的同步清理）。
    struct DragCleanupGuard(PathBuf);
    impl Drop for DragCleanupGuard {
        fn drop(&mut self) {
            secure_wipe_drag_dir(&self.0);
            PENDING_DRAG_ROOTS
                .lock()
                .map(|mut g| g.retain(|p| p != &self.0))
                .ok();
        }
    }
    PENDING_DRAG_ROOTS
        .lock()
        .map(|mut g| g.push(root.clone()))
        .ok();
    let _cleanup = DragCleanupGuard(root.clone());

    let extracted = {
        let mut guard = lock_vault(&state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        vault
            .extract_files_batch(&vpaths, &root, None, None)
            .map_err(|e| e.to_string())
    };
    if let Err(e) = extracted {
        return Err(e); // guard Drop 走安全擦除
    }
    let (ok, fail, errors) = extracted.unwrap();
    if ok == 0 {
        return Err("没有可拖出的文件（请检查所选项目）".into());
    }
    let top: Vec<PathBuf> = match std::fs::read_dir(&root) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
        Err(e) => {
            // guard Drop 仍会安全擦除 —— 不再有「? 直接跳过清理」的分支
            return Err(format!("读取临时拖出目录失败: {}", e));
        }
    };
    if top.is_empty() {
        return Err("没有可拖出的文件".into());
    }

    let status = crate::drag_out::run_drag_drop_sta(top);
    // 3.3.3（H-04）：清理移交后台线程 —— 轮询等待目标程序读完（上限 30s）；
    // 线程创建失败时同步清理兜底；无论如何 PENDING_DRAG_ROOTS 里的登记保证
    // 关柜 / 锁柜 / 下次启动的清扫兜底。
    let cleanup_root = root.clone();
    let spawned = std::thread::Builder::new()
        .name("lynvault-drag-cleanup".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_millis(1200));
            wait_drag_release(&cleanup_root, Duration::from_secs(30));
            secure_wipe_drag_dir(&cleanup_root);
            PENDING_DRAG_ROOTS
                .lock()
                .map(|mut g| g.retain(|p| p != &cleanup_root))
                .ok();
        });
    if spawned.is_err() {
        // 后台清理线程没起来：同步擦除（guard Drop 的重复擦除无副作用）
        secure_wipe_drag_dir(&root);
    }
    // 取消 guard 的同步清理责任（后台线程已接管）
    std::mem::forget(_cleanup);

    match status {
        Ok("dropped") => Ok(serde_json::json!({
            "ok": ok, "fail": fail, "status": "dropped", "errors": errors
        })),
        Ok(_) => Ok(serde_json::json!({
            "ok": 0, "fail": fail, "status": "cancelled", "errors": errors
        })),
        Err(e) => Err(e),
    }
}

/// 3.3.3（H-03/H-04）：拖出临时目录基座 —— %LOCALAPPDATA%\LynVault（用户
/// profile 私有 ACL），不可用时回退 %TEMP% 并记告警。
#[cfg(windows)]
fn drag_base_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            log::warn!("LOCALAPPDATA 不可用，拖出临时目录回退到 %TEMP%（ACL 隔离减弱）");
            std::env::temp_dir()
        });
    Ok(base.join("LynVault"))
}

/// 3.3.3（H-04）：在途拖出目录登记表 —— 清理线程异常时由启动/关柜/锁柜清扫兜底
#[cfg(windows)]
static PENDING_DRAG_ROOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// 3.3.3（H-04）：启动 / 关柜 / 锁柜时清扫遗留的拖出临时目录（含上次进程
/// 崩溃 / 关机遗留的明文）。单实例协议下并发实例的活跃拖出目录极少见，
/// 误清的代价只是那次拖出目标读取失败。
#[cfg(windows)]
pub fn sweep_drag_dirs() {
    let Ok(base) = drag_base_dir() else {
        return;
    };
    let Ok(rd) = std::fs::read_dir(&base) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let name_ok = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.starts_with("drag-"))
            .unwrap_or(false);
        if !name_ok {
            continue;
        }
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() && !ft.is_symlink() {
                secure_wipe_drag_dir(&p);
            }
        }
    }
    // 清理线程异常时的在途登记兜底
    if let Ok(mut g) = PENDING_DRAG_ROOTS.lock() {
        for p in g.drain(..) {
            secure_wipe_drag_dir(&p);
        }
    }
}

#[cfg(not(windows))]
pub fn sweep_drag_dirs() {}

/// 3.3.3（H-04）：非 Windows 平台无原生拖出 —— 授权入口与拖出本体一致地
/// 明确拒绝（bridge 的 RPC 分派表跨平台编译，缺此桩会使 Unix 构建失败）
#[cfg(not(windows))]
pub async fn begin_drag_export(_vpaths: Vec<String>) -> Result<String, String> {
    Err("当前平台不支持原生拖出，请使用「提取」按钮".into())
}

/// 3.3.3（H-04）：拖出授权令牌表（绑定本次拖出范围，用后即焚）
#[cfg(windows)]
static DRAG_EXPORT_TOKENS: Mutex<Vec<(String, Vec<String>, Instant)>> = Mutex::new(Vec::new());

/// 3.3.3（H-04）：首次拖出前的原生确认框（不经过 WebView），通过后签发
/// 绑定本次拖出范围的短时令牌。会话内确认过一次后不再重复弹窗。
#[cfg(windows)]
pub async fn begin_drag_export(vpaths: Vec<String>) -> Result<String, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static DRAG_EXPORT_CONFIRMED: AtomicBool = AtomicBool::new(false);

    if vpaths.is_empty() || vpaths.len() > 256 {
        return Err("拖出项目数量无效（最多 256 项）".into());
    }
    if !DRAG_EXPORT_CONFIRMED.load(Ordering::SeqCst) {
        let ok = crate::platform::confirm_drag_export(vpaths.len());
        if !ok {
            return Err("已取消拖出".into());
        }
        DRAG_EXPORT_CONFIRMED.store(true, Ordering::SeqCst);
    }
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let token: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    let mut guard = DRAG_EXPORT_TOKENS
        .lock()
        .map_err(|_| "内部状态不可用".to_string())?;
    guard.retain(|(_, _, issued)| issued.elapsed() < DIALOG_TOKEN_TTL);
    if guard.len() >= 64 {
        guard.remove(0);
    }
    guard.push((token.clone(), vpaths, Instant::now()));
    Ok(token)
}

/// 3.3.3（H-04）：消费式核验拖出授权令牌（路径逐条一致）
#[cfg(windows)]
fn verify_drag_export_token(token: &str, vpaths: &[String]) -> Result<(), String> {
    let mut guard = DRAG_EXPORT_TOKENS
        .lock()
        .map_err(|_| "内部状态不可用".to_string())?;
    let pos = guard
        .iter()
        .position(|(t, _, _)| ct_eq_str(t, token))
        .ok_or_else(|| "拖出授权令牌无效或已使用".to_string())?;
    let (registered, issued) = {
        let (_, p, i) = &guard[pos];
        (p.clone(), *i)
    };
    if issued.elapsed() >= DIALOG_TOKEN_TTL {
        guard.remove(pos);
        return Err("拖出授权令牌无效或已使用".to_string());
    }
    if registered != vpaths {
        return Err("拖出授权与所选项目不一致".to_string());
    }
    guard.remove(pos);
    Ok(())
}

/// 3.3.3（H-04）：轮询等待拖出目录不再被其他进程占用（目标程序读完后再擦）。
/// 以「独占共享模式打开成功」作为无外部句柄的判据；超时后无论如何清理。
#[cfg(windows)]
fn wait_drag_release(root: &Path, max_wait: Duration) {
    fn all_closed(dir: &Path) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return true;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let p = entry.path();
            if ft.is_dir() && !ft.is_symlink() {
                if !all_closed(&p) {
                    return false;
                }
            } else if ft.is_file() {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_SHARE_NONE: u32 = 0;
                match std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_NONE)
                    .open(&p)
                {
                    Ok(f) => drop(f),
                    Err(_) => return false,
                }
            }
        }
        true
    }
    let start = Instant::now();
    while start.elapsed() < max_wait {
        if all_closed(root) {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// 递归 DoD 7-pass 擦除拖出临时明文后删除目录。
/// 3.3.3（H-03 修复）：不再手写裸遍历擦除器 ——
/// - 目录遍历用 `DirEntry::file_type()`（**不跟随**符号链接 / NTFS junction），
///   链接条目只摘除链接本身，永不进入重解析点目录；
/// - 文件擦除复用 `wipe::dod_erase`（O_NOFOLLOW / FILE_FLAG_OPEN_REPARSE_POINT
///   打开 + 句柄级硬链接数校验 + 7-pass + 删除），与全库安全原语同一纪律。
#[cfg(windows)]
fn secure_wipe_drag_dir(root: &Path) {
    fn walk(dir: &Path) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            // entry.file_type() 不跟随链接：symlink/junction 的 file_type 是
            // symlink，即便其指向目录也不会被 walk 进入
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let p = entry.path();
            if ft.is_symlink() {
                // 只摘除链接本身（unlink 不影响链接目标）
                let _ = std::fs::remove_file(&p);
            } else if ft.is_dir() {
                walk(&p);
                let _ = std::fs::remove_dir(&p);
            } else if ft.is_file() {
                if let Err(e) = vault_core::wipe::dod_erase(&p, None) {
                    log::warn!("拖出临时明文擦除失败: {}", e);
                }
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    walk(root);
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(not(windows))]
pub async fn start_extract_drag(
    _state: Arc<AppState>,
    _token: Option<String>,
    _vpaths: Vec<String>,
) -> Result<serde_json::Value, String> {
    Err("当前平台不支持原生拖出，请使用「提取」按钮".into())
}
// ───────────────── 文件/文件夹删除 ─────────────────

/// 2.4.1：vault-core 的批量删除现在同时展开文件夹并返回 (文件数, 文件夹数)，
/// 结构化返回 { files, folders } 供 UI 精确反馈。
pub async fn delete_files(
    state: Arc<AppState>,
    vpaths: Vec<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "delete_files", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        // 委托给 vault-core 的批量删除方法：一次 load + 批量 DoD 7-pass 擦除 + 一次 save
        let (files, folders, reclaimed) = vault
            .secure_delete_files_batch(&vpaths)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "files": files, "folders": folders, "reclaimed": reclaimed }))
    })
    .await
}

pub async fn delete_folder(
    state: Arc<AppState>,
    vpath: String,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "delete_folder", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let reclaimed = vault.delete_folder(&vpath).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "reclaimed": reclaimed }))
    })
    .await
}

// ───────────────── 新建文件夹 / 重命名 ─────────────────

pub async fn new_folder(state: Arc<AppState>, vpath: String) -> Result<(), String> {
    run_blocking(&state, "new_folder", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let mut im = vault.get_index_manager().map_err(|e| e.to_string())?;
        im.add_folder(&vpath).map_err(|e| e.to_string())
    })
    .await
}

pub async fn rename_item(
    state: Arc<AppState>,
    old_vpath: String,
    new_name: String,
    is_folder: bool,
) -> Result<(), String> {
    run_blocking(&state, "rename_item", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let mut im = vault.get_index_manager().map_err(|e| e.to_string())?;
        if is_folder {
            im.rename_folder(&old_vpath, &new_name)
        } else {
            im.rename_file(&old_vpath, &new_name)
        }
        .map_err(|e| e.to_string())
    })
    .await
}

// ───────────────── 分区管理 ─────────────────

pub async fn add_partition(
    state: Arc<AppState>,
    alias: String,
    mut password: String,
    key_file_path: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "add_partition", move |state| {
        // 3.0.1（#12 修复）：别名校验移入内层闭包 —— 旧实现两条早退路径在
        // password.as_mut_str().zeroize() 之前 return，口令以明文残留
        let result: Result<(), String> = (|| {
            // 分区别名校验：只允许安全字符，防止 XSS。
            // 2.6.1：收紧为 ASCII-only，禁止 Unicode 同形字符造成「视觉同名」的
            // 分区别名混淆（与 vault-core::is_valid_alias 保持一致）。
            if !alias
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ')
            {
                return Err("分区别名只能包含 ASCII 字母、数字、下划线、短横线和空格".into());
            }
            if alias.trim().is_empty() || alias.len() > 16 {
                return Err("分区别名长度需在 1-16 字符之间".into());
            }
            // 2.3.0 修复：密码 / 密钥文件在所有路径上零化（旧实现 `?` 提前返回会跳过）
            let key_data = load_key_file(&key_file_path)?;
            let added: Result<(), String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                vault
                    .add_partition(&alias, &password, key_data.as_deref())
                    .map_err(|e| e.to_string())
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            added
        })();
        password.as_mut_str().zeroize();
        result
    })
    .await
}

pub async fn remove_partition(state: Arc<AppState>, alias: String) -> Result<(), String> {
    run_blocking(&state, "remove_partition", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        vault.remove_partition(&alias).map_err(|e| e.to_string())
    })
    .await
}

/// 2.4.1（P1-16）：返回结构化数组
pub async fn list_partitions(state: Arc<AppState>) -> Result<Vec<serde_json::Value>, String> {
    run_blocking(&state, "list_partitions", move |state| {
        let guard = lock_vault(state)?;
        let vault = guard.as_ref().ok_or("保险柜未打开")?;
        let parts: Vec<serde_json::Value> = vault
            .get_partitions()
            .iter()
            .enumerate()
            .map(|(i, p)| serde_json::json!({ "index": i, "alias": p.alias }))
            .collect();
        Ok(parts)
    })
    .await
}

// ───────────────── 碎片整理 / 销毁 ─────────────────

pub async fn defragment_vault(state: Arc<AppState>) -> Result<String, String> {
    run_blocking(&state, "defragment_vault", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        vault
            .defragment_vault(None::<fn(usize)>)
            .map_err(|e| e.to_string())?;
        Ok("碎片整理完成".into())
    })
    .await
}

/// 3.3.3（M-17 / M-23）：会话结束点的全局收尾 —— 剪贴板守护、文件密钥响应、
/// 媒体令牌、内容搜索代次统一收口，消除关柜 / 锁柜 / 销毁 / GUI 各调用点漏项
///（旧实现 GUI 销毁一个都没调、主界面销毁只调了一半）。
pub(crate) fn cleanup_session_extras() {
    crate::clipboard_guard::stop();
    clear_session_file_key_response();
    clear_media_tokens();
    // 3.3.0：取消进行中的内容搜索
    CONTENT_SEARCH_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

pub async fn destroy_vault(state: Arc<AppState>) -> Result<(), String> {
    run_blocking(&state, "destroy_vault", move |state| {
        let outcome = (|| -> Result<(), String> {
            let mut guard = lock_vault(state)?;
            let (r, residual): (Result<(), String>, Option<String>) = match guard.as_mut() {
                Some(vault) => {
                    // 2.7.1 修复（关键回归）：销毁改为全程使用会话句柄（Vault::destroy），
                    // 不再按路径二次打开 —— 2.6.1 起会话句柄以 FILE_SHARE_READ 独占
                    // 共享模式打开，旧实现按「读+写」重新打开同一文件必然被系统拒绝
                    // （ERROR_SHARING_VIOLATION / os error 32）。
                    let r = vault.destroy().map_err(|e| e.to_string());
                    let residual = if r.is_err() {
                        vault.get_path().map(|p| p.to_string_lossy().into_owned())
                    } else {
                        None
                    };
                    (r, residual)
                }
                None => return Err("保险柜未打开".into()),
            };
            // 3.3.3（M-17 修复）：Vault::destroy 一旦进入会话字段清理阶段，无论
            // 底层擦除返回 Ok 还是 Err 都必须清空会话槽位 —— 旧实现失败时
            // `*guard` 残留 Some（内部 is_open=false 的空壳），vault_open() 与
            // 实际状态分裂。擦除失败时向用户明确告知手动清理残留路径。
            *guard = None;
            cleanup_session_extras();
            r.map_err(|e| match residual {
                Some(p) => format!("{}（请手动删除残留文件：{}）", e, p),
                None => e,
            })
        })();
        outcome
    })
    .await
}

// ───────────────── 文件信息与预览 ─────────────────

/// 2.4.1（P1-16）：返回结构化对象
pub async fn get_file_info(
    state: Arc<AppState>,
    vpath: String,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "get_file_info", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        // 2.8.2：走只读借用（index_ref），免去整索引深拷贝
        let index = vault.index_ref().map_err(|e| e.to_string())?;
        if let Some(meta) = index.files.get(&vpath) {
            Ok(serde_json::json!({
                "name": meta.name, "size": meta.size, "vpath": vpath,
            }))
        } else {
            Err("文件不存在".into())
        }
    })
    .await
}

/// 预览大小上限（64 MiB）：预览走「整文件读入内存」路径，
/// 超大文件直接提示提取后查看，避免一次性占用数百 MB 内存。
const MAX_PREVIEW_SIZE: u64 = 64 * 1024 * 1024;

/// 3.3.0（V-19）：文本编辑上限 4 MiB —— 与主界面编辑器（4 MB）及 egui
/// EDIT_MAX=4 MiB 保持一致；预览仍允许到 64 MiB（只读）。
const MAX_EDIT_SIZE: u64 = 4 * 1024 * 1024;

/// 2.4.1（P0-4）：返回 base64 字符串而不是 `Vec<u8>`。
/// Tauri 1.x 把 `Vec<u8>` 序列化成 JSON 数字数组（每字节一个数字 + 逗号），
/// 预览一张 5MB 图片实际要在 IPC 上传输几十 MB 的 JSON 文本；
/// base64 只有 1.33× 膨胀，且前端图片可直接拼 data URL。
/// 同时在读取前校验文件大小，超过 64 MiB 拒绝预览。
pub async fn load_file_content(state: Arc<AppState>, vpath: String) -> Result<String, String> {
    run_blocking(&state, "load_file_content", move |state| {
        use base64::Engine;
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        // 3.3.0（V-18）：只读借用索引缓存，避免每次预览深拷贝整份索引
        let size = {
            let index = vault.index_ref().map_err(|e| e.to_string())?;
            index
                .files
                .get(&vpath)
                .map(|m| m.size)
                .ok_or("文件不存在")?
        };
        if size > MAX_PREVIEW_SIZE {
            return Err(format!(
                "文件过大（{}），预览上限 64 MB，请使用「提取」导出后查看",
                size
            ));
        }
        let data = vault.load_file_data(&vpath).map_err(|e| e.to_string())?;
        // 3.1.1（LV-05）：64 MiB 是压缩输入上限，不是像素上限。
        // 3.3.3（M-19 修复）：预检只读头部尺寸（旧实现完整解码一遍只为验证，
        // 然后把原图交给 WebView 让浏览器内核第二次解码同一张图，双倍浪费
        // 解码 CPU 与瞬时内存）。
        if crate::image_safety::is_image_path(&vpath) {
            if let Err(e) = crate::image_safety::validate_header(&data) {
                vault_core::wipe::secure_wipe_vec(data);
                return Err(e);
            }
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
        vault_core::wipe::secure_wipe_vec(data);
        Ok(b64)
    })
    .await
}

pub async fn preview_office_file(
    state: Arc<AppState>,
    vpath: String,
    mut password: Option<String>,
) -> Result<String, String> {
    run_blocking(&state, "preview_office_file", move |state| {
        // 3.0.1（#12 修复）：全部逻辑移入内层闭包，口令与明文缓冲在**唯一
        // 出口**收口零化 —— 旧实现 5 条 `?`/return 早退路径跳过 zeroize。
        let text: Result<String, String> = (|| {
            // 2.8.2：带口令的尝试走认证冷却（3 秒）—— 旧实现文档口令可全速暴力
            // 尝试，与开柜口令的限速不对称。无口令（OFFICE_ENCRYPTED 哨兵探测）
            // 不消耗冷却。
            if password.is_some() {
                state.check_auth_cooldown("office")?;
            }
            let mut guard = lock_vault(state)?;
            let vault = guard.as_mut().ok_or("保险柜未打开")?;
            // 2.5.1 修复（OOM）：旧实现直接 load_file_data（内部上限 256 MiB），
            // 而 load_file_content 的预览路径有 64 MiB 上限 —— 同为「预览」，
            // Office 路径却允许整读 256 MiB 再做解压解析，恶意/超大文件可瞬间
            // 占用数百 MB 内存。现与预览路径统一 64 MiB 上限。
            let size = {
                // 3.3.3（L-21）：只读借用缓存索引（旧实现 load_index 深拷贝整个
                // 索引只为读一条元数据）
                let index = vault.index_ref().map_err(|e| e.to_string())?;
                index
                    .files
                    .get(&vpath)
                    .map(|m| m.size)
                    .ok_or("文件不存在")?
            };
            if size > MAX_PREVIEW_SIZE {
                return Err(format!(
                    "文件过大（{} 字节），预览上限 64 MB，请使用「提取」导出后查看",
                    size
                ));
            }
            let data = vault.load_file_data(&vpath).map_err(|e| e.to_string())?;
            let filename = vpath.rsplit('/').next().unwrap_or(&vpath).to_string();
            // 2.7.0：password 为 Some 时解密 Agile Encryption 加密文档（纯内存）；
            // 为 None 且文档已加密时返回 OFFICE_ENCRYPTED 哨兵，由前端弹出口令输入
            let r = vault_core::office::extract_office_text(&data, &filename, password.as_deref());
            // 3.3.3（M-01）：带口令的解密失败（口令错误）才记录 office 冷却
            if password.is_some() && r.is_err() {
                state.record_auth_failure("office");
            }
            vault_core::wipe::secure_wipe_vec(data);
            r
        })();
        if let Some(ref mut p) = password {
            p.as_mut_str().zeroize();
        }
        text
    })
    .await
}

/// 2.5.1 新增：把编辑后的文件内容（base64）写回保险柜内同名 vpath。
/// 供 txt 预览的「直接编辑保存」使用 —— 全程不解密到磁盘：
/// 新内容加密追加到保险柜末尾 → 更新索引（先落盘）→ DoD 7-pass 覆写旧密文。
/// 3.3.3（L-26 修正）：编辑上限是 4 MiB（与 GUI/文本编辑一致）；64 MiB 只
/// 是只读预览上限。
pub async fn update_file_content(
    state: Arc<AppState>,
    vpath: String,
    content_b64: String,
) -> Result<(), String> {
    run_blocking(&state, "update_file_content", move |state| {
        use base64::Engine;
        // 2.8.2（L7）：解码**前**按 base64 长度估算解码后大小并拒绝 ——
        // 旧实现先解码后限长，超大参数在解码期就完成 OOM 式分配。
        // 3.3.0（V-19）：统一按 4 MiB 文本编辑上限校验（与 UI/GUI 一致）
        if content_b64.len() / 4 * 3 > MAX_EDIT_SIZE as usize {
            return Err("内容过大：文本编辑上限 4 MB".into());
        }
        let data = base64::engine::general_purpose::STANDARD
            .decode(content_b64.as_bytes())
            .map_err(|e| format!("内容编码无效: {}", e))?;
        if data.len() as u64 > MAX_EDIT_SIZE {
            vault_core::wipe::secure_wipe_vec(data);
            return Err("内容过大：文本编辑上限 4 MB".into());
        }
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let result = vault
            .update_file_content(&vpath, &data)
            .map_err(|e| e.to_string());
        vault_core::wipe::secure_wipe_vec(data);
        result
    })
    .await
}

/// 3.3.2：按编码探测结果返回可编辑文本（修复 GBK/UTF-16 等非 UTF-8 乱码且只读）
pub async fn load_text_content(
    state: Arc<AppState>,
    vpath: String,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "load_text_content", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let size = {
            let index = vault.index_ref().map_err(|e| e.to_string())?;
            index
                .files
                .get(&vpath)
                .map(|m| m.size)
                .ok_or("文件不存在")?
        };
        if size > MAX_PREVIEW_SIZE {
            return Err(format!(
                "文件过大（{}），预览上限 64 MB，请使用「提取」导出后查看",
                size
            ));
        }
        let data = vault.load_file_data(&vpath).map_err(|e| e.to_string())?;
        let decoded = crate::text_codec::decode_text(&data, MAX_EDIT_SIZE as usize);
        vault_core::wipe::secure_wipe_vec(data);
        Ok(serde_json::json!({
            "text": decoded.text,
            "encoding": decoded.encoding,
            "bom": decoded.bom,
            "editable": decoded.editable,
            "note": decoded.note,
        }))
    })
    .await
}

/// 3.3.2：把编辑后的 UTF-8 文本按指定编码编码并加密写回保险柜。
/// content_b64 为前端 UTF-8 字节的 base64；encoding/bom 决定落盘字节格式。
pub async fn update_text_content(
    state: Arc<AppState>,
    vpath: String,
    content_b64: String,
    encoding: String,
    bom: bool,
) -> Result<(), String> {
    run_blocking(&state, "update_text_content", move |state| {
        use base64::Engine;
        if !crate::text_codec::SAVE_ENCODINGS.contains(&encoding.as_str()) {
            return Err(format!("不支持的保存编码：{}", encoding));
        }
        if content_b64.len() / 4 * 3 > MAX_EDIT_SIZE as usize {
            return Err("内容过大：文本编辑上限 4 MB".into());
        }
        let mut utf8 = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(content_b64.as_bytes())
                .map_err(|e| format!("内容编码无效: {}", e))?,
        );
        if utf8.len() as u64 > MAX_EDIT_SIZE {
            return Err("内容过大：文本编辑上限 4 MB".into());
        }
        let text = zeroize::Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *utf8))
                .map_err(|_| "编辑内容不是合法 UTF-8".to_string())?,
        );
        let data = crate::text_codec::encode_text(&text, &encoding, bom)?;
        if data.len() as u64 > MAX_EDIT_SIZE {
            vault_core::wipe::secure_wipe_vec(data);
            return Err("按所选编码保存后超过 4 MB 上限，请改选 UTF-8 或精简内容".into());
        }
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let result = vault
            .update_file_content(&vpath, &data)
            .map_err(|e| e.to_string());
        vault_core::wipe::secure_wipe_vec(data);
        result
    })
    .await
}

// ───────────────── 辅助函数 ─────────────────

/// 3.1.0：pub(crate) —— 备用 GUI 解锁/新建流程进程内直调
pub(crate) fn load_key_file(path: &Option<String>) -> Result<Option<Vec<u8>>, String> {
    // 3.0.0（M-1）：UNC / 设备路径守卫（密钥文件读取也是文件打开，NTLM 面收口）
    if let Some(p) = path {
        ensure_local_path(p)?;
    }
    const MAX_KEY_FILE_SIZE: u64 = 64 * 1024 * 1024;
    match path {
        Some(p) => {
            // 2.7.1 修复：旧实现直接 std::fs::read，误选超大文件（或特殊设备路径）
            // 会无界分配内存直至 OOM。现按元数据预检 + take 限制读取总量，
            // 与导入路径的句柄化读取（2.7.0）同一策略。
            use std::io::Read;
            let f = std::fs::File::open(p).map_err(|e| e.to_string())?;
            let meta = f.metadata().map_err(|e| e.to_string())?;
            if !meta.is_file() {
                return Err("密钥文件不可用（不是普通文件）".into());
            }
            if meta.len() > MAX_KEY_FILE_SIZE {
                return Err(format!("密钥文件过大（{} 字节），上限 64 MB", meta.len()));
            }
            let mut data = Vec::with_capacity(meta.len() as usize);
            if let Err(e) = (&f).take(MAX_KEY_FILE_SIZE + 1).read_to_end(&mut data) {
                // 3.3.0（V-17）：读取失败时已读入的部分密钥字节先清零再返回
                vault_core::wipe::secure_wipe_vec(data);
                return Err(e.to_string());
            }
            if data.len() as u64 > MAX_KEY_FILE_SIZE {
                vault_core::wipe::secure_wipe_vec(data);
                return Err("密钥文件过大（读取时超过 64 MB 上限）".into());
            }
            Ok(Some(data))
        }
        None => Ok(None),
    }
}

// ───────────────── .lyt 文件自动识别（2.4.1 新功能） ─────────────────

/// 检查一个路径是否为 LynVault 保险柜文件（扩展名 + magic bytes 双重校验）。
/// 供前端拖放 .lyt 到窗口时自动识别并直接进入密码输入流程，
/// 避免把保险柜文件本身误当作待加密文件导入另一个保险柜。
/// 2.8.2：async 化（Tauri 1.x 同步命令在主线程执行，网络盘路径会冻结 UI）；
/// 2.8.2（M8）：远程/设备路径直接返回 false，magic 探测本身即文件打开。
pub async fn check_vault_file(path: String) -> Result<bool, String> {
    catch("check_vault_file", || {
        if crate::single_instance::is_remote_or_device_path(&path) {
            return Ok(false);
        }
        let p = Path::new(&path);
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.eq_ignore_ascii_case("lyt") || s.eq_ignore_ascii_case("vault"))
            .unwrap_or(false);
        if !ext {
            return Ok(false);
        }
        // N6：magic bytes 校验，避免把其他工具的同后缀文件（HashiCorp Vault 等）
        // 误识别为 LynVault 保险柜
        Ok(vault_core::is_vault_file(p))
    })
}

/// 读取启动参数中传入的保险柜路径（文件关联双击 .lyt 启动时由 main.rs 写入）。
/// 前端启动时调用；读取后清除，保证重载页面不会重复弹出。
pub fn get_launch_vault_arg() -> Result<Option<String>, String> {
    catch("get_launch_vault_arg", || {
        if let Ok(mut guard) = LAUNCH_VAULT_ARG.lock() {
            Ok(guard.take())
        } else {
            Ok(None)
        }
    })
}

/// 2.4.1 新增：前端初始化完成后调用，置位就绪标志。
/// 单实例转发的打开请求会等到前端就绪后才发 `vault-file-requested` 事件，
/// 避免事件在监听器注册前发出而丢失。
pub fn frontend_ready() -> Result<(), String> {
    crate::single_instance::FRONTEND_READY.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// 3.1.1：从主界面切换到内置 GUI（egui）版。
///
/// 拉起同一可执行文件的 `--gui --switch-to-gui` 子进程后退出主窗口 ——
/// 3.2.1 起 `--gui` 也参与单实例竞争，故切换子进程带 `--switch-to-gui` 标记，
/// 等待本实例退出释放单实例端口后再抢占首实例资格，避免被当普通第二实例转发掉；
/// 父子进程不共享会话，切换时机限定在启动检测弹窗（此时没有保险柜处于打开状态）。
///
/// 3.2.0：去掉 AppHandle —— 退出事件循环改走 bridge 事件队列（延迟 150ms，
/// 让本次 invoke 的成功回执先派发到 WebView）。
pub async fn launch_gui_mode(state: Arc<AppState>) -> Result<(), String> {
    // 防御性收尾：若此刻仍有打开的会话，先走正常关柜（审计补落盘 + 密钥清零），
    // 并释放对保险柜文件的独占句柄，否则刚拉起的 GUI 进程无法打开同一个保险柜。
    let _ = run_blocking(&state, "launch_gui_mode", move |state| {
        let mut guard = lock_vault(state)?;
        if let Some(v) = guard.as_mut() {
            v.close();
        }
        *guard = None;
        clear_session_file_key_response();
        crate::clipboard_guard::stop();
        clear_media_tokens();
        Ok(())
    })
    .await;

    let exe = std::env::current_exe().map_err(|e| format!("无法定位程序路径：{}", e))?;
    std::process::Command::new(&exe)
        .arg("--gui")
        .arg("--switch-to-gui")
        .spawn()
        .map_err(|e| format!("启动 GUI 版失败：{}", e))?;
    // 子进程已拉起，主窗口让位（避免两个前台界面并存）
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(150));
        crate::bridge::exit_app();
    });
    Ok(())
}

// ───────────────── 2.8.0：改密码 / 移动 / 搜索 / 审计 / 体检 / 锁定信息 / 设置 ─────────────────

/// 2.8.0：修改当前分区密码。
/// - v5 保险柜：头部级操作（换盐重新包裹 data_key），数据零接触；
/// - v4 保险柜：自动升级为 v5（一次性全库重加密）。
///
/// 必须验证当前密码，防止他人在已解锁的机器上改密锁死真正的主人。
pub async fn change_password(
    state: Arc<AppState>,
    mut current_password: String,
    mut new_password: String,
    key_file_path: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "change_password", move |state| {
        let result: Result<(), String> = (|| {
            // 3.0.0（L-11 审计修复）：与 open_vault 同款认证冷却 —— 当前密码验证
            // 不再无限制速（口令复用场景的在线猜测面收敛）
            state.check_auth_cooldown("vault")?;
            let key_data = load_key_file(&key_file_path)?;
            let changed: Result<(), String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                // 3.2.0：二因子分区的验证响应由后端复用会话内文件密钥
                let fk = session_file_key_response(vault)?;
                vault
                    .change_password(
                        &current_password,
                        &new_password,
                        key_data.as_deref(),
                        None::<fn(usize)>,
                        fk.as_deref(),
                    )
                    .map_err(|e| e.to_string())
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            changed
        })();
        current_password.as_mut_str().zeroize();
        new_password.as_mut_str().zeroize();
        result
    })
    .await
}

// ───────────────── 3.0.0：胁迫密码 ─────────────────
//
// 标记存储于胁迫分区自身的加密索引（外部不可见）；设置/解除/触发均不写审计。
// 触发语义（在 vault-core 的 open 成功路径内）：用带标记分区的密码开柜成功后，
// 其他所有分区的头部条目被随机覆写 —— 数据永久不可达，无找回手段。

/// 3.0.0：把当前分区标记为胁迫分区（要求当前分区密码验证）。
/// 3.3.3（M-11 修复）：目标分区启用**自己的**文件密钥二因子时，其 wrapped_key
/// 用目标分区盐派生的混合 KEK 加密 —— 当前会话的响应（按当前分区盐派生）
/// 解不开。现在：目标 == 当前活跃分区时复用会话响应；否则要求显式提供目标
/// 分区的文件密钥（经对话框令牌核验，响应在后端按目标分区盐现场派生）。
pub async fn set_duress_mark(
    state: Arc<AppState>,
    target_alias: String,
    mut target_password: String,
    key_file_path: Option<String>,
    target_file_key_path: Option<String>,
    target_file_key_token: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "set_duress_mark", move |state| {
        let result: Result<(), String> = (|| {
            // 3.0.0（L-11 审计修复）：与 open_vault 同款认证冷却 —— 当前密码验证
            // 不再无限制速（口令复用场景的在线猜测面收敛）
            state.check_auth_cooldown("vault")?;
            let key_data = load_key_file(&key_file_path)?;
            let marked: Result<(), String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                let fk = duress_target_file_key_response(
                    vault,
                    &target_alias,
                    target_file_key_path.as_deref(),
                    target_file_key_token.as_deref(),
                )?;
                // UX 重构：在当前会话中直接标记目标分区（含当前分区——
                // 用户打开它放好诱饵文件后原地标记是自然流程）
                vault
                    .set_duress_mark_on(
                        &target_alias,
                        &target_password,
                        key_data.as_deref(),
                        fk.as_deref(),
                    )
                    .map_err(|e| e.to_string())
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            marked
        })();
        target_password.as_mut_str().zeroize();
        result
    })
    .await
}

/// 3.0.0：解除当前分区的胁迫标记（要求当前分区密码验证）。
/// 3.3.3（M-11 修复）：目标分区文件密钥支持（同 set_duress_mark）。
pub async fn clear_duress_mark(
    state: Arc<AppState>,
    target_alias: String,
    mut target_password: String,
    key_file_path: Option<String>,
    target_file_key_path: Option<String>,
    target_file_key_token: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "clear_duress_mark", move |state| {
        let result: Result<(), String> = (|| {
            // 3.0.0（L-11 审计修复）：与 open_vault 同款认证冷却 —— 当前密码验证
            // 不再无限制速（口令复用场景的在线猜测面收敛）
            state.check_auth_cooldown("vault")?;
            let key_data = load_key_file(&key_file_path)?;
            let cleared: Result<(), String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                let fk = duress_target_file_key_response(
                    vault,
                    &target_alias,
                    target_file_key_path.as_deref(),
                    target_file_key_token.as_deref(),
                )?;
                vault
                    .clear_duress_mark_on(
                        &target_alias,
                        &target_password,
                        key_data.as_deref(),
                        fk.as_deref(),
                    )
                    .map_err(|e| e.to_string())
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            cleared
        })();
        target_password.as_mut_str().zeroize();
        result
    })
    .await
}

/// 3.3.3（M-11 修复）：跨分区胁迫操作的文件密钥响应选择 ——
/// - 目标 == 当前活跃分区：复用会话内响应（与旧行为一致）；
/// - 目标 != 活跃分区且显式提供 target_file_key_path：经对话框令牌核验后，
///   用**目标分区**的挑战盐现场派生响应；
/// - 否则返回 None（目标分区未启用 2FA 时普通 KEK 兜底即可解开）。
fn duress_target_file_key_response(
    vault: &mut Vault,
    target_alias: &str,
    target_file_key_path: Option<&str>,
    target_file_key_token: Option<&str>,
) -> Result<Option<Zeroizing<[u8; 20]>>, String> {
    let active = vault
        .get_active_partition()
        .map(|p| p.alias.clone())
        .unwrap_or_default();
    if target_alias == active {
        return session_file_key_response(vault);
    }
    match target_file_key_path {
        Some(p) => {
            let token = target_file_key_token.ok_or("缺少目标分区文件密钥对话框令牌")?;
            verify_dialog_paths(token, std::slice::from_ref(&p.to_string()))?;
            let salt = vault
                .file_key_challenge_salt_for(target_alias)
                .map_err(|e| e.to_string())?;
            Ok(Some(compute_file_key_response(p, &salt)?))
        }
        None => Ok(None),
    }
}

/// 3.0.0：胁迫状态查询（当前分区是否带标记 + 分区总数；不触碰标记本身）。
pub async fn get_duress_status(state: Arc<AppState>) -> Result<serde_json::Value, String> {
    run_blocking(&state, "get_duress_status", move |state| {
        let guard = lock_vault(state)?;
        let vault = guard.as_ref().ok_or("保险柜未打开")?;
        let active = vault.get_active_partition().map(|p| p.alias.clone());
        let partitions: Vec<String> = vault
            .get_partitions()
            .iter()
            .map(|p| p.alias.clone())
            .collect();
        Ok(serde_json::json!({
            "marked": vault.is_duress_marked().map_err(|e| e.to_string())?,
            "partitions": partitions,
            "active": active,
        }))
    })
    .await
}

/// 3.0.0：胁迫演练 —— 对保险柜临时副本执行完整触发流程（真实开柜 + 真实覆写），
/// 验证「其他分区条目被随机覆写、副本上仅剩胁迫分区」，副本用后 DoD 擦除。
/// 返回 { wiped: 副本上被覆写的其他分区数 }。原件零接触。
pub async fn duress_rehearsal(
    state: Arc<AppState>,
    mut duress_password: String,
    key_file_path: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "duress_rehearsal", move |state| {
        let result: Result<serde_json::Value, String> = (|| {
            // 3.0.0（L-11）：同款认证冷却（演练会真实验证胁迫密码）
            state.check_auth_cooldown("vault")?;
            let key_data = load_key_file(&key_file_path)?;
            let rehearsal: Result<serde_json::Value, String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                // 3.2.0：二因子分区的验证响应由后端复用会话内文件密钥
                let fk = session_file_key_response(vault)?;
                let wiped = vault
                    .duress_rehearsal(&duress_password, key_data.as_deref(), fk.as_deref())
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::json!({ "wiped": wiped }))
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            rehearsal
        })();
        duress_password.as_mut_str().zeroize();
        result
    })
    .await
}

/// 3.0.1（#3 修复）：胁迫**物理清理** —— 随机化其他分区头部条目（同自动触发
/// 语义）并对其密文残留做随机覆写，弥补自动触发「元数据级销毁、密文原地
/// 残留」的缺口（duress 模块文档红线已如实声明）。
/// **破坏性**：其他分区数据立即永久不可恢复；需当前分区口令验证 ——
/// 被攻陷的 WebView 不能单次 invoke 触发全量破坏。进度经 scrub-progress 事件。
pub async fn duress_scrub_partitions(
    state: Arc<AppState>,
    mut confirm_password: String,
    key_file_path: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "duress_scrub_partitions", move |state| {
        let result: Result<serde_json::Value, String> = (|| {
            state.check_auth_cooldown("vault")?;
            let key_data = load_key_file(&key_file_path)?;
            let scrubbed: Result<serde_json::Value, String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                // 口令验证（二因子分区复用会话内文件密钥响应）
                let fk = session_file_key_response(vault)?;
                vault
                    .verify_current_password(&confirm_password, key_data.as_deref(), fk.as_deref())
                    .map_err(|_| "当前分区密码不正确，未执行清理".to_string())?;
                let last = std::cell::Cell::new(Instant::now() - Duration::from_millis(200));
                let n = vault
                    .scrub_other_partitions_data(Some(&move |done: u64, total: u64| {
                        if last.get().elapsed() >= Duration::from_millis(100) {
                            last.set(Instant::now());
                            let _ = crate::bridge::emit(
                                "scrub-progress",
                                serde_json::json!({ "done": done, "total": total }),
                            );
                        }
                    }))
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::json!({ "scrubbed": n }))
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            scrubbed
        })();
        confirm_password.as_mut_str().zeroize();
        result
    })
    .await
}

/// 3.2.0：为当前分区启用文件密钥二因子。
/// 用户须通过 `dialog_pick_file_key` 选择本地文件；路径经一次性令牌核验，
/// 后端现场派生响应并验证当前分区密码后重新包裹 data_key。
pub async fn enable_file_key_2fa(
    state: Arc<AppState>,
    mut confirm_password: String,
    key_file_path: Option<String>,
    file_key_path: Option<String>,
    file_key_token: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "enable_file_key_2fa", move |state| {
        let result: Result<(), String> = (|| {
            state.check_auth_cooldown("vault")?;
            let fk_path = file_key_path.ok_or("请先选择文件密钥")?;
            let fk_token = file_key_token.ok_or("缺少文件密钥对话框令牌")?;
            verify_dialog_paths(&fk_token, std::slice::from_ref(&fk_path))?;
            let key_data = load_key_file(&key_file_path)?;
            let enabled: Result<Zeroizing<[u8; 20]>, String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                let salt = vault.file_key_challenge_salt().map_err(|e| e.to_string())?;
                let resp = compute_file_key_response(&fk_path, &salt)?;
                vault
                    .enable_file_key_2fa(&confirm_password, key_data.as_deref(), &resp)
                    .map_err(|e| e.to_string())?;
                Ok(resp)
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            let resp = enabled?;
            set_session_file_key_response(resp);
            Ok(())
        })();
        confirm_password.as_mut_str().zeroize();
        result
    })
    .await
}

/// 3.2.0：解除当前分区的文件密钥二因子（需会话已持有文件密钥响应）。
pub async fn disable_file_key_2fa(
    state: Arc<AppState>,
    mut confirm_password: String,
    key_file_path: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "disable_file_key_2fa", move |state| {
        let result: Result<(), String> = (|| {
            state.check_auth_cooldown("vault")?;
            let key_data = load_key_file(&key_file_path)?;
            let disabled: Result<(), String> = (|| {
                let mut guard = lock_vault(state)?;
                let vault = guard.as_mut().ok_or("保险柜未打开")?;
                let resp =
                    session_file_key_response(vault)?.ok_or("当前分区未启用文件密钥二因子")?;
                vault
                    .disable_file_key_2fa(&confirm_password, key_data.as_deref(), &resp)
                    .map_err(|e| e.to_string())
            })();
            if let Some(kd) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            disabled?;
            clear_session_file_key_response();
            Ok(())
        })();
        confirm_password.as_mut_str().zeroize();
        result
    })
    .await
}

/// 3.2.0：文件密钥二因子状态（当前分区是否启用 + 会话响应是否就绪）。
/// 不返回文件路径或响应字节。
pub async fn file_key_status(state: Arc<AppState>) -> Result<serde_json::Value, String> {
    run_blocking(&state, "file_key_status", move |state| {
        let guard = lock_vault(state)?;
        let enabled = match guard.as_ref() {
            Some(v) => v.is_file_key_2fa_active().unwrap_or(false),
            None => false,
        };
        Ok(serde_json::json!({
            "enabled": enabled,
            "ready": session_file_key_ready(),
        }))
    })
    .await
}

/// 2.8.0：移动文件/文件夹到目标目录（跨目录移动只改索引，不重加密）。
/// 2.8.1（性能）：走 vault-core 批量 API —— 单次 load/save，N 项一次索引落盘
///（旧实现每项一次完整保存：9 次 fsync + 8×索引体积写放大）。
/// 返回 { ok, fail, errors }。
pub async fn move_items(
    state: Arc<AppState>,
    vpaths: Vec<String>,
    dest_folder: String,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "move_items", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let dest_norm = vault_core::Index::normalize_vpath(&dest_folder)
            .filter(|p| vault_core::Index::validate_vpath(p))
            .ok_or_else(|| "目标目录非法".to_string())?;
        let mut mgr = vault.get_index_manager().map_err(|e| e.to_string())?;
        let (ok, fail, errors) = mgr
            .move_items(&vpaths, &dest_norm)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "ok": ok, "fail": fail, "errors": errors }))
    })
    .await
}

/// 2.8.0：列出当前分区全部文件夹（移动选择器用）。
pub async fn list_all_folders(state: Arc<AppState>) -> Result<Vec<String>, String> {
    run_blocking(&state, "list_all_folders", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        vault.list_all_folders().map_err(|e| e.to_string())
    })
    .await
}

/// 2.8.0：按文件名 / vpath 搜索（大小写不敏感子串，文件夹在前）。
pub async fn search_files(
    state: Arc<AppState>,
    query: String,
    limit: Option<u32>,
) -> Result<Vec<vault_core::SearchHit>, String> {
    run_blocking(&state, "search_files", move |state| {
        // 2.8.2（L11）：查询长度上限 —— 无界查询随每次击键对全索引做
        // 大小写折叠扫描，超长串白白消耗 CPU
        if query.chars().count() > 256 {
            return Err("搜索词过长（上限 256 字符）".into());
        }
        // 2.8.1：search_files 改为 &self 借用缓存（免 clone），只读守卫即可
        let guard = lock_vault(state)?;
        let vault = guard.as_ref().ok_or("保险柜未打开")?;
        let limit = limit.unwrap_or(200).clamp(1, 1000) as usize;
        Ok(vault.search_files(&query, limit))
    })
    .await
}

/// 3.3.0：内容搜索代次 —— 每次新搜索 / 取消 / 关闭保险柜递增；
/// 进行中的搜索每批检查代次不一致即中止（不长时间占用保险柜锁）。
static CONTENT_SEARCH_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 3.3.0：取消进行中的内容搜索。
pub async fn cancel_content_search() -> Result<(), String> {
    CONTENT_SEARCH_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// 3.3.0：文本内容搜索（按需解密、不落盘、不建索引）。
/// 候选：文本扩展名白名单 + 单文件 ≤ 2 MiB；每 8 个候选一批获取保险柜锁，
/// 批间检查取消代次 —— 不长时间阻塞其他命令；明文只在单文件 Zeroizing 缓冲中。
pub async fn search_contents(
    state: Arc<AppState>,
    query: String,
    limit: Option<u32>,
) -> Result<Vec<vault_core::ContentSearchHit>, String> {
    run_blocking(&state, "search_contents", move |state| {
        use std::sync::atomic::Ordering;
        let q = query.trim().to_string();
        if q.is_empty() {
            return Ok(Vec::new());
        }
        if q.chars().count() > 256 {
            return Err("搜索词过长（上限 256 字符）".into());
        }
        let limit = limit.unwrap_or(200).clamp(1, 1000) as usize;
        let my_gen = CONTENT_SEARCH_GEN.fetch_add(1, Ordering::SeqCst) + 1;
        let candidates: Vec<String> = {
            let guard = lock_vault(state)?;
            let vault = guard.as_ref().ok_or("保险柜未打开")?;
            vault
                .content_search_candidates()
                .into_iter()
                .map(|(vp, _, _)| vp)
                .collect()
        };
        let total = candidates.len();
        let mut scanned = 0usize;
        let mut hits: Vec<vault_core::ContentSearchHit> = Vec::new();
        for chunk in candidates.chunks(8) {
            if CONTENT_SEARCH_GEN.load(Ordering::SeqCst) != my_gen {
                return Err("搜索已取消".into());
            }
            {
                let mut guard = lock_vault(state)?;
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
        // 审计只记统计（扫描数/命中数），不写查询词与片段
        if let Ok(mut guard) = lock_vault(state) {
            if let Some(vault) = guard.as_mut() {
                vault.log_content_search(scanned.min(total), hits.len());
            }
        }
        Ok(hits)
    })
    .await
}

/// 2.8.0：读取保险柜内部审计日志（链式 HMAC 保护，倒序，最新在前）。
pub async fn get_audit_log(
    state: Arc<AppState>,
    limit: Option<u32>,
) -> Result<Vec<serde_json::Value>, String> {
    run_blocking(&state, "get_audit_log", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        let limit = limit.unwrap_or(500).clamp(1, 5000) as usize;
        let entries = vault.get_audit_entries();
        Ok(entries
            .iter()
            .rev()
            .take(limit)
            .map(|e| serde_json::json!({ "ts": e.ts, "event": e.event }))
            .collect())
    })
    .await
}

/// 2.8.0：全库完整性体检 —— 逐文件解密校验 GCM 认证标签（只读）。
/// 过程经 `integrity-progress` 事件向前端汇报进度。
pub async fn verify_vault_integrity(state: Arc<AppState>) -> Result<serde_json::Value, String> {
    run_blocking(&state, "verify_vault_integrity", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;
        // 2.8.1（性能）：进度事件按时间节流（≥100ms 一个）—— 旧实现每文件
        // 一个 IPC 事件，10k 文件 = 1 万事件轰炸 WebView 造成秒级卡顿。
        // Cell 保证闭包仍是 Fn（verify_integrity 的进度回调约束）。
        let last_emit = std::cell::Cell::new(Instant::now() - Duration::from_millis(200));
        let (total, broken) = vault
            .verify_integrity(Some(move |done: usize, total: usize, current: &str| {
                if last_emit.get().elapsed() >= Duration::from_millis(100) {
                    last_emit.set(Instant::now());
                    let _ = crate::bridge::emit(
                        "integrity-progress",
                        serde_json::json!({ "done": done, "total": total, "current": current }),
                    );
                }
            }))
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "total": total, "broken": broken }))
    })
    .await
}

/// 2.8.0：读取保险柜头部锁定区的失败尝试计数（开锁前提示用，无需密码）。
/// 2.8.2：async 化（同 check_vault_file —— 文件 I/O 不进主线程）。
pub async fn get_lock_info(path: String) -> Result<serde_json::Value, String> {
    // 3.0.0（M-1）：UNC / 设备路径守卫（读取头部也是文件打开）
    ensure_local_path(&path)?;
    // 3.0.1（F9 修复）：扩展名门 + 失败统一泛化 —— 旧实现对任意本地路径
    // 区分「BadMagic / 版本不支持 / 成功」三类结果，是被攻陷 WebView 的
    // 免认证本地文件类型探测原语
    let lower = path.to_ascii_lowercase();
    if !lower.ends_with(".lyt") && !lower.ends_with(".vault") {
        return Err("无法读取保险柜信息".into());
    }
    catch("get_lock_info", || {
        let info = vault_core::read_lock_info(Path::new(&path))
            .map_err(|_| "无法读取保险柜信息".to_string())?;
        Ok(serde_json::json!({
            "failedCount": info.failed_count,
            "locked": info.locked,
            "lockUntilEpoch": info.lock_until_epoch,
        }))
    })
}

/// 2.8.0：读取当前设置（enabled=false 表示未启用持久化，settings 字段为默认值）。
/// 2.8.2：async 化（文件 I/O 不进主线程）。
pub async fn get_settings() -> Result<serde_json::Value, String> {
    catch("get_settings", || match crate::settings::load_active() {
        // 3.0.1（F9 修复）：不再返回配置文件绝对路径 —— 它泄露安装/
        // 配置目录布局，且前端无功能性依赖
        Some((_, s)) => Ok(serde_json::json!({
            "enabled": true,
            "settings": serde_json::to_value(&s).map_err(|e| e.to_string())?,
        })),
        None => Ok(serde_json::json!({
            "enabled": false,
            "settings": serde_json::to_value(crate::settings::load_effective())
                .map_err(|e| e.to_string())?,
        })),
    })
}

/// 2.8.0：启用设置持久化（写入用户选择的位置；已启用时保留现有值迁移到新位置）。
/// 2.8.2：async 化。
pub async fn enable_persistence(location: String) -> Result<String, String> {
    catch("enable_persistence", || {
        let loc = match location.as_str() {
            "portable" => crate::settings::ConfigLocation::Portable,
            "appdata" => crate::settings::ConfigLocation::AppData,
            _ => return Err("未知的配置位置".into()),
        };
        // 3.0.0：全新配置（此前未持久化）的窗口尺寸按主显示器自适应写入 ——
        // 与「还原默认」/ 启动兜底 / 前端 adaptiveWindowSize 同一公式；
        // 已有配置迁移到新位置时保留用户既有尺寸
        let existing = crate::settings::load_active();
        // 3.2.1：启用持久化时把当前会话设置一并迁移过去（未启用时用户可直接调设置）
        let mut s = crate::settings::load_effective();
        if existing.is_none() && crate::settings::session_settings().is_none() {
            if let Some((mw, mh)) = crate::platform::primary_monitor_logical() {
                let (w, h) = crate::settings::adaptive_window_size(mw, mh);
                s.window_width = w;
                s.window_height = h;
            }
        }
        let path = crate::settings::save_to(loc, &s)?;
        crate::settings::clear_session_settings();
        Ok(path.to_string_lossy().to_string())
    })
}

/// 2.8.0：关闭持久化（删除当前生效的配置文件）。
/// 2.8.2：async 化。
pub async fn disable_persistence() -> Result<String, String> {
    catch("disable_persistence", || {
        let path = crate::settings::delete_active()?;
        crate::settings::clear_session_settings();
        // 3.0.0：关闭持久化即整体回到默认态 —— 防截屏（默认开启）由后端立即
        // 恢复；主题 / 窗口尺寸 / 自动锁定由前端在成功返回后即时应用
        if !crate::platform::apply_anti_screenshot(true) {
            log::warn!("关闭持久化后恢复防截屏默认开启失败（重启后仍会按默认值生效）");
        }
        Ok(path.to_string_lossy().to_string())
    })
}

/// 2.8.0：保存设置（3.2.1 起未启用持久化时保存到进程内会话，仅本次运行有效）。
/// 防截屏开关即时生效。
/// 3.0.1（#8 修复）：保险柜打开期间降低安全等级（关防截屏 / 禁用自动锁）
/// 必须提供当前分区口令并通过验证 —— 被攻陷的 WebView 一次 invoke 即可解除
/// SetWindowDisplayAffinity 并禁用自动锁柜的路径就此关闭（F22 的提示条只在
/// 启动时出现，不构成防护）。
pub async fn save_settings(
    state: Arc<AppState>,
    settings: serde_json::Value,
    mut confirm_password: Option<String>,
    key_file_path: Option<String>,
) -> Result<(), String> {
    run_blocking(&state, "save_settings", move |state| {
        // 3.1.1（LV-01/LV-07）：统一认证冷却，且口令在全部出口零化。
        // 3.3.3（M-05 修复）：传统 KDF 密钥文件分区需要把 key_file_data 传给
        // verify_current_password（旧实现硬编码 None，密码正确也永远报错）。
        let result: Result<(), String> = (|| {
            let s: crate::settings::Settings =
                serde_json::from_value(settings).map_err(|e| format!("设置格式无效: {}", e))?;
            let s = s.sanitized();
            let key_data = load_key_file(&key_file_path);
            let outcome = (|| {
                let kd: Option<&[u8]> = match &key_data {
                    Ok(Some(v)) => Some(v.as_slice()),
                    Ok(None) => None,
                    Err(e) => return Err(e.clone()),
                };
                // 3.0.1（#8 修复）：降级判定与口令确认（仅当保险柜打开时）
                // 3.3.3（M-04 修复）：开启「导入后擦除源文件」是不可逆数据破坏
                // 触发开关，敏感级别不低于关闭防截屏/禁用自动锁 —— 同样纳入
                // 降级判定，要求当前分区密码确认。
                let degradation = {
                    let guard = lock_vault(state)?;
                    match guard.as_ref() {
                        Some(vault) => {
                            let current = crate::settings::load_effective();
                            let lowered_screenshot =
                                current.anti_screenshot && !s.anti_screenshot;
                            let disabled_autolock =
                                current.autolock_minutes > 0 && s.autolock_minutes == 0;
                            let enabled_wipe = !current.wipe_source_after_import
                                && s.wipe_source_after_import;
                            vault.is_open()
                                && (lowered_screenshot || disabled_autolock || enabled_wipe)
                        }
                        None => false,
                    }
                };
                if degradation {
                    state.check_auth_cooldown("vault")?;
                    let pwd = confirm_password
                        .as_deref()
                        .filter(|p| !p.is_empty())
                        .ok_or("降低安全设置（关闭防截屏 / 禁用自动锁 / 开启导入后擦除源文件）需要输入当前分区密码确认")?;
                    let mut guard = lock_vault(state)?;
                    let vault = guard.as_mut().ok_or("保险柜未打开")?;
                    let fk = session_file_key_response(vault)?;
                    if vault
                        .verify_current_password(pwd, kd, fk.as_deref())
                        .is_err()
                    {
                        // 3.3.3（M-01）：真正的口令验证失败才记录冷却
                        state.record_auth_failure("vault");
                        return Err("当前分区密码不正确，安全设置未更改".to_string());
                    }
                }
                // 3.3.1 修复：先应用并复核防截屏实际状态，再持久化设置。
                // 旧实现先保存后应用，关闭防截屏时若 WDA_NONE 未真正生效，
                // 配置已写成 false 而窗口仍被排除在截屏之外，用户反复切换无效。
                #[cfg(windows)]
                if !crate::platform::apply_anti_screenshot(s.anti_screenshot) {
                    return Err(if s.anti_screenshot {
                        "防截屏保护开启失败（系统不支持或窗口句柄异常），设置未保存"
                    } else {
                        "关闭防截屏失败：窗口仍受截屏保护，设置未保存（可重试或重启程序）"
                    }
                    .into());
                }
                match crate::settings::active_config_path() {
                    Some(path) => crate::settings::save_at(&path, &s)?,
                    // 3.2.1：未启用持久化也允许直接调整设置，只存进程内、不写盘
                    None => crate::settings::set_session_settings(s.clone()),
                }
                Ok(())
            })();
            if let Ok(Some(kd)) = key_data {
                vault_core::wipe::secure_wipe_vec(kd);
            }
            outcome
        })();
        if let Some(ref mut pwd) = confirm_password {
            pwd.as_mut_str().zeroize();
        }
        result
    })
    .await
}

/// 2.8.0：系统锁屏 / 睡眠 / 注销触发的自动关闭（system_events 调用）。
/// 关闭会话 + 停止剪贴板保护 + 通知前端回到启动弹窗。
/// 仅 Windows 的 system_events 模块调用，非 Windows 平台静默保留。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn system_lock_vault(state: &Arc<AppState>) -> Result<(), String> {
    catch("system_lock_vault", || {
        let mut guard = lock_vault(state)?;
        if let Some(v) = guard.as_mut() {
            v.close();
        }
        *guard = None;
        // 3.3.3（M-17）：统一会话收尾（含媒体令牌作废与内容搜索取消）
        cleanup_session_extras();
        Ok(())
    })?;
    // 3.3.3（H-04）：锁柜时清扫遗留的拖出临时明文目录
    sweep_drag_dirs();
    let _ = crate::bridge::emit("vault-locked", ());
    Ok(())
}

// ───────────────── 启动检测：扫描目录下的保险柜文件 ─────────────────

/// 扫描单个目录（非递归）下的 .lyt / .vault 文件，仅普通文件、跳过符号链接、
/// 经 magic bytes 校验。供启动检测各候选目录复用。
fn collect_vault_files_in(
    dir: &std::path::Path,
    out: &mut Vec<(std::path::PathBuf, std::time::SystemTime, u64)>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        // 仅扫描普通文件，跳过符号链接防止被利用
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        // 后缀检查：.lyt 或 .vault（兼容旧版）
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        if ext != "lyt" && ext != "vault" {
            continue;
        }
        // N6 修复：验证 magic bytes，避免误识别其他工具的同后缀文件
        // （如 HashiCorp Vault、1Password 等）
        if !vault_core::is_vault_file(&path) {
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        out.push((path, mtime, meta.len()));
    }
}

/// 扫描指定目录下（非递归）的 .lyt / .vault 文件，返回文件名列表（按修改时间倒序）。
/// 用于启动时的快速打开弹窗。
///
/// `dir` 参数只支持占位符白名单：`$DESKTOP` / `$DOCUMENT` / `$DOWNLOAD` /
/// `$HOME` / `$REMOVABLE`（3.3.1 新增：本机 U 盘可移动磁盘根目录）。
/// 3.0.1（F11 整理）：删除「绝对路径：直接使用」的过时说明 —— 该分支已在
/// 3.0.0 L1 审计修复中移除（任意目录扫描是保险柜清单枚举原语）。
///
/// 2.4.1（P0-1）：目录扫描移入阻塞线程池（网络驱动器/大目录不会冻结 UI）。
pub async fn scan_vault_files(dir: String) -> Result<Vec<serde_json::Value>, String> {
    catch("scan_vault_files", || {
        // 占位符白名单 —— 任意目录参数等于给攻陷方一张「磁盘上有哪些保险柜」
        // 的完整清单（路径 + mtime + 大小）—— 只放行既定扫描位置；
        // $REMOVABLE 由后端枚举系统可移动盘符，前端仍无法指定任意路径。
        let dirs: Vec<std::path::PathBuf> = match dir.as_str() {
            "$DESKTOP" | "$DOCUMENT" | "$DOWNLOAD" | "$HOME" => {
                crate::platform::known_dir(&dir).into_iter().collect()
            }
            "$REMOVABLE" => crate::platform::removable_drive_roots(),
            _ => return Err("不支持的扫描目录（仅允许系统常用位置）".into()),
        };
        let mut entries: Vec<(std::path::PathBuf, std::time::SystemTime, u64)> = Vec::new();
        let removable = dir == "$REMOVABLE";
        for dir_path in dirs {
            if !dir_path.is_dir() {
                continue;
            }
            collect_vault_files_in(&dir_path, &mut entries);
            if removable {
                // U 盘常把保险柜放在一级子目录：额外扫描一层（上限 64 个目录，
                // 避免慢速介质上的大目录树阻塞启动检测）；符号链接目录不跟随。
                let mut scanned = 0usize;
                if let Ok(rd) = std::fs::read_dir(&dir_path) {
                    for entry in rd.flatten() {
                        if scanned >= 64 {
                            break;
                        }
                        let sub = entry.path();
                        if let Ok(meta) = std::fs::symlink_metadata(&sub) {
                            if meta.file_type().is_dir() {
                                scanned += 1;
                                collect_vault_files_in(&sub, &mut entries);
                            }
                        }
                    }
                }
            }
        }
        // 按修改时间倒序（最新在前）
        entries.sort_by_key(|e| std::cmp::Reverse(e.1)); // 2.8.1：修改时间倒序
        let result = entries
            .into_iter()
            .map(|(p, mtime, size)| {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                let mtime_secs = mtime
                    .duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                serde_json::json!({
                    "path": p.to_string_lossy().to_string(),
                    "name": name,
                    "mtime": mtime_secs,
                    "size": size,
                })
            })
            .collect();
        Ok(result)
    })
}

// ───────────────── 提取全部文件 ─────────────────

/// 检查提取全部文件时目标子文件夹是否已存在（供前端预检覆盖提示）。
/// 2.4.1（P1-16）：返回结构化对象 { exists, dest_name, dest_path }
/// 2.8.2（H2）：两段式流程的预检 —— 核验令牌但**不消费**（最终提取才焚）。
pub async fn check_extract_all_dest(
    state: Arc<AppState>,
    dest_parent_folder: String,
    token: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "check_extract_all_dest", move |state| {
        let guard = lock_vault(state)?;
        let vault = guard.as_ref().ok_or("保险柜未打开")?;
        let vault_path = vault.get_path().ok_or("保险柜未打开或路径不可用")?;
        let safe_stem = export_stem(vault_path);

        // 2.8.2（H2）：预检不焚令牌（peek）；2.8.2（M7）：保护目录拒绝。
        // 3.0.1（#10 修复）：peek 返回值必须与传入路径严格比对 —— 旧实现丢弃
        // 返回值，「过期令牌 + 任意路径」可探测目标子文件夹存在性（存在性
        // oracle）；最终提取命令本就要求逐条一致，此处对齐。
        let token = token.ok_or("缺少对话框令牌（请通过「提取全部」对话框选择目标）")?;
        let registered = peek_dialog_paths(&token)?;
        if registered.len() != 1 || registered[0] != dest_parent_folder {
            return Err("传入路径与对话框登记不一致（请求可能被伪造）".to_string());
        }
        reject_protected_dest(Path::new(&dest_parent_folder))?;

        let dest_parent = Path::new(&dest_parent_folder);
        let dest_root = dest_parent.join(&safe_stem);
        let exists = dest_root.exists();
        Ok(serde_json::json!({
            "exists": exists,
            "dest_name": safe_stem,
            "dest_path": dest_root.to_string_lossy(),
        }))
    })
    .await
}

/// 提取保险柜内所有文件到指定父目录下。
/// 会自动创建一个与保险柜文件同名（去掉 .lyt/.vault 后缀）的子文件夹作为容器。
/// 2.4.1（P1-16）：返回结构化对象 { ok, fail, dest } 供前端显示结果。
/// 2.8.2（H2/M7）：目标目录必须来自后端对话框令牌 + 保护目录拒绝。
pub async fn extract_all_files(
    state: Arc<AppState>,
    dest_parent_folder: String,
    token: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(&state, "extract_all_files", move |state| {
        let mut guard = lock_vault(state)?;
        let vault = guard.as_mut().ok_or("保险柜未打开")?;

        let vault_path = vault.get_path().ok_or("保险柜未打开或路径不可用")?;
        let safe_stem = export_stem(vault_path);

        // 2.8.2（H2）：最终提取消费令牌；2.8.2（M7）：保护目录拒绝
        let token = token.ok_or("缺少对话框令牌（请通过「提取全部」对话框选择目标）")?;
        verify_dialog_paths(&token, std::slice::from_ref(&dest_parent_folder))?;
        reject_protected_dest(Path::new(&dest_parent_folder))?;

        let dest_parent = Path::new(&dest_parent_folder);
        std::fs::create_dir_all(dest_parent).map_err(|e| e.to_string())?;
        let dest_parent_abs =
            std::fs::canonicalize(dest_parent).map_err(|_| "目标目录无法访问".to_string())?;
        let dest_root = dest_parent_abs.join(&safe_stem);

        // 校验 dest_root 在 dest_parent_abs 下（防路径遍历）— 先校验再创建
        if !dest_root.starts_with(&dest_parent_abs) {
            return Err("目标路径非法".into());
        }
        // 3.3.3（M-12 修复）：拒绝把已存在的链接 / 目录联接点当作导出根 ——
        // 攻击者可预置 `<safe_stem>` junction 指向启动目录/系统目录，
        // `starts_with` 纯词法检查发现不了，canonicalize 会跟着解析过去
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if let Ok(m) = std::fs::symlink_metadata(&dest_root) {
                if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err("导出目标子目录是链接/联接点，已拒绝提取".into());
                }
            }
        }
        #[cfg(not(windows))]
        if let Ok(m) = std::fs::symlink_metadata(&dest_root) {
            if m.file_type().is_symlink() {
                return Err("导出目标子目录是符号链接，已拒绝提取".into());
            }
        }
        std::fs::create_dir_all(&dest_root).map_err(|e| e.to_string())?;
        // 3.3.3（M-12 修复）：创建并对 canonicalize 后的 dest_root 再做一次
        // 保护目录复核 + 父目录归属复核 —— 拒绝「预置 junction 解析到受保护
        // 目标」的绕过（对照 extract_files 对最终 dest_folder 的同款检查）。
        let dest_root_canon =
            std::fs::canonicalize(&dest_root).map_err(|_| "导出目录无法访问".to_string())?;
        reject_protected_dest(&dest_root_canon)?;
        if !dest_root_canon.starts_with(&dest_parent_abs) {
            return Err("目标路径非法（导出根解析后越界）".into());
        }
        let dest_root = dest_root_canon;

        // 委托给 vault-core：单次 load_index，避免 O(n²) 重复加载
        // 2.4.1（P0-5）：overwrite=true —— 前端已通过 check_extract_all_dest 预检
        // 并向用户确认覆盖；旧实现确认「覆盖」后仍用 create_new 拒绝，大批失败
        let (ok, fail, errors) = vault
            .extract_all_files(
                &dest_root,
                true,
                Some(&make_progress_fn(
                    "extract-progress",
                    "filesDone",
                    "filesTotal",
                )),
                None,
            )
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "ok": ok,
            "fail": fail,
            "dest": dest_root.to_string_lossy(),
            "errors": errors,
        }))
    })
    .await
}

#[cfg(test)]
mod tests {
    //! 3.1.1（审计修复）：对话框令牌是「导入/提取只能操作用户亲手选过的路径」
    //! 这一信任模型的唯一执行点，此前零测试。

    use super::*;
    use std::future::Future;

    #[test]
    fn dialog_token_is_one_shot_and_path_bound() {
        let a = "/tmp/lynvault-a.bin".to_string();
        let token = register_dialog_paths(vec![a.clone()]).expect("签发令牌失败");
        // 路径不一致 → 拒绝，且令牌不被消费（失败请求不得焚毁用户的正当选择）
        assert!(verify_dialog_paths(&token, &["/tmp/other.bin".to_string()]).is_err());
        // 正确路径仍可通过
        assert!(verify_dialog_paths(&token, std::slice::from_ref(&a)).is_ok());
        // 一次性：再用即失败
        assert!(verify_dialog_paths(&token, &[a]).is_err());
    }

    #[test]
    fn peek_does_not_consume_token() {
        let a = "/tmp/lynvault-peek.bin".to_string();
        let token = register_dialog_paths(vec![a.clone()]).expect("签发令牌失败");
        let peeked = peek_dialog_paths(&token).expect("peek 失败");
        assert_eq!(peeked, vec![a.clone()]);
        // peek 不焚令牌 —— 两段式流程的最终提取仍可用
        assert!(verify_dialog_paths(&token, &[a]).is_ok());
    }

    #[test]
    fn unknown_token_rejected() {
        assert!(verify_dialog_paths("deadbeef", &[]).is_err());
        assert!(peek_dialog_paths("deadbeef").is_err());
        // 空路径列表也不得凭空通过
        assert!(verify_dialog_paths("deadbeef", &[String::new()]).is_err());
    }

    #[test]
    fn auth_cooldown_rejects_immediate_retry() {
        let state = AppState::new();
        // 3.3.3（M-01 修复）：冷却只由**真正的口令认证失败**触发 —— 调用本身
        // （哪怕成功）不再刷新计时；不同用途独立计数
        assert!(state.check_auth_cooldown("vault").is_ok());
        state.record_auth_failure("vault");
        assert!(state.check_auth_cooldown("vault").is_err());
        assert!(
            state.check_auth_cooldown("office").is_ok(),
            "不同用途不互相误伤"
        );
    }

    #[test]
    fn remote_path_guard_covers_unc_and_device_forms() {
        // 与 single_instance 的守卫同源：命令层一律不得触碰远程/设备路径
        assert!(ensure_local_path(r"\\server\share\v.lyt").is_err());
        assert!(ensure_local_path("//server/share/v.lyt").is_err());
        assert!(ensure_local_path(r"\\?\UNC\server\share\v.lyt").is_err());
        assert!(ensure_local_path(r"\\.\PhysicalDrive0").is_err());
        assert!(ensure_local_path(r"C:\data\v.lyt").is_ok());
        assert!(ensure_local_path(r"\\?\C:\data\v.lyt").is_ok());
    }

    fn tmp_test_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "lynvault-cmd-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn scan_vault_files_whitelist_allows_removable() {
        let poll = |dir: String| {
            let fut = scan_vault_files(dir);
            let mut fut = std::pin::pin!(fut);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(r) => r,
                std::task::Poll::Pending => panic!("scan_vault_files 不应 Pending"),
            }
        };
        // 任意路径仍被拒绝（保持 3.0.0 M-1 占位符白名单语义）
        assert!(poll("C:\\arbitrary\\dir".into()).is_err());
        assert!(poll("$REMOVABLE".into()).is_ok());
        assert!(poll("$DESKTOP".into()).is_ok());
    }

    #[test]
    fn create_vault_with_file_key_2fa_enables_second_factor() {
        fn poll<F: std::future::Future>(fut: F) -> F::Output {
            let mut fut = std::pin::pin!(fut);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            loop {
                match fut.as_mut().poll(&mut cx) {
                    std::task::Poll::Ready(v) => return v,
                    std::task::Poll::Pending => std::thread::yield_now(),
                }
            }
        }
        let dir = tmp_test_dir("create-fk");
        let vault_path = dir.join("with-fk.lyt");
        let key_path = dir.join("factor.key");
        std::fs::write(&key_path, b"a-local-file-as-second-factor").unwrap();
        let vp = vault_path.to_string_lossy().into_owned();
        let kp = key_path.to_string_lossy().into_owned();
        let vt = register_dialog_paths(vec![vp.clone()]).unwrap();
        let kt = register_dialog_paths(vec![kp.clone()]).unwrap();
        let state = Arc::new(AppState::new());
        poll(create_vault(
            state.clone(),
            vp.clone(),
            "correct-horse-battery".into(),
            None,
            Some(vt),
            Some(kp.clone()),
            Some(kt),
        ))
        .expect("带文件密钥创建保险柜失败");
        let status = poll(file_key_status(state.clone())).unwrap();
        assert_eq!(status["enabled"], true, "应已启用文件密钥二因子");
        assert_eq!(status["ready"], true, "会话响应应已就绪");
        poll(close_vault(state)).unwrap(); // 释放独占锁，模拟新会话打开

        // 新会话仅凭主密码无法打开；提供同一文件密钥后可打开
        let state2 = Arc::new(AppState::new());
        assert!(poll(open_vault(
            state2.clone(),
            vp.clone(),
            "correct-horse-battery".into(),
            None,
            Some(false),
            None,
            None,
        ))
        .is_err());
        let kt2 = register_dialog_paths(vec![kp.clone()]).unwrap();
        let state3 = Arc::new(AppState::new());
        poll(open_vault(
            state3.clone(),
            vp.clone(),
            "correct-horse-battery".into(),
            None,
            Some(true),
            Some(kp.clone()),
            Some(kt2),
        ))
        .expect("凭主密码 + 文件密钥应能打开");
        let status2 = poll(file_key_status(state3)).unwrap();
        assert_eq!(status2["enabled"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_key_file_writes_64_random_bytes_and_replaces() {
        let dir = tmp_test_dir("keyfile");
        let target = dir.join("k.key");
        let p = target.to_string_lossy().to_string();
        write_key_file(&p).expect("生成密钥文件失败");
        let first = std::fs::read(&target).unwrap();
        assert_eq!(first.len(), 64);
        // 再写一次：覆盖为新的 64 字节随机内容（不残留旧内容 / 不追加）
        write_key_file(&p).expect("覆盖密钥文件失败");
        let second = std::fs::read(&target).unwrap();
        assert_eq!(second.len(), 64);
        assert_ne!(first, second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wipe_imported_files_wipes_regular_and_refuses_directory() {
        let dir = tmp_test_dir("wipe");
        let f = dir.join("plain.txt");
        std::fs::write(&f, b"secret-data").unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let (wiped, warnings) = wipe_imported_files(&[
            f.to_string_lossy().to_string(),
            sub.to_string_lossy().to_string(),
        ]);
        assert_eq!(wiped, 1, "普通文件应被擦除");
        assert!(!f.exists(), "擦除成功后源文件应被删除");
        assert!(sub.exists(), "目录不应被当作文件擦除");
        assert_eq!(warnings.len(), 1, "目录应作为告警跳过");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_empty_source_dirs_removes_only_empty_dirs() {
        let dir = tmp_test_dir("cleanup");
        let keep = dir.join("keep");
        let empty_nested = keep.join("empty").join("deeper");
        std::fs::create_dir_all(&empty_nested).unwrap();
        let with_file = dir.join("withfile");
        std::fs::create_dir_all(&with_file).unwrap();
        std::fs::write(with_file.join("a.txt"), b"x").unwrap();
        let removed = cleanup_empty_source_dirs(&dir);
        assert!(removed >= 1);
        assert!(with_file.exists(), "含文件的目录必须保留");
        assert!(!empty_nested.exists(), "空目录应被移除");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
