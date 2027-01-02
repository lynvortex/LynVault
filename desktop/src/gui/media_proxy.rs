//! 3.2.1：备用 GUI 的本地媒体流代理（音视频流式预览，明文不落盘）。
//!
//! egui 路径没有 WebView 的 `lynvault-media://` 自定义协议，因此以
//! `127.0.0.1:<随机端口>` 的迷你 HTTP 服务承载 `commands::media` 的 Range
//! 解密核心，再把带会话令牌的 URL 交给系统默认播放器打开。
//!
//! 安全边界（与主界面协议层同一水位）：
//! - 仅绑定回环地址、端口随机；URL 必须携带 128-bit 令牌与 b64url(vpath) 段；
//! - 令牌校验 / 扩展名白名单 / 分块布局校验 / 16 MiB 窗口 / 并发闸全部复用
//!   `commands::media::media_stream_for_vault`，不另起一套解密逻辑；
//! - 仅接受 GET，只透传 `Range` 请求头，响应强制 `Cache-Control: no-store`；
//! - 关柜时 `stop()` + `clear_media_tokens()` 使所有在播流立即失效并释放端口。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;

use super::SharedVault;

static PORT: AtomicU16 = AtomicU16::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
/// 3.3.0（V-22）：代理连接并发上限（防本机大量连接耗尽线程）
const MAX_PROXY_CONNS: usize = 16;
static PROXY_CONNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// 3.3.0（V-23）：启动/停止串行化锁（避免并发 ensure_started/stop 泄漏监听器）
static PROXY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct ProxyConnGuard;
impl Drop for ProxyConnGuard {
    fn drop(&mut self) {
        PROXY_CONNS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 确保本地代理已启动，返回回环端口（幂等）。
pub fn ensure_started(shared: SharedVault) -> Result<u16, String> {
    let _guard = match PROXY_LOCK.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let existing = PORT.load(Ordering::SeqCst);
    if existing != 0 && !STOP.load(Ordering::SeqCst) {
        return Ok(existing);
    }
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("启动本地媒体流服务失败：{}", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("读取本地媒体流端口失败：{}", e))?
        .port();
    // 3.3.0（V-23）：先成功 spawn 再发布 STOP/PORT —— 失败时不改动状态，
    // 避免留下“端口已发布但无监听线程”的死状态。
    STOP.store(false, Ordering::SeqCst);
    if let Err(e) = std::thread::Builder::new()
        .name("gui-media-proxy".into())
        .spawn(move || {
            for stream in listener.incoming() {
                if STOP.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else {
                    continue;
                };
                // 3.3.0（V-22）：并发连接有界，超限直接丢弃
                if PROXY_CONNS.fetch_add(1, Ordering::SeqCst) >= MAX_PROXY_CONNS {
                    PROXY_CONNS.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let shared = shared.clone();
                let spawn_res = std::thread::Builder::new()
                    .name("gui-media-conn".into())
                    .spawn(move || {
                        let _conn_guard = ProxyConnGuard;
                        serve(stream, shared);
                    });
                if spawn_res.is_err() {
                    PROXY_CONNS.fetch_sub(1, Ordering::SeqCst);
                }
            }
        })
    {
        STOP.store(true, Ordering::SeqCst);
        return Err(format!("启动本地媒体流线程失败：{}", e));
    }
    PORT.store(port, Ordering::SeqCst);
    Ok(port)
}

/// 停止本地代理并向 accept 发送自连接唤醒，立即释放端口。
pub fn stop() {
    let _guard = match PROXY_LOCK.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    STOP.store(true, Ordering::SeqCst);
    let port = PORT.swap(0, Ordering::SeqCst);
    if port != 0 {
        let _ = TcpStream::connect(("127.0.0.1", port));
    }
}

fn serve(mut stream: TcpStream, shared: SharedVault) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut reader = BufReader::new(&mut stream).take(8192);

    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.is_empty() {
        return;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "GET" || !parts[1].starts_with('/') {
        return;
    }
    let mut builder = http::Request::builder().method("GET").uri(parts[1]);
    loop {
        let mut header = String::new();
        match reader.read_line(&mut header) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        // 只透传 Range；其余头（含 Cookie / Authorization / 自定义头）一律忽略
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("range") {
                builder = builder.header("range", v.trim());
            }
        }
    }
    let Ok(request) = builder.body(Vec::new()) else {
        return;
    };
    let Ok(response) = crate::commands::media::media_stream_for_vault(&shared, &request) else {
        return;
    };

    let status = response.status();
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK")
    );
    for (k, v) in response.headers() {
        let name = k.as_str();
        if matches!(name, "content-type" | "accept-ranges" | "content-range") {
            if let Ok(val) = v.to_str() {
                head.push_str(&format!("{}: {}\r\n", name, val));
            }
        }
    }
    head.push_str(&format!(
        "Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        response.body().len()
    ));
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let _ = stream.write_all(response.body());
    let _ = stream.flush();
}
