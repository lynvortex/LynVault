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

/// 确保本地代理已启动，返回回环端口（幂等）。
pub fn ensure_started(shared: SharedVault) -> Result<u16, String> {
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
    STOP.store(false, Ordering::SeqCst);
    PORT.store(port, Ordering::SeqCst);
    std::thread::Builder::new()
        .name("gui-media-proxy".into())
        .spawn(move || {
            for stream in listener.incoming() {
                if STOP.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else {
                    continue;
                };
                let shared = shared.clone();
                std::thread::spawn(move || serve(stream, shared));
            }
        })
        .map_err(|e| format!("启动本地媒体流线程失败：{}", e))?;
    Ok(port)
}

/// 停止本地代理并向 accept 发送自连接唤醒，立即释放端口。
pub fn stop() {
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
