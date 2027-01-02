//! 3.2.0：内嵌前端资源与 `lynvault://` 自定义协议（替代 Tauri 的 asset 协议）。
//!
//! 前端文件在编译期嵌入二进制（单文件 exe），通过 tao+wry 注册的
//! `lynvault` 协议提供：
//! - 仅精确匹配的白名单资源（index.html / styles.css / app.js / tauri-shim.js
//!   / 字体子集 / 圆角图标 icon.png），未知路径一律 404 —— 不存在目录遍历或任意文件读取面；
//! - 响应带 CSP 头（在 Tauri 配置的 CSP 基础上收敛：去掉不再存在的 `ipc:`
//!   来源，新增 `font-src 'self'` 供内嵌字体使用）；
//! - `X-Content-Type-Options: nosniff`、`Cache-Control: no-store`。

use http::{Response, StatusCode};

/// 原 tauri.conf.json 的 CSP（3.0.0 Tauri 2）。3.2.0 同步调整：
/// - `media-src` 保留 `http://lynvault-media.localhost`（Windows 下 wry 把
///   lynvault-media:// 映射成该源）与 `lynvault-media:`（Linux/macOS）；
/// - `connect-src` 收敛为 `'self'`（IPC 走 window.ipc.postMessage，不走网络源）；
/// - 新增 `font-src 'self'`（内嵌 Noto Sans SC 子集）。
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
img-src 'self' data:; media-src 'self' http://lynvault-media.localhost lynvault-media:; \
connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'; frame-src 'none'";

struct Asset {
    path: &'static str,
    mime: &'static str,
    body: &'static [u8],
}

static ASSETS: &[Asset] = &[
    Asset {
        path: "/index.html",
        mime: "text/html; charset=utf-8",
        body: include_bytes!("../../ui/index.html"),
    },
    Asset {
        path: "/styles.css",
        mime: "text/css; charset=utf-8",
        body: include_bytes!("../../ui/styles.css"),
    },
    Asset {
        path: "/app.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../../ui/app.js"),
    },
    Asset {
        // 3.2.0：兼容层（在 index.html 中先于 app.js 加载）
        path: "/tauri-shim.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../../ui/tauri-shim.js"),
    },
    Asset {
        // Noto Sans SC 子集（OFL-1.1）：非中文 Windows 缺少微软雅黑时的中文兜底
        path: "/fonts/NotoSansSC-subset.woff2",
        mime: "font/woff2",
        body: include_bytes!("../../ui/fonts/NotoSansSC-subset.woff2"),
    },
    Asset {
        // 3.3.1：标题栏软件名称左侧的圆角应用图标（与 exe / 窗口 / 托盘同源）
        path: "/icon.png",
        mime: "image/png",
        body: include_bytes!("../icons/icon.png"),
    },
];

fn not_found() -> Response<Vec<u8>> {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(b"not found".to_vec())
        .unwrap()
}

/// `lynvault` 自定义协议处理器。`Request` 由 wry 传入（Windows 上 URI 可能
/// 被映射为 `http://lynvault.localhost/...`，Linux 为 `lynvault://localhost/...`）。
pub fn ui_response(request: &http::Request<Vec<u8>>) -> Response<Vec<u8>> {
    if request.method() != http::Method::GET && request.method() != http::Method::HEAD {
        return not_found();
    }
    let mut path = request.uri().path();
    if path.is_empty() || path == "/" {
        path = "/index.html";
    }
    let Some(asset) = ASSETS.iter().find(|a| a.path == path) else {
        return not_found();
    };
    let body = if request.method() == http::Method::HEAD {
        Vec::new()
    } else {
        asset.body.to_vec()
    };
    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", asset.mime)
        .header("Content-Security-Policy", CSP)
        .header("X-Content-Type-Options", "nosniff")
        .header("Cache-Control", "no-store")
        .header("Referrer-Policy", "no-referrer")
        .body(body)
        .unwrap()
}

/// 导航白名单：只允许停留在内嵌 UI 源；外部链接必须走 opener 命令。
pub fn navigation_allowed(url: &str) -> bool {
    url.starts_with("http://lynvault.localhost/")
        || url.starts_with("https://lynvault.localhost/")
        || url.starts_with("lynvault://localhost/")
        || url == "about:blank"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, uri: &str) -> http::Request<Vec<u8>> {
        http::Request::builder()
            .method(method)
            .uri(uri)
            .body(Vec::new())
            .unwrap()
    }

    #[test]
    fn serves_index_and_assets_only() {
        let r = ui_response(&req("GET", "http://lynvault.localhost/"));
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("object-src 'none'"));
        let icon = ui_response(&req("GET", "http://lynvault.localhost/icon.png"));
        assert_eq!(icon.status(), StatusCode::OK);
        assert_eq!(icon.headers()["content-type"], "image/png");
        // 未知路径 / 目录遍历一律 404
        for uri in [
            "http://lynvault.localhost/../Cargo.toml",
            "http://lynvault.localhost/unknown.txt",
            "http://lynvault.localhost/styles.css/..",
        ] {
            assert_eq!(
                ui_response(&req("GET", uri)).status(),
                StatusCode::NOT_FOUND
            );
        }
        assert_eq!(
            ui_response(&req("POST", "http://lynvault.localhost/")).status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn navigation_whitelists_only_embedded_origin() {
        assert!(navigation_allowed("http://lynvault.localhost/index.html"));
        assert!(navigation_allowed("lynvault://localhost/index.html"));
        assert!(navigation_allowed("about:blank"));
        assert!(!navigation_allowed("https://github.com/lynvortex/LynVault"));
        assert!(!navigation_allowed(
            "http://lynvault.localhost.evil.example/"
        ));
    }
}
