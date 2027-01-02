//! 文件密钥二次密钥（3.2.0）—— 取代 3.0.0 的 YubiKey 硬件密钥。
//!
//! 用户选择本地普通文件作为「二次密钥」。响应由后端确定性派生：
//!
//! ```text
//! file_digest = SHA-256(文件内容)                     // 流式，64 MiB 上限
//! challenge   = vault_core::crypto::derive_file_key_challenge(头部挑战盐)
//! response    = HMAC-SHA256(key = file_digest, challenge)[..20]
//! ```
//!
//! 20 字节响应直接填入原硬件密钥的响应槽，经
//! `vault_core::crypto::mix_kek_with_response` 混合进分区 KEK ——
//! **保险柜格式零变更**。响应与文件摘要只在后端内存驻留并用 `Zeroizing` 清零，
//! 不落盘、不经 WebView 传递；会话期间需要二因子的操作复用会话响应，
//! 避免中途替换文件内容引发的 TOCTOU。
//!
//! 用户须妥善保管该文件（建议 ≥ 32 字节高熵随机内容，勿放在会被同步/修改的
//! 目录）：文件内容变化或丢失后，启用二因子的分区数据将无法打开。
use std::io::Read;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// 单个文件密钥的读取上限（与 commands::load_key_file 同一预算，防 OOM）
const MAX_FILE_KEY_SIZE: u64 = 64 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// 从用户选定的本地文件派生 20 字节二次密钥响应。
/// `salt` 为保险柜头部保留区 9..41 的公开挑战盐（32 字节）。
pub fn file_key_response(path: &str, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 20]>, String> {
    // 与其余文件打开路径共用 UNC / 设备命名空间守卫（防 NTLM 触发）
    crate::commands::ensure_local_path(path)?;
    let digest = sha256_file(path)?;
    Ok(response_from_digest(&digest, salt))
}

/// 从文件摘要与挑战盐计算响应（纯函数，便于单测）。
pub(crate) fn response_from_digest(digest: &[u8; 32], salt: &[u8; 32]) -> Zeroizing<[u8; 20]> {
    let challenge = Zeroizing::new(vault_core::crypto::derive_file_key_challenge(salt));
    let mut mac = HmacSha256::new_from_slice(digest).expect("HMAC-SHA256 接受任意 32 字节密钥");
    mac.update(&challenge[..]);
    let tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(&tag[..20]);
    out
}

/// 3.3.3（L-15）：不跟随链接的文件打开（Unix O_NOFOLLOW / Windows
/// FILE_FLAG_OPEN_REPARSE_POINT），与项目既有句柄级防护同一纪律。
fn open_nofollow(path: &str) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// 流式读取本地普通文件并计算 SHA-256 摘要，敏感缓冲用后零化。
/// 3.3.3（L-15 修复）：符号链接拒绝检查改为**路径级** symlink_metadata +
/// 打开时不跟随链接 —— 旧实现 `File::open`（跟随链接）后再查句柄元数据的
/// `is_symlink()`，句柄指向的是链接目标，检查恒为 false、永不触发。
fn sha256_file(path: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    // 路径级检查：symlink_metadata 不跟随链接
    let path_meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("无法读取文件密钥：{}", e))?;
    if !path_meta.is_file() || path_meta.file_type().is_symlink() {
        return Err("文件密钥必须是本地普通文件（不可为目录或符号链接）".into());
    }
    let mut f = open_nofollow(path).map_err(|e| format!("无法读取文件密钥：{}", e))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("无法读取文件密钥属性：{}", e))?;
    if !meta.is_file() {
        return Err("文件密钥必须是本地普通文件".into());
    }
    if meta.len() > MAX_FILE_KEY_SIZE {
        return Err(format!("文件密钥过大（{} 字节），上限 64 MB", meta.len()));
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    let res = (|| -> Result<(), String> {
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("读取文件密钥失败：{}", e))?;
            if n == 0 {
                return Ok(());
            }
            total += n as u64;
            if total > MAX_FILE_KEY_SIZE {
                return Err("文件密钥过大（读取时超过 64 MB 上限）".into());
            }
            hasher.update(&buf[..n]);
        }
    })();
    buf.zeroize();
    res?;

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_file(name: &str, content: &[u8]) -> std::path::PathBuf {
        let p =
            std::env::temp_dir().join(format!("lynvault-fk-test-{}-{}", std::process::id(), name));
        std::fs::write(&p, content).expect("写入测试文件密钥失败");
        p
    }

    #[test]
    fn response_is_deterministic_and_bound_to_file_and_salt() {
        let salt_a = [3u8; 32];
        let salt_b = [4u8; 32];
        let p1 = tmp_file("a.bin", b"correct horse battery staple");
        let p2 = tmp_file("b.bin", b"correct horse battery staplx");

        let r1 = file_key_response(p1.to_str().unwrap(), &salt_a).unwrap();
        let r1_again = file_key_response(p1.to_str().unwrap(), &salt_a).unwrap();
        let r2 = file_key_response(p2.to_str().unwrap(), &salt_a).unwrap();
        let r3 = file_key_response(p1.to_str().unwrap(), &salt_b).unwrap();

        assert_eq!(&r1[..], &r1_again[..]);
        assert_ne!(&r1[..], &r2[..]);
        assert_ne!(&r1[..], &r3[..]);
        assert_eq!(r1.len(), 20);

        std::fs::remove_file(p1).ok();
        std::fs::remove_file(p2).ok();
    }

    #[test]
    fn rejects_missing_and_non_regular_paths() {
        let salt = [7u8; 32];
        let missing = std::env::temp_dir().join("lynvault-fk-test-does-not-exist.bin");
        assert!(file_key_response(missing.to_str().unwrap(), &salt).is_err());
        let dir = std::env::temp_dir();
        assert!(file_key_response(dir.to_str().unwrap(), &salt).is_err());
        assert!(file_key_response(r"\\127.0.0.1\share\key.bin", &salt).is_err());
    }

    #[test]
    fn response_from_digest_matches_file_key_response() {
        let salt = [9u8; 32];
        let content = b"lynvault file key unit test";
        let p = tmp_file("digest.bin", content);
        let digest = Sha256::digest(content);
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        assert_eq!(
            &response_from_digest(&d, &salt)[..],
            &file_key_response(p.to_str().unwrap(), &salt).unwrap()[..]
        );
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn file_key_2fa_end_to_end_with_real_vault() {
        use vault_core::Vault;

        let dir = std::env::temp_dir().join(format!("lynvault-fk-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join("fk-e2e.lyt");
        let key_path = dir.join("secret.key");
        let original = b"lynvault-file-key-e2e-secret-content";
        std::fs::write(&key_path, original).unwrap();
        let pwd = "E2E-FileKey-Password-2027";

        let mut v = Vault::default();
        v.create(&vault_path, pwd, None).unwrap();
        let salt = v.file_key_challenge_salt().unwrap();
        let resp = file_key_response(key_path.to_str().unwrap(), &salt).unwrap();
        v.enable_file_key_2fa(pwd, None, &resp).unwrap();
        assert!(v.is_file_key_2fa_active().unwrap());
        v.close();

        // 文件内容被改动 → 响应失配，开柜失败
        std::fs::write(&key_path, b"tampered key file").unwrap();
        let header_salt = vault_core::read_vault_file_key_salt(&vault_path).unwrap();
        let bad = file_key_response(key_path.to_str().unwrap(), &header_salt).unwrap();
        let mut v_bad = Vault::default();
        assert!(v_bad
            .open_and_authenticate(&vault_path, pwd, None, Some(&bad))
            .is_err());

        // 恢复原文件 → 凭正确响应开柜成功
        std::fs::write(&key_path, original).unwrap();
        let good = file_key_response(key_path.to_str().unwrap(), &header_salt).unwrap();
        let mut v_ok = Vault::default();
        assert!(v_ok
            .open_and_authenticate(&vault_path, pwd, None, Some(&good))
            .is_ok());
        assert!(v_ok.is_file_key_2fa_active().unwrap());

        // 凭会话响应解除二因子后，纯密码可再次打开
        v_ok.disable_file_key_2fa(pwd, None, &good).unwrap();
        v_ok.close();
        let mut v_plain = Vault::default();
        assert!(v_plain
            .open_and_authenticate(&vault_path, pwd, None, None)
            .is_ok());
        v_plain.close();

        std::fs::remove_dir_all(&dir).ok();
    }
}
