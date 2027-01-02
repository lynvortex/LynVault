//! 3.3.0（V-32）：加固原子写入的共享实现。
//!
//! 原先 settings.rs / single_instance.rs / commands::write_key_file 各自维护
//! 一份「随机临时名 + create_new + 不跟随符号链接/重解析点 + fsync + 原子
//! rename + 失败清理」逻辑，安全细节（句柄级硬链接校验、权限位）容易漂移。
//! 现统一到本模块：
//! - 临时文件名随机（.name.tmp.<16 hex>），create_new 独占创建，绝不截断既有文件；
//! - Unix：O_NOFOLLOW + 0600；Windows：FILE_FLAG_OPEN_REPARSE_POINT，并在打开后
//!   用 GetFileInformationByHandle 校验硬链接数 == 1 且非重解析点；
//! - 写入后 fsync，再 rename 原子替换目标；任何失败路径清理临时文件。

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

/// 加固原子写入：以临时文件 + fsync + rename 替换 `path`。
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    use rand::RngCore;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let mut suffix = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let hex: String = suffix.iter().map(|b| format!("{:02x}", b)).collect();
    let tmp = parent.join(format!(".{}.tmp.{}", file_name, hex));
    let result: io::Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // 不跟随重解析点（符号链接 / 目录联接）
            opts.custom_flags(0x0020_0000);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(windows)]
        {
            // 句柄级复核：非重解析点 + 硬链接数 == 1（防临时名被预置链接）
            use std::os::windows::fs::MetadataExt;
            use std::os::windows::io::AsRawHandle;
            use windows::Win32::Foundation::HANDLE;
            use windows::Win32::Storage::FileSystem::{
                GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
            };
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            let ok = unsafe {
                GetFileInformationByHandle(HANDLE(f.as_raw_handle() as isize), &mut info)
            }
            .map(|_| info.nNumberOfLinks == 1)
            .unwrap_or(false);
            let attrs = f.metadata().map(|m| m.file_attributes()).unwrap_or(0xFFFF);
            if !ok || attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "临时文件校验失败（疑似符号链接/硬链接注入）",
                ));
            }
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "lynvault-secfs-{}-{}-{}",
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
    fn write_atomic_writes_replaces_and_cleans_temp() {
        let dir = tmp_dir("write");
        let target = dir.join("cfg.json");
        write_atomic(&target, b"first").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        write_atomic(&target, b"second-longer").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"second-longer");
        // 无残留临时文件
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "临时文件应被 rename 或清理");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_fails_on_missing_parent_without_leftovers() {
        let dir = tmp_dir("missing");
        let target = dir.join("nope").join("cfg.json");
        assert!(write_atomic(&target, b"x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
