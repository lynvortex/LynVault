//! 模糊测试：保险柜头部公开字段的解析（开锁前提示 / 挑战盐 / magic 识别）。
//! 目标：任意头部字节不得 panic（校验失败一律返回 Err）。
#![no_main]
use libfuzzer_sys::fuzz_target;

// 3.3.3（L-24 修复）：探针文件改用**不可预测**的子目录 + `create_new` 独占
// 创建 —— 旧实现固定 `temp_dir()/lynvault-fuzz-<pid>/probe.lyt` 并直接
// `std::fs::write`（跟随符号链接），多用户本机预置链接的低概率场景下存在
// 覆写任意可写文件的面。目录名含纳秒级时间戳，预置链接不再可预测。
fuzz_target!(|data: &[u8]| {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "lynvault-fuzz-{}-{}",
        std::process::id(),
        nanos
    ));
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("probe.lyt");
    // create_new = 独占创建；目录名随机使预置链接不可预测
    if std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, data))
        .is_ok()
    {
        let _ = vault_core::read_lock_info(&path);
        let _ = vault_core::read_vault_salt(&path);
        let _ = vault_core::read_vault_file_key_salt(&path);
        let _ = vault_core::is_vault_file(&path);
        let _ = std::fs::remove_file(&path);
    }
    let _ = std::fs::remove_dir_all(&dir);
});
