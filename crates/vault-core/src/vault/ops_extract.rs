//! 文件读取与提取 —— 单文件 / 批量 / 全部提取、内存加载。
//! 3.0.0：Chunked 布局分块流式提取（恒定内存）；Legacy 行为不变。
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::VaultError;
use crate::index::ChunkLayout;
use crate::wipe::secure_wipe_vec;

use super::consts::*;
use super::fs_util::*;

use super::Vault;

/// 3.0.0：提取目标的元数据快照（vpath, rel_dir, 文件名, offset, length, 冻结 AAD, 布局）
type ExtractTarget = (
    String,
    String,
    String,
    u64,
    u64,
    u64,
    Option<String>,
    ChunkLayout,
);

/// 3.3.2：批量提取所选条目的公共父目录（按路径段比较，逐段取最长公共前缀）。
fn extract_common_parent(vpaths: &[String]) -> Vec<String> {
    let parents: Vec<Vec<String>> = vpaths
        .iter()
        .map(|vp| {
            let trimmed = vp.trim_matches('/');
            let parent = match trimmed.rfind('/') {
                Some(pos) => &trimmed[..pos],
                None => "",
            };
            parent
                .split('/')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .collect();
    let Some(first) = parents.first() else {
        return Vec::new();
    };
    let mut common = first.clone();
    for p in &parents[1..] {
        let mut i = 0;
        while i < common.len() && i < p.len() && common[i] == p[i] {
            i += 1;
        }
        common.truncate(i);
    }
    common
}

/// 3.3.2：剥掉公共父目录前缀后再生成相对输出路径。
/// 单个文件 / 同目录多选 → 直接落在目标目录根，不再多生成一层保险柜父文件夹；
/// 选中文件夹 → 保留文件夹自身名称与内部层级；跨目录多选 → 保留彼此的相对层级。
fn extract_stripped_rel_dir(vpath_trimmed: &str, common: &[String]) -> String {
    let Some(pos) = vpath_trimmed.rfind('/') else {
        return String::new();
    };
    let segs: Vec<&str> = vpath_trimmed[..pos]
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let skip = segs
        .iter()
        .zip(common.iter())
        .take_while(|(a, b)| **a == b.as_str())
        .count();
    segs[skip..].join("/")
}

impl Vault {
    /// 2.4.1 新增（P1-12）：批量提取前的目标根目录准备（创建 + 规范化，只做一次）。
    /// 旧实现在 extract_file_inner 里对**每个文件**做 canonicalize，
    /// 批量提取 1000 个文件 = 2000 次冗余系统调用。
    fn prepare_dest_root(dest_folder: &Path) -> Result<PathBuf, VaultError> {
        fs::create_dir_all(dest_folder)?;
        fs::canonicalize(dest_folder).map_err(|_| VaultError::Other("目标目录无法访问".into()))
    }

    /// 提取单个文件。2.4.1：`overwrite` 参数显式控制覆盖语义
    /// （true = 覆盖已存在文件；false = 拒绝并报错，与旧行为一致）。
    ///
    /// 2.5.1 变更：单文件提取**直接放入目标目录**，不再重建其在保险柜内的
    /// 上级目录结构 —— 旧行为提取 /docs/readme.txt 到 D:\out 会生成
    /// D:\out\docs\readme.txt，只提取一个文件也要套一层同名文件夹；
    /// 现在结果为 D:\out\readme.txt。多选批量提取与「提取全部」仍保留完整
    /// 目录结构（避免不同子目录的同名文件在目标根冲突）。
    pub fn extract_file(
        &mut self,
        vpath: &str,
        dest_folder: &Path,
        overwrite: bool,
    ) -> Result<(), VaultError> {
        // 3.3.3（L-21）：只读借用内存索引缓存（旧实现 load_index 深拷贝整个
        // 索引只为读一条文件元数据）
        let (file_name, offset, length, aad_tag, layout) = {
            let index = self.cached_index.as_ref().ok_or(VaultError::NotOpen)?;
            let meta = index
                .files
                .get(vpath)
                .ok_or_else(|| VaultError::Other("文件不存在".into()))?;
            (
                meta.name.clone(),
                meta.offset,
                meta.length,
                meta.aad_tag.clone(),
                meta.layout.clone(),
            )
        };
        let dest_abs = Self::prepare_dest_root(dest_folder)?;
        let aad = aad_bytes(aad_tag.as_deref(), vpath);
        // 委托给内部实现（rel_dir 传空 = 直接放入目标目录，见上方 2.5.1 说明）
        self.extract_file_inner(
            vpath, "", &file_name, offset, length, aad, &layout, &dest_abs, overwrite, None,
        )?;
        // 2.4.1（P1-14）：审计移到调用方 —— 批量提取只记一条摘要
        self.log_event(&format!("提取文件 '{}'", vpath));
        Ok(())
    }

    /// 内部提取实现：已从索引中取出元数据，不再重复 load_index。
    /// 2.4.1 变更：
    /// - `dest_abs` 由调用方提前规范化和校验（P1-12），此处只对非空相对子目录
    ///   做符号链接防御；
    /// - `overwrite` 控制覆盖语义（P0-5）：旧实现固定 create_new 拒绝覆盖，
    ///   与前端「继续提取将覆盖同名文件」确认文案矛盾 —— 用户确认后反而大批失败；
    /// - 成功审计移至调用方（P1-14）；
    /// - `aad` 由调用方用 `aad_bytes` 求值后传入（优先索引里冻结的 aad_tag），
    ///   不能再拿 vpath 现算 —— vpath 可能已被重命名。
    #[allow(clippy::too_many_arguments)] // 2.8.1：历史稳定内部 API，拆参数结构收益为负
    fn extract_file_inner(
        &mut self,
        vpath: &str,
        rel_dir: &str,
        file_name: &str,
        offset: u64,
        length: u64,
        aad: &[u8],
        layout: &ChunkLayout,
        dest_abs: &Path,
        overwrite: bool,
        chunk_progress: Option<&dyn Fn(u64, u64)>,
    ) -> Result<(), VaultError> {
        let safe_name = sanitize_filename(file_name);

        let rel_path: PathBuf = rel_dir
            .split('/')
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .map(sanitize_filename)
            .collect();

        let output_dir = if rel_path.components().count() > 0 {
            dest_abs.join(&rel_path)
        } else {
            dest_abs.to_path_buf()
        };
        fs::create_dir_all(&output_dir)?;
        // 仅当存在相对子目录时才需要 canonicalize 防符号链接逃逸；
        // 目标根目录已由 prepare_dest_root 规范化（P1-12）
        let output_dir_abs = if rel_path.components().count() > 0 {
            let abs = fs::canonicalize(&output_dir)
                .map_err(|_| VaultError::Other("输出目录无法访问".into()))?;
            if !path_within(&abs, dest_abs) {
                return Err(VaultError::Other("输出目录包含符号链接".into()));
            }
            abs
        } else {
            output_dir
        };

        let dest_path = output_dir_abs.join(&safe_name);

        // 路径遍历防护：验证最终路径在目标目录下
        if !path_within(&dest_path, dest_abs) {
            self.log_event(&format!("拦截路径遍历攻击: '{}'", vpath));
            return Err(VaultError::Other("路径遍历攻击已拦截".into()));
        }

        // C8 修复（强化）：使用 O_NOFOLLOW 打开目标文件，防止 TOCTOU 符号链接竞态。
        // 旧实现在 Windows 上仅检查-再-write，存在时间窗口。
        // 现在两端都使用 NO_FOLLOW 等价标志打开。
        // 2.4.1（P0-5）：overwrite=true 时用 create+truncate（仍带 NO_FOLLOW），
        // 让「提取全部」的覆盖确认框名副其实。
        // 2.8.2：删除「写入后验证仍是普通文件」的不实注释 —— 实现从未做该验证，
        // 防护依赖打开标志本身（重解析点在打开时即被拒绝或以本体形式打开）。
        // 3.0.0：Legacy 先解密后打开（解密失败不残留目标文件，与历史一致）；
        // Chunked 打开后分块流式写入（恒定内存；中途解密失败会留下部分写入的
        // 目标文件 —— 与磁盘满等写失败的既有语义一致）。
        #[cfg(unix)]
        fn open_dest_nofollow(dest_path: &Path) -> std::io::Result<std::fs::File> {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dest_path)
        }
        #[cfg(not(unix))]
        fn open_dest_nofollow(dest_path: &Path) -> std::io::Result<std::fs::File> {
            // FILE_FLAG_OPEN_REPARSE_POINT prevents following a final reparse point.
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(0x00200000 | 0x08000000)
                .open(dest_path)
        }
        // 3.3.3（L-08 修复）：失败时清理刚创建的工作文件
        fn cleanup_work_file(f: std::fs::File, work_path: &Path) {
            #[cfg(windows)]
            {
                drop(f);
                let _ = fs::remove_file(work_path);
            }
            #[cfg(not(windows))]
            {
                drop(f);
                let _ = fs::remove_file(work_path);
            }
        }

        // 3.3.3（L-08 修复）：覆盖模式不再原地截断 —— 旧实现 create+truncate
        // 直接毁掉原文件（解密/写盘中途失败 = 原文件已成残骸；硬链接场景连
        // 带破坏其他链接目标）。现在一律先写同目录随机**临时**文件，完整
        // sync 后才替换到目标路径；工作文件与目标分离也天然消除了覆盖路径
        // 的硬链接覆写问题（rename 只改目录项，其他硬链接指向的旧 inode
        // 不受影响）。
        let work_path = if overwrite {
            let mut nonce = [0u8; 8];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
            let hex: String = nonce.iter().map(|b| format!("{:02x}", b)).collect();
            output_dir_abs.join(format!(".lynvault-ext-{}-{}.tmp", std::process::id(), hex))
        } else {
            dest_path.clone()
        };
        let mut f = match open_dest_nofollow(&work_path) {
            Ok(f) => f,
            Err(_) => {
                return Err(VaultError::Other(
                    "目标文件已存在或路径异常（重解析点/符号链接？）".into(),
                ));
            }
        };
        // L7：打开后回验真实路径 —— open 的 NOFOLLOW/REPARSE 标志只作用于
        // 最终文件名，不阻止中间子目录被并发进程换成指向外部的 junction；
        // canonicalize 工作文件即可暴露被重定向的中间路径。复核失败时关闭
        // 并删除刚创建的工作文件（旧 Chunked 分支复核失败时不清理）。
        let recheck = match fs::canonicalize(&work_path) {
            Ok(p) => p,
            Err(_) => {
                cleanup_work_file(f, &work_path);
                return Err(VaultError::Other("目标路径无法解析".into()));
            }
        };
        if !path_within(&recheck, dest_abs) {
            cleanup_work_file(f, &work_path);
            return Err(VaultError::Other("输出目录包含符号链接".into()));
        }

        let write_result = if matches!(layout, ChunkLayout::Legacy) {
            // ── Legacy：整段解密 → 写入（与历史行为逐字节一致）──
            // 3.0.1（#23 修复）：明文在**所有**退出路径上零化
            let data = {
                let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
                let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
                read_decrypt_file_data(file, enc_key, offset, length, aad)?
            };
            let io_result = f.write_all(&data).and_then(|_| f.sync_all());
            secure_wipe_vec(data);
            io_result.map_err(VaultError::Io)
        } else {
            // ── Chunked（v6）：分块流式提取 —— 明文任何时刻至多 4 MiB 在内存 ──
            let (chunk_size, chunk_count) = match layout {
                ChunkLayout::Chunked {
                    chunk_size,
                    chunk_count,
                } => (*chunk_size, *chunk_count),
                _ => unreachable!(),
            };
            let result = stream_decrypt_to_writer(
                self.file.as_mut().ok_or(VaultError::NotOpen)?,
                self.enc_key.as_ref().ok_or(VaultError::NotOpen)?,
                offset,
                length,
                chunk_size,
                chunk_count,
                std::str::from_utf8(aad)
                    .map_err(|_| VaultError::Other("冻结 AAD 标识非 UTF-8".into()))?,
                &mut f,
                chunk_progress,
            );
            result.and_then(|_| f.sync_all().map_err(VaultError::Io))
        };
        if let Err(e) = write_result {
            cleanup_work_file(f, &work_path);
            return Err(e);
        }
        drop(f);
        // 覆盖模式：工作文件完整落盘后才替换目标（rename 在 Windows 上要求
        // 目标不存在 —— 先移除旧文件，此步之前任何失败都不伤及原文件）
        if overwrite {
            if let Err(e) = fs::remove_file(&dest_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    let _ = fs::remove_file(&work_path);
                    return Err(VaultError::Other(format!(
                        "替换目标文件失败（原文件未受影响）: {}",
                        e
                    )));
                }
            }
            if let Err(e) = fs::rename(&work_path, &dest_path) {
                let _ = fs::remove_file(&work_path);
                return Err(VaultError::Other(format!("提取文件落位失败: {}", e)));
            }
        }
        Ok(())
    }

    // ═══════════════ 文件读取 ═══════════════

    /// 3.0.0（优化2）：媒体流式预览的文件信息 —— (明文大小, 是否分块布局)。
    /// 仅 Chunked 布局支持流式（分块独立解密 = 随机访问）；Legacy 整段布局
    /// 维持「提取后查看」。
    pub fn media_file_info(&self, vpath: &str) -> Result<(u64, bool), VaultError> {
        let index = self.cached_index.as_ref().ok_or(VaultError::NotOpen)?;
        let meta = index
            .files
            .get(vpath)
            .ok_or_else(|| VaultError::Other("文件不存在".into()))?;
        let streamable = matches!(meta.layout, ChunkLayout::Chunked { .. }) && meta.size > 0;
        Ok((meta.size, streamable))
    }

    /// 3.0.0（优化2）：媒体流式预览的字节区间读取 —— 解密覆盖 [start, end)
    /// 的若干块并拼接切片，明文内存占用 = 请求窗口大小（调用方封顶）。
    /// 仅 Chunked 布局；块密文位置 = 数据区起点 + 块序号 × (块大小 + 28)
    ///（非末块定长，AAD 绑定块序号防重排）。
    pub fn read_media_range(
        &mut self,
        vpath: &str,
        start: u64,
        end_excl: u64,
    ) -> Result<Vec<u8>, VaultError> {
        use crate::crypto::{chunk_aad, decrypt_into};
        use std::io::{Read, Seek, SeekFrom};
        use zeroize::Zeroize;

        let (offset, aad_tag, layout, size, length) = {
            let index = self.cached_index.as_ref().ok_or(VaultError::NotOpen)?;
            let meta = index
                .files
                .get(vpath)
                .ok_or_else(|| VaultError::Other("文件不存在".into()))?;
            (
                meta.offset,
                meta.aad_tag.clone(),
                meta.layout.clone(),
                meta.size,
                meta.length,
            )
        };
        let (chunk_size, chunk_count) = match layout {
            ChunkLayout::Chunked {
                chunk_size,
                chunk_count,
            } => (chunk_size, chunk_count),
            ChunkLayout::Legacy => {
                return Err(VaultError::Other(
                    "旧版整段布局不支持流式预览，请提取后查看".into(),
                ))
            }
        };
        // 边界与窗口上限（双保险：协议层也已限制）
        const MAX_WINDOW: u64 = 64 * 1024 * 1024;
        if start >= size || end_excl <= start {
            return Err(VaultError::Other("请求区间越界".into()));
        }
        let end = end_excl.min(size);
        if end - start > MAX_WINDOW {
            return Err(VaultError::Other("单次请求窗口过大".into()));
        }

        // 3.0.1（F3）：统一布局解析（chunk_size 上限 + 末块校验 + 全 checked）
        let plan = resolve_chunk_plan(length, chunk_size, chunk_count)?;

        let first = start / plan.chunk_size;
        let last = (end - 1) / plan.chunk_size;
        if last >= plan.chunk_count {
            return Err(VaultError::Other("请求区间越界".into()));
        }
        let frozen = aad_tag.unwrap_or_else(|| vpath.to_string());
        let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
        let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;

        let mut out = Vec::with_capacity((end - start) as usize);
        // 3.0.1（F4）：偏移算术全 checked —— 旧实现 `offset + first * full_ct`
        // 未检查，溢出在 release（overflow-checks=true）下 panic
        let mut pos = offset
            .checked_add(
                first
                    .checked_mul(plan.full_ct)
                    .ok_or_else(|| VaultError::Other("媒体区间算术溢出".into()))?,
            )
            .ok_or_else(|| VaultError::Other("媒体区间算术溢出".into()))?;
        for i in first..=last {
            let ct_len = plan.ct_len(i);
            file.seek(SeekFrom::Start(pos))?;
            let mut enc = vec![0u8; ct_len as usize];
            file.read_exact(&mut enc)?;
            let mut plain = decrypt_into(enc_key, enc, &chunk_aad(&frozen, i, plan.chunk_count))
                .ok_or(VaultError::DecryptFailed)?;
            // 本块明文区间 [i*cs, i*cs+plain_n) 与请求区间 [start, end) 的交集。
            // 3.0.1（F4）：切片前显式 sanity —— 旧实现索引谎报 size 时
            // `lo > hi` 直接 `panic: slice index starts at ... but ends at ...`
            //（普通切片越界不受 overflow-checks 保护，每请求一次 DoS）
            let chunk_plain_lo = i
                .checked_mul(plan.chunk_size)
                .ok_or_else(|| VaultError::Other("媒体区间算术溢出".into()))?;
            let lo = start.saturating_sub(chunk_plain_lo);
            let hi = end.saturating_sub(chunk_plain_lo).min(plan.plain_len(i));
            if lo > hi || hi as usize > plain.len() {
                // 3.0.1（#23 修复）：sanity 拒绝路径同样零化（旧实现先于
                // zeroize 返回，明文残留）
                plain.zeroize();
                return Err(VaultError::Other(
                    "媒体区间与分块布局不一致（索引可能被篡改）".into(),
                ));
            }
            out.extend_from_slice(&plain[lo as usize..hi as usize]);
            plain.zeroize();
            pos = pos
                .checked_add(ct_len)
                .ok_or_else(|| VaultError::Other("媒体区间算术溢出".into()))?;
        }
        Ok(out)
    }

    pub fn load_file_data(&mut self, vpath: &str) -> Result<Vec<u8>, VaultError> {
        let (offset, length, aad_tag, layout) = {
            let index = self.load_index()?;
            let meta = index
                .files
                .get(vpath)
                .ok_or_else(|| VaultError::Other("文件不存在".into()))?;
            (
                meta.offset,
                meta.length,
                meta.aad_tag.clone(),
                meta.layout.clone(),
            )
        };
        // M1 修复：超大文件拒绝全量加载（避免 OOM + Tauri IPC 膨胀）
        // 2.8.2：改用 u64 比较 —— 旧写法 `length as usize` 在 32 位目标上会
        // 回绕（大 u64 变小 usize）使该检查失效（真正的防线在
        // read_decrypt_file_data 内，这里属于纵深防御，因此修正而非删除）
        if length > MAX_INMEM_BUFFER as u64 {
            return Err(VaultError::Other(format!(
                "文件过大（{} 字节），超过单次加载上限 {} 字节，请使用提取功能导出后查看",
                length, MAX_INMEM_BUFFER
            )));
        }
        let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
        let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
        read_decrypt_file_data_layout(
            file,
            enc_key,
            offset,
            length,
            aad_tag.as_deref(),
            vpath,
            &layout,
        )
    }

    /// 提取保险柜内所有文件到指定目录，保留 vpath 目录结构。
    /// R3 修复：真正单次 load_index，循环调用 extract_file_inner（不再重复 load）。
    /// 2.4.1 变更：目标目录只校验/规范化一次（P1-12）；新增 overwrite 参数（P0-5，
    /// 由前端确认框传入 —— 旧实现确认「覆盖」后实际用 create_new 拒绝覆盖，大批失败）。
    /// 返回 (成功数, 失败数, 失败明细)。
    /// 3.0.0（优化1）：`file_progress`（第 done 个 / 共 total 个文件）与
    /// `chunk_progress`（累计已解密字节 / 总字节，跨文件累计）。
    pub fn extract_all_files(
        &mut self,
        dest_folder: &Path,
        overwrite: bool,
        file_progress: Option<&dyn Fn(usize, usize)>,
        chunk_progress: Option<&dyn Fn(u64, u64)>,
    ) -> Result<(usize, usize, Vec<String>), VaultError> {
        let dest_abs = Self::prepare_dest_root(dest_folder)?;
        // 单次 load_index，收集所有文件的元数据
        let file_infos: Vec<ExtractTarget> = {
            let index = self.index_ref()?;
            index
                .files
                .iter()
                .map(|(vpath, meta)| {
                    let vpath_trimmed = vpath.trim_matches('/');
                    let rel_dir = match vpath_trimmed.rfind('/') {
                        Some(pos) => vpath_trimmed[..pos].to_string(),
                        None => "".to_string(),
                    };
                    (
                        vpath.clone(),
                        rel_dir,
                        meta.name.clone(),
                        meta.offset,
                        meta.length,
                        meta.size,
                        meta.aad_tag.clone(),
                        meta.layout.clone(),
                    )
                })
                .collect()
        };
        // 3.0.1（F5）：累计改 checked —— 旧 `sum()` 在 overflow-checks 下遇
        // u64 溢出必然 panic（两条 size = u64::MAX/2+1 的索引条目即可在提取
        // 开始前炸掉进程）；索引交叉校验（Index::validate）落地后正常文件
        // 不会到这里溢出，本检查属于纵深防御。
        let total_bytes: u64 = file_infos
            .iter()
            .map(|f| f.5)
            .try_fold(0u64, |acc, s| acc.checked_add(s))
            .ok_or_else(|| VaultError::Other("文件总大小累计溢出（索引可能被篡改）".into()))?;
        let mut done_bytes: u64 = 0;
        let mut ok = 0usize;
        let mut fail = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut done_files = 0usize;
        // 3.3.3（L-08 修复）：「提取全部」的输出路径大小写不敏感去重 ——
        // sanitize_filename 剔除特殊字符后 `a:b.txt` 与 `ab.txt` 清洗结果同名，
        // 固定 overwrite=true 的旧实现会让后者静默覆盖前者且两者都计入成功。
        // 现在碰撞时自动追加 " (n)" 序号并如实提取。
        let mut used_outputs: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (vpath, rel_dir, file_name, offset, length, size, aad_tag, layout) in &file_infos {
            let rel_clean_parts: Vec<String> = rel_dir
                .split('/')
                .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
                .map(sanitize_filename)
                .collect();
            let base = sanitize_filename(file_name);
            let (stem, ext) = match base.rsplit_once('.') {
                Some((st, e)) if !st.is_empty() && !e.is_empty() => {
                    (st.to_string(), format!(".{}", e))
                }
                _ => (base.clone(), String::new()),
            };
            let mut out_name = base.clone();
            loop {
                let key = format!("{}/{}", rel_clean_parts.join("/"), out_name).to_lowercase();
                if used_outputs.insert(key) {
                    break;
                }
                let n = used_outputs.len() + 1;
                out_name = format!("{} ({}){}", stem, n, ext);
            }
            let file_name: &str = &out_name;
            let aad = aad_bytes(aad_tag.as_deref(), vpath);
            // 分块进度换算为跨文件累计：闭包捕获本文件的完成字节基数
            let wrapped;
            let per_file: Option<&dyn Fn(u64, u64)> = match (chunk_progress, layout) {
                (Some(outer), ChunkLayout::Chunked { .. }) if *size > 0 => {
                    let base = done_bytes;
                    let total = total_bytes;
                    wrapped = move |done: u64, _total: u64| outer(base.saturating_add(done), total);
                    Some(&wrapped)
                }
                _ => None,
            };
            match self.extract_file_inner(
                vpath, rel_dir, file_name, *offset, *length, aad, layout, &dest_abs, overwrite,
                per_file,
            ) {
                Ok(_) => {
                    done_bytes = done_bytes.saturating_add(*size);
                    ok += 1;
                }
                Err(e) => {
                    fail += 1;
                    errors.push(format!("{}: {}", vpath, e));
                    // 2.8.1：错误串含 vpath，不再落明文日志（明细经返回值反馈前端）
                    log::warn!("提取全部有失败项（明细已随返回值反馈）");
                }
            }
            done_files += 1;
            if let Some(cb) = file_progress {
                cb(done_files, file_infos.len());
            }
        }
        // 2.8.1：审计串不再携带真实文件系统路径（抗取证：审计在加密索引内，
        // 但备份/内存转储场景下目的路径属于用户敏感信息）
        self.log_event(&format!("提取全部文件（成功 {}，失败 {}）", ok, fail));
        Ok((ok, fail, errors))
    }

    /// 批量提取指定文件/文件夹到目标目录（单次 load_index，避免 O(n²) 重复加载）。
    /// 文件夹自动展开为其下所有文件；返回 (成功数, 失败数, 失败明细)。
    /// 2.3.0 修复：`extract_files` 命令原先对每个文件重复 load_index，大数据量下退化 O(n²)。
    /// 2.4.1：目标目录只校验一次（P1-12）+ 摘要审计（P1-14）。
    /// 3.0.0（优化1）：回调语义同 extract_all_files。
    /// 3.3.2：输出路径相对「所选条目的公共父目录」而非保险柜根 —— 在子文件夹下
    /// 提取单文件不再多生成一层同名文件夹；文件夹自身层级与「提取全部」不受影响。
    pub fn extract_files_batch(
        &mut self,
        vpaths: &[String],
        dest_folder: &Path,
        file_progress: Option<&dyn Fn(usize, usize)>,
        chunk_progress: Option<&dyn Fn(u64, u64)>,
    ) -> Result<(usize, usize, Vec<String>), VaultError> {
        let dest_abs = Self::prepare_dest_root(dest_folder)?;
        let valid: Vec<String> = vpaths
            .iter()
            .map(|vp| vp.trim_end_matches('/').to_string())
            .filter(|vp| !vp.is_empty() && vp != "/")
            .collect();
        let common_parent = extract_common_parent(&valid);
        let targets: Vec<ExtractTarget> = {
            let index = self.index_ref()?;
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut targets: Vec<ExtractTarget> = Vec::new();
            for vp in &valid {
                let vp_norm = vp.as_str();
                if index.files.contains_key(vp_norm) {
                    if seen.insert(vp_norm.to_string()) {
                        let m = index.files.get(vp_norm).unwrap();
                        let vpath_trimmed = vp_norm.trim_matches('/');
                        let rel_dir = extract_stripped_rel_dir(vpath_trimmed, &common_parent);
                        targets.push((
                            vp_norm.to_string(),
                            rel_dir,
                            m.name.clone(),
                            m.offset,
                            m.length,
                            m.size,
                            m.aad_tag.clone(),
                            m.layout.clone(),
                        ));
                    }
                } else if index.folders.contains_key(vp_norm) {
                    let prefix = format!("{}/", vp_norm);
                    for (fv, m) in &index.files {
                        if (fv.starts_with(&prefix) || fv == vp_norm) && seen.insert(fv.clone()) {
                            let vpath_trimmed = fv.trim_matches('/');
                            let rel_dir = extract_stripped_rel_dir(vpath_trimmed, &common_parent);
                            targets.push((
                                fv.clone(),
                                rel_dir,
                                m.name.clone(),
                                m.offset,
                                m.length,
                                m.size,
                                m.aad_tag.clone(),
                                m.layout.clone(),
                            ));
                        }
                    }
                }
            }
            targets
        };

        let mut ok = 0usize;
        let mut fail = 0usize;
        let mut errors: Vec<String> = Vec::new();
        // 3.0.1（F5）：同 extract_all_files —— 累计改 checked，杜绝 panic
        let total_bytes: u64 = targets
            .iter()
            .map(|t| t.5)
            .try_fold(0u64, |acc, s| acc.checked_add(s))
            .ok_or_else(|| VaultError::Other("文件总大小累计溢出（索引可能被篡改）".into()))?;
        let mut done_bytes: u64 = 0;
        let mut done_files = 0usize;
        for (vpath, rel_dir, file_name, offset, length, size, aad_tag, layout) in &targets {
            let aad = aad_bytes(aad_tag.as_deref(), vpath);
            let wrapped;
            let per_file: Option<&dyn Fn(u64, u64)> = match (chunk_progress, layout) {
                (Some(outer), ChunkLayout::Chunked { .. }) if *size > 0 => {
                    let base = done_bytes;
                    let total = total_bytes;
                    wrapped = move |done: u64, _total: u64| outer(base.saturating_add(done), total);
                    Some(&wrapped)
                }
                _ => None,
            };
            // 批量提取保持「拒绝覆盖」的安全默认；需要覆盖语义时走提取全部（P0-5）
            match self.extract_file_inner(
                vpath, rel_dir, file_name, *offset, *length, aad, layout, &dest_abs, false,
                per_file,
            ) {
                Ok(_) => {
                    done_bytes = done_bytes.saturating_add(*size);
                    ok += 1;
                }
                Err(e) => {
                    fail += 1;
                    errors.push(format!("{}: {}", vpath, e));
                    log::warn!("批量提取有失败项（明细已随返回值反馈）");
                }
            }
            done_files += 1;
            if let Some(cb) = file_progress {
                cb(done_files, targets.len());
            }
        }
        self.log_event(&format!("批量提取：成功 {} 个文件，失败 {} 个", ok, fail));
        Ok((ok, fail, errors))
    }
}

/// 3.0.0（v6）：分块流式解密到任意写入器 —— 逐块「读取密文 → 解密 → 写出」，
/// 明文任何时刻至多一块（CHUNK_SIZE_V6）在内存。长度一致性校验统一走
/// `resolve_chunk_plan`（3.0.1 F3：含 chunk_size 上限）。
#[allow(clippy::too_many_arguments)]
fn stream_decrypt_to_writer<W: std::io::Write>(
    file: &mut std::fs::File,
    enc_key: &[u8; 32],
    offset: u64,
    length: u64,
    chunk_size: u64,
    chunk_count: u64,
    frozen: &str,
    writer: &mut W,
    chunk_progress: Option<&dyn Fn(u64, u64)>,
) -> Result<(), VaultError> {
    use std::io::{Read, Seek, SeekFrom};

    use crate::crypto::decrypt_into;
    use zeroize::Zeroize;

    // 3.0.1（F3）：统一布局解析 —— chunk_size 上限 / 末块校验 / 全 checked。
    // 旧实现唯一检查是「非零」，chunk_count=1 时 2^40 的块尺寸直达
    // vec![0u8; N] → alloc-abort 整个进程。
    let plan = resolve_chunk_plan(length, chunk_size, chunk_count)?;
    // 3.0.1（#27 修复）：与文件长度比对（旧实现求值后丢弃，等于没查）
    let file_len = file.metadata()?.len();
    let end = offset
        .checked_add(length)
        .ok_or_else(|| VaultError::Other("分块密文范围溢出（索引可能被篡改）".into()))?;
    if end > file_len {
        return Err(VaultError::Other(
            "文件密文范围超出保险柜文件（索引可能被篡改或损坏）".into(),
        ));
    }

    // 3.0.0（优化1）：读/解密流水线 —— 后台线程预读下一块密文
    //（密文非敏感，无需零化；sync_channel(1) 限制在途 ≤ 2 块）
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(usize, Vec<u8>), std::io::Error>>(1);
    let file_ref = &file;
    std::thread::scope(|s| {
        s.spawn(move || {
            let mut pos = offset;
            for i in 0..plan.chunk_count {
                let ct_len = plan.ct_len(i);
                let mut enc = vec![0u8; ct_len as usize];
                // &File 同样实现 Read/Seek —— 与会话句柄共享游标但受互斥锁保护，
                // 读线程独占本请求期间的位置语义
                let mut rf = &**file_ref;
                if let Err(e) = rf
                    .seek(SeekFrom::Start(pos))
                    .and_then(|_| rf.read_exact(&mut enc))
                {
                    let _ = tx.send(Err(e));
                    return;
                }
                pos = match pos.checked_add(ct_len) {
                    Some(p) => p,
                    None => {
                        let _ = tx.send(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "分块密文位置溢出",
                        )));
                        return;
                    }
                };
                if tx.send(Ok((i as usize, enc))).is_err() {
                    return; // 主线程已退出
                }
            }
        });
        let mut done: u64 = 0;
        let total: u64 = plan.plaintext_total();
        for received in rx {
            let (i, enc) = match received {
                Ok(v) => v,
                Err(e) => return Err(e.into()),
            };
            let mut plain = decrypt_into(
                enc_key,
                enc,
                &crate::crypto::chunk_aad(frozen, i as u64, plan.chunk_count),
            )
            .ok_or(VaultError::DecryptFailed)?;
            // 3.0.1（#23 修复）：写失败路径先零化再返回（旧实现 `?` 早退跳过）
            if let Err(e) = writer.write_all(&plain) {
                plain.zeroize();
                return Err(e.into());
            }
            done = done.saturating_add(plain.len() as u64);
            plain.zeroize();
            if let Some(cb) = chunk_progress {
                cb(done.min(total), total);
            }
        }
        Ok::<(), VaultError>(())
    })
}
