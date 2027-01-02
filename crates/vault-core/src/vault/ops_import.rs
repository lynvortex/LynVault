//! 文件写入 —— 导入 / 批量导入 / 文件夹导入 / 文本编辑保存。
//! 3.0.0：v6 会话按 CHUNK_SIZE_V6 分块流式导入（恒定内存），v4/v5 会话行为不变。
use std::fs::{self};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crypto::{chunk_aad, encrypt_gcm};
use crate::error::VaultError;
use crate::index::{ChunkLayout, FileMeta, Index};
use crate::wipe::{dod_overwrite_range, secure_wipe_vec};
use zeroize::Zeroize;

use super::consts::*;
use super::fs_util::*;

use super::Vault;

/// 3.3.3：导入遇到同名冲突时的处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportConflictPolicy {
    /// 保持历史行为：冲突报错且该项不导入
    #[default]
    Reject,
    /// 用户选择「跳过重复项」：冲突项静默跳过，计入 skipped_conflicts
    Skip,
    /// 用户选择「覆盖」：追加新密文 → 换索引落盘 → 擦除旧密文区段
    Overwrite,
}

/// 单个文件写入内存索引的结果。
enum ImportOutcome {
    /// 导入成功；Some 为被替换文件的旧密文 (offset, length)，须在索引落盘后擦除
    Imported(Option<(u64, u64)>),
    /// 冲突项按 Skip 策略跳过
    SkippedConflict,
}

/// 3.3.0：批量导入结果（带成功来源路径清单，供「导入后擦除源文件」仅擦成功项）。
#[derive(Debug, Clone, Default)]
pub struct ImportFilesReport {
    pub ok: usize,
    pub fail: usize,
    pub errors: Vec<String>,
    /// 成功导入的源文件路径（与传入顺序一致；仅普通文件且已落盘索引）
    pub imported: Vec<String>,
    /// 按 Skip 策略跳过的重复项数量
    pub skipped_conflicts: usize,
}

/// 3.3.0：文件夹导入结果（带成功文件清单）。
#[derive(Debug, Clone, Default)]
pub struct ImportFolderReport {
    pub ok: usize,
    pub fail: usize,
    /// 跳过的符号链接 / 特殊条目数
    pub skipped: usize,
    pub errors: Vec<String>,
    /// 成功导入的源文件路径
    pub imported_files: Vec<String>,
    /// 按 Skip 策略跳过的重复项数量
    pub skipped_conflicts: usize,
}

/// 3.3.3（M-21 优化）：批量导入共用的「同父目录大小写不敏感名字」索引。
/// 旧实现每导入一个文件都调 `Index::case_insensitive_collision` 对
/// files/folders 全表扫描并对每个键 `to_lowercase()` 分配新 String ——
/// 10k 文件批量导入构成 O(N²) 次堆分配。批量开始时构建一次本映射，
/// 单次冲突判定降为 O(1) 哈希查询；批内新插入的键随写入同步登记，
/// 与「扫活索引」语义逐字节一致。
pub(crate) enum CollisionEntry {
    /// 该 (父目录小写, 名字小写) 只对应一个精确键
    Single(String),
    /// 多个键共享同一小写折叠（大小写敏感索引中并存的历史形态）
    Multiple,
}

pub(crate) struct CollisionMap(std::collections::HashMap<(String, String), CollisionEntry>);

impl CollisionMap {
    pub(crate) fn build(index: &Index) -> Self {
        let mut m =
            std::collections::HashMap::with_capacity(index.files.len() + index.folders.len());
        for k in index.files.keys().chain(index.folders.keys()) {
            Self::insert_into(&mut m, k);
        }
        CollisionMap(m)
    }

    /// 登记一个新键（批内导入写入索引后同步调用）
    pub(crate) fn insert_key(&mut self, k: &str) {
        Self::insert_into(&mut self.0, k);
    }

    fn insert_into(m: &mut std::collections::HashMap<(String, String), CollisionEntry>, k: &str) {
        let Some((p, n)) = k.rsplit_once('/') else {
            return;
        };
        let key = (p.to_lowercase(), n.to_lowercase());
        match m.get_mut(&key) {
            None => {
                m.insert(key, CollisionEntry::Single(k.to_string()));
            }
            Some(entry) => match entry {
                CollisionEntry::Single(prev) => {
                    if prev != k {
                        *entry = CollisionEntry::Multiple;
                    }
                }
                CollisionEntry::Multiple => {}
            },
        }
    }

    /// 与 `Index::case_insensitive_collision` 同语义：`exclude` 用于
    /// 覆盖精确同名文件时排除自身。
    pub(crate) fn conflicts(&self, vpath: &str, exclude: Option<&str>) -> bool {
        let Some((p, n)) = vpath.rsplit_once('/') else {
            return false;
        };
        let key = (p.to_lowercase(), n.to_lowercase());
        match self.0.get(&key) {
            None => false,
            Some(CollisionEntry::Multiple) => true,
            Some(CollisionEntry::Single(k)) => Some(k.as_str()) != exclude,
        }
    }
}

/// 3.3.3（M-08 修复）：目标冲突分类 —— 预检与导入执行**共用同一判定**，
/// 保证「弹窗列出的冲突集 == 实际会被 Skip/Overwrite 的冲突集」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetConflict {
    /// 精确同名文件且无大小写兄弟 / 文件夹冲突：Overwrite 策略可替换内容
    OverwritableFile,
    /// 命名空间冲突（同名文件夹 / 仅大小写不同的兄弟 / 祖先链穿越文件）：
    /// 任何策略都无法「覆盖」，Overwrite 必然报错
    NamespaceConflict,
}

fn classify_target_conflict(
    index: &Index,
    collision: &CollisionMap,
    vpath: &str,
) -> Option<TargetConflict> {
    // 3.3.3（H-02 修复）：祖先链穿越文件 —— 导入必然失败，归入命名空间冲突
    if Index::first_file_ancestor(&index.files, vpath).is_some() {
        return Some(TargetConflict::NamespaceConflict);
    }
    let exact_file = index.files.contains_key(vpath);
    let folder = index.folders.contains_key(vpath);
    let sibling = collision.conflicts(vpath, if exact_file { Some(vpath) } else { None });
    if !exact_file && !folder && !sibling {
        return None;
    }
    if exact_file && !folder && !sibling {
        Some(TargetConflict::OverwritableFile)
    } else {
        Some(TargetConflict::NamespaceConflict)
    }
}

impl Vault {
    // ═══════════════ 文件导入 ═══════════════

    /// 导入单个文件（独立命令路径：加载缓存索引 → 写入 → 单次 save_index）。
    pub fn import_file(&mut self, src_path: &Path, vpath: &str) -> Result<(), VaultError> {
        let mut index = self.load_index()?;
        let mut collision = CollisionMap::build(&index);
        self.import_file_into_index(
            &mut index,
            &mut collision,
            src_path,
            vpath,
            true,
            None,
            ImportConflictPolicy::Reject,
        )?;
        self.save_index(index)
    }

    /// 2.4.1 新增：批量导入多个文件（P0-2 优化核心）。
    /// 单次 load_index（缓存）+ 内存更新 + **一次** save_index。
    /// 旧实现（前端循环调用 import_file）N 个文件 = N 次全量索引重写
    /// + N×10 次 fsync；现在批量路径只有 1 次。
    ///
    /// 返回 (成功数, 失败数, 失败明细)。单个文件失败记录日志后继续。
    /// 2.8.2：新增条目数上限与失败明细返回 —— 旧实现只返回计数，注释声称
    /// 「明细已反馈前端」但根本没有明细出口。
    /// 3.0.0（优化1）：`file_progress`（第 done 个 / 共 total 个）与
    /// `chunk_progress`（当前文件已加密字节 / 总字节，仅 v6 分块路径）回调。
    pub fn import_files_batch(
        &mut self,
        src_paths: &[String],
        dest_base: &str,
        file_progress: Option<&dyn Fn(usize, usize)>,
        chunk_progress: Option<&dyn Fn(u64, u64)>,
    ) -> Result<(usize, usize, Vec<String>), VaultError> {
        let r =
            self.import_files_batch_report(src_paths, dest_base, file_progress, chunk_progress)?;
        Ok((r.ok, r.fail, r.errors))
    }

    /// 3.3.0：批量导入并返回完整报告（含成功导入的源路径清单）。
    pub fn import_files_batch_report(
        &mut self,
        src_paths: &[String],
        dest_base: &str,
        file_progress: Option<&dyn Fn(usize, usize)>,
        chunk_progress: Option<&dyn Fn(u64, u64)>,
    ) -> Result<ImportFilesReport, VaultError> {
        self.import_files_batch_report_with_policy(
            src_paths,
            dest_base,
            file_progress,
            chunk_progress,
            ImportConflictPolicy::Reject,
        )
    }

    /// 3.3.3：带冲突处理策略的批量导入。
    pub fn import_files_batch_report_with_policy(
        &mut self,
        src_paths: &[String],
        dest_base: &str,
        file_progress: Option<&dyn Fn(usize, usize)>,
        chunk_progress: Option<&dyn Fn(u64, u64)>,
        policy: ImportConflictPolicy,
    ) -> Result<ImportFilesReport, VaultError> {
        if src_paths.len() > MAX_IMPORT_ENTRIES {
            return Err(VaultError::Other(format!(
                "单次导入条目数超过安全上限（{}）",
                MAX_IMPORT_ENTRIES
            )));
        }
        let mut index = self.load_index()?;
        let base_clean = dest_base.trim_end_matches('/');
        // 3.3.3（M-21 优化）：整批共用一份小写折叠冲突索引，单文件判定 O(1)
        let mut collision = CollisionMap::build(&index);
        let mut ok = 0usize;
        let mut fail = 0usize;
        let mut skipped_conflicts = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut imported: Vec<String> = Vec::new();
        let mut wipe_old: Vec<(u64, u64)> = Vec::new();
        // 3.0.1（#50 修复）：file_progress 移入循环逐文件上报（旧实现在循环后
        // 一次调用，进度 0% → 100% 跳变）
        let mut done = 0usize;
        for p in src_paths {
            let src = std::path::Path::new(p);
            let name = src
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let vpath = format!("{}/{}", base_clean, name);
            match self.import_file_into_index(
                &mut index,
                &mut collision,
                src,
                &vpath,
                false,
                chunk_progress,
                policy,
            ) {
                Ok(ImportOutcome::Imported(old)) => {
                    ok += 1;
                    imported.push(p.clone());
                    if let Some(range) = old {
                        wipe_old.push(range);
                    }
                }
                Ok(ImportOutcome::SkippedConflict) => {
                    skipped_conflicts += 1;
                }
                Err(e) => {
                    fail += 1;
                    errors.push(format!("{}: {}", name, e));
                    // 2.8.1：不再把含 vpath 的错误写入明文日志（违反 2.6.1 自定规则），
                    // 失败明细经返回值反馈给前端逐项展示
                    log::warn!("批量导入有失败项（明细已随返回值反馈）");
                }
            }
            done += 1;
            if let Some(cb) = file_progress {
                cb(done, src_paths.len());
            }
        }
        // 2.4.1（P1-14）：批量操作记一条摘要审计，不再逐文件刷审计链
        if ok > 0 || fail > 0 || skipped_conflicts > 0 {
            self.log_event(&format!(
                "批量导入：成功 {} 个，失败 {} 个，跳过重复 {} 个",
                ok, fail, skipped_conflicts
            ));
        }
        if ok > 0 {
            // 2.8.2：批量路径的密文写入省掉了逐文件 fsync —— save_index 的
            // sync_all 作用于同一句柄，会连带刷出全部已写密文，崩溃安全不变
            self.save_index(index)?;
            // 3.3.3：索引落盘后才擦除被覆盖条目的旧密文 —— 与 update_file_content
            // 同一安全顺序，任何时点崩溃索引都指向完整密文
            wipe_replaced_ciphertext(&mut self.file, &wipe_old);
        }
        Ok(ImportFilesReport {
            ok,
            fail,
            errors,
            imported,
            skipped_conflicts,
        })
    }

    /// 3.3.3：预检批量导入的目标冲突清单（供前端弹窗询问是否覆盖）。
    /// 3.3.3（M-08 修复）：只返回**可操作**的冲突 —— 精确同名文件（Overwrite
    /// 真的能替换内容）与批内重复项；命名空间冲突（同名文件夹 / 仅大小写
    /// 不同的兄弟 / 祖先链穿越文件）**不出现在可覆盖清单中**，它们在任何
    /// 策略下都无法覆盖，报错明细会随导入结果逐项反馈，弹窗不再对它们
    /// 做出「覆盖」承诺。
    pub fn import_files_conflicts(
        &self,
        src_paths: &[String],
        dest_base: &str,
    ) -> Result<Vec<String>, VaultError> {
        let index = self.index_ref()?;
        let base_clean = dest_base.trim_end_matches('/');
        let collision = CollisionMap::build(index);
        let mut conflicts = Vec::new();
        // 3.3.3（M-08 修复 CASE_C）：批内重复如实呈现 —— 第二个同名文件依赖
        // 第一项的导入结果（Reject 报错 / Skip 静默跳过 / Overwrite 覆盖第一项），
        // 旧实现预检 0 冲突导致用户完全不知情。
        let mut planned: std::collections::HashSet<String> = std::collections::HashSet::new();
        for p in src_paths {
            let name = std::path::Path::new(p)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let Some(vpath) = Index::clean_vpath(&format!("{}/{}", base_clean, name)) else {
                continue;
            };
            if !planned.insert(vpath.clone()) {
                conflicts.push(vpath.clone());
            }
            if classify_target_conflict(index, &collision, &vpath)
                == Some(TargetConflict::OverwritableFile)
            {
                conflicts.push(vpath);
            }
        }
        conflicts.sort();
        conflicts.dedup();
        Ok(conflicts)
    }

    /// 2.4.1 新增（从 import_file 抽取）：把一个文件加密追加到保险柜并更新**内存中的**索引。
    /// 不写盘、不审计 —— 由调用方决定单文件（import_file：逐次落盘）
    /// 或批量（import_files_batch / import_folder：最后一次落盘）策略。
    /// 2.8.2：`sync_each` 控制是否逐文件 fsync —— 批量路径传 false，由调用方在
    /// save_index 时统一 sync_all（同句柄 sync_all 会连带刷出全部已写密文），
    /// 千文件批量导入从 N 次 fsync 降为 1 次。
    #[allow(clippy::too_many_arguments)]
    fn import_file_into_index(
        &mut self,
        index: &mut Index,
        collision: &mut CollisionMap,
        src_path: &Path,
        vpath: &str,
        sync_each: bool,
        chunk_progress: Option<&dyn Fn(u64, u64)>,
        policy: ImportConflictPolicy,
    ) -> Result<ImportOutcome, VaultError> {
        // M5 修复：归一化 + 校验虚拟路径（2.8.2：收敛到 clean_vpath 单一来源）
        let vpath =
            Index::clean_vpath(vpath).ok_or_else(|| VaultError::Other("无效的虚拟路径".into()))?;
        // 3.0.1（#28）：文件键拒绝根目录（同 IndexManager::add_file）
        if !Index::is_file_vpath_allowed(&vpath) {
            return Err(VaultError::Other("文件路径不能是根目录".into()));
        }

        // 3.3.3（H-02 修复）：目标祖先链不得穿越文件 —— 旧实现通过全部冲突
        // 检查后照常写入密文并登记索引，祖先为文件时产生目录树不可达的孤儿
        // 条目（开启源擦除时源文件已被销毁）。dest_base 本身是文件的场景同样
        // 被此检查拦截。必须在写入任何密文**之前**失败。
        if let Some(anc) = Index::first_file_ancestor(&index.files, &vpath) {
            return Err(VaultError::Other(format!(
                "目标上级路径是文件，无法作为目录: {}",
                anc
            )));
        }

        // C5 修复 + 3.3.3：重名/命名空间冲突按策略处理，绝不静默覆盖
        let exact_file = index.files.get(&vpath).cloned();
        let folder_conflict = index.folders.contains_key(&vpath);
        if exact_file.is_some() || folder_conflict {
            match policy {
                ImportConflictPolicy::Reject => {
                    if folder_conflict {
                        return Err(VaultError::Other(format!(
                            "目标路径已存在同名文件夹，无法导入为文件: {}",
                            vpath
                        )));
                    }
                    return Err(VaultError::Other(format!("目标路径已存在: {}", vpath)));
                }
                ImportConflictPolicy::Skip => return Ok(ImportOutcome::SkippedConflict),
                ImportConflictPolicy::Overwrite => {
                    if folder_conflict {
                        return Err(VaultError::Other(format!(
                            "目标路径已存在同名文件夹，无法覆盖为文件: {}",
                            vpath
                        )));
                    }
                }
            }
        }
        // 3.0.1（#30）：同父目录大小写不敏感查重（跨 files/folders 命名空间）；
        // 覆盖精确同名文件时排除自身，但仍拒绝「仅大小写不同的其它兄弟」
        let exclude_exact = if policy == ImportConflictPolicy::Overwrite && exact_file.is_some() {
            Some(vpath.as_str())
        } else {
            None
        };
        if collision.conflicts(&vpath, exclude_exact) {
            return Err(VaultError::Other(format!(
                "同目录已存在仅大小写不同的文件名（Windows 提取时会冲突）: {}",
                vpath
            )));
        }

        // 3.0.0（v6）：单文件上限 —— v6 分块流式导入提升为 MAX_VAULT_FILE（1 TiB）；
        // v4/v5 保持 MAX_INMEM_BUFFER（Legacy 整段布局的内存固有限制）
        let legacy_session = self.format_version != VERSION_V6;
        let size_limit: u64 = if legacy_session {
            MAX_INMEM_BUFFER as u64
        } else {
            MAX_VAULT_FILE
        };

        // 2.7.0 修复（TOCTOU）：句柄化读取 —— 按元数据快照封顶读取总量，
        // 源文件中途膨胀不会触发无上界分配；v6 分块路径按快照大小**定长**读取，
        // 中途增长只会读到快照前缀，中途收缩 read_exact 失败拒绝（残留密文无害）。
        let src_file = open_import_source(src_path)?;
        let src_meta = src_file.metadata()?;
        if src_meta.len() > size_limit {
            return Err(VaultError::Other(format!(
                "文件过大（{} 字节），超过单次导入上限 {} 字节",
                src_meta.len(),
                size_limit
            )));
        }
        let size = src_meta.len();
        let name = src_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        // 冻结导入时的 vpath 作为 AAD，此后重命名不再影响解密
        let frozen_aad = vpath.clone();

        // ── 3.0.0（v6）：分块流式导入 —— 恒定 4 MiB 明文缓冲，内存占用与文件大小无关 ──
        // 空文件走 Legacy（0 字节无分块收益，nonce+tag 纯开销）。
        let (offset, total_cipher_len, layout) = if !legacy_session && size > 0 {
            let chunk_size = CHUNK_SIZE_V6;
            let chunk_count = size.div_ceil(chunk_size);
            let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
            let offset = file.seek(SeekFrom::End(0))?;
            let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
            // 3.0.0（优化1）：读/加密流水线 —— 后台线程预读下一块，
            // sync_channel(1) 有界通道限制在途 ≤ 2 块（约 8 MiB）；
            // 磁盘读取与加密/写盘重叠，AES-NI 下吞吐提升明显
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>, std::io::Error>>(1);
            let src_ref = &src_file;
            // scope 返回写入的密文总长（内部错误经 `?` 传播）
            let written = std::thread::scope(|s| {
                s.spawn(move || {
                    let mut pos = 0u64;
                    loop {
                        if pos >= size {
                            break;
                        }
                        let n = std::cmp::min(chunk_size, size - pos) as usize;
                        let mut b = vec![0u8; n];
                        match (&*src_ref).read_exact(&mut b) {
                            Ok(()) => {
                                pos += n as u64;
                                // 3.0.1（#23 修复）：send 失败 = 主线程已退出
                                //（出错路径）：SendError 会把载荷原样带回，
                                // 取回并清零（旧实现注释写「清零后丢弃」但
                                // 实际丢弃的 Err 载荷未经零化）
                                if let Err(send_err) = tx.send(Ok(b)) {
                                    if let Ok(mut b) = send_err.0 {
                                        b.zeroize();
                                    }
                                    break;
                                }
                            }
                            Err(e) => {
                                // 部分读取的 b 同样含源明文（L5：失败路径不留残留）
                                b.zeroize();
                                let _ = tx.send(Err(e));
                                break;
                            }
                        }
                    }
                });
                let mut written = 0u64;
                let mut done_plain = 0u64;
                for received in rx {
                    let mut plain = match received {
                        Ok(b) => b,
                        Err(e) => return Err(e.into()),
                    };
                    let i = done_plain.div_ceil(chunk_size);
                    let enc = encrypt_gcm(
                        enc_key,
                        &plain,
                        &chunk_aad(&frozen_aad, i, chunk_count),
                        None,
                    );
                    done_plain += plain.len() as u64;
                    plain.zeroize();
                    let enc = enc?;
                    file.write_all(&enc)?;
                    written += enc.len() as u64;
                    if let Some(cb) = chunk_progress {
                        cb(done_plain.min(size), size);
                    }
                }
                Ok::<u64, VaultError>(written)
            })?;
            if sync_each {
                file.flush()?;
                file.sync_all()?;
            }
            (
                offset,
                written,
                ChunkLayout::Chunked {
                    chunk_size,
                    chunk_count,
                },
            )
        } else {
            // ── Legacy 整段导入（v4/v5 会话；v6 的空文件）——与历史行为逐字节一致 ──
            let mut data = Vec::with_capacity(std::cmp::min(size as usize, MAX_INMEM_BUFFER));
            if let Err(e) = (&src_file)
                .take((MAX_INMEM_BUFFER as u64) + 1)
                .read_to_end(&mut data)
            {
                secure_wipe_vec(data); // 读到一半失败的明文也一并零化
                return Err(e.into());
            }
            drop(src_file);
            if data.len() > MAX_INMEM_BUFFER {
                secure_wipe_vec(data);
                return Err(VaultError::Other(format!(
                    "文件过大（读取时超过 {} 字节），超过单次导入上限",
                    MAX_INMEM_BUFFER
                )));
            }
            let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
            let encrypted = encrypt_gcm(enc_key, &data, frozen_aad.as_bytes(), None)?;
            let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
            let offset = file.seek(SeekFrom::End(0))?;
            file.write_all(&encrypted)?;
            if sync_each {
                file.flush()?;
                file.sync_all()?;
            }
            let len = encrypted.len() as u64;
            secure_wipe_vec(data);
            (offset, len, ChunkLayout::Legacy)
        };
        let _ = layout.is_legacy(); // 布局信息已随条目落索引（仅消除 lint 歧义）

        // 记录旧密文范围（若覆盖），等调用方 save_index 后再擦除
        let wipe_old = exact_file.map(|m| (m.offset, m.length));
        // 直接更新内存索引（与 IndexManager::add_file 相同语义），
        // 由调用方统一 save_index
        index.files.insert(
            vpath.clone(),
            FileMeta {
                name,
                size,
                offset,
                length: total_cipher_len,
                aad_tag: Some(frozen_aad),
                layout,
            },
        );
        // 3.1.1（审计修复）：补齐**完整祖先链** folders 条目 —— 旧实现只登记
        // 直接父目录，深层 vpath（`/a/b/c.txt`）会让 `/a` 缺席而整条路径在
        // `list_folder` 中不可达（只能靠搜索命中）。
        // 3.3.3（H-02 修复）：祖先穿越文件时返回 Err（最后的防线，前置检查
        // 已在写密文前拦截）。
        Index::ensure_parent_folders(&index.files, &mut index.folders, &vpath)?;
        // 3.3.3（M-21 优化）：批内新键同步登记进冲突索引，后续文件的小写
        // 折叠判定与「扫活索引」语义一致
        collision.insert_key(&vpath);
        Ok(ImportOutcome::Imported(wipe_old))
    }

    /// 2.5.1 新增：原地更新文件内容（TXT 编辑保存路径）。
    ///
    /// 安全顺序与 secure_delete_file 一致：
    /// 1. 加密新内容追加到文件末尾；
    /// 2. 更新索引指向新密文位置并 save_index（先落盘）；
    /// 3. DoD 7-pass 覆写旧密文区段（失败时残留无害 —— 索引已指向新位置）。
    ///
    /// 任何时点崩溃，索引要么仍指向旧密文（内容未变），要么已指向新密文，
    /// 不会出现索引指向半损坏密文的永久损坏。
    pub fn update_file_content(&mut self, vpath: &str, data: &[u8]) -> Result<(), VaultError> {
        let vpath = Index::normalize_vpath(vpath)
            .filter(|p| Index::validate_vpath(p))
            .ok_or_else(|| VaultError::Other("无效的虚拟路径".into()))?;

        // 防御性上限（调用方 commands.rs 已按 64MB 预检，此处兜底）
        if data.len() > MAX_INMEM_BUFFER {
            return Err(VaultError::Other(format!(
                "内容过大（{} 字节），超过单次写入上限",
                data.len()
            )));
        }

        let mut index = self.load_index()?;
        let meta = index
            .files
            .get(&vpath)
            .ok_or_else(|| VaultError::Other("文件不存在".into()))?
            .clone();

        // 加密新内容：AAD 用导入时冻结的标识（旧索引回退到当前 vpath）。
        // 这里刻意不用当前 vpath —— 否则「重命名后再保存」会把 AAD 悄悄改成新路径，
        // 看起来自愈，实际是又一次把 AAD 绑回可变标识。
        let frozen_aad = meta.aad_tag.clone().unwrap_or_else(|| vpath.clone());
        // 3.0.0（v6）：v6 会话把新内容按分块布局写入（编辑上限 4 MB → 至多 1 块；
        // 空内容走 Legacy）——旧密文区段随后整体擦除，布局切换无兼容负担
        let (offset, total_cipher_len, new_layout) = if self.format_version == VERSION_V6 {
            let chunk_size = CHUNK_SIZE_V6;
            let size = data.len() as u64;
            if size == 0 {
                let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
                let encrypted = encrypt_gcm(enc_key, data, frozen_aad.as_bytes(), None)?;
                let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
                let offset = file.seek(SeekFrom::End(0))?;
                let len = encrypted.len() as u64;
                file.write_all(&encrypted)?;
                (offset, len, ChunkLayout::Legacy)
            } else {
                let chunk_count = size.div_ceil(chunk_size);
                let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
                let offset = file.seek(SeekFrom::End(0))?;
                let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
                let mut written = 0u64;
                for (i, chunk) in data.chunks(chunk_size as usize).enumerate() {
                    let enc = encrypt_gcm(
                        enc_key,
                        chunk,
                        &chunk_aad(&frozen_aad, i as u64, chunk_count),
                        None,
                    )?;
                    file.write_all(&enc)?;
                    written += enc.len() as u64;
                }
                (
                    offset,
                    written,
                    ChunkLayout::Chunked {
                        chunk_size,
                        chunk_count,
                    },
                )
            }
        } else {
            let enc_key = self.enc_key.as_ref().ok_or(VaultError::NotOpen)?;
            let encrypted = encrypt_gcm(enc_key, data, frozen_aad.as_bytes(), None)?;
            let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
            let offset = file.seek(SeekFrom::End(0))?;
            let len = encrypted.len() as u64;
            file.write_all(&encrypted)?;
            (offset, len, ChunkLayout::Legacy)
        };
        {
            let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
            file.flush()?;
            file.sync_all()?;
        }

        // 索引改指向新密文（保留原文件名）
        index.files.insert(
            vpath.clone(),
            FileMeta {
                name: meta.name,
                size: data.len() as u64,
                offset,
                length: total_cipher_len,
                // 沿用原有冻结标识（旧索引为 None），不因保存内容而重新绑定
                aad_tag: meta.aad_tag,
                layout: new_layout,
            },
        );

        self.log_event(&format!("更新文件内容 '{}'", vpath));
        self.save_index(index)?;

        // 索引已安全落盘，覆写旧密文（失败残留无害）
        if let Some(file) = self.file.as_mut() {
            if let Err(e) = dod_overwrite_range(file, meta.offset, meta.length) {
                log::warn!("覆写旧密文失败（残留无害）: {}", e);
            }
            let _ = file.flush();
            let _ = file.sync_all();
        }
        Ok(())
    }

    /// 2.4.1 重写（P0-2）：文件夹导入改为两阶段 ——
    /// 阶段 1 纯文件系统遍历收集 (源路径, 目标虚拟路径)；
    /// 阶段 2 用**单份内存索引**逐文件加密追加，最后一次性 save_index。
    /// 旧实现每导入一个文件都 load_index ×2 + save_index 全量重写一次，
    /// 1000 个文件 ≈ 2000 次解密加载 + 1000 次全量索引写 + 7000+ 次 fsync。
    /// 返回 (成功数, 失败数, 跳过的符号链接数)。
    /// 2.8.2 修复两点：① 空目录（或全部内容都是符号链接）也会登记文件夹
    /// 条目 —— 旧实现静默丢弃，用户以为导入成功却什么都没有；② 符号链接
    /// 跳过数真实计入返回值（旧日志谎称「已计入失败计数」）。
    /// 3.0.0（优化1）：`file_progress`（第 done 个 / 共 total 个文件）。
    pub fn import_folder(
        &mut self,
        src: &Path,
        base: &str,
        file_progress: Option<&dyn Fn(usize, usize)>,
    ) -> Result<(usize, usize, usize), VaultError> {
        let r = self.import_folder_report(src, base, file_progress)?;
        Ok((r.ok, r.fail, r.skipped))
    }

    /// 3.3.0：文件夹导入并返回完整报告（含成功导入的源文件清单）。
    pub fn import_folder_report(
        &mut self,
        src: &Path,
        base: &str,
        file_progress: Option<&dyn Fn(usize, usize)>,
    ) -> Result<ImportFolderReport, VaultError> {
        self.import_folder_report_with_policy(
            src,
            base,
            file_progress,
            ImportConflictPolicy::Reject,
        )
    }

    /// 3.3.3：带冲突处理策略的文件夹导入。
    pub fn import_folder_report_with_policy(
        &mut self,
        src: &Path,
        base: &str,
        file_progress: Option<&dyn Fn(usize, usize)>,
        policy: ImportConflictPolicy,
    ) -> Result<ImportFolderReport, VaultError> {
        let source_meta = fs::symlink_metadata(src)?;
        if source_meta.file_type().is_symlink() || !source_meta.is_dir() {
            return Err(VaultError::Other("导入源必须是非链接目录".into()));
        }
        let base_name = src
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let base_clean = base.trim_end_matches('/');

        // 阶段 1：收集（无 self 借用，纯遍历；条目 = (源路径, 目标 vpath, is_dir)）
        let mut collected: Vec<(PathBuf, String, bool)> = Vec::new();
        let mut entries_seen = 0usize;
        let mut skipped_symlinks = 0usize;
        // 3.0.1（#49 修复）：FIFO / 设备文件等非常规条目与符号链接同等计数
        let mut skipped_special = 0usize;
        Self::collect_import_files(
            src,
            &format!("{}/{}", base_clean, base_name),
            0,
            &mut entries_seen,
            &mut collected,
            &mut skipped_symlinks,
            &mut skipped_special,
        )?;

        // 阶段 2：单份索引逐文件导入，最后一次落盘
        let mut index = self.load_index()?;
        // 3.3.3（M-21 优化）：整批共用一份小写折叠冲突索引
        let mut collision = CollisionMap::build(&index);
        // 3.3.3（M-10 修复）：folders 是否有新增（含根目录与子目录 or_insert
        // 新插入的情况）—— 只新增了空子目录、文件全部 Skip 时也必须落盘，
        // 否则刚「导入成功」的新子目录立刻从目录列表消失且未持久化
        let mut folders_dirty = false;

        // 2.8.2：根文件夹条目先登记（空目录也要有）；若同名**文件**已存在
        // 则是命名空间碰撞，明确拒绝
        let root_vpath = Index::clean_vpath(&format!("{}/{}", base_clean, base_name))
            .ok_or_else(|| VaultError::Other("无效的目标路径".into()))?;
        if index.files.contains_key(&root_vpath) {
            return Err(VaultError::Other(format!(
                "目标路径已存在同名文件，无法导入为文件夹: {}",
                root_vpath
            )));
        }
        let root_folder_new = !index.folders.contains_key(&root_vpath);
        if root_folder_new {
            index.folders.insert(root_vpath, true);
            folders_dirty = true;
        }

        if collected.is_empty() {
            // 空目录：仅登记文件夹本身
            self.log_event(&format!(
                "导入空文件夹 '{}'（含 0 个文件，跳过 {} 个符号链接、{} 个特殊条目）",
                base_name, skipped_symlinks, skipped_special
            ));
            self.save_index(index)?;
            return Ok(ImportFolderReport {
                ok: 0,
                fail: 0,
                skipped: skipped_symlinks + skipped_special,
                errors: Vec::new(),
                imported_files: Vec::new(),
                skipped_conflicts: 0,
            });
        }

        let mut ok = 0usize;
        let mut fail = 0usize;
        let mut skipped_conflicts = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut imported_files: Vec<String> = Vec::new();
        let mut wipe_old: Vec<(u64, u64)> = Vec::new();
        // 3.3.3（L-6）：目录条目先登记（含空子目录；已有同名文件则命名空间碰撞拒绝）
        // 3.3.3（H-02 修复）：子目录撞已有文件时，Skip/Overwrite 也**不能只
        // continue 后放任子文件继续导入** —— 旧行为会让该目录下的文件全部
        // 落成不可达孤儿。现在把整棵冲突子树记入 blocked_dirs：目录不再登记，
        // 其子文件统一计入 skipped_conflicts。
        let mut blocked_dirs: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (_src_path, dest_vpath, is_dir) in collected.iter() {
            if *is_dir {
                if index.files.contains_key(dest_vpath) {
                    match policy {
                        ImportConflictPolicy::Reject => {
                            return Err(VaultError::Other(format!(
                                "目标路径已存在同名文件，无法导入为文件夹: {}",
                                dest_vpath
                            )));
                        }
                        _ => {
                            blocked_dirs.insert(dest_vpath.clone());
                            continue;
                        }
                    }
                }
                if blocked_dirs
                    .iter()
                    .any(|b| dest_vpath.starts_with(&format!("{}/", b)))
                {
                    // 冲突目录的子目录不再登记（其父链上有文件前缀）
                    continue;
                }
                if !index.folders.contains_key(dest_vpath) {
                    index.folders.insert(dest_vpath.clone(), true);
                    folders_dirty = true;
                }
            }
        }
        let total_files = collected.iter().filter(|(_, _, d)| !*d).count();
        let mut done_files = 0usize;
        for (src_path, dest_vpath, is_dir) in collected {
            if is_dir {
                continue; // 目录条目已在上方登记
            }
            // 3.3.3（H-02 修复）：冲突目录子树内的文件统一按 Skip 语义计入
            // skipped_conflicts，不再尝试导入（写入前还有祖先文件检查兜底）
            if blocked_dirs
                .iter()
                .any(|b| dest_vpath.starts_with(&format!("{}/", b)))
            {
                skipped_conflicts += 1;
                continue;
            }
            match self.import_file_into_index(
                &mut index,
                &mut collision,
                &src_path,
                &dest_vpath,
                false,
                None,
                policy,
            ) {
                Ok(ImportOutcome::Imported(old)) => {
                    ok += 1;
                    imported_files.push(src_path.to_string_lossy().into_owned());
                    if let Some(range) = old {
                        wipe_old.push(range);
                    }
                }
                Ok(ImportOutcome::SkippedConflict) => {
                    skipped_conflicts += 1;
                }
                Err(e) => {
                    fail += 1;
                    errors.push(format!(
                        "{}: {}",
                        dest_vpath.rsplit('/').next().unwrap_or(""),
                        e
                    ));
                    // 2.8.1：不再把含 vpath 的错误写入明文日志（违反 2.6.1 自定规则），
                    // 失败明细经返回值反馈给前端逐项展示
                    log::warn!("批量导入有失败项（明细已随返回值反馈）");
                }
            }
            done_files += 1;
            if let Some(cb) = file_progress {
                cb(done_files, total_files);
            }
        }
        self.log_event(&format!(
            "导入文件夹 '{}'：成功 {} 个文件，失败 {} 个，跳过重复 {} 个，跳过 {} 个符号链接、{} 个特殊条目",
            base_name, ok, fail, skipped_conflicts, skipped_symlinks, skipped_special
        ));
        // 2.8.2：失败但根文件夹是新登记时也要落盘（保持「文件夹已导入」语义）
        // 3.3.3（M-10 修复）：落盘条件改为 `ok > 0 || folders_dirty` —— 只新增
        // 空子目录、文件全部 Skip 或数量为 0 时也必须 save_index，否则内存里
        // 刚登记的子目录被丢弃，命令返回 Ok 但磁盘与目录列表都没有它们
        if ok > 0 || folders_dirty {
            if ok > 0 {
                let file = self.file.as_mut().ok_or(VaultError::NotOpen)?;
                file.flush()?;
                file.sync_all()?;
            }
            self.save_index(index)?;
            wipe_replaced_ciphertext(&mut self.file, &wipe_old);
        }
        Ok(ImportFolderReport {
            ok,
            fail,
            skipped: skipped_symlinks + skipped_special,
            errors,
            imported_files,
            skipped_conflicts,
        })
    }

    /// 3.3.3：预检文件夹导入中的重复文件清单（供前端弹窗询问是否覆盖）。
    /// 3.3.3（M-08 修复）：目录级冲突（子目录 / 根目录撞已有文件）不再漏报 ——
    /// 它们会让整次导入硬报错（Reject）或整棵子树被跳过（Skip/Overwrite），
    /// 用户必须看到原因。文件级仅返回可覆盖的精确同名文件（与
    /// import_files_conflicts 同一口径；大小写兄弟 / 祖先文件为命名空间冲突，
    /// 不进可覆盖清单）。
    pub fn import_folder_conflicts(
        &self,
        src: &Path,
        base: &str,
    ) -> Result<Vec<String>, VaultError> {
        let source_meta = fs::symlink_metadata(src)?;
        if source_meta.file_type().is_symlink() || !source_meta.is_dir() {
            return Err(VaultError::Other("导入源必须是非链接目录".into()));
        }
        let base_name = src
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let base_clean = base.trim_end_matches('/');
        let mut collected: Vec<(PathBuf, String, bool)> = Vec::new();
        let mut entries_seen = 0usize;
        let mut skipped_symlinks = 0usize;
        let mut skipped_special = 0usize;
        Self::collect_import_files(
            src,
            &format!("{}/{}", base_clean, base_name),
            0,
            &mut entries_seen,
            &mut collected,
            &mut skipped_symlinks,
            &mut skipped_special,
        )?;
        let index = self.index_ref()?;
        let collision = CollisionMap::build(index);
        let mut conflicts = Vec::new();
        // M-08：根目录撞已有文件 —— import_folder_report 对所有策略都会硬报错
        let root_vpath = Index::clean_vpath(&format!("{}/{}", base_clean, base_name));
        if let Some(root) = root_vpath {
            if index.files.contains_key(&root) {
                conflicts.push(root);
            }
        }
        for (_src_path, dest_vpath, is_dir) in collected {
            if is_dir {
                if index.files.contains_key(&dest_vpath) {
                    conflicts.push(dest_vpath);
                }
            } else if classify_target_conflict(index, &collision, &dest_vpath)
                == Some(TargetConflict::OverwritableFile)
            {
                conflicts.push(dest_vpath);
            }
        }
        conflicts.sort();
        conflicts.dedup();
        Ok(conflicts)
    }

    /// 2.4.1 新增：递归收集待导入文件（原 walk_import 的遍历部分，去掉了 self 依赖）。
    /// 2.8.2：`skipped_symlinks` 真实统计跳过的符号链接数。
    /// 3.0.0（L-6）：条目带 is_dir 标记 —— 目录也登记（空子目录不再丢失）。
    fn collect_import_files(
        current: &Path,
        dest_root: &str,
        depth: usize,
        entries_seen: &mut usize,
        out: &mut Vec<(PathBuf, String, bool)>,
        skipped_symlinks: &mut usize,
        skipped_special: &mut usize,
    ) -> Result<(), VaultError> {
        if depth > MAX_IMPORT_DEPTH {
            return Err(VaultError::Other("导入目录层级超过安全上限".into()));
        }
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            *entries_seen += 1;
            if *entries_seen > MAX_IMPORT_ENTRIES {
                return Err(VaultError::Other("导入项目数量超过安全上限".into()));
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                *skipped_symlinks += 1;
                log::warn!("跳过符号链接（未计入失败项，已随返回值反馈）");
                continue;
            }
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let dest_path = format!("{}/{}", dest_root, name);
            if meta.is_dir() {
                // 3.0.0（L-6 审计修复）：子目录也登记为文件夹条目 —— 旧实现只递归
                // 不登记，子目录里的文件会经 import_file_into_index 自动补父目录，
                // 但**空的子目录**被静默丢弃（2.8.2 只修了「空根目录」这一层，
                // 与其注释「空目录也要有」的意图不一致）
                out.push((path.clone(), dest_path.clone(), true));
                Self::collect_import_files(
                    &path,
                    &dest_path,
                    depth + 1,
                    entries_seen,
                    out,
                    skipped_symlinks,
                    skipped_special,
                )?;
            } else if meta.is_file() {
                out.push((path, dest_path, false));
            } else {
                // 3.0.1（#49 修复）：FIFO / 设备文件等非常规条目不再静默丢弃 ——
                // 与符号链接同等计数并随返回值/审计报告
                *skipped_special += 1;
                log::warn!("跳过特殊条目（FIFO/设备文件等，已随返回值反馈）");
            }
        }
        Ok(())
    }
}

/// 3.3.3：索引落盘后按 DoD 7-pass 擦除被覆盖条目的旧密文区段。
/// 擦除失败仅残留无害密文（索引已指向新位置），记告警即可。
fn wipe_replaced_ciphertext(file: &mut Option<std::fs::File>, ranges: &[(u64, u64)]) {
    let Some(file) = file.as_mut() else {
        return;
    };
    for &(offset, length) in ranges {
        if length == 0 {
            continue;
        }
        if let Err(e) = dod_overwrite_range(file, offset, length) {
            log::warn!("覆盖导入后擦除旧密文失败（残留无害）: {}", e);
        }
    }
    let _ = file.flush();
    let _ = file.sync_all();
}
