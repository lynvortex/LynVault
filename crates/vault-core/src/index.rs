use crate::audit::AuditEntry;
use crate::VaultError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;

/// 3.0.0（v6）：文件密文的块布局。
///
/// - `Legacy`：整段一次 GCM（`nonce(12) || ct || tag(16)`）—— v4/v5 全部文件、
///   以及 v6 中导入时为空文件（0 字节无分块收益）的条目。
/// - `Chunked`：按 CHUNK_SIZE_V6（4 MiB）明文分块，每块独立
///   `nonce(12) || ct || tag(16)`，AAD 为 [`crate::crypto::chunk_aad`]。
///
/// 序列化兼容：旧索引（≤2.8.2）没有 `layout` 字段 → `#[serde(default)]` 得到
/// Legacy，行为与历史版本逐字节一致。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub enum ChunkLayout {
    #[default]
    Legacy,
    Chunked {
        chunk_size: u64,
        chunk_count: u64,
    },
}

impl ChunkLayout {
    fn legacy() -> Self {
        ChunkLayout::Legacy
    }

    pub(crate) fn is_legacy(&self) -> bool {
        matches!(self, ChunkLayout::Legacy)
    }
}

/// 文件元数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub offset: u64,
    pub length: u64,
    /// 导入时冻结的 AAD 标识。
    ///
    /// 文件密文的 AAD 原先直接绑定 vpath，而 vpath 是可变的 —— 一旦重命名，
    /// 索引 key 变了但密文没重加密，GCM 认证随即失败（内容永久不可读）。
    /// 现在改为：导入时把当时的 vpath 冻结在这里，此后读写一律以它为准，
    /// 重命名只改索引 key、不再影响 AAD。
    ///
    /// 旧索引没有该字段 → `None`，读取时回退到当前 vpath（与历史行为一致）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aad_tag: Option<String>,
    /// 3.0.0（v6）：密文块布局（缺省 Legacy，向后兼容旧索引）。
    #[serde(
        default = "ChunkLayout::legacy",
        skip_serializing_if = "ChunkLayout::is_legacy"
    )]
    pub layout: ChunkLayout,
}

/// 索引结构（序列化为 JSON 后加密存储）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Index {
    pub files: HashMap<String, FileMeta>, // vpath -> meta
    pub folders: HashMap<String, bool>,   // vpath -> true
    /// 3.0.1（F7）：受限反序列化 —— 超过 AUDIT_PARSE_HARD_CAP 的审计数组
    /// 直接拒绝解析（内存放大 DoS 收口；运行期上限由 add() 的 pop_front 维持）
    #[serde(deserialize_with = "crate::audit::deserialize_capped")]
    pub audit: Vec<AuditEntry>,
    /// 3.0.0（胁迫密码）：本分区的胁迫触发标记。
    ///
    /// 标记只存在于该分区自己的加密索引内 —— 头部、文件布局与普通分区完全
    /// 无差异，不持有该分区密码就无法观测。为 true 时：用本分区密码开柜成功
    /// 后，**其他所有分区**的头部条目被随机覆写（数据永久不可达）。
    /// 旧索引无此字段 → serde default 得到 false，行为与历史一致。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub duress: bool,
}

impl Index {
    pub fn new() -> Self {
        Self {
            files: HashMap::new(),
            folders: HashMap::new(),
            audit: Vec::new(),
            duress: false,
        }
    }

    /// 3.0.1（F3/F4/F5 根治）：索引加载后的布局自洽性校验 —— 每个条目的
    /// size/length/offset/layout 必须满足写入方恒等式。索引整体由 AES-GCM
    /// 保护，篡改需要分区口令；本校验的对手是「投毒文件 / 恶意模板」与
    /// 「真实损坏」—— 让矛盾数据在加载时干净报错，而不是在提取 / 媒体 /
    /// 擦除的算术路径上 panic、巨量分配或越界擦除。
    ///
    /// 恒等式（与 ops_import / IndexManager 写入侧逐字节一致，存量柜全部满足）：
    /// - Legacy：`length == size + 28`（nonce12 + tag16，空文件亦然）
    /// - Chunked：`chunk_size ∈ (0, CHUNK_SIZE_V6]`、`count > 0`、
    ///   `length == size + 28*count`、末块明文 ∈ (0, chunk_size]
    /// - `offset + length ≤ 保险柜文件大小`
    pub fn validate(&self, file_size: u64) -> Result<(), VaultError> {
        // 3.1.1（审计修复）：块几何校验改为调用 `crate::chunk::resolve_chunk_plan`
        // —— 旧实现把 `full_ct_total` / `expected_last` / `expected_size` 三段算术
        // 独立重写了一遍，与读取侧的解析器之间没有任何测试或类型约束保证等价。
        // 现在「校验放过」与「读取能消费」按构造等价；常量也改从叶子模块取，
        // 不再回引 `vault`（index → vault 的常量回边就此切断）。
        let overhead = crate::chunk::CHUNK_OVERHEAD;
        for (vpath, meta) in &self.files {
            let end = meta
                .offset
                .checked_add(meta.length)
                .ok_or_else(|| VaultError::Other(format!("{}: 文件密文范围溢出", vpath)))?;
            if end > file_size {
                return Err(VaultError::Other(format!(
                    "{}: 文件密文范围超出保险柜文件（索引可能被篡改或损坏）",
                    vpath
                )));
            }
            match &meta.layout {
                ChunkLayout::Legacy => {
                    if meta.length < overhead || meta.size != meta.length - overhead {
                        return Err(VaultError::Other(format!(
                            "{}: 密文长度与明文大小不一致（索引可能被篡改或损坏）",
                            vpath
                        )));
                    }
                }
                ChunkLayout::Chunked {
                    chunk_size,
                    chunk_count,
                } => {
                    let plan =
                        crate::chunk::resolve_chunk_plan(meta.length, *chunk_size, *chunk_count)
                            .map_err(|e| VaultError::Other(format!("{}: {}", vpath, e)))?;
                    if meta.size != plan.plaintext_total() {
                        return Err(VaultError::Other(format!(
                            "{}: 明文大小与分块布局不一致（索引可能被篡改或损坏）",
                            vpath
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// 验证虚拟路径是否安全。
    ///
    /// 规则（M5 修复）：
    /// - 必须以 '/' 开头
    /// - 禁止 '..' 段（防止路径遍历）
    /// - 禁止反斜杠
    /// - 禁止空字节 / 控制字符
    /// - 不允许连续 '/'，不允许以 '/' 结尾（根 '/' 除外）
    /// - 每段不允许为空
    ///
    /// 3.0.1（#29）：长度上限 —— 总长 4 KiB、单段 255 字节（对齐常见文件
    /// 系统），攻击性文件名低成本撑大加密索引的路径收口（索引每次落盘
    /// 都要整体重写）。
    pub const MAX_VPATH_LEN: usize = 4096;
    pub const MAX_VPATH_SEG_LEN: usize = 255;

    pub fn validate_vpath(vpath: &str) -> bool {
        if !vpath.starts_with('/') {
            return false;
        }
        if vpath == "/" {
            return true;
        }
        if vpath.len() > Self::MAX_VPATH_LEN {
            return false;
        }
        if vpath.contains('\\') || vpath.contains('\0') {
            return false;
        }
        if vpath.ends_with('/') {
            return false;
        }
        // 拆段检查。注意："/foo".split('/') 会产生 ["", "foo"]，
        // 第一个空段来自开头的 '/'，必须跳过。
        for seg in vpath.split('/').skip(1) {
            if seg.is_empty() {
                // 连续 '/' 产生空段
                return false;
            }
            if seg.len() > Self::MAX_VPATH_SEG_LEN {
                return false;
            }
            if seg == "." || seg == ".." {
                return false;
            }
            // 禁止控制字符
            if seg.chars().any(|c| (c as u32) < 0x20) {
                return false;
            }
        }
        true
    }

    /// 3.0.1（#28 修复）：文件键拒绝根目录 —— validate_vpath 对根的豁免
    /// 被文件创建路径继承时会产生 files["/"] 幽灵条目（根不是文件，两套
    /// 删除/列表实现对它的行为不一致）。
    pub fn is_file_vpath_allowed(vpath: &str) -> bool {
        vpath != "/"
    }

    /// 3.0.1（#30 修复）：同父目录大小写不敏感查重 —— `/Doc.txt` 与
    /// `/doc.txt` 在大小写敏感索引中共存后，Windows 提取时落盘同名，
    /// overwrite=true 时后者静默清空前者。保险柜文件可能跨机器迁移
    ///（Linux 创建 → Windows 提取），检查在**所有平台**生效。
    /// 比较：全 Unicode 小写折叠（近似 NTFS 语义；个别特殊折叠规则的
    /// 差异属残余风险）。
    pub fn case_insensitive_sibling_exists(
        files: &HashMap<String, FileMeta>,
        new_vpath: &str,
    ) -> bool {
        let (parent, name) = match new_vpath.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => return false,
        };
        let name_lower = name.to_lowercase();
        files.keys().any(|k| {
            let (kp, kn) = match k.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => return false,
            };
            kp == parent && kn.to_lowercase() == name_lower
        })
    }

    /// 3.3.0（V-14/V-29）：跨 files / folders 命名空间的大小写不敏感兄弟路径冲突检查。
    /// 用于文件夹新建/改名/移动与文件改名/移动 —— 避免 `/Docs` 与 `/docs` 这类
    /// 在 Windows 提取时会合并/冲突的并存条目。不克隆整张索引表；`exclude_vpath`
    /// 用于改名/移动时排除源条目自身（允许仅大小写的改名）。
    pub fn case_insensitive_collision(
        files: &HashMap<String, FileMeta>,
        folders: &HashMap<String, bool>,
        new_vpath: &str,
        exclude_vpath: Option<&str>,
    ) -> bool {
        let (parent, name) = match new_vpath.rsplit_once('/') {
            Some(v) => v,
            None => return false,
        };
        let name_lower = name.to_lowercase();
        let more = |k: &str| -> bool {
            if Some(k) == exclude_vpath {
                return false;
            }
            let Some((kp, kn)) = k.rsplit_once('/') else {
                return false;
            };
            kp == parent && kn.to_lowercase() == name_lower
        };
        files.keys().any(|k| more(k)) || folders.keys().any(|k| more(k))
    }

    /// 3.3.3（H-02 修复）：返回 `vpath` 的祖先前缀中第一个**已是文件**的前缀。
    ///
    /// 「目标上级路径是文件」会让文件条目成为目录树不可达的孤儿（且开启
    /// 源擦除时源文件已被销毁）—— 所有写入索引的路径（导入 / add_file /
    /// add_folder）都必须先经过本检查。
    pub(crate) fn first_file_ancestor(
        files: &HashMap<String, FileMeta>,
        vpath: &str,
    ) -> Option<String> {
        let segs: Vec<&str> = vpath.split('/').skip(1).filter(|s| !s.is_empty()).collect();
        if segs.len() < 2 {
            return None;
        }
        let mut acc = String::new();
        for seg in &segs[..segs.len() - 1] {
            acc.push('/');
            acc.push_str(seg);
            if files.contains_key(&acc) {
                return Some(acc);
            }
        }
        None
    }

    /// 3.1.1（审计修复）：补齐目标路径的**完整祖先链** folders 条目。
    ///
    /// 旧实现（`add_file` / `import_file_into_index`）只登记**直接父目录**：
    /// 目标路径深度 > 2 且祖先链未登记时（`import_file` 接受任意深度 vpath），
    /// 索引里会出现 `/a/b/c.txt` 而无 `folders["/a"]` —— `list_folder("/")`
    /// 看不到 `/a`、`list_folder("/a")` 看不到 `/a/b`，该文件在 UI 中不可达，
    /// 只能靠搜索命中。`rewrite_folder_keys` 的跨命名空间注释已把这种「遗留
    /// 形态」当作必须防御的现实条件，此处从写入侧直接消除它。
    ///
    /// 3.3.3（H-02 修复）：遇**文件前缀不再静默 break**，改为返回明确错误 ——
    /// 静默 break 会留下目录树不可达的孤儿条目。调用方应在写入密文**之前**
    /// 用 `first_file_ancestor` 预检，本函数是最后的防线。
    pub(crate) fn ensure_parent_folders(
        files: &HashMap<String, FileMeta>,
        folders: &mut HashMap<String, bool>,
        vpath: &str,
    ) -> Result<(), VaultError> {
        let segs: Vec<&str> = vpath.split('/').skip(1).filter(|s| !s.is_empty()).collect();
        if segs.len() < 2 {
            return Ok(()); // 根下的直接子项：没有祖先需要登记
        }
        let mut acc = String::new();
        for seg in &segs[..segs.len() - 1] {
            acc.push('/');
            acc.push_str(seg);
            if files.contains_key(&acc) {
                return Err(VaultError::Other(format!(
                    "目标上级路径是文件，无法作为目录: {}",
                    acc
                )));
            }
            folders.entry(acc.clone()).or_insert(true);
        }
        Ok(())
    }

    /// 归一化虚拟路径：去掉多余的 '/'、结尾 '/'、'.' 段。
    /// 不允许 '..' 段：**越过根的 '..'（如 "/../a"）直接返回 None 而非静默
    /// 重定向到根内路径**（2.8.2 收紧 —— 旧行为把遍历尝试悄悄变成合法路径，
    /// 语义出人意料；段内的 ".."（如 "/foo/../bar"）仍正常折叠）。
    pub fn normalize_vpath(vpath: &str) -> Option<String> {
        if vpath.contains('\\') || vpath.contains('\0') {
            return None;
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in vpath.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                // 不允许跳出根：越界即拒绝（2.8.2 收紧）
                parts.pop()?;
                continue;
            }
            if seg.chars().any(|c| (c as u32) < 0x20) {
                return None;
            }
            parts.push(seg);
        }
        if parts.is_empty() {
            return Some("/".to_string());
        }
        Some(format!("/{}", parts.join("/")))
    }

    /// 2.8.2：归一化 + 校验一步完成（vault.rs 各入口的
    /// `normalize_vpath(..).filter(validate_vpath)` 组合的单一来源）。
    pub fn clean_vpath(vpath: &str) -> Option<String> {
        Self::normalize_vpath(vpath).filter(|p| Self::validate_vpath(p))
    }
}

impl Default for Index {
    fn default() -> Self {
        Self::new()
    }
}

/// 索引管理器（提供便捷的增删改查方法，内部调用 Vault 的 load/save）
pub struct IndexManager<'a> {
    vault: &'a mut crate::Vault,
}

impl<'a> IndexManager<'a> {
    pub fn new(vault: &'a mut crate::Vault) -> Self {
        Self { vault }
    }

    pub fn add_file(
        &mut self,
        vpath: &str,
        name: &str,
        size: u64,
        offset: u64,
        length: u64,
    ) -> Result<(), VaultError> {
        let vpath = Index::normalize_vpath(vpath)
            .filter(|p| Index::validate_vpath(p))
            .ok_or_else(|| VaultError::Other("无效的虚拟路径".into()))?;
        // 3.0.1（#28）：文件键拒绝根目录
        if !Index::is_file_vpath_allowed(&vpath) {
            return Err(VaultError::Other("文件路径不能是根目录".into()));
        }
        let mut index = self.vault.load_index()?;
        // C5 修复：重名直接覆盖会丢失旧文件元数据（其密文残留无法清理）。
        // 改为冲突时报错，让调用方决定是覆盖、重命名还是取消。
        // 2.8.1：同时检查文件夹命名空间 —— file/folder 同名碰撞会让
        // rename/delete/move 语义含混（两套删除实现对同一 vpath 行为不同）。
        // 3.0.1（#30）：同父目录大小写不敏感查重（Windows 提取同名冲突）
        if Index::case_insensitive_collision(&index.files, &index.folders, &vpath, None) {
            return Err(VaultError::Other(format!(
                "同目录已存在仅大小写不同的文件/文件夹名（Windows 提取时会冲突）: {}",
                vpath
            )));
        }
        if index.files.contains_key(&vpath) {
            return Err(VaultError::Other(format!("目标路径已存在: {}", vpath)));
        }
        if index.folders.contains_key(&vpath) {
            return Err(VaultError::Other(format!(
                "目标路径已存在同名文件夹，无法创建为文件: {}",
                vpath
            )));
        }
        index.files.insert(
            vpath.clone(),
            FileMeta {
                name: name.into(),
                size,
                offset,
                length,
                // 约定：调用方加密文件数据时以 vpath 为 AAD（见 read_decrypt_file_data 文档），
                // 此处把该 vpath 冻结下来，此后重命名不会再影响解密
                aad_tag: Some(vpath.clone()),
                layout: ChunkLayout::Legacy,
            },
        );
        // 自动创建父文件夹
        // I11（审计修复）：与 import_file_into_index 同一防线 —— 父路径已是
        // **文件**时为 file/folder 同键碰撞，明确拒绝而非静默制造含混状态
        if let Some(parent) = vpath.rfind('/') {
            if parent > 0 {
                let parent = &vpath[..parent];
                if index.files.contains_key(parent) {
                    return Err(VaultError::Other(format!(
                        "目标路径已存在同名文件，无法创建为文件夹: {}",
                        parent
                    )));
                }
            }
        }
        // 3.1.1：补齐完整祖先链（旧实现只登记直接父目录 → 深层路径在 UI 中不可达）
        // 3.3.3（H-02 修复）：祖先链穿越文件时明确报错（不再静默 break）
        Index::ensure_parent_folders(&index.files, &mut index.folders, &vpath)?;
        self.vault.log_event(&format!("添加文件 '{}'", vpath));
        self.vault.save_index(index)?;
        Ok(())
    }

    pub fn remove_file(&mut self, vpath: &str) -> Result<(), VaultError> {
        let mut index = self.vault.load_index()?;
        if let Some(meta) = index.files.remove(vpath) {
            let (off, len) = (meta.offset, meta.length);
            self.vault.log_event(&format!("删除文件 '{}'", vpath));
            self.vault.save_index(index)?;
            // 2.8.2：与 secure_delete_file 同一安全顺序 —— 索引落盘后再 DoD
            // 覆写密文。旧实现只动索引不擦密文，库级调用方会拿到一套
            // 「不擦除的删除」语义（与命令层的宣传承诺不一致）。
            if let Some(file) = self.vault.file.as_mut() {
                if let Err(e) = crate::wipe::dod_overwrite_range(file, off, len) {
                    log::warn!("覆写密文失败（残留无害）: {}", e);
                }
                let _ = file.flush();
                let _ = file.sync_all();
            }
        }
        Ok(())
    }

    pub fn add_folder(&mut self, vpath: &str) -> Result<(), VaultError> {
        let vpath = Index::normalize_vpath(vpath)
            .filter(|p| Index::validate_vpath(p))
            .ok_or_else(|| VaultError::Other("无效的虚拟路径".into()))?;
        if vpath == "/" {
            return Err(VaultError::Other("不能创建根目录".into()));
        }
        let mut index = self.vault.load_index()?;
        if index.folders.contains_key(&vpath) {
            return Err(VaultError::Other(format!("文件夹已存在: {}", vpath)));
        }
        // 2.8.1：交叉命名空间碰撞防护（同 add_file）
        if index.files.contains_key(&vpath) {
            return Err(VaultError::Other(format!(
                "目标路径已存在同名文件，无法创建为文件夹: {}",
                vpath
            )));
        }
        // 3.3.0（V-14）：大小写不敏感同名文件/文件夹查重
        if Index::case_insensitive_collision(&index.files, &index.folders, &vpath, None) {
            return Err(VaultError::Other(format!(
                "同目录已存在仅大小写不同的文件/文件夹名（Windows 提取时会冲突）: {}",
                vpath
            )));
        }
        // 3.3.3（M-09 修复）：多级路径（如 "a/b" 经 normalize_vpath 合法化）自动
        // 补齐全部缺失父目录（`/nf/a/b` 不再产生无父目录 `/nf/a` 的孤儿条目）；
        // 祖先链穿越已有文件时明确拒绝（与 ensure_parent_folders 的 H-02 防线一致）
        Index::ensure_parent_folders(&index.files, &mut index.folders, &vpath)?;
        index.folders.insert(vpath.clone(), true);
        self.vault.log_event(&format!("创建文件夹 '{}'", vpath));
        self.vault.save_index(index)?;
        Ok(())
    }

    pub fn remove_folder(&mut self, vpath: &str) -> Result<(), VaultError> {
        // 3.3.0（V-28）：不存在时不再静默成功（与文件删除同一错误语义）
        let vpath = Index::normalize_vpath(vpath)
            .filter(|p| Index::validate_vpath(p))
            .ok_or_else(|| VaultError::Other("无效的虚拟路径".into()))?;
        let vpath = vpath.as_str();
        let mut index = self.vault.load_index()?;
        if vpath == "/" {
            return Err(VaultError::Other("拒绝删除根目录".into()));
        }
        if !index.folders.contains_key(vpath) {
            return Err(VaultError::Other("文件夹不存在".into()));
        }
        // 删除文件夹及其下所有文件和子文件夹
        let prefix = format!("{}/", vpath);
        let files_to_remove: Vec<String> = index
            .files
            .keys()
            .filter(|f| f.starts_with(&prefix))
            .cloned()
            .collect();
        // 2.8.2：先收集密文区间（save_index 会消耗 index）
        let mut wiped_ranges: Vec<(u64, u64)> = Vec::with_capacity(files_to_remove.len());
        for f in &files_to_remove {
            if let Some(meta) = index.files.remove(f) {
                wiped_ranges.push((meta.offset, meta.length));
            }
        }
        let dirs_to_remove: Vec<String> = index
            .folders
            .keys()
            .filter(|d| d.starts_with(&prefix))
            .cloned()
            .collect();
        for d in dirs_to_remove {
            index.folders.remove(&d);
        }
        index.folders.remove(vpath);

        self.vault.log_event(&format!("删除文件夹 '{}'", vpath));
        self.vault.save_index(index)?;

        // 2.8.2：索引落盘后覆写密文（与 remove_file 同一收口）
        if !wiped_ranges.is_empty() {
            if let Some(file) = self.vault.file.as_mut() {
                for (off, len) in &wiped_ranges {
                    if let Err(e) = crate::wipe::dod_overwrite_range(file, *off, *len) {
                        log::warn!("覆写密文失败（残留无害）: {}", e);
                    }
                }
                let _ = file.flush();
                let _ = file.sync_all();
            }
        }
        Ok(())
    }

    pub fn rename_file(&mut self, old_vpath: &str, new_name: &str) -> Result<(), VaultError> {
        // 校验新文件名
        if new_name.is_empty()
            || new_name.contains('/')
            || new_name.contains('\\')
            || new_name.contains('\0')
            || new_name == "."
            || new_name == ".."
            || new_name.chars().any(|c| (c as u32) < 0x20)
        {
            return Err(VaultError::Other("新文件名非法".into()));
        }
        let mut index = self.vault.load_index()?;
        let mut meta = index
            .files
            .remove(old_vpath)
            .ok_or(VaultError::Other("文件不存在".into()))?;
        // AAD 冻结：旧索引（导入早于该修复）没有 aad_tag，而密文是用「重命名前的
        // vpath」做 AAD 加密的 —— 必须在改 key 之前把它固定下来，否则改完 key
        // 密文的 AAD 再也对不上，文件内容会永久不可读。
        if meta.aad_tag.is_none() {
            meta.aad_tag = Some(old_vpath.to_string());
        }
        let parent = old_vpath.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        let new_vpath = format!("{}/{}", parent, new_name);
        if !Index::validate_vpath(&new_vpath) {
            // 回滚：把元数据放回去
            index.files.insert(old_vpath.to_string(), meta);
            return Err(VaultError::Other("新路径非法".into()));
        }
        // C5 修复：目标已存在时拒绝覆盖
        // 2.8.2：同时检查文件夹命名空间（与 add_file / rename_folder 对称）——
        // 旧实现只查 files，把文件改名成已有文件夹的名字会制造 file/folder
        // 同键碰撞（两套删除实现对同一 vpath 行为不同）
        if index.files.contains_key(&new_vpath) || index.folders.contains_key(&new_vpath) {
            index.files.insert(old_vpath.to_string(), meta);
            return Err(VaultError::Other(format!("目标路径已存在: {}", new_vpath)));
        }
        // 3.0.1（#30）+ 3.3.0（V-14/V-29）：改名后的大小写不敏感查重（自身除外，
        // 且覆盖文件/文件夹两个命名空间；不克隆整表）
        if Index::case_insensitive_collision(
            &index.files,
            &index.folders,
            &new_vpath,
            Some(old_vpath),
        ) {
            index.files.insert(old_vpath.to_string(), meta);
            return Err(VaultError::Other(format!(
                "同目录已存在仅大小写不同的文件/文件夹名（Windows 提取时会冲突）: {}",
                new_vpath
            )));
        }
        index.files.insert(
            new_vpath.clone(),
            FileMeta {
                name: new_name.into(),
                ..meta
            },
        );
        self.vault
            .log_event(&format!("重命名 '{}' -> '{}'", old_vpath, new_vpath));
        self.vault.save_index(index)?;
        Ok(())
    }

    pub fn rename_folder(&mut self, old_vpath: &str, new_name: &str) -> Result<(), VaultError> {
        if new_name.is_empty()
            || new_name.contains('/')
            || new_name.contains('\\')
            || new_name.contains('\0')
            || new_name == "."
            || new_name == ".."
            || new_name.chars().any(|c| (c as u32) < 0x20)
        {
            return Err(VaultError::Other("新文件夹名非法".into()));
        }
        let mut index = self.vault.load_index()?;
        if !index.folders.contains_key(old_vpath) {
            return Err(VaultError::Other("文件夹不存在".into()));
        }
        let parent = old_vpath.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        let new_vpath = format!("{}/{}", parent, new_name);
        if !Index::validate_vpath(&new_vpath) {
            return Err(VaultError::Other("新路径非法".into()));
        }
        // C5 修复：目标已存在时拒绝覆盖
        if index.folders.contains_key(&new_vpath) || index.files.contains_key(&new_vpath) {
            return Err(VaultError::Other(format!("目标路径已存在: {}", new_vpath)));
        }
        // 3.3.0（V-14）：大小写不敏感冲突（自身除外，允许仅大小写的改名）
        if Index::case_insensitive_collision(
            &index.files,
            &index.folders,
            &new_vpath,
            Some(old_vpath),
        ) {
            return Err(VaultError::Other(format!(
                "同目录已存在仅大小写不同的文件/文件夹名（Windows 提取时会冲突）: {}",
                new_vpath
            )));
        }

        // 2.8.2：子树改写收敛到共享纯函数（含子树键冲突检测）
        let (new_files, new_folders) =
            rewrite_folder_keys(&index.files, &index.folders, old_vpath, &new_vpath)?;
        index.files = new_files;
        index.folders = new_folders;

        self.vault
            .log_event(&format!("重命名文件夹 '{}' -> '{}'", old_vpath, new_vpath));
        self.vault.save_index(index)?;
        Ok(())
    }

    /// 2.8.0：移动文件到目标目录（跨目录移动 = 索引 key 前缀改写，密文不动 ——
    /// AAD 绑定的是导入时冻结的 aad_tag，与重命名同一语义）。
    pub fn move_file(&mut self, old_vpath: &str, dest_dir: &str) -> Result<(), VaultError> {
        let mut index = self.vault.load_index()?;
        move_file_in_index(&mut index, old_vpath, dest_dir)?;
        self.vault
            .log_event(&format!("移动 '{}'（文件）", old_vpath));
        self.vault.save_index(index)?;
        Ok(())
    }

    /// 2.8.0：移动文件夹（含全部子树）到目标目录。
    /// 拒绝移入自身或自身的子目录；子树 key 前缀改写并逐个冻结 aad_tag。
    pub fn move_folder(&mut self, old_vpath: &str, dest_dir: &str) -> Result<(), VaultError> {
        let mut index = self.vault.load_index()?;
        move_folder_in_index(&mut index, old_vpath, dest_dir)?;
        self.vault
            .log_event(&format!("移动文件夹 '{}'（含子树）", old_vpath));
        self.vault.save_index(index)?;
        Ok(())
    }

    /// 2.8.1（性能）：批量移动 —— 单次 load_index，N 项在内存中依次变换，
    /// **一次** save_index。旧实现每项一次完整「加密落盘 + 头部重写 + 旧索引
    /// DoD 7-pass 擦除」（约 9 次 fsync + 8× 索引体积写入），100 项 × 10k 文件
    /// 索引 ≈ 1.6GB 写放大；批量化后与 import_files_batch 同一成本模型。
    /// 返回 (成功数, 失败数, 失败明细)。
    pub fn move_items(
        &mut self,
        vpaths: &[String],
        dest_dir: &str,
    ) -> Result<(usize, usize, Vec<String>), VaultError> {
        let mut index = self.vault.load_index()?;
        let mut ok = 0usize;
        let mut fail = 0usize;
        let mut errors: Vec<String> = Vec::new();
        // 3.3.3（L-12 修复）：先归一化并按深度排序，去除嵌套选中项 —— 祖先
        // 目录也在本次移动集合中时，子路径随父目录整体移动；旧实现逐项移动
        // 会让子项在父项移动后报「不存在」计入失败（虚假失败）。嵌套子项
        // 直接忽略，不计成功也不计失败。
        let mut normed: Vec<(usize, String)> = Vec::new();
        for vp in vpaths {
            // 3.0.1（#27 修复）：入口统一归一化（旧实现只去尾斜杠，"/a//b" 之类
            // 输入静默失配 —— 与删除/提取路径的归一化纪律一致）
            match Index::clean_vpath(vp) {
                Some(p) if p != "/" => normed.push((p.matches('/').count(), p)),
                _ => {
                    fail += 1;
                    errors.push(format!("{}: 非法路径", vp));
                }
            }
        }
        normed.sort();
        let mut accepted: Vec<String> = Vec::new();
        for (_, p) in normed {
            let nested = accepted
                .iter()
                .any(|a| p == *a || p.starts_with(&format!("{}/", a)));
            if !nested {
                accepted.push(p);
            }
        }
        for vp in &accepted {
            let is_dir = index.folders.contains_key(vp.as_str());
            let is_file = index.files.contains_key(vp.as_str());
            if !is_dir && !is_file {
                fail += 1;
                errors.push(format!("{}: 不存在", vp));
                continue;
            }
            let r = if is_dir {
                move_folder_in_index(&mut index, vp, dest_dir)
            } else {
                move_file_in_index(&mut index, vp, dest_dir)
            };
            match r {
                Ok(()) => ok += 1,
                Err(e) => {
                    fail += 1;
                    errors.push(format!("{}: {}", vp, e));
                }
            }
        }
        if ok > 0 {
            self.vault
                .log_event(&format!("批量移动 {} 项（失败 {} 项）", ok, fail));
            self.vault.save_index(index)?;
        }
        Ok((ok, fail, errors))
    }
}

/// 2.8.1：移动文件的纯索引变换（不做 load/save，单项与批量路径共用）。
fn move_file_in_index(
    index: &mut Index,
    old_vpath: &str,
    dest_dir: &str,
) -> Result<(), VaultError> {
    let dest_dir = Index::normalize_vpath(dest_dir)
        .filter(|p| Index::validate_vpath(p))
        .ok_or_else(|| VaultError::Other("目标目录非法".into()))?;
    // 2.8.1 修复：存在性检查前移 —— 旧实现 no-op 短路在存在性检查之前，
    // 「移动不存在的文件到原地」会误报成功
    if !index.files.contains_key(old_vpath) {
        return Err(VaultError::Other("文件不存在".into()));
    }
    if dest_dir != "/" && !index.folders.contains_key(&dest_dir) {
        return Err(VaultError::Other(format!("目标文件夹不存在: {}", dest_dir)));
    }
    let name = old_vpath
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| VaultError::Other("源路径非法".into()))?;
    let new_vpath = if dest_dir == "/" {
        format!("/{}", name)
    } else {
        format!("{}/{}", dest_dir, name)
    };
    if !Index::validate_vpath(&new_vpath) {
        return Err(VaultError::Other("目标路径非法".into()));
    }
    if new_vpath == old_vpath {
        return Ok(()); // 移动到当前所在目录：无操作（源已确认存在）
    }
    let mut meta = index
        .files
        .remove(old_vpath)
        .ok_or(VaultError::Other("文件不存在".into()))?;
    // AAD 冻结（与 rename_file 相同：旧索引可能没有 aad_tag）
    if meta.aad_tag.is_none() {
        meta.aad_tag = Some(old_vpath.to_string());
    }
    if index.folders.contains_key(&new_vpath) || index.files.contains_key(&new_vpath) {
        index.files.insert(old_vpath.to_string(), meta);
        return Err(VaultError::Other(format!("目标路径已存在: {}", new_vpath)));
    }
    // 3.0.1（#30）+ 3.3.0（V-14/V-29）：移动后的大小写不敏感查重（源条目除外，
    // 覆盖文件/文件夹命名空间；不克隆整表）
    if Index::case_insensitive_collision(&index.files, &index.folders, &new_vpath, Some(old_vpath))
    {
        index.files.insert(old_vpath.to_string(), meta);
        return Err(VaultError::Other(format!(
            "同目录已存在仅大小写不同的文件/文件夹名（Windows 提取时会冲突）: {}",
            new_vpath
        )));
    }
    // 3.0.1（F15）：删除与上一行重复的 folders 冲突检查（该分支按构造不可达）
    index.files.insert(new_vpath, meta);
    Ok(())
}

/// 2.8.1：移动文件夹的纯索引变换（不做 load/save，单项与批量路径共用）。
fn move_folder_in_index(
    index: &mut Index,
    old_vpath: &str,
    dest_dir: &str,
) -> Result<(), VaultError> {
    let dest_dir = Index::normalize_vpath(dest_dir)
        .filter(|p| Index::validate_vpath(p))
        .ok_or_else(|| VaultError::Other("目标目录非法".into()))?;
    if !index.folders.contains_key(old_vpath) {
        return Err(VaultError::Other("文件夹不存在".into()));
    }
    if dest_dir != "/" && !index.folders.contains_key(&dest_dir) {
        return Err(VaultError::Other(format!("目标文件夹不存在: {}", dest_dir)));
    }
    let name = old_vpath
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| VaultError::Other("源路径非法".into()))?;
    let new_vpath = if dest_dir == "/" {
        format!("/{}", name)
    } else {
        format!("{}/{}", dest_dir, name)
    };
    if !Index::validate_vpath(&new_vpath) {
        return Err(VaultError::Other("目标路径非法".into()));
    }
    if new_vpath == old_vpath {
        return Ok(()); // 原地：无操作（源已确认存在）
    }
    // 不能移入自身 / 自身子目录（否则 key 改写会产生环）
    if new_vpath.starts_with(&format!("{}/", old_vpath)) {
        return Err(VaultError::Other(
            "不能把文件夹移动到它自身或其子目录内".into(),
        ));
    }
    if index.folders.contains_key(&new_vpath) || index.files.contains_key(&new_vpath) {
        return Err(VaultError::Other(format!("目标路径已存在: {}", new_vpath)));
    }
    // 3.3.0（V-14）：目标目录内大小写不敏感同名冲突（源自身除外）
    if Index::case_insensitive_collision(&index.files, &index.folders, &new_vpath, Some(old_vpath))
    {
        return Err(VaultError::Other(format!(
            "目标目录已存在仅大小写不同的文件/文件夹名（Windows 提取时会冲突）: {}",
            new_vpath
        )));
    }

    // 2.8.2：子树改写收敛到共享纯函数（含子树键冲突检测）
    let (new_files, new_folders) =
        rewrite_folder_keys(&index.files, &index.folders, old_vpath, &new_vpath)?;
    index.files = new_files;
    index.folders = new_folders;
    Ok(())
}

/// 2.8.2：文件夹子树键改写的共享纯函数（rename_folder 与 move_folder_in_index
/// 原本各自复制一份，现收敛到此处），内含**子树键冲突检测** ——
/// 顶层 new_vpath 的存在性检查由调用方负责，子项改写后的键仍可能撞上既有键
/// （folders 记录缺失的遗留索引状态）。HashMap 的 insert 会**静默覆盖**旧元数据
/// （原文件密文变孤儿、内容丢失），因此用「键数量不变」作为冲突锚点：
/// 任何一次碰撞都会让 map 变小。
/// rewrite_folder_keys 的返回：改写后的文件表与文件夹表
type RewrittenIndexMaps = (HashMap<String, FileMeta>, HashMap<String, bool>);

fn rewrite_folder_keys(
    files: &HashMap<String, FileMeta>,
    folders: &HashMap<String, bool>,
    old_vpath: &str,
    new_vpath: &str,
) -> Result<RewrittenIndexMaps, VaultError> {
    let mut new_files = HashMap::new();
    let mut new_folders = HashMap::new();
    let old_prefix = format!("{}/", old_vpath);
    let new_prefix = format!("{}/", new_vpath);

    for (k, v) in files {
        if k.starts_with(&old_prefix) || k == old_vpath {
            // AAD 冻结：密文用「重命名前的 vpath」做 AAD，必须在改 key 之前
            // 逐个固定下来，否则整个子树改完 key 后密文全部失配（内容永久不可读）
            let mut meta = v.clone();
            if meta.aad_tag.is_none() {
                meta.aad_tag = Some(k.clone());
            }
            let new_key = if k == old_vpath {
                new_vpath.to_string()
            } else {
                new_prefix.to_string() + &k[old_prefix.len()..]
            };
            new_files.insert(new_key, meta);
        } else {
            new_files.insert(k.clone(), v.clone());
        }
    }
    for k in folders.keys() {
        if k.starts_with(&old_prefix) {
            new_folders.insert(new_prefix.to_string() + &k[old_prefix.len()..], true);
        } else if k == old_vpath {
            new_folders.insert(new_vpath.to_string(), true);
        } else {
            new_folders.insert(k.clone(), true);
        }
    }

    // 3.0.1（P0 #2 修复）：**跨命名空间**冲突检查 —— 下方的键数量锚只看各
    // map 自身，检不出「改写后的文件键撞上既有文件夹键（或反之）」：合法操作
    // 链（import_file 只自动建直接父目录 → files["/b/f"] 可脱离 folders["/b"]
    // 存在；随后 rename_folder("/a", "b") 全部检查通过）会产出
    // files["/b/f"] + folders["/b/f"] 同键碰撞 —— rename/delete/move 语义随之
    // 含混（两套删除实现对同一 vpath 行为不同）。
    if new_files.keys().any(|k| new_folders.contains_key(k)) {
        return Err(VaultError::Other(
            "目标路径与现有文件/文件夹冲突（跨命名空间同键），已中止操作".into(),
        ));
    }
    if new_files.len() != files.len() || new_folders.len() != folders.len() {
        return Err(VaultError::Other(
            "目标路径与现有文件/文件夹冲突（子项重名），已中止操作".into(),
        ));
    }
    Ok((new_files, new_folders))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_vpath() {
        assert!(Index::validate_vpath("/"));
        assert!(Index::validate_vpath("/foo"));
        assert!(Index::validate_vpath("/foo/bar"));
        assert!(!Index::validate_vpath("foo"));
        assert!(!Index::validate_vpath("/foo/"));
        assert!(!Index::validate_vpath("/foo//bar"));
        assert!(!Index::validate_vpath("/foo/../bar"));
        assert!(!Index::validate_vpath("/foo\\bar"));
        assert!(!Index::validate_vpath("/foo\0bar"));
    }

    #[test]
    fn test_normalize_vpath() {
        assert_eq!(
            Index::normalize_vpath("/foo/bar").as_deref(),
            Some("/foo/bar")
        );
        assert_eq!(
            Index::normalize_vpath("/foo//bar").as_deref(),
            Some("/foo/bar")
        );
        assert_eq!(
            Index::normalize_vpath("/foo/./bar").as_deref(),
            Some("/foo/bar")
        );
        assert_eq!(
            Index::normalize_vpath("/foo/bar/").as_deref(),
            Some("/foo/bar")
        );
        assert_eq!(Index::normalize_vpath("/").as_deref(), Some("/"));
        assert_eq!(Index::normalize_vpath("///").as_deref(), Some("/"));
        // 2.8.2：越过根的 '..' 拒绝而非静默重定向到根内路径
        assert_eq!(Index::normalize_vpath("/../evil.txt"), None);
        assert_eq!(Index::normalize_vpath("/../.."), None);
        // 段内的 '..' 仍正常折叠
        assert_eq!(
            Index::normalize_vpath("/foo/../bar").as_deref(),
            Some("/bar")
        );
    }

    // 2.8.2：clean_vpath 组合语义
    #[test]
    fn test_clean_vpath() {
        assert_eq!(
            Index::clean_vpath("/foo//bar/").as_deref(),
            Some("/foo/bar")
        );
        assert_eq!(Index::clean_vpath("/foo/../.."), None);
        // 归一化补全前导斜杠是历史行为（"plain.txt" → "/plain.txt"，导入路径兼容）
        assert_eq!(Index::clean_vpath("foo").as_deref(), Some("/foo"));
    }

    // 2.8.2：文件移动的文件夹命名空间碰撞检查（move_file_in_index 纯函数）
    #[test]
    fn test_move_file_rejects_folder_collision() {
        let mut idx = Index::new();
        idx.folders.insert("/x/notes".into(), true);
        idx.files.insert(
            "/notes".into(),
            FileMeta {
                name: "notes".into(),
                size: 1,
                offset: 0,
                length: 10,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        // 把文件 /notes 移入 /x：目标 /x/notes 已是文件夹 → 必须拒绝，
        // 且源条目保持原位（回滚）
        let r = super::move_file_in_index(&mut idx, "/notes", "/x");
        assert!(r.is_err(), "移动成已有文件夹的名字必须被拒绝");
        assert!(idx.files.contains_key("/notes"), "拒绝后源文件不得丢失");
        assert!(
            !idx.files.contains_key("/x/notes"),
            "不得产生 file/folder 同键碰撞"
        );
    }

    // 2.8.2：文件夹改名的子树键冲突检测（键数量锚点）
    #[test]
    fn test_rename_folder_subtree_collision_is_rejected() {
        // 构造「folders 缺少 /b 记录」的遗留形态索引：/b/c.txt 存在但没有 /b 文件夹
        let mut idx = Index::new();
        idx.files.insert(
            "/b/c.txt".into(),
            FileMeta {
                name: "c.txt".into(),
                size: 1,
                offset: 0,
                length: 10,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        idx.folders.insert("/a".into(), true);
        idx.files.insert(
            "/a/d.txt".into(),
            FileMeta {
                name: "d.txt".into(),
                size: 1,
                offset: 5,
                length: 10,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        idx.folders.insert("/a/sub".into(), true);
        // /a 改名为 /b：/a/d.txt → /b/d.txt 不冲突，但 /a/sub → /b/sub 与
        // 隐含的 /b 子树无冲突，而 /b/c.txt 保持 —— 顶层 /b 未被 folders 记录，
        // 旧实现顶层检查放行；子树改写键数不变则允许（无碰撞）
        // 这里验证的是「有碰撞时拒绝」：让 /a 下有 /a/c.txt 与既有 /b/c.txt 相撞
        idx.files.insert(
            "/a/c.txt".into(),
            FileMeta {
                name: "c.txt".into(),
                size: 2,
                offset: 99,
                length: 10,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        // 改名 /a → /b：/a/c.txt → /b/c.txt 与既有 /b/c.txt 相撞 → 必须拒绝
        let r = super::rewrite_folder_keys(&idx.files, &idx.folders, "/a", "/b");
        assert!(r.is_err(), "子树键碰撞必须被拒绝（否则静默覆盖丢数据）");
        assert_eq!(
            idx.files.get("/b/c.txt").unwrap().offset,
            0,
            "既有 /b/c.txt 不得被覆盖"
        );
        assert!(idx.files.contains_key("/a/c.txt"), "源子树保持原状");
        // 无碰撞的改名照常通过
        assert!(super::rewrite_folder_keys(&idx.files, &idx.folders, "/a", "/c").is_ok());
    }

    // 3.0.1（P0 #2 回归）：跨命名空间碰撞 —— 键数量锚检不出，必须显式检查。
    // 场景：files["/b/f"] 脱离 folders["/b"] 存在（import_file 只自动建直接
    // 父目录的历史遗留），rename_folder("/a", "b") 把子文件夹 /a/f 改写为
    // /b/f —— 两个 map 键数都不变，但 files["/b/f"] + folders["/b/f"] 同键。
    #[test]
    fn test_rename_folder_cross_namespace_collision_is_rejected() {
        let mut idx = Index::new();
        idx.files.insert(
            "/b/f".into(),
            FileMeta {
                name: "f".into(),
                size: 1,
                offset: 0,
                length: 10,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        idx.folders.insert("/a".into(), true);
        idx.folders.insert("/a/f".into(), true);
        // /a → /b：/a/f → /b/f 撞上既有文件 /b/f —— 必须拒绝
        let r = super::rewrite_folder_keys(&idx.files, &idx.folders, "/a", "/b");
        assert!(r.is_err(), "跨命名空间同键碰撞必须被拒绝");
        // 反向：改写后的文件键撞上既有文件夹键同样拒绝
        let mut idx2 = Index::new();
        idx2.folders.insert("/b/x".into(), true);
        idx2.folders.insert("/a".into(), true);
        idx2.files.insert(
            "/a/x".into(),
            FileMeta {
                name: "x".into(),
                size: 1,
                offset: 0,
                length: 10,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        assert!(super::rewrite_folder_keys(&idx2.files, &idx2.folders, "/a", "/b").is_err());
    }

    // 3.1.1（审计修复）：祖先链登记的回归 —— 旧实现只登记直接父目录，
    // 深层路径在 list_folder 中整条不可达。
    #[test]
    fn ensure_parent_folders_registers_full_chain() {
        let mut idx = Index::new();
        Index::ensure_parent_folders(&idx.files, &mut idx.folders, "/a/b/c/d.txt").unwrap();
        assert!(idx.folders.contains_key("/a"));
        assert!(idx.folders.contains_key("/a/b"));
        assert!(idx.folders.contains_key("/a/b/c"));
        // 目标自身不登记为文件夹
        assert!(!idx.folders.contains_key("/a/b/c/d.txt"));
        // 根下直接子项不需要任何祖先
        let mut flat = Index::new();
        Index::ensure_parent_folders(&flat.files, &mut flat.folders, "/x.txt").unwrap();
        assert!(flat.folders.is_empty());
    }

    // 3.3.3（H-02 修复）：祖先前缀已是文件时明确报错（不再静默 break 留孤儿）
    #[test]
    fn ensure_parent_folders_errors_at_file_prefix() {
        let mut idx = Index::new();
        idx.files.insert(
            "/a".into(),
            FileMeta {
                name: "a".into(),
                size: 1,
                offset: 0,
                length: 29,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        let r = Index::ensure_parent_folders(&idx.files, &mut idx.folders, "/a/b/c.txt");
        assert!(r.is_err(), "祖先链穿越文件必须报错，不得静默 break");
        assert!(!idx.folders.contains_key("/a"), "与文件同名的前缀不得登记");
        assert!(!idx.folders.contains_key("/a/b"));
    }

    // 3.3.3（H-02 修复）：first_file_ancestor 精确定位第一个文件祖先
    #[test]
    fn first_file_ancestor_finds_file_prefix() {
        let mut idx = Index::new();
        idx.files.insert(
            "/a/b".into(),
            FileMeta {
                name: "b".into(),
                size: 1,
                offset: 0,
                length: 29,
                aad_tag: None,
                layout: ChunkLayout::Legacy,
            },
        );
        assert_eq!(
            Index::first_file_ancestor(&idx.files, "/a/b/c.txt").as_deref(),
            Some("/a/b")
        );
        assert_eq!(Index::first_file_ancestor(&idx.files, "/a/b"), None);
        assert_eq!(Index::first_file_ancestor(&idx.files, "/x/y/z"), None);
    }

    // 3.1.1：validate 与读取侧共用 resolve_chunk_plan —— 合法布局必须通过，
    // 明文大小与布局矛盾必须拒绝（此前是两份独立算术）。
    #[test]
    fn validate_uses_shared_chunk_plan() {
        use crate::chunk::{CHUNK_OVERHEAD, CHUNK_SIZE_V6};
        let size = CHUNK_SIZE_V6 + 100; // 两块：满块 + 100 字节
        let count = size.div_ceil(CHUNK_SIZE_V6);
        let length = size + count * CHUNK_OVERHEAD;

        let mut idx = Index::new();
        idx.files.insert(
            "/f.bin".into(),
            FileMeta {
                name: "f.bin".into(),
                size,
                offset: 0,
                length,
                aad_tag: None,
                layout: ChunkLayout::Chunked {
                    chunk_size: CHUNK_SIZE_V6,
                    chunk_count: count,
                },
            },
        );
        assert!(idx.validate(1 << 40).is_ok(), "合法分块布局必须通过");

        // 明文大小被改小 → 与布局矛盾 → 拒绝
        idx.files.get_mut("/f.bin").unwrap().size = size - 1;
        assert!(idx.validate(1 << 40).is_err(), "size 与布局矛盾必须拒绝");

        // 分块大小超上限 → 拒绝（resolve_chunk_plan 的 chunk_size 闸门）
        let meta = idx.files.get_mut("/f.bin").unwrap();
        meta.size = size;
        meta.layout = ChunkLayout::Chunked {
            chunk_size: CHUNK_SIZE_V6 + 1,
            chunk_count: 1,
        };
        assert!(idx.validate(1 << 40).is_err(), "块大小超上限必须拒绝");
    }
}
