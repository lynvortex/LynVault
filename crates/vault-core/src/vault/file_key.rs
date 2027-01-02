//! 可选文件密钥二因子（3.2.0）—— 由用户指定的本地文件派生的二次密钥。
//!
//! **零格式变更设计**（见 crypto.rs 的 `mix_kek_with_response` 文档）：
//! 沿用 20 字节响应槽与「响应混合 KEK」包裹；头部条目结构与普通分区完全一致，
//! 打开时按「混合优先、普通兜底」双路径解包，两种分区可共存，无需任何标志位。
//!
//! **挑战**不落盘：从头部保留区的公开「挑战盐」（9..41，创建时随机生成、终生不变）
//! HKDF 派生（`derive_file_key_challenge`）。
//! **响应**不落盘：由桌面层 `file_key::file_key_response` 从用户选定文件的内容
//! 确定性计算（HMAC-SHA256(sha256(file), challenge) 前 20 字节），只在后端
//! 用点计算并驻留会话内存（用后零化），不经 WebView 传递。
//! 安全性 = Argon2id 口令 + 独立文件两段因子。
//!
//! **丢失/改动风险（须如实告知）**：启用分区的文件密钥丢失或内容被改动后，
//! 响应不再可复现，该分区数据永久无法打开（其他未启用分区不受影响）。
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::crypto::*;
use crate::error::VaultError;

use super::consts::*;
use super::duress::VerifyPartitionPassword;
use super::header::{alias_field16, auth_tag_header_prefix, bound_auth_tag, key_wrap_aad};
use super::PartitionInfo;
use super::Vault;

impl Vault {
    /// 为当前分区启用文件密钥二因子。
    ///
    /// 验证当前分区密码（响应参与验证路径）→ 换盐重新包裹（混合 KEK）→
    /// 重写头部。头部级操作，瞬间完成。重复启用 = 换盐重包（幂等无害）。
    pub fn enable_file_key_2fa(
        &mut self,
        confirm_password: &str,
        key_file_data: Option<&[u8]>,
        response: &[u8; 20],
    ) -> Result<(), VaultError> {
        self.rewrap_active_partition(
            confirm_password,
            key_file_data,
            Some(response),
            Some(response),
            "为当前分区启用文件密钥二因子",
        )
    }

    /// 解除当前分区的文件密钥二因子（换盐重新以普通 KEK 包裹）。
    pub fn disable_file_key_2fa(
        &mut self,
        confirm_password: &str,
        key_file_data: Option<&[u8]>,
        response: &[u8; 20],
    ) -> Result<(), VaultError> {
        // 验证用响应（证明持有钥匙）；包裹目标 = 普通 KEK（None）
        self.rewrap_active_partition(
            confirm_password,
            key_file_data,
            Some(response),
            None,
            "解除当前分区的文件密钥二因子",
        )
    }

    /// 当前会话的文件密钥挑战盐 —— 供命令层按需从用户指定文件派生响应
    /// （不信任 IPC 提供的响应字节）。盐为头部公开字段，与
    /// read_vault_file_key_salt 同级；安全性落在响应只能由正确文件内容算出。
    pub fn file_key_challenge_salt(&self) -> Result<[u8; 32], VaultError> {
        if !self.is_open() {
            return Err(VaultError::NotOpen);
        }
        Ok(self.file_key_salt)
    }

    /// 3.3.3（M-11 修复）：指定分区的文件密钥挑战盐 —— 跨分区胁迫标记 /
    /// 解除时，目标分区启用自己的二因子则其 wrapped_key 用**目标分区盐**
    /// 派生的混合 KEK 加密，当前会话响应（按当前分区盐派生）解不开；命令层
    /// 需按目标分区盐现场派生响应。盐为头部公开字段，派生安全性不变。
    pub fn file_key_challenge_salt_for(&self, alias: &str) -> Result<[u8; 32], VaultError> {
        if !self.is_open() {
            return Err(VaultError::NotOpen);
        }
        let p = self
            .partitions
            .iter()
            .find(|p| p.alias == alias)
            .ok_or(VaultError::PartitionNotFound)?;
        Ok(p.salt)
    }

    /// 当前分区是否以混合 KEK 包裹（会话状态，由打开时实际命中的路径判定）。
    pub fn is_file_key_2fa_active(&self) -> Result<bool, VaultError> {
        if !self.is_open() {
            return Err(VaultError::NotOpen);
        }
        Ok(self.file_key_wrapped)
    }

    /// 分区条目重新包裹的共享实现（启用 / 解除二因子）：
    /// 验证密码（响应参与）→ 换盐 + 按目标状态（混合/普通）重新包裹 data_key
    /// → 重算认证标签 → 重写头部（失败回滚内存，与 change_password 同纪律）。
    /// 仅支持信封格式（v5/v6）—— v4 无包裹层。
    fn rewrap_active_partition(
        &mut self,
        confirm_password: &str,
        key_file_data: Option<&[u8]>,
        verify_response: Option<&[u8; 20]>,
        target_response: Option<&[u8; 20]>,
        log_msg: &str,
    ) -> Result<(), VaultError> {
        if !self.is_open() {
            return Err(VaultError::NotOpen);
        }
        if self.format_version == VERSION_V4 {
            return Err(VaultError::Other(
                "v4 保险柜不支持文件密钥二因子（请通过「修改密码」升级到 v6 后再启用）".into(),
            ));
        }
        self.verify_current_partition_password(confirm_password, key_file_data, verify_response)?;

        let active = self.active_partition.ok_or(VaultError::NotOpen)?;
        let session_dk = Zeroizing::new(**self.data_key.as_ref().ok_or(VaultError::NotOpen)?);
        let auth_key = **self.auth_key.as_ref().ok_or(VaultError::NotOpen)?;
        let p = self.partitions[active].clone();
        let alias_field = alias_field16(&p.alias);
        let prefix = auth_tag_header_prefix(&self.salt, self.format_version);

        // 换盐重新包裹：目标 KEK = 普通或混合（响应参与）
        let mut new_salt = [0u8; 32];
        OsRng.fill_bytes(&mut new_salt);
        let kek = Zeroizing::new(derive_kek(confirm_password, key_file_data, &new_salt)?);
        let wrap_key = match target_response {
            Some(resp) => Zeroizing::new(mix_kek_with_response(&kek, resp)),
            None => kek,
        };
        let aad = key_wrap_aad(&prefix, &alias_field, &new_salt);
        let wrapped_v = encrypt_gcm(&wrap_key, &session_dk[..], &aad, None)?;
        let mut new_wrapped = [0u8; WRAPPED_KEY_SIZE];
        new_wrapped.copy_from_slice(&wrapped_v);
        drop(wrap_key);
        crate::wipe::secure_wipe_vec(wrapped_v);

        // 盐变了必须重算认证标签（auth_key 由未变的 data_key 派生，依然有效）
        let new_tag = bound_auth_tag(
            &auth_key,
            &self.salt,
            self.format_version,
            &alias_field,
            &new_salt,
        );
        let old_part = self.partitions[active].clone();
        self.partitions[active] = PartitionInfo {
            alias: old_part.alias.clone(),
            salt: new_salt,
            auth_tag: new_tag,
            index_offset: old_part.index_offset,
            index_length: old_part.index_length,
            wrapped_key: Some(new_wrapped),
            // 审计锚点沿用（索引内容未动）
            audit_count: old_part.audit_count,
        };
        let old_wrapped_state = self.file_key_wrapped;
        self.file_key_wrapped = target_response.is_some();
        if let Err(e) = self.update_header() {
            self.partitions[active] = old_part;
            self.file_key_wrapped = old_wrapped_state;
            return Err(e);
        }
        self.log_event(log_msg);
        Ok(())
    }
}
