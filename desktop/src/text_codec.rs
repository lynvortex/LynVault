//! 文本编码探测与双向编解码（3.3.2：修复非 UTF-8 文本乱码且无法编辑）
//!
//! 历史行为：只要字节不是合法 UTF-8，就 `from_utf8_lossy` 出 U+FFFD 并强制只读。
//! 中文 Windows 下「ANSI」保存的 GBK/GB18030 TXT 因此必然乱码且不能编辑。
//!
//! 新策略（纯内存，不落盘，沿用零明文原则）：
//! 1. BOM 优先（UTF-8 / UTF-16LE / UTF-16BE）；
//! 2. 严格 UTF-8；
//! 3. 无 BOM UTF-16（按空字节密度判定）；
//! 4. 常见遗留编码按命中概率体检：GB18030（含 GBK/GB2312）→ Big5 → Shift_JIS
//!    → EUC-JP，要求「无解码错误 + 无控制字符污染 + 字节级往返一致」，再按
//!    汉字/假名分布打分消歧；都不命中才考虑 windows-1252；
//! 5. 仍不满足才判定为二进制/无法可靠识别，保持只读。
//!
//! 保存时按选中编码重新编码；若目标编码无法表示输入字符（如 GBK 存 emoji）则拒绝保存，
//! 提示改用 UTF-8，绝不静默写入替换字符或实体转义。
//!
//! 注意：encoding_rs 的 `Encoding::encode` 对 UTF-16LE/BE 会回落为 UTF-8 输出
//! （output_encoding() == UTF_8），因此 UTF-16 的字节生成必须走 `encode_utf16`。

use encoding_rs::{
    Encoding, BIG5, EUC_JP, GB18030, SHIFT_JIS, UTF_16BE, UTF_16LE, UTF_8, WINDOWS_1252,
};

/// 前端编码下拉框的候选值（WHATWG 标签，encoding_rs 原生支持）
pub const SAVE_ENCODINGS: &[&str] = &[
    "UTF-8",
    "GB18030",
    "UTF-16LE",
    "UTF-16BE",
    "Big5",
    "Shift_JIS",
    "EUC-JP",
    "windows-1252",
];

#[derive(Debug, Clone)]
pub struct DecodedText {
    pub text: String,
    pub encoding: String,
    pub bom: bool,
    pub editable: bool,
    pub note: Option<String>,
}

fn label(enc: &'static Encoding) -> String {
    if std::ptr::eq(enc, UTF_8) {
        "UTF-8"
    } else if std::ptr::eq(enc, UTF_16LE) {
        "UTF-16LE"
    } else if std::ptr::eq(enc, UTF_16BE) {
        "UTF-16BE"
    } else if std::ptr::eq(enc, GB18030) {
        "GB18030"
    } else if std::ptr::eq(enc, BIG5) {
        "Big5"
    } else if std::ptr::eq(enc, SHIFT_JIS) {
        "Shift_JIS"
    } else if std::ptr::eq(enc, EUC_JP) {
        "EUC-JP"
    } else if std::ptr::eq(enc, WINDOWS_1252) {
        "windows-1252"
    } else {
        enc.name()
    }
    .to_string()
}

/// 文本合理性检查：拒绝 U+FFFD 与 C0 控制字符（除制表/换行/换页）的二进制噪声
fn plausible(s: &str) -> bool {
    if s.contains('\u{FFFD}') {
        return false;
    }
    !s.chars()
        .any(|c| (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r' | '\x0c'))
}

fn encode_utf16(text: &str, little_endian: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        let b = if little_endian {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        };
        out.extend_from_slice(&b);
    }
    out
}

/// 按指定编码生成字节；若目标编码无法表示输入字符则返回 Err
fn encode_to_bytes(text: &str, enc: &'static Encoding, bom: bool) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() + 4);
    if bom {
        if std::ptr::eq(enc, UTF_8) {
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        } else if std::ptr::eq(enc, UTF_16LE) {
            out.extend_from_slice(&[0xFF, 0xFE]);
        } else if std::ptr::eq(enc, UTF_16BE) {
            out.extend_from_slice(&[0xFE, 0xFF]);
        }
    }
    if std::ptr::eq(enc, UTF_16LE) || std::ptr::eq(enc, UTF_16BE) {
        out.extend_from_slice(&encode_utf16(text, std::ptr::eq(enc, UTF_16LE)));
        return Ok(out);
    }
    let (cow, _, had_errors) = enc.encode(text);
    if had_errors {
        return Err(format!(
            "「{}」无法表示输入中的部分字符，请改选 UTF-8 保存",
            label(enc)
        ));
    }
    out.extend_from_slice(&cow);
    Ok(out)
}

/// 字节级往返校验：解码后再按同编码编码，必须逐字节还原
fn round_trips(text: &str, enc: &'static Encoding, original: &[u8]) -> bool {
    encode_to_bytes(text, enc, false).is_ok_and(|bytes| bytes == original)
}

/// 汉字/假名分布打分，用于在多个都能往返的编码之间消歧
fn script_score(text: &str, enc: &'static Encoding) -> i32 {
    let han = text
        .chars()
        .filter(|c| ('\u{4E00}'..='\u{9FFF}').contains(c))
        .count() as i32;
    let kana = text
        .chars()
        .filter(|c| ('\u{3040}'..='\u{30FF}').contains(c))
        .count() as i32;
    if std::ptr::eq(enc, SHIFT_JIS) || std::ptr::eq(enc, EUC_JP) {
        kana * 20 + han
    } else {
        han * 3 - kana * 5
    }
}

fn finish(text: String, encoding: String, bom: bool, edit_max: usize) -> DecodedText {
    let len = text.len();
    if len > edit_max {
        return DecodedText {
            text,
            encoding,
            bom,
            editable: false,
            note: Some(format!(
                "文件超过编辑上限（4 MB），只读预览。当前 {}",
                human_size(len as u64)
            )),
        };
    }
    let note = if encoding == "UTF-8" {
        None
    } else {
        Some(format!(
            "已识别编码：{}（按原编码保存可保持兼容，也可切换为 UTF-8）",
            encoding
        ))
    };
    DecodedText {
        text,
        encoding,
        bom,
        editable: true,
        note,
    }
}

fn unreadable(text: String, note: &str) -> DecodedText {
    DecodedText {
        text,
        encoding: "UTF-8".into(),
        bom: false,
        editable: false,
        note: Some(note.to_string()),
    }
}

fn human_size(n: u64) -> String {
    if n < 1024 {
        format!("{} B", n)
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.2} MB", n as f64 / (1024.0 * 1024.0))
    }
}

/// 探测并解码文本；返回原编码标签、BOM 标记与是否允许编辑
pub fn decode_text(data: &[u8], edit_max: usize) -> DecodedText {
    if data.is_empty() {
        return finish(String::new(), "UTF-8".into(), false, edit_max);
    }

    // 1) BOM 优先
    let (bom_enc, body) = if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (Some(UTF_8), &data[3..])
    } else if data.starts_with(&[0xFF, 0xFE]) {
        (Some(UTF_16LE), &data[2..])
    } else if data.starts_with(&[0xFE, 0xFF]) {
        (Some(UTF_16BE), &data[2..])
    } else {
        (None, data)
    };
    if let Some(enc) = bom_enc {
        let (cow, _, had_errors) = enc.decode(body);
        if !had_errors && plausible(&cow) && round_trips(&cow, enc, body) {
            return finish(cow.into_owned(), label(enc), true, edit_max);
        }
        return unreadable(
            String::from_utf8_lossy(data).into_owned(),
            "文件带 BOM 但内容含非法字节，已按替换字符只读展示；请提取后修复编码",
        );
    }

    // 2) 无 BOM UTF-16：ASCII 文本每隔一字节出现 NUL。
    // 必须早于严格 UTF-8 —— NUL(0x00) 本身是合法 UTF-8 码点，
    // 若先按 UTF-8 判定会把无 BOM 的 UTF-16 误当纯文本。
    if data.len() >= 4 && data.len().is_multiple_of(2) {
        let half = data.len() / 2;
        let threshold = ((half as f32) * 0.20).ceil() as usize;
        let odd_nul = data.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let even_nul = data.iter().step_by(2).filter(|&&b| b == 0).count();
        if odd_nul.max(even_nul) >= threshold {
            let enc = if odd_nul >= even_nul {
                UTF_16LE
            } else {
                UTF_16BE
            };
            let (cow, _, had_errors) = enc.decode(data);
            if !had_errors && plausible(&cow) && round_trips(&cow, enc, data) {
                return finish(cow.into_owned(), label(enc), false, edit_max);
            }
        }
    }

    // 3) 严格 UTF-8（原行为完全兼容）
    // 3.3.3（L-10 修复）：补上 plausible 检查 —— 合法 UTF-8 不等于可编辑
    // 文本：含 U+FFFD 之外的裸控制字符 / 大量 NUL 字节的二进制（如带 0x00
    // 填充的伪文本）会被旧实现直接判为可编辑 UTF-8，用户保存后改写损坏。
    if let Ok(s) = std::str::from_utf8(data) {
        if plausible(s) {
            return finish(s.to_owned(), "UTF-8".into(), false, edit_max);
        }
        // 合法 UTF-8 但含控制字符噪声：可预览但只读（不允许编辑保存改写二进制）
        return unreadable(s.to_owned(), "内容包含控制字符（疑似二进制数据），只读预览");
    }

    // 4) 遗留多字节编码：强往返校验 + 字符分布打分消歧
    let mut best: Option<(i32, String, String)> = None;
    for enc in [GB18030, BIG5, SHIFT_JIS, EUC_JP] {
        let (cow, _, had_errors) = enc.decode(data);
        if had_errors || !plausible(&cow) || cow.is_ascii() {
            continue;
        }
        if !round_trips(&cow, enc, data) {
            continue;
        }
        let score = script_score(&cow, enc);
        let is_better = match &best {
            None => true,
            Some((best_score, _, _)) => score > *best_score,
        };
        if is_better {
            best = Some((score, cow.into_owned(), label(enc)));
        }
    }
    if let Some((_, text, enc_name)) = best {
        return finish(text, enc_name, false, edit_max);
    }

    // 5) 单字节拉丁编码几乎能往返任意字节，仅作最后兜底
    {
        let (cow, _, had_errors) = WINDOWS_1252.decode(data);
        if !had_errors
            && plausible(&cow)
            && !cow.is_ascii()
            && round_trips(&cow, WINDOWS_1252, data)
        {
            return finish(cow.into_owned(), label(WINDOWS_1252), false, edit_max);
        }
    }

    unreadable(
        String::from_utf8_lossy(data).into_owned(),
        "无法可靠识别文本编码（可能为二进制或损坏数据），只读展示；请提取后用外部工具转换编码",
    )
}

/// 将编辑后的 UTF-8 文本按指定编码编码为待写入字节
pub fn encode_text(text: &str, encoding: &str, bom: bool) -> Result<Vec<u8>, String> {
    let enc = Encoding::for_label(encoding.as_bytes())
        .ok_or_else(|| format!("不支持的保存编码：{}", encoding))?;
    encode_to_bytes(text, enc, bom)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDIT_MAX: usize = 4 * 1024 * 1024;

    #[test]
    fn utf8_plain_and_bom() {
        let plain = "中文测试\nline2".as_bytes();
        let d = decode_text(plain, EDIT_MAX);
        assert_eq!(d.encoding, "UTF-8");
        assert!(!d.bom);
        assert!(d.editable);
        assert_eq!(d.text, "中文测试\nline2");
        assert_eq!(encode_text(&d.text, &d.encoding, d.bom).unwrap(), plain);

        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(plain);
        let d = decode_text(&with_bom, EDIT_MAX);
        assert_eq!(d.encoding, "UTF-8");
        assert!(d.bom);
        assert!(d.editable);
        assert_eq!(encode_text(&d.text, &d.encoding, d.bom).unwrap(), with_bom);
    }

    #[test]
    fn gbk_chinese_is_editable_and_round_trips() {
        let (bytes, _, had_errors) = GB18030.encode("中文测试：保险柜\n第二行\r\n");
        assert!(!had_errors);
        let original = bytes.into_owned();
        let d = decode_text(&original, EDIT_MAX);
        assert_eq!(d.encoding, "GB18030");
        assert!(d.editable, "note={:?}", d.note);
        assert_eq!(d.text, "中文测试：保险柜\n第二行\r\n");
        assert_eq!(encode_text(&d.text, &d.encoding, d.bom).unwrap(), original);
    }

    #[test]
    fn utf16_with_and_without_bom() {
        for (enc, bom_bytes) in [(UTF_16LE, vec![0xFF, 0xFE]), (UTF_16BE, vec![0xFE, 0xFF])] {
            let body = encode_utf16("Hello 世界\n", std::ptr::eq(enc, UTF_16LE));
            let mut with_bom = bom_bytes;
            with_bom.extend_from_slice(&body);
            for raw in [with_bom, body] {
                let d = decode_text(&raw, EDIT_MAX);
                assert_eq!(d.encoding, label(enc));
                assert!(d.editable, "note={:?}", d.note);
                assert_eq!(d.text, "Hello 世界\n");
                assert_eq!(encode_text(&d.text, &d.encoding, d.bom).unwrap(), raw);
            }
        }
    }

    #[test]
    fn shift_jis_japanese() {
        let (bytes, _, _) = SHIFT_JIS.encode("こんにちは世界\r\n");
        let original = bytes.into_owned();
        let d = decode_text(&original, EDIT_MAX);
        assert_eq!(d.encoding, "Shift_JIS");
        assert!(d.editable, "note={:?}", d.note);
        assert_eq!(d.text, "こんにちは世界\r\n");
        assert_eq!(encode_text(&d.text, &d.encoding, d.bom).unwrap(), original);
    }

    #[test]
    fn binary_stays_read_only() {
        let binary = [0x00u8, 0x01, 0x02, 0xFF, 0xFE, 0x80, 0x11, 0x00];
        let d = decode_text(&binary, EDIT_MAX);
        assert!(!d.editable);
        assert!(d.note.is_some());
    }

    #[test]
    fn oversized_file_stays_read_only() {
        let d = decode_text("hello".as_bytes(), 2);
        assert_eq!(d.text, "hello");
        assert!(!d.editable);
    }

    #[test]
    fn unmappable_char_rejected_on_save() {
        assert!(encode_text("emoji 😀", "Big5", false).is_err());
        assert!(encode_text("中文", "windows-1252", false).is_err());
        assert!(encode_text("emoji 😀", "UTF-8", false).is_ok());
    }
}
