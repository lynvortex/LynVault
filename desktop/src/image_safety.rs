//! 3.1.1（LV-05）：主 WebView 与备用 GUI 共用的图片解码资源预算。
//!
//! 压缩输入的 64 MiB 上限不能约束解码后的像素内存。这里同时限制宽高与
//! `image` 解码分配；GUI 后续 RGBA/纹理副本也按同一像素预算估算。

use std::io::Cursor;

pub(crate) const MAX_IMAGE_DIMENSION: u32 = 8192;
pub(crate) const MAX_IMAGE_DECODE_BYTES: u64 = 256 * 1024 * 1024;

pub(crate) fn limited_reader(data: &[u8]) -> std::io::Result<image::ImageReader<Cursor<&[u8]>>> {
    let mut reader = image::ImageReader::new(Cursor::new(data)).with_guessed_format()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_BYTES);
    reader.limits(limits);
    Ok(reader)
}

/// 主界面在把原始图片交给 WebView 前先在后端验证；解码结果立即释放。
pub(crate) fn validate(data: &[u8]) -> Result<(), String> {
    limited_reader(data)
        .map_err(|e| format!("图片格式识别失败: {}", e))?
        .decode()
        .map(|_| ())
        .map_err(|e| format!("图片超出安全尺寸或内容无效: {}", e))
}

pub(crate) fn is_image_path(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("");
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "tiff" | "tif"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 24-bit BMP：可只改头部宽度验证解码前的尺寸拒绝，不制造大分配。
    fn bmp(width: i32) -> Vec<u8> {
        let row = (width as usize * 3).div_ceil(4) * 4;
        let mut b = vec![0u8; 54 + row];
        b[..2].copy_from_slice(b"BM");
        let size = b.len() as u32;
        b[2..6].copy_from_slice(&size.to_le_bytes());
        b[10..14].copy_from_slice(&54u32.to_le_bytes());
        b[14..18].copy_from_slice(&40u32.to_le_bytes());
        b[18..22].copy_from_slice(&width.to_le_bytes());
        b[22..26].copy_from_slice(&1i32.to_le_bytes());
        b[26..28].copy_from_slice(&1u16.to_le_bytes());
        b[28..30].copy_from_slice(&24u16.to_le_bytes());
        b[34..38].copy_from_slice(&(row as u32).to_le_bytes());
        b
    }

    #[test]
    fn accepts_small_image_and_rejects_oversized_dimensions() {
        assert!(validate(&bmp(1)).is_ok());
        let err = validate(&bmp(MAX_IMAGE_DIMENSION as i32 + 1)).unwrap_err();
        assert!(err.contains("安全尺寸"), "unexpected error: {err}");
    }
}
