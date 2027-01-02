//! 3.3.3：Windows 原生「拖出」实现（CF_HDROP + IDropSource + DoDragDrop）。
//!
//! WebView2 的 HTML5 DataTransfer 无法向资源管理器提供 CF_HDROP，因此拖出
//! 必须走原生 OLE 拖放：把选中条目提取到独立临时目录后，以该目录里的明文
//! 顶层路径构造 DROPFILES，交给系统拖放循环。调用方负责在拖放结束后安全
//! 擦除并清理临时目录。

#![cfg(windows)]

use std::mem::ManuallyDrop;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use std::os::windows::ffi::OsStrExt;
use windows_drag::core::{implement, HRESULT};
use windows_drag::Win32::Foundation::{
    GlobalFree, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, E_NOTIMPL,
    HGLOBAL,
};
use windows_drag::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, IDataObject, IDataObject_Impl, IEnumFORMATETC,
    IEnumFORMATETC_Impl, COINIT_APARTMENTTHREADED, DVASPECT_CONTENT, FORMATETC, STGMEDIUM,
    STGMEDIUM_0, TYMED_HGLOBAL,
};
use windows_drag::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_drag::Win32::System::Ole::{
    DoDragDrop, IDropSource, IDropSource_Impl, CF_HDROP, DROPEFFECT, DROPEFFECT_COPY,
    DROPEFFECT_NONE,
};
use windows_drag::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
use windows_drag::Win32::UI::Shell::DROPFILES;

const S_OK: HRESULT = HRESULT(0u32 as i32);
const S_FALSE: HRESULT = HRESULT(1u32 as i32);
const DV_E_FORMATETC: HRESULT = HRESULT(0x8004_0064_u32 as i32);
const MK_LBUTTON: u32 = 0x0001;

/// 构造 CF_HDROP 所需的 DROPFILES 字节流（头 + UTF-16LE 双 \0 结尾路径表）。
fn build_hdrop_bytes(paths: &[PathBuf]) -> Result<Vec<u8>, String> {
    if paths.is_empty() {
        return Err("没有可拖出的项目".into());
    }
    let header_size = std::mem::size_of::<DROPFILES>();
    let mut bytes: Vec<u8> = Vec::new();
    // DROPFILES 为 packed(1)，逐字段按小端写入，避免未对齐引用
    bytes.extend_from_slice(&(header_size as u32).to_le_bytes()); // pFiles
    bytes.extend_from_slice(&0i32.to_le_bytes()); // pt.x
    bytes.extend_from_slice(&0i32.to_le_bytes()); // pt.y
    bytes.extend_from_slice(&0i32.to_le_bytes()); // fNC
    bytes.extend_from_slice(&1i32.to_le_bytes()); // fWide = true (UTF-16LE)
    debug_assert_eq!(bytes.len(), header_size);

    for p in paths {
        let wide: Vec<u16> = p
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        for unit in wide {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
    }
    bytes.extend_from_slice(&[0, 0]); // 路径表结尾额外 \0
    Ok(bytes)
}

/// 每次 GetData 都分配独立 HGLOBAL 交给接收方（STGMEDIUM.pUnkForRelease = None
/// 时由接收方 ReleaseStgMedium 释放），避免重复 GetData 引发同一句柄双重释放，
/// 也避免拖放取消时句柄泄漏。
fn hglobal_from_bytes(bytes: &[u8]) -> Result<HGLOBAL, String> {
    unsafe {
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len())
            .map_err(|e| format!("分配拖放数据失败: {}", e))?;
        let ptr = GlobalLock(h) as *mut u8;
        if ptr.is_null() {
            // 3.3.3（L-14 修复）：失败路径释放已分配的 HGLOBAL（旧实现泄漏）
            let _ = GlobalFree(Some(h));
            return Err("锁定拖放数据失败".into());
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        // 3.3.3（L-14 修复）：忽略 GlobalUnlock 的非致命返回值 —— 锁计数
        // 已归零时它返回 FALSE 但内存仍有效；失败不再丢弃整个句柄
        let _ = GlobalUnlock(h);
        Ok(h)
    }
}

#[implement(IDropSource)]
struct VaultDropSource;

impl IDropSource_Impl for VaultDropSource_Impl {
    fn QueryContinueDrag(
        &self,
        fescapepressed: windows_drag::core::BOOL,
        grfkeystate: MODIFIERKEYS_FLAGS,
    ) -> HRESULT {
        if fescapepressed == true {
            return DRAGDROP_S_CANCEL;
        }
        if grfkeystate.0 & MK_LBUTTON == 0 {
            return DRAGDROP_S_DROP;
        }
        S_OK // S_OK：继续拖动
    }

    fn GiveFeedback(&self, _dweffect: DROPEFFECT) -> HRESULT {
        DRAGDROP_S_USEDEFAULTCURSORS
    }
}

#[implement(IEnumFORMATETC)]
struct FormatEtcEnum {
    pos: AtomicUsize,
}

impl IEnumFORMATETC_Impl for FormatEtcEnum_Impl {
    fn Next(&self, celt: u32, rgelt: *mut FORMATETC, pceltfetched: *mut u32) -> HRESULT {
        if rgelt.is_null() {
            return DV_E_FORMATETC;
        }
        // 3.3.3（L-14 修复）：celt == 0 是「只查询数量」的常规 OLE 调用 ——
        // 写回 *pceltfetched = 0 并返回 S_OK（旧实现直接 DV_E_FORMATETC）
        if celt == 0 {
            unsafe {
                if !pceltfetched.is_null() {
                    *pceltfetched = 0;
                }
            }
            return S_OK;
        }
        let pos = self.pos.load(Ordering::SeqCst);
        let mut fetched = 0u32;
        if pos == 0 && celt >= 1 {
            unsafe {
                *rgelt = FORMATETC {
                    cfFormat: CF_HDROP.0,
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT.0,
                    lindex: -1,
                    tymed: TYMED_HGLOBAL.0 as u32,
                };
            }
            self.pos.store(1, Ordering::SeqCst);
            fetched = 1;
        }
        unsafe {
            if !pceltfetched.is_null() {
                *pceltfetched = fetched;
            }
        }
        if fetched == celt {
            S_OK
        } else {
            // S_FALSE：已到末尾
            S_FALSE
        }
    }

    fn Skip(&self, celt: u32) -> windows_drag::core::Result<()> {
        let pos = self.pos.load(Ordering::SeqCst);
        self.pos
            .store((pos.saturating_add(celt as usize)).min(1), Ordering::SeqCst);
        Ok(())
    }

    fn Reset(&self) -> windows_drag::core::Result<()> {
        self.pos.store(0, Ordering::SeqCst);
        Ok(())
    }

    fn Clone(&self) -> windows_drag::core::Result<IEnumFORMATETC> {
        Ok(FormatEtcEnum {
            pos: AtomicUsize::new(self.pos.load(Ordering::SeqCst)),
        }
        .into())
    }
}

#[implement(IDataObject)]
struct HdropDataObject {
    bytes: Vec<u8>,
}

impl IDataObject_Impl for HdropDataObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> windows_drag::core::Result<STGMEDIUM> {
        unsafe {
            let Some(fmt) = pformatetcin.as_ref() else {
                return Err(DV_E_FORMATETC.into());
            };
            if fmt.cfFormat != CF_HDROP.0 || fmt.tymed != TYMED_HGLOBAL.0 as u32 {
                return Err(DV_E_FORMATETC.into());
            }
            let hglobal = hglobal_from_bytes(&self.bytes).map_err(|_| DV_E_FORMATETC)?;
            Ok(STGMEDIUM {
                tymed: TYMED_HGLOBAL.0 as u32,
                u: STGMEDIUM_0 { hGlobal: hglobal },
                pUnkForRelease: ManuallyDrop::new(None),
            })
        }
    }

    fn GetDataHere(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *mut STGMEDIUM,
    ) -> windows_drag::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
        unsafe {
            let Some(fmt) = pformatetc.as_ref() else {
                return DV_E_FORMATETC;
            };
            if fmt.cfFormat == CF_HDROP.0 && fmt.tymed == TYMED_HGLOBAL.0 as u32 {
                S_OK
            } else {
                DV_E_FORMATETC
            }
        }
    }

    fn GetCanonicalFormatEtc(
        &self,
        pformatectin: *const FORMATETC,
        pformatetcout: *mut FORMATETC,
    ) -> HRESULT {
        unsafe {
            if !pformatetcout.is_null() {
                (*pformatetcout).ptd = std::ptr::null_mut();
            }
            // 3.3.3（L-14 修复）：仅对本对象实际支持的格式（CF_HDROP +
            // TYMED_HGLOBAL）返回 DATA_S_SAMEFORMATETC；不支持的格式按 OLE
            // 惯例拒绝（旧实现对任何格式都放行）
            let supported = pformatectin
                .as_ref()
                .map(|f| f.cfFormat == CF_HDROP.0 && f.tymed == TYMED_HGLOBAL.0 as u32)
                .unwrap_or(false);
            if supported {
                HRESULT(0x0004_0130_u32 as i32) // DATA_S_SAMEFORMATETC
            } else {
                DV_E_FORMATETC
            }
        }
    }

    fn SetData(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *const STGMEDIUM,
        _frelease: windows_drag::core::BOOL,
    ) -> windows_drag::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, dwdirection: u32) -> windows_drag::core::Result<IEnumFORMATETC> {
        if dwdirection != 1 {
            // DATADIR_GET
            return Err(DV_E_FORMATETC.into());
        }
        Ok(FormatEtcEnum {
            pos: AtomicUsize::new(0),
        }
        .into())
    }

    fn DAdvise(
        &self,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padvsink: windows_drag::core::Ref<windows_drag::Win32::System::Com::IAdviseSink>,
    ) -> windows_drag::core::Result<u32> {
        Err(E_NOTIMPL.into())
    }

    fn DUnadvise(&self, _dwconnection: u32) -> windows_drag::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumDAdvise(
        &self,
    ) -> windows_drag::core::Result<windows_drag::Win32::System::Com::IEnumSTATDATA> {
        Err(E_NOTIMPL.into())
    }
}

/// 在**当前线程**（必须是 STA）运行原生 OLE 拖放循环，阻塞直至用户放下或取消。
/// 返回 "dropped" / "cancelled"。
pub fn run_drag_drop(paths: Vec<PathBuf>) -> Result<&'static str, String> {
    if paths.is_empty() {
        return Err("没有可拖出的项目".into());
    }
    let bytes = build_hdrop_bytes(&paths)?;
    let data_obj: IDataObject = HdropDataObject { bytes }.into();
    let drop_source: IDropSource = VaultDropSource.into();
    let mut effect = DROPEFFECT_NONE;
    let hr = unsafe { DoDragDrop(&data_obj, &drop_source, DROPEFFECT_COPY, &mut effect) };
    if hr == DRAGDROP_S_DROP || (hr.is_ok() && effect != DROPEFFECT_NONE) {
        Ok("dropped")
    } else if hr == DRAGDROP_S_CANCEL || hr.is_ok() {
        Ok("cancelled")
    } else {
        Err(format!("系统拖放失败 (HRESULT 0x{:08X})", hr.0 as u32))
    }
}

/// 在专用 STA 线程运行拖放（DoDragDrop 需要 STA 消息循环）。
pub fn run_drag_drop_sta(paths: Vec<PathBuf>) -> Result<&'static str, String> {
    std::thread::Builder::new()
        .name("lynvault-drag-out".into())
        .spawn(move || {
            unsafe {
                let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                if hr.is_err() {
                    return Err(format!("COM 初始化失败 (HRESULT 0x{:08X})", hr.0 as u32));
                }
            }
            struct ComGuard;
            impl Drop for ComGuard {
                fn drop(&mut self) {
                    unsafe { CoUninitialize() };
                }
            }
            let _com = ComGuard;
            run_drag_drop(paths)
        })
        .map_err(|e| format!("拖放线程创建失败: {}", e))?
        .join()
        .map_err(|_| "拖放线程异常退出".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdrop_bytes_header_and_double_null_paths() {
        let paths = vec![
            PathBuf::from(r"C:\tmp\a.txt"),
            PathBuf::from(r"C:\tmp\中文文件夹"),
        ];
        let bytes = build_hdrop_bytes(&paths).unwrap();
        let header_size = std::mem::size_of::<DROPFILES>();
        assert_eq!(
            u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize,
            header_size
        );
        // pFiles 后跟 pt(8) + fNC(4) + fWide(4)
        assert_eq!(i32::from_le_bytes(bytes[16..20].try_into().unwrap()), 1);
        let expected_wide: Vec<u16> = r"C:\tmp\a.txt"
            .encode_utf16()
            .chain(std::iter::once(0))
            .chain(r"C:\tmp\中文文件夹".encode_utf16())
            .chain(std::iter::once(0))
            .chain(std::iter::once(0)) // 路径表额外结尾 \0
            .collect();
        let expected_bytes: Vec<u8> = expected_wide
            .into_iter()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(&bytes[header_size..], expected_bytes.as_slice());
    }
}
