// 3.2.0：Tauri build 脚本移除后的自写 Windows 资源构建。
//
// 仅 Windows 目标执行：调用 Windows SDK 的 rc.exe 把
//   - 应用图标（icons/icon.ico）
//   - 清单（PerMonitorV2 DPI / 常见控件 v6 / asInvoker / supportedOS）
//   - VERSIONINFO（版本号取自 CARGO_PKG_VERSION）
// 编译为 .res，再通过 cargo:rustc-link-arg 交给链接器嵌入 PE。
// 不引入 tauri-build / tauri-winres / embed-resource 等依赖。
// 找不到 rc.exe 时直接失败并给出可操作提示（不静默产出无图标/无版本信息的 exe）。

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=icons/icon.ico");
    println!("cargo:rerun-if-changed=Cargo.toml");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let (v4, v3) = version_tuple(&version);

    let manifest = out_dir.join("lynvault.manifest");
    let manifest_xml = manifest_xml(&v4.replace(',', "."));
    std::fs::write(&manifest, manifest_xml).expect("写入 application manifest 失败");

    let icon = manifest_dir.join("icons").join("icon.ico");
    let rc_path = out_dir.join("lynvault.rc");
    let rc = rc_source(&icon, &manifest, &version, &v3, &v4);
    std::fs::write(&rc_path, rc).expect("写入 .rc 失败");

    let res_path = out_dir.join("lynvault.res");
    let rc_exe = find_rc().expect(
        "未找到 Windows SDK 的 rc.exe：请安装 Windows SDK（含 Windows Kits\\10\\bin\\<ver>\\x64\\rc.exe），\
         或设置环境变量 RC 指向 rc.exe",
    );

    let status = std::process::Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .unwrap_or_else(|e| panic!("无法启动 rc.exe（{}）: {}", rc_exe.display(), e));
    if !status.success() {
        panic!("rc.exe 编译资源失败（退出码 {:?}）", status.code());
    }

    // 链接器直接接收 .res（MSVC link.exe 支持把 .res 当输入对象）；仅作用于本 crate 的 bin。
    println!("cargo:rustc-link-arg={}", res_path.display());
    println!("cargo:rerun-if-changed={}", icon.display());
}

/// "3.2.0" → (FileVersion "3,2,0,0", display "3,2,0,0"/"3.2.0")
fn version_tuple(version: &str) -> (String, String) {
    let mut nums: Vec<u32> = version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();
    nums.resize(4, 0);
    let four = format!("{},{},{},{}", nums[0], nums[1], nums[2], nums[3]);
    (four, version.to_string())
}

fn manifest_xml(version: &str) -> String {
    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="LynVault" version="__VERSION__" processorArchitecture="*"/>
  <description>LynVault</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
        processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
      <supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
      <supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/>
    </application>
  </compatibility>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#
    .replace("__VERSION__", version)
}

fn rc_source(
    icon: &std::path::Path,
    manifest: &std::path::Path,
    version: &str,
    _v3: &str,
    v4: &str,
) -> String {
    // 路径使用反斜杠并转义引号（rc.exe 字符串字面量）
    let esc = |p: &std::path::Path| p.display().to_string().replace('\\', "\\\\");
    format!(
        r#"#pragma code_page(65001)
1 ICON "{icon}"
1 24 "{manifest}"
1 VERSIONINFO
FILEVERSION {v4}
PRODUCTVERSION {v4}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "LynVortex"
      VALUE "FileDescription", "LynVault - anti-forensic encrypted vault"
      VALUE "FileVersion", "{v4}"
      VALUE "InternalName", "LynVault"
      VALUE "LegalCopyright", "Copyright (C) 2026-2027 LynVortex"
      VALUE "OriginalFilename", "LynVault.exe"
      VALUE "ProductName", "LynVault"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        icon = esc(icon),
        manifest = esc(manifest),
        v4 = v4,
        version = version,
    )
}

/// 定位 rc.exe：环境变量 RC → Windows Kits\10\bin\<最新版本>\<host>\rc.exe
/// → PATH 中的 rc.exe（最后兜底）。host 优先 x64（可交叉产出任意目标架构资源）。
fn find_rc() -> Option<std::path::PathBuf> {
    if let Ok(rc) = std::env::var("RC") {
        let p = std::path::PathBuf::from(rc);
        if p.is_file() {
            return Some(p);
        }
    }

    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    for key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(base) = std::env::var_os(key) {
            roots.push(
                std::path::PathBuf::from(base)
                    .join("Windows Kits")
                    .join("10")
                    .join("bin"),
            );
        }
    }
    if let Some(sdk) = std::env::var_os("WindowsSdkDir") {
        let p = std::path::PathBuf::from(sdk).join("bin");
        roots.push(p);
    }

    for root in roots {
        let Ok(rd) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut versions: Vec<std::path::PathBuf> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        // 版本目录（10.0.26100.0）按字典序倒排即最新在前；非版本目录排后
        versions.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
        for ver_dir in versions {
            for host in ["x64", "x86", "arm64"] {
                let cand = ver_dir.join(host).join("rc.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }

    // PATH 兜底
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            let cand = dir.join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}
