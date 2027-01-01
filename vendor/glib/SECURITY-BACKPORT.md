# glib 0.18.5 安全回移植（LynVault 3.1.1）

上游源码：`https://crates.io/api/v1/crates/glib/0.18.5/download`
许可证：MIT（见本目录 LICENSE）。

仅修改 `src/variant_iter.rs` 的 `VariantStrIter::impl_get`：

- `let p` 改为 `let mut p`；
- `g_variant_get_child(..., &p, ...)` 改为 `..., &mut p, ...`。

这与 glib 0.20.0 对 GHSA-wrw7-89jp-8q8g / RUSTSEC-2024-0429 的
上游修复一致，避免把可变输出参数隐藏在不可变引用后造成未定义行为。
没有升级其他 API，保持与 Tauri 2.12 / gtk-rs 0.18 的兼容性。
