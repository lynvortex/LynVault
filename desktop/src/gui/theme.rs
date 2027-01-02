//! 备用 GUI 视觉主题 —— 纯白单一风格（固定，不做主题切换）。
//!
//! 早期版本沿用主界面的「半透明白玻璃」色板，改为纯白背景后这些半透明
//! 白色叠在纯白上会全部消失，导致面板 / 按钮 / 输入框失去层次。现统一
//! 改用不透明的冷灰分层：纯白内容区 + 浅灰工具带 + 明确细描边 + 克制
//! 的蓝青强调色，保持轻盈、干净、边界清晰的观感。

use egui::{
    Align2, Color32, CursorIcon, FontId, Frame, Margin, Rect, Response, Rounding, Sense, Shadow,
    Stroke, TextStyle, Ui, UiBuilder, Vec2, ViewportCommand,
};

// ───────────────── 调色板（纯白 + 冷灰分层）─────────────────

/// 正文墨色
pub const INK: Color32 = Color32::from_rgb(0x16, 0x24, 0x34);
/// 按钮文字
pub const INK_SOFT: Color32 = Color32::from_rgb(0x2b, 0x3d, 0x52);
/// 次要文字
pub const MUTED: Color32 = Color32::from_rgb(0x63, 0x74, 0x88);
/// 更淡的说明文字
pub const MUTED_LIGHT: Color32 = Color32::from_rgb(0x8b, 0x99, 0xa8);
/// 品牌字色
pub const BRAND: Color32 = Color32::from_rgb(0x12, 0x3a, 0x5c);
/// 链接色
pub const LINK: Color32 = Color32::from_rgb(0x1a, 0x72, 0xa0);
/// 悬停时的强调文字
pub const LINK_DARK: Color32 = Color32::from_rgb(0x0e, 0x5c, 0x8a);
/// 主按钮渐变起点（青）
pub const ACCENT_A: Color32 = Color32::from_rgb(0x0d, 0x8f, 0xa3);
/// 主按钮渐变终点（蓝）
pub const ACCENT_B: Color32 = Color32::from_rgb(0x1d, 0x6f, 0xd2);
/// 危险操作
pub const DANGER: Color32 = Color32::from_rgb(0xd1, 0x3b, 0x56);
/// 成功提示
pub const SUCCESS: Color32 = Color32::from_rgb(0x16, 0x91, 0x63);
/// 警告提示
pub const WARNING: Color32 = Color32::from_rgb(0x9a, 0x6b, 0x0f);

/// 纯白窗口底色（备用 GUI 固定单一浅色风格，不做主题切换）
pub const BASE: Color32 = Color32::WHITE;

// 不透明分层面板（在纯白底上形成清晰但柔和的层次）
pub const SURFACE: Color32 = Color32::from_rgb(0xff, 0xff, 0xff);
pub const SURFACE_STRONG: Color32 = Color32::from_rgb(0xff, 0xff, 0xff);
pub const TITLEBAR_BG: Color32 = Color32::from_rgb(0xfb, 0xfc, 0xfe);
pub const TOOLBAR_BG: Color32 = Color32::from_rgb(0xf7, 0xf9, 0xfc);
pub const NAV_BG: Color32 = Color32::from_rgb(0xfb, 0xfc, 0xfe);
pub const INPUT_BG: Color32 = Color32::from_rgb(0xf4, 0xf7, 0xfa);
pub const BTN_BG: Color32 = Color32::from_rgb(0xf1, 0xf4, 0xf8);
pub const BTN_HOVER_BG: Color32 = Color32::from_rgb(0xe5, 0xec, 0xf4);
/// 控件描边
pub const CONTROL_STROKE: Color32 = Color32::from_rgb(0xda, 0xe2, 0xec);
/// 行悬停底色
pub const ROW_HOVER: Color32 = Color32::from_rgb(0xf1, 0xf6, 0xfa);
/// 选中行底色
pub const ROW_SEL_A: Color32 = Color32::from_rgb(0xe5, 0xf2, 0xfb);
/// 选中行左侧强调条
pub const ROW_SEL_BAR: Color32 = Color32::from_rgb(0x18, 0x80, 0xb5);
/// 图标浅底块
pub const ICON_TILE: Color32 = Color32::from_rgb(0xea, 0xf1, 0xf8);
/// 窗口控制按钮悬停底
pub const WC_HOVER: Color32 = Color32::from_rgb(0xea, 0xef, 0xf5);
/// 分隔线
pub const SEP: Color32 = Color32::from_rgb(0xe4, 0xea, 0xf1);
/// 卡片描边
pub const CARD_STROKE: Color32 = Color32::from_rgb(0xe1, 0xe8, 0xf0);

// ───────────────── 样式安装 ─────────────────

pub fn apply(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    style.spacing.item_spacing = Vec2::new(8.0, 7.0);
    style.spacing.button_padding = Vec2::new(13.0, 6.0);
    style.spacing.interact_size = Vec2::new(36.0, 28.0);
    style.spacing.window_margin = Margin::same(20.0);
    style.spacing.menu_margin = Margin::same(6.0);
    style.spacing.indent = 16.0;

    style.text_styles = [
        (TextStyle::Heading, FontId::proportional(18.0)),
        (TextStyle::Body, FontId::proportional(13.5)),
        (TextStyle::Button, FontId::proportional(13.0)),
        (TextStyle::Small, FontId::proportional(11.5)),
        (TextStyle::Monospace, FontId::monospace(12.5)),
    ]
    .into();

    let v = &mut style.visuals;
    v.dark_mode = false;
    v.override_text_color = Some(INK);
    v.panel_fill = BASE;
    v.window_fill = SURFACE_STRONG;
    v.window_stroke = Stroke::new(1.0, CARD_STROKE);
    v.window_rounding = Rounding::same(14.0);
    v.window_shadow = Shadow {
        offset: Vec2::new(0.0, 12.0),
        blur: 32.0,
        spread: 0.0,
        color: Color32::from_rgba_premultiplied(15, 35, 60, 36),
    };
    v.popup_shadow = v.window_shadow;
    v.menu_rounding = Rounding::same(10.0);
    v.extreme_bg_color = INPUT_BG;
    v.faint_bg_color = BTN_BG;
    v.hyperlink_color = LINK;
    v.selection.bg_fill = ROW_SEL_A;
    v.selection.stroke = Stroke::new(1.0, LINK);

    let w = &mut v.widgets;
    // egui 0.29：禁用控件与不可交互控件共用 noninteractive；给出淡灰底与细描边，
    // 避免工具栏的「重命名 / 删除」等未选中禁用按钮在浅色工具带上完全隐形
    w.noninteractive = widget(
        Color32::from_rgb(0xf2, 0xf5, 0xf9),
        MUTED_LIGHT,
        Stroke::new(1.0, Color32::from_rgb(0xe4, 0xea, 0xf1)),
    );
    w.inactive = widget(SURFACE, INK_SOFT, Stroke::new(1.0, CONTROL_STROKE));
    w.hovered = widget(BTN_HOVER_BG, LINK_DARK, Stroke::new(1.0, LINK));
    w.active = widget(ROW_SEL_A, LINK_DARK, Stroke::new(1.0, ACCENT_B));
    w.open = widget(ROW_SEL_A, LINK_DARK, Stroke::new(1.0, ACCENT_B));

    ctx.set_style(style);
}

fn widget(bg: Color32, fg: Color32, stroke: Stroke) -> egui::style::WidgetVisuals {
    egui::style::WidgetVisuals {
        bg_fill: bg,
        weak_bg_fill: bg,
        bg_stroke: stroke,
        rounding: Rounding::same(8.0),
        fg_stroke: Stroke::new(1.0, fg),
        expansion: 0.0,
    }
}

// ───────────────── 背景与容器 ─────────────────

/// 全窗口纯白背景（画在 Background 层，位于所有面板之下）
pub fn paint_background(ctx: &egui::Context) {
    let rect = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());
    painter.rect_filled(rect, Rounding::ZERO, BASE);
}

/// 文件列表卡片（圆角白面 + 细描边，对应 #file-list）
pub fn list_frame() -> Frame {
    Frame::none()
        .fill(SURFACE)
        .rounding(Rounding::same(12.0))
        .stroke(Stroke::new(1.0, CARD_STROKE))
        .inner_margin(Margin::symmetric(6.0, 6.0))
}

/// 居中卡片容器（启动检测 / 解锁页）：先画卡片，再把内容放进卡片内边距
pub fn centered_card(ui: &mut Ui, width: f32, height: f32, add: impl FnOnce(&mut Ui)) {
    let avail = ui.available_rect_before_wrap();
    let w = width.min((avail.width() - 48.0).max(280.0));
    let h = height.min((avail.height() - 48.0).max(220.0));
    let rect = Rect::from_center_size(avail.center(), Vec2::new(w, h));
    let painter = ui.painter();
    let shadow = rect.translate(Vec2::new(0.0, 6.0));
    painter.rect_filled(
        shadow,
        Rounding::same(14.0),
        Color32::from_rgba_premultiplied(12, 28, 48, 14),
    );
    painter.rect_filled(rect, Rounding::same(14.0), SURFACE_STRONG);
    painter.rect_stroke(rect, Rounding::same(14.0), Stroke::new(1.0, CARD_STROKE));
    let inner = rect.shrink(26.0);
    ui.scope_builder(UiBuilder::new().max_rect(inner), add);
}

// ───────────────── 自定义控件 ─────────────────

/// 主按钮（强调色实心底 + 白字，克制无花哨渐变）
pub fn primary_button(ui: &mut Ui, text: &str, enabled: bool) -> Response {
    let font = FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), Color32::WHITE);
    let size = Vec2::new(
        (galley.size().x + 30.0).max(96.0),
        (galley.size().y + 15.0).max(34.0),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let hovered = enabled && resp.hovered();
    let painter = ui.painter();
    if enabled {
        painter.rect_filled(
            rect.translate(Vec2::new(0.0, 2.0)),
            Rounding::same(8.0),
            Color32::from_rgba_premultiplied(24, 111, 210, 34),
        );
        painter.rect_filled(
            rect,
            Rounding::same(8.0),
            if hovered {
                Color32::from_rgb(0x12, 0x61, 0xa6)
            } else {
                lerp_color(ACCENT_A, ACCENT_B, 0.55)
            },
        );
    } else {
        painter.rect_filled(rect, Rounding::same(8.0), BTN_HOVER_BG);
    }
    let fg = if enabled { Color32::WHITE } else { MUTED_LIGHT };
    painter.galley(rect.center() - galley.size() / 2.0, galley, fg);
    resp
}

/// 标题栏窗口控制按钮（− □ ×）
pub fn window_control(ui: &mut Ui, glyph: &str, close: bool) -> Response {
    let size = Vec2::new(44.0, 36.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let painter = ui.painter();
    if resp.hovered() {
        let bg = if close { DANGER } else { WC_HOVER };
        painter.rect_filled(rect, Rounding::ZERO, bg);
    }
    let fg = if resp.hovered() && close {
        Color32::WHITE
    } else {
        INK_SOFT
    };
    let size_px = if close { 15.0 } else { 13.0 };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        glyph,
        FontId::proportional(size_px),
        fg,
    );
    resp
}

/// 3.2.1：读取 Windows 系统文件类型图标并转成 egui 纹理；非 Windows 返回 None。
/// 按扩展名缓存由调用方（`LynVaultApp::icon_cache`）负责，避免每次重绘都调 GDI。
pub fn load_system_file_icon(ctx: &egui::Context, ext: &str) -> Option<egui::TextureHandle> {
    #[cfg(windows)]
    {
        if ext.is_empty() || ext.len() > 32 {
            return None;
        }
        let data_url = crate::commands::icon::read_windows_file_icon(ext).ok()?;
        let b64 = data_url.strip_prefix("data:image/png;base64,")?;
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        let img = image::load_from_memory(&bytes).ok()?.to_rgba8();
        let (w, h) = (img.width() as usize, img.height() as usize);
        let color = egui::ColorImage::from_rgba_unmultiplied([w, h], img.as_raw());
        Some(ctx.load_texture(
            format!("sysicon-{}", ext),
            color,
            egui::TextureOptions::LINEAR,
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = (ctx, ext);
        None
    }
}

/// 文件行：图标底块 + 名称 + 右对齐大小，悬停/选中高亮（选中带左侧强调条）
pub fn file_row(
    ui: &mut Ui,
    icon: &str,
    icon_tex: Option<&egui::TextureHandle>,
    name: &str,
    size: Option<&str>,
    selected: bool,
) -> Response {
    let height = 34.0;
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let painter = ui.painter();
    if selected {
        painter.rect_filled(rect, Rounding::same(8.0), ROW_SEL_A);
        painter.rect_filled(
            Rect::from_min_max(
                egui::pos2(rect.left() + 2.0, rect.top() + 6.0),
                egui::pos2(rect.left() + 5.0, rect.bottom() - 6.0),
            ),
            Rounding::same(1.5),
            ROW_SEL_BAR,
        );
    } else if resp.hovered() {
        painter.rect_filled(rect, Rounding::same(8.0), ROW_HOVER);
    } else {
        painter.line_segment(
            [
                egui::pos2(rect.left() + 44.0, rect.bottom()),
                egui::pos2(rect.right() - 12.0, rect.bottom()),
            ],
            Stroke::new(0.5, SEP),
        );
    }

    let icon_pos = egui::pos2(rect.left() + 22.0, rect.center().y);
    painter.rect_filled(
        Rect::from_center_size(icon_pos, Vec2::splat(24.0)),
        Rounding::same(6.0),
        ICON_TILE,
    );
    if let Some(tex) = icon_tex {
        painter.image(
            tex.id(),
            Rect::from_center_size(icon_pos, Vec2::splat(17.0)),
            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        painter.text(
            icon_pos,
            Align2::CENTER_CENTER,
            icon,
            FontId::proportional(14.0),
            INK_SOFT,
        );
    }

    let name_left = rect.left() + 44.0;
    let size_w = 86.0;
    let name_area = Rect::from_min_max(
        egui::pos2(name_left, rect.top()),
        egui::pos2(rect.right() - size_w - 10.0, rect.bottom()),
    );
    let galley = ellipsis(ui, name, 13.0, name_area.width().max(20.0));
    let name_y = rect.center().y - galley.size().y / 2.0 - 2.0;
    painter
        .with_clip_rect(name_area)
        .galley(egui::pos2(name_left, name_y), galley, INK);

    if let Some(sz) = size {
        painter.text(
            egui::pos2(rect.right() - 12.0, rect.center().y),
            Align2::RIGHT_CENTER,
            sz,
            FontId::proportional(12.0),
            MUTED,
        );
    }
    resp
}

/// 启动检测列表项：图标底块 + 名称 + 时间/大小 + 右侧箭头
pub fn vault_row(ui: &mut Ui, name: &str, meta: &str) -> Response {
    let height = 54.0;
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let painter = ui.painter();
    let hot = resp.hovered();
    painter.rect_filled(
        rect,
        Rounding::same(10.0),
        if hot { ROW_HOVER } else { SURFACE },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(10.0),
        Stroke::new(1.0, if hot { LINK } else { CARD_STROKE }),
    );

    let icon_pos = egui::pos2(rect.left() + 28.0, rect.center().y);
    painter.rect_filled(
        Rect::from_center_size(icon_pos, Vec2::splat(34.0)),
        Rounding::same(8.0),
        ICON_TILE,
    );
    painter.text(
        icon_pos,
        Align2::CENTER_CENTER,
        "🔐",
        FontId::proportional(17.0),
        INK_SOFT,
    );
    let text_left = rect.left() + 54.0;
    painter.text(
        egui::pos2(text_left, rect.top() + 13.0),
        Align2::LEFT_TOP,
        name,
        FontId::proportional(14.0),
        INK,
    );
    painter.text(
        egui::pos2(text_left, rect.top() + 32.0),
        Align2::LEFT_TOP,
        meta,
        FontId::proportional(11.5),
        MUTED,
    );
    painter.text(
        egui::pos2(rect.right() - 16.0, rect.center().y),
        Align2::CENTER_CENTER,
        "›",
        FontId::proportional(18.0),
        if hot { LINK } else { MUTED_LIGHT },
    );
    resp
}

/// 按可用宽度截断文本并补「…」。
/// 3.3.3（L-25 修复）：O(n²) 逐字符 pop + 每次重新排版改为**二分查找**最大
/// 可容纳字符数（约 log2(n) 次排版）—— 超长文件名 / 路径的每帧渲染开销
/// 从字符数 × 全文排版降为对数级。
pub fn ellipsis(ui: &Ui, text: &str, size: f32, max_width: f32) -> std::sync::Arc<egui::Galley> {
    let font = FontId::proportional(size);
    let full = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), INK);
    if full.size().x <= max_width {
        return full;
    }
    let chars: Vec<char> = text.chars().collect();
    // 二分：最大 keep 使 layout(chars[..keep] + "…") 宽度 ≤ max_width
    let mut lo = 0usize; // 不可行（keep=0 时仅 "…"，仍超宽则走兜底）
    let mut hi = chars.len();
    let mut best_galley: Option<std::sync::Arc<egui::Galley>> = None;
    while lo <= hi {
        let mid = (lo + hi) / 2;
        let candidate: String = chars[..mid].iter().collect::<String>() + "…";
        let g = ui.painter().layout_no_wrap(candidate, font.clone(), INK);
        if g.size().x <= max_width {
            best_galley = Some(g);
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    match best_galley {
        Some(g) => g,
        None => ui.painter().layout_no_wrap("…".to_owned(), font, INK),
    }
}

/// 按扩展名/文件夹取图标（与 app.js getIcon 同一张表）
pub fn file_icon(name: &str, is_folder: bool) -> &'static str {
    if is_folder {
        return "📁";
    }
    let ext = name
        .rsplit('.')
        .next()
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "tiff" | "tif" => "🖼️",
        "mp4" | "mkv" | "avi" | "mov" | "webm" => "🎬",
        "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" => "🎵",
        "zip" | "rar" | "7z" | "tar" | "gz" => "📦",
        "txt" | "md" | "log" => "📄",
        "doc" | "docx" => "📝",
        "xls" | "xlsx" | "csv" => "📊",
        "pdf" => "📕",
        "html" | "htm" | "css" => "🌐",
        "js" | "ts" | "json" | "rs" | "py" | "go" | "c" | "cpp" | "h" | "java" | "sh" | "bat"
        | "ps1" | "toml" | "yaml" | "yml" | "xml" | "ini" => "⚙️",
        "lyt" | "vault" => "🔐",
        _ => "📄",
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

// ───────────────── 无边框窗口的拖拽 / 缩放 ─────────────────

/// 指针贴近窗口边缘时切换缩放光标，按下即请求系统开始缩放。
/// （无边框窗口没有系统提供的缩放边框，需要自行实现。）
pub fn handle_edge_resize(ctx: &egui::Context) {
    let maximized = ctx.input(|i| i.viewport().maximized).unwrap_or(false);
    if maximized {
        return;
    }
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let rect = ctx.screen_rect();
    const M: f32 = 5.0;
    let left = pos.x <= rect.left() + M;
    let right = pos.x >= rect.right() - M;
    let top = pos.y <= rect.top() + M;
    let bottom = pos.y >= rect.bottom() - M;
    let dir = match (left, right, top, bottom) {
        (true, _, true, _) => Some((
            egui::viewport::ResizeDirection::NorthWest,
            CursorIcon::ResizeNwSe,
        )),
        (_, true, true, _) => Some((
            egui::viewport::ResizeDirection::NorthEast,
            CursorIcon::ResizeNeSw,
        )),
        (true, _, _, true) => Some((
            egui::viewport::ResizeDirection::SouthWest,
            CursorIcon::ResizeNeSw,
        )),
        (_, true, _, true) => Some((
            egui::viewport::ResizeDirection::SouthEast,
            CursorIcon::ResizeNwSe,
        )),
        (true, _, _, _) => Some((
            egui::viewport::ResizeDirection::West,
            CursorIcon::ResizeHorizontal,
        )),
        (_, true, _, _) => Some((
            egui::viewport::ResizeDirection::East,
            CursorIcon::ResizeHorizontal,
        )),
        (_, _, true, _) => Some((
            egui::viewport::ResizeDirection::North,
            CursorIcon::ResizeVertical,
        )),
        (_, _, _, true) => Some((
            egui::viewport::ResizeDirection::South,
            CursorIcon::ResizeVertical,
        )),
        _ => None,
    };
    if let Some((dir, icon)) = dir {
        ctx.set_cursor_icon(icon);
        if ctx.input(|i| i.pointer.any_pressed()) {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
        }
    }
}
