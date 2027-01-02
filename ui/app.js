// LynVault 3.3.3 主界面脚本（wry + tao 自封壳 + IPC 白名单桥接）
// 通过 tauri-shim.js 提供的 __TAURI__ 兼容子集调用后端命令
let invoke, tauriOpen, tauriSave;

function initTauri() {
    // 诊断信息
    const hasTauri = !!window.__TAURI__;
    const hasInternals = !!window.__TAURI_INTERNALS__;
    const tauriKeys = hasTauri ? Object.keys(window.__TAURI__).join(', ') : 'N/A';
    const internalsKeys = hasInternals ? Object.keys(window.__TAURI_INTERNALS__).join(', ') : 'N/A';
    console.log('[LynVault] __TAURI__:', hasTauri, tauriKeys);
    console.log('[LynVault] __TAURI_INTERNALS__:', hasInternals, internalsKeys);

    // 3.0.0（Tauri 2）：v2 的全局注入为 __TAURI__.core.invoke（v1 是 __TAURI__.tauri.invoke）；
    // dialog 插件全局仍在 __TAURI__.dialog（open/save/message/ask 同名）
    try {
        if (window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke) {
            invoke = window.__TAURI__.core.invoke;
            tauriOpen = window.__TAURI__.dialog.open;
            tauriSave = window.__TAURI__.dialog.save;
            console.log('[LynVault] API via __TAURI__ (v2 core)');
            return true;
        }
    } catch (e) { console.warn('__TAURI__ failed:', e); }

    // 兼容保留：v1 注入形态（理论上 Tauri 2 后不再出现，防降级环境）
    try {
        if (window.__TAURI__ && window.__TAURI__.tauri && window.__TAURI__.tauri.invoke) {
            invoke = window.__TAURI__.tauri.invoke;
            tauriOpen = window.__TAURI__.dialog.open;
            tauriSave = window.__TAURI__.dialog.save;
            console.log('[LynVault] API via __TAURI__ (v1 tauri)');
            return true;
        }
    } catch (e) { console.warn('__TAURI__ failed:', e); }

    try {
        if (window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke) {
            invoke = window.__TAURI_INTERNALS__.invoke;
            // 3.0.0（Tauri 2）：插件命令的参数包在 options 字段内
            tauriOpen = (opts) => invoke('plugin:dialog|open', { options: opts || {} });
            tauriSave = (opts) => invoke('plugin:dialog|save', { options: opts || {} });
            console.log('[LynVault] API via __TAURI_INTERNALS__');
            return true;
        }
    } catch (e) { console.warn('__TAURI_INTERNALS__ failed:', e); }

    // 显示诊断信息在页面上
    const esc = (t) => String(t).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
    document.body.innerHTML = '<div style="padding:40px;font-family:monospace">' +
        '<h3>Tauri API 诊断</h3>' +
        '<p>__TAURI__: ' + hasTauri + ' → [' + esc(tauriKeys) + ']</p>' +
        '<p>__TAURI_INTERNALS__: ' + hasInternals + ' → [' + esc(internalsKeys) + ']</p>' +
        '<p>请打开 F12 控制台查看详细日志，截图反馈给开发者。</p>' +
        '</div>';
    return false;
}

// ───────────────── 状态 ─────────────────
const IDLE_DEFAULT_MINUTES = 2;
let _idleTimer = null;
let _lastActivity = 0;
let _searchDebounce = null;
let _searchSeq = 0; // 2.8.1：慢查询晚到不得覆盖新结果
let _startupProcessing = false;
const VAULT_FILTERS = [
    { name: 'LynVault', extensions: ['lyt'] },
    { name: 'LynVault (旧版)', extensions: ['vault'] },
];
const VAULT_OPEN_FILTERS = [
    { name: 'LynVault 保险柜', extensions: ['lyt', 'vault'] },
];

const state = {
    vaultOpen: false,
    // 3.0.1（#36 修复）：删除 state.vaultPath —— 自 3.0.0（F2）起二因子
    // 响应由后端现场派生（挑战盐从保险柜文件读出），前端路径字段只写不读，
    // 注释「挑战需要」已失实
    currentFolder: '/',
    selectedItems: [],
    searchMode: false, // 2.8.0：当前列表为搜索结果（清空搜索或导航后恢复目录视图）
    searchContentMode: false, // 3.3.0：搜索框当前搜文件内容（否则搜文件名）
    _anchorVpath: null, // 3.3.0：Shift 范围选择的锚点条目
};

// ───────────────── 2.8.0：设置（持久化） ─────────────────
let settingsEnabled = false;
// 3.0.0：默认主题 = vivid（图标配色）；未启用持久化 / 关闭持久化时还原到这份默认
const DEFAULT_SETTINGS = { theme: 'vivid', autolock_minutes: 2, window_width: 1024, window_height: 675, anti_screenshot: true, wipe_source_after_import: false };
let appSettings = { ...DEFAULT_SETTINGS };

async function loadSettings() {
    try {
        const raw = await invoke('get_settings');
        settingsEnabled = !!raw.enabled;
        if (raw.settings) appSettings = raw.settings;
        applyTheme(appSettings.theme);
        // 3.0.1（F22 修复）：安全相关开关被配置为「关闭」时给出可见提示 ——
        // settings.json 无完整性保护，可被同目录可写主体静默篡改（便携模式 /
        // 过松 ACL）。缺失的是「完整性信号」：提示使用户主动设置与外部篡改
        // 可区分。仅提示、不阻拦（用户显式关闭属合法配置）。
        if (settingsEnabled && appSettings) {
            const autolockOff = Number(appSettings.autolock_minutes) === 0;
            const antiOff = appSettings.anti_screenshot === false;
            if (autolockOff || antiOff) {
                const which = [
                    autolockOff ? '空闲自动锁柜' : null,
                    antiOff ? '防截屏保护' : null,
                ].filter(Boolean).join('、');
                uiMessage(
                    '检测到以下安全功能当前被配置为关闭：' + which + '。\n\n' +
                    '如果这不是你本人的设置，配置文件可能已被外部修改，请检查 settings.json 并尽快恢复。',
                    { title: '安全提示', type: 'warning' }
                );
            }
        }
    } catch (e) {
        console.warn('[LynVault] 读取设置失败（使用默认值）:', e);
    }
}

const KNOWN_THEMES = ['blue', 'purple', 'gold', 'cyan', 'vivid'];
function applyTheme(name) {
    document.body.classList.remove(...KNOWN_THEMES.map(t => 'theme-' + t));
    const theme = KNOWN_THEMES.includes(name) ? name : DEFAULT_SETTINGS.theme;
    document.body.classList.add('theme-' + theme);
}

function applyWindowSize(w, h) {
    try {
        const tw = window.__TAURI__ && window.__TAURI__.window;
        if (!tw) return;
        const appWin = (tw.getCurrentWindow || tw.getCurrent).call(tw);
        if (tw.LogicalSize) appWin.setSize(new tw.LogicalSize(w, h));
        else appWin.setSize({ width: w, height: h });
        appWin.center();
    } catch (e) { console.warn('[LynVault] 应用窗口尺寸失败:', e); }
}

// 3.0.0：默认窗口尺寸的自适应公式（主显示器逻辑像素：宽 ≤ 60% 屏宽且 ≤1024，
// 高 ≤ 80% 屏高，高度受限时按 3:2 反推宽度）—— 启动未持久化 / 还原默认 /
// 关闭持久化 / 后端 enable_persistence 与启动兜底共用同一语义
function adaptiveWindowSize() {
    const sw = window.screen.width;
    const sh = window.screen.height;
    let width = Math.floor(Math.min(sw * 0.6, 1024));
    let height = Math.floor(Math.min(width * 0.66, sh * 0.8));
    if (height < Math.floor(width * 0.66)) {
        width = Math.floor(height * 1.5); // 高度受限时按 3:2 反推宽度
    }
    return { width, height };
}

// ───────────────── DOM ─────────────────
const $ = id => document.getElementById(id);

// ───────────────── 工具函数 ─────────────────
function toggleUI(open) {
    state.vaultOpen = open;
    // 2.5.1：新建文件夹重新加入工具栏（右键菜单入口保留）
    // 2.8.0：修改密码 / 操作记录 / 完整性体检 同为开柜后可用
    const ids = ['btn-close', 'btn-advanced', 'btn-add-part', 'btn-del-part', 'btn-import-file',
        'btn-import-folder', 'btn-newfolder', 'btn-extract-all', 'btn-defrag', 'btn-destroy',
        'btn-change-pwd', 'btn-audit', 'btn-verify', 'btn-duress', 'btn-file-key'];
    ids.forEach(id => { const el = $(id); if (el) el.disabled = !open; });
    if (!open) $('advanced-menu').classList.add('hidden');
    $('btn-create').disabled = open;
    $('btn-open').disabled = open;
    const nav = $('nav');
    if (open) nav.classList.remove('hidden');
    else nav.classList.add('hidden');
    if (!open) {
        $('file-list').innerHTML = '';
        state.selectedItems = [];
        state.currentFolder = '/';
        $('path-input').value = '/';
        // 2.8.0：清空搜索状态
        state.searchMode = false;
        if (state.searchContentMode) cancelContentSearch();
        state.searchContentMode = false;
        state._anchorVpath = null;
        if (typeof _searchSeq !== 'undefined') _searchSeq++;
        const si = $('search-input');
        if (si) si.value = '';
        const smb = $('btn-search-mode');
        if (smb) { smb.classList.remove('active'); smb.textContent = '搜内容'; }
        // 2.8.0：关闭后停掉空闲计时（等下次开柜再启动）
        if (_idleTimer) { clearTimeout(_idleTimer); _idleTimer = null; }
    } else {
        // 2.8.0：开柜即启动空闲自动锁定计时
        resetIdleTimer();
    }
}

function setStatus(msg) {
    $('status-bar').textContent = msg;
}

function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
    if (bytes < 1073741824) return (bytes / 1048576).toFixed(1) + ' MB';
    return (bytes / 1073741824).toFixed(2) + ' GB';
}

function getIcon(name, isFolder) {
    if (isFolder) return '📁';
    const ext = name.split('.').pop().toLowerCase();
    const map = {
        'png': '🖼️', 'jpg': '🖼️', 'jpeg': '🖼️', 'gif': '🖼️', 'bmp': '🖼️', 'webp': '🖼️',
        'mp4': '🎬', 'mkv': '🎬', 'avi': '🎬', 'mov': '🎬',
        'mp3': '🎵', 'wav': '🎵', 'flac': '🎵', 'aac': '🎵',
        'zip': '📦', 'rar': '📦', '7z': '📦', 'tar': '📦', 'gz': '📦',
        'txt': '📄', 'md': '📄', 'log': '📄',
        'doc': '📝', 'docx': '📝', 'xls': '📊', 'xlsx': '📊',
        'pdf': '📕', 'html': '🌐', 'css': '🌐', 'js': '⚙️',
    };
    return map[ext] || '📄';
}

// 扩展名 → 系统图标 data URL 缓存（对齐 1.3.4 QFileIconProvider）
// 仅 Windows 后端返回非空 data URL；其他平台返回空串 → fallback 到 emoji
const _sysIconCache = new Map();       // ext -> dataUrl | ''
const _sysIconPending = new Map();     // ext -> Promise
// 2.5.1 修复：缓存条目上限。恶意/极端目录可包含海量不同扩展名，
// 每条 data URL 数 KB，无上限时会持续膨胀 WebView 内存；超限按 FIFO 淘汰。
const SYS_ICON_CACHE_MAX = 128;

function sysIconCacheSet(ext, v) {
    if (_sysIconCache.size >= SYS_ICON_CACHE_MAX) {
        // Map 迭代顺序 = 插入顺序，删最旧条目
        const oldest = _sysIconCache.keys().next().value;
        if (oldest !== undefined) _sysIconCache.delete(oldest);
    }
    _sysIconCache.set(ext, v);
}

// 2.6.1 新增（Linux 对齐）：非 Windows 平台后端没有系统图标
// （get_file_icon 走 #[cfg(not(windows))] 分支返回空串），文件列表只剩 emoji。
// 这里提供一套内置 SVG 文件类型图标做兜底，使 Linux 观感与 Windows 一致。
// 仅在「非 Windows」且后端返回空时启用：Windows 仍使用真实系统图标或原有
// emoji 兜底，行为完全不变（不引入任何 Rust 侧改动与平台依赖）。
const IS_WINDOWS = /Windows/i.test(navigator.userAgent || '');

// [扩展名列表, 角标文字(≤3 字符), 底色]
const BUILTIN_ICON_CATEGORIES = [
    [['pdf'], 'PDF', '#e04646'],
    [['doc', 'docx', 'rtf', 'odt'], 'DOC', '#2f7cf6'],
    [['xls', 'xlsx', 'csv', 'ods'], 'XLS', '#21a366'],
    [['ppt', 'pptx', 'odp'], 'PPT', '#e06c2b'],
    [['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'svg', 'ico', 'tif', 'tiff'], 'IMG', '#7c5cff'],
    [['mp4', 'mkv', 'avi', 'mov', 'wmv', 'flv', 'webm'], 'VID', '#ff5c8a'],
    [['mp3', 'wav', 'flac', 'aac', 'ogg', 'm4a'], 'AUD', '#ff9f43'],
    [['zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz'], 'ZIP', '#ffb020'],
    [['txt', 'md', 'log'], 'TXT', '#8a94a6'],
    [['js', 'ts', 'jsx', 'tsx', 'json', 'html', 'css', 'rs', 'py', 'java', 'c', 'cpp', 'h', 'go', 'sh', 'xml', 'yml', 'yaml'], '&lt;/&gt;', '#6b7bd6'],
];

const _builtinIconCache = new Map();   // ext -> data URL

function builtinIconDataUrl(ext) {
    if (_builtinIconCache.has(ext)) return _builtinIconCache.get(ext);
    const hit = BUILTIN_ICON_CATEGORIES.find(c => c[0].indexOf(ext) >= 0);
    const label = hit ? hit[1] : '?';
    const color = hit ? hit[2] : '#8a94a6';
    const svg =
        '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 48 48">' +
        '<rect x="4" y="4" width="40" height="40" rx="9" fill="' + color + '"/>' +
        '<text x="24" y="25" text-anchor="middle" dominant-baseline="central" ' +
        'font-family="Segoe UI,Roboto,DejaVu Sans,sans-serif" font-size="14" font-weight="700" ' +
        'fill="#ffffff">' + label + '</text></svg>';
    const url = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    if (_builtinIconCache.size >= SYS_ICON_CACHE_MAX) {
        const oldest = _builtinIconCache.keys().next().value;
        if (oldest !== undefined) _builtinIconCache.delete(oldest);
    }
    _builtinIconCache.set(ext, url);
    return url;
}

async function getSysIconDataUrl(name) {
    if (!invoke) return '';
    const dot = name.lastIndexOf('.');
    if (dot < 0) return '';
    const ext = name.slice(dot + 1).toLowerCase();
    if (!ext || ext.length > 32) return '';

    if (_sysIconCache.has(ext)) return _sysIconCache.get(ext);
    if (_sysIconPending.has(ext)) return _sysIconPending.get(ext);

    const p = (async () => {
        try {
            const dataUrl = await invoke('get_file_icon', { ext });
            let v = typeof dataUrl === 'string' ? dataUrl : '';
            // 2.6.1：非 Windows 后端返回空 → 内置 SVG 图标兜底
            if (!v && !IS_WINDOWS) v = builtinIconDataUrl(ext);
            sysIconCacheSet(ext, v);
            return v;
        } catch (e) {
            const v = IS_WINDOWS ? '' : builtinIconDataUrl(ext);
            sysIconCacheSet(ext, v);
            return v;
        } finally {
            _sysIconPending.delete(ext);
        }
    })();
    _sysIconPending.set(ext, p);
    return p;
}

// 给文件项图标元素异步替换为系统图标
// 2.8.2（性能）：缓存命中时同步设置（旧实现即便命中也要 await 微任务后再替换，
// 2000 行列表一次渲染附带约 2000 次跨微任务 DOM 变更）
function setSysIcon(spanEl, url, fallbackEmoji) {
    if (url) {
        spanEl.innerHTML = '';
        const img = document.createElement('img');
        img.src = url;
        img.className = 'fi-sysicon';
        img.alt = '';
        spanEl.appendChild(img);
    } else {
        spanEl.textContent = fallbackEmoji;
    }
}

function sysIconExtOf(name) {
    const dot = name.lastIndexOf('.');
    return dot >= 0 ? name.slice(dot + 1).toLowerCase() : '';
}

async function applySysIcon(spanEl, name, fallbackEmoji) {
    const ext = sysIconExtOf(name);
    const cached = ext ? _sysIconCache.get(ext) : undefined;
    if (cached !== undefined) {
        setSysIcon(spanEl, cached, fallbackEmoji);
        return;
    }
    spanEl.textContent = fallbackEmoji;
    try {
        const url = await getSysIconDataUrl(name);
        setSysIcon(spanEl, url, fallbackEmoji);
    } catch (e) { /* keep emoji */ }
}

// ───────────────── 模态框 ─────────────────

// N3 修复：支持"不立即关闭对话框"的按钮（用于密码框异步验证后再关闭）
// Q6 修复：异步 action 执行期间禁用所有按钮，防止重复点击触发多次 invoke
function showDialog(title, bodyHtml, buttons, wide, cls) {
    const dlg = $('dialog');
    dlg.classList.remove('settings-dialog');
    if (cls) dlg.classList.add(cls);
    dlg.style.width = wide ? '80vw' : '';
    dlg.style.maxWidth = wide ? '900px' : '';
    $('dialog-title').textContent = title;
    $('dialog-body').innerHTML = bodyHtml;
    const btnContainer = $('dialog-buttons');
    btnContainer.innerHTML = '';
    buttons.forEach(b => {
        const btn = document.createElement('button');
        btn.textContent = b.text;
        if (b.cls) btn.className = b.cls;
        btn.onclick = () => {
            // Q6 修复：异步 action 期间禁用所有按钮，防止重复点击。
            // 3.0.0（实测修复）：按钮快照必须在 action() **之前**获取 ——
            // action 内部打开子对话框（showInput/showDialog 重写同一 #dialog
            // 的按钮区）时，action() 返回 Promise 后再查询 DOM 会捕获到
            // **子对话框的新按钮**并把它们全部禁用 → 确认/取消点不动（死锁）。
            // 快照前置后，禁用的永远是本对话框自己的按钮实例。
            const ownButtons = [...btnContainer.querySelectorAll('button')];
            if (b.action) {
                // N3 修复：如果 action 返回 false 或 Promise<false>，则不关闭对话框
                // 用于密码错误后保留密码框让用户重试
                // 3.3.3（L-19）：同步回调抛错不再向上传播到 DOM 事件层（未捕获
                // 异常）—— 记录并按「保留对话框」处理，让用户可重试或取消
                let ret;
                try {
                    ret = b.action();
                } catch (e) {
                    console.error('[LynVault] dialog action error:', e);
                    return;
                }
                if (ret && typeof ret.then === 'function') {
                    // 异步执行期间禁用本对话框按钮
                    ownButtons.forEach(x => x.disabled = true);
                    ret.then(shouldClose => {
                        if (shouldClose === false) {
                            // 重试：重新启用按钮
                            ownButtons.forEach(x => x.disabled = false);
                        } else {
                            _activeCancelHandler = null;
                            // action 内部开过子对话框时，本按钮已脱离 DOM ——
                            // 此刻显示的是别的对话框，不得误关
                            if (ownButtons.length === 0 || ownButtons[0].isConnected) {
                                hideDialog();
                            }
                        }
                    }).catch(() => {
                        // 异常：重新启用按钮让用户重试
                        ownButtons.forEach(x => x.disabled = false);
                    });
                } else if (ret !== false) {
                    _activeCancelHandler = null;
                    hideDialog();
                }
            } else {
                hideDialog();
            }
        };
        btnContainer.appendChild(btn);
    });
    // N9 修复：overlay.onclick 只在启动弹窗未显示时绑定 hideDialog
    // 启动弹窗显示时点击遮罩不关闭任何东西（保持不可关闭语义）
    if (!$('startup-dialog').classList.contains('hidden')) {
        $('overlay').onclick = null;
    } else {
        $('overlay').onclick = requestHideDialog;
    }
    $('overlay').classList.remove('hidden');
    $('dialog').classList.remove('hidden');
}

function hideDialog() {
    const dlg = $('dialog');
    // 2.8.1：清空对话框内容 —— 密码输入框等明文不允许残留在 DOM 中
    //（场景：锁屏触发的 vault-locked 会强制关闭正在输入的对话框）
    $('dialog-title').textContent = '';
    $('dialog-body').innerHTML = '';
    $('dialog-buttons').innerHTML = '';
    // 关闭对话框等同于放弃当前输入：触发挂起的取消回调（见 showInput）
    if (_activeCancelHandler) {
        const h = _activeCancelHandler;
        _activeCancelHandler = null;
        try { h(); } catch (e) { /* ignore */ }
    }
    dlg.style.width = '';
    dlg.style.height = '';
    dlg.style.maxWidth = '';
    dlg.style.left = '';
    dlg.style.top = '';
    dlg.style.transform = 'translate(-50%, -50%)';
    dlg.classList.remove('settings-dialog');
    // 仅在启动弹窗未显示时才隐藏 overlay
    // 否则会把启动弹窗的灰色遮罩一起隐藏
    if ($('startup-dialog').classList.contains('hidden')) {
        $('overlay').classList.add('hidden');
    }
    dlg.classList.add('hidden');
}

// ── 四向拖拽调整大小 ──
(function initDialogResize() {
    const dlg = $('dialog');
    let startX, startY, startW, startH, startLeft, startTop, dir;

    dlg.addEventListener('mousedown', function(e) {
        const handle = e.target.closest('.dialog-resize');
        if (!handle) return;
        e.preventDefault();
        dir = handle.dataset.dir;
        startX = e.clientX;
        startY = e.clientY;
        const rect = dlg.getBoundingClientRect();
        startW = rect.width;
        startH = rect.height;
        startLeft = rect.left;
        startTop = rect.top;
        // 切换为左上角定位
        dlg.style.transform = 'none';
        dlg.style.left = startLeft + 'px';
        dlg.style.top = startTop + 'px';
        document.addEventListener('mousemove', onResize);
        document.addEventListener('mouseup', onStopResize);
    });

    function onResize(e) {
        const dx = e.clientX - startX;
        const dy = e.clientY - startY;
        let newW = startW, newH = startH, newL = startLeft, newT = startTop;

        if (dir.includes('e')) newW = startW + dx;
        if (dir.includes('w')) { newW = startW - dx; newL = startLeft + dx; }
        if (dir.includes('s')) newH = startH + dy;
        if (dir.includes('n')) { newH = startH - dy; newT = startTop + dy; }

        // 最小尺寸
        if (newW < 320) { if (dir.includes('w')) newL = startLeft + startW - 320; newW = 320; }
        if (newH < 120) { if (dir.includes('n')) newT = startTop + startH - 120; newH = 120; }

        dlg.style.width = newW + 'px';
        dlg.style.height = newH + 'px';
        dlg.style.left = newL + 'px';
        dlg.style.top = newT + 'px';
    }

    function onStopResize() {
        document.removeEventListener('mousemove', onResize);
        document.removeEventListener('mouseup', onStopResize);
    }
})();

// HTML 转义工具函数（M4 修复：防止 XSS）
function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, function(c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] || c;
    });
}

// 构造属性值（用双引号包裹，转义 & < > " ' —— 2.8.2：补上单引号转义，
// 消除「差一个单引号属性模板就 XSS」的埋雷；映射与 escapeHtml 完全一致）
function escapeAttr(s) {
    return escapeHtml(s);
}

// 3.3.2：UTF-8 文本 → base64（分块避免 fromCharCode 参数栈溢出）
function encodeTextToBase64(str) {
    const enc = new TextEncoder().encode(str);
    let binStr = '';
    const CHUNK = 0x8000;
    for (let i = 0; i < enc.length; i += CHUNK) {
        binStr += String.fromCharCode.apply(null, enc.subarray(i, i + CHUNK));
    }
    return btoa(binStr);
}

// 3.3.0（V-30）：文本预览/编辑器是否存在未保存修改（只读态或无 textarea 视为干净）
function _hasDirtyTextEditor() {
    const ta = document.querySelector('#dialog-body textarea.txt-editor');
    return !!(ta && !ta.readOnly && ta.value !== ta.dataset.original);
}

// 3.3.0（V-30）：Esc / 遮罩等隐式关闭入口 —— 存在未保存编辑时阻止关闭并提示；
// 显式「关闭」按钮仍直接 hideDialog（用户明确放弃修改）。
function requestHideDialog() {
    if (_hasDirtyTextEditor()) {
        setStatus('有未保存的编辑：请先点击「保存」，或点击「关闭」放弃修改');
        return;
    }
    hideDialog();
}

// 2.8.1：当前对话框的取消回调（showInput 注册）。遮罩点击触发的 hideDialog
// 现在会触发它 —— 修复启动密码框阶段点遮罩导致 _startupProcessing 卡死的软锁死
let _activeCancelHandler = null;

// 2.4.1：bytesToBase64 已删除 —— load_file_content 后端直接返回 base64 字符串，
// 前端不再需要手工转换（也避免了旧实现对大文件的字符串拼接开销）。

// R1 修复：增加 onCancel 回调。取消按钮显式调用 onCancel，
// 确保启动弹窗流程的状态标志 (_startupProcessing) 总能被重置。
// R2 修复：密码错误时调用 onInlineError 而非 showError，
// 在密码框下方显示错误，不销毁密码输入框 DOM，让用户可重试。
// ───────────────── 3.3.0：口令生成器与强度提示 ─────────────────
// 使用 WebCrypto CSPRNG（crypto.getRandomValues）+ 拒绝采样避免取模偏差；
// 强度按字符集池大小估算熵（长度 × log2(池大小)）：<60 弱 / 60-80 中 / ≥80 强。
function _randBelow(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    for (;;) {
        crypto.getRandomValues(buf);
        if (buf[0] < limit) return buf[0] % max;
    }
}

function generateStrongPassword(len) {
    len = Math.max(12, len || 24);
    // 避开易混淆字符 0/O/1/l/I
    const sets = ['abcdefghijkmnpqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*-_=+?'];
    const all = sets.join('');
    const chars = sets.map(set => set[_randBelow(set.length)]);
    while (chars.length < len) chars.push(all[_randBelow(all.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
        const j = _randBelow(i + 1);
        [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
}

function passwordEntropyBits(pw) {
    if (!pw) return 0;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
    if (!pool) return 0;
    return Math.round([...pw].length * Math.log2(pool));
}

function passwordStrengthInfo(pw) {
    const bits = passwordEntropyBits(pw);
    if (!pw) return { label: '', color: '#8a94a6', width: '0%', bits: 0 };
    if (bits < 60) return { label: '弱', color: '#d64545', width: '33%', bits };
    if (bits < 80) return { label: '中', color: '#c98a1b', width: '66%', bits };
    return { label: '强', color: '#2e9e5b', width: '100%', bits };
}

function pwToolsHtml() {
    return '<div class="pw-tools">' +
        '<button type="button" class="pw-gen" data-pw-gen>🎲 生成强密码</button>' +
        '<span class="pw-strength-text" data-pw-text></span>' +
        '<div class="pw-strength-track"><div class="pw-strength-fill" data-pw-fill></div></div>' +
        '</div>';
}

function attachPwTools(inputEl) {
    if (!inputEl) return;
    const scope = inputEl.parentElement || document;
    const tools = scope.querySelector('.pw-tools');
    if (!tools) return;
    const btn = tools.querySelector('[data-pw-gen]');
    const text = tools.querySelector('[data-pw-text]');
    const fill = tools.querySelector('[data-pw-fill]');
    const update = () => {
        const info = passwordStrengthInfo(inputEl.value);
        if (fill) { fill.style.width = info.width; fill.style.background = info.color; }
        if (text) {
            text.textContent = inputEl.value ? `强度：${info.label}（约 ${info.bits} 位熵）` : '';
            text.style.color = info.color;
        }
    };
    if (btn) btn.onclick = () => {
        inputEl.value = generateStrongPassword(24);
        inputEl.dispatchEvent(new Event('input', { bubbles: true }));
        update();
        inputEl.focus();
    };
    inputEl.addEventListener('input', update);
    update();
}

// Q7 修复：密码错误时清空输入框，避免用户直接点确定又错一次
function showInput(title, label, defaultValue, callback, isPassword, onCancel, opts) {
    const type = isPassword ? 'password' : 'text';
    // M4 修复：转义 label 和 defaultValue，防止 XSS
    // N3 修复：callback 返回 false 时不关闭对话框（密码错误可重试）
    const ac = isPassword ? 'new-password' : 'off';
    // 3.3.0：opts.generate = true 时附加「生成强密码」按钮与强度条
    const gen = !!(opts && opts.generate);
    showDialog(title,
        `<label>${escapeHtml(label)}</label><input type="${type}" id="dlg-input" autocomplete="${ac}" value="${escapeAttr(defaultValue || '')}">` +
        (gen ? pwToolsHtml() : '') +
        (opts && opts.extraHtml ? opts.extraHtml : '') +
        `<div id="dlg-input-error" style="color:#ff6666;font-size:12px;margin-top:4px;min-height:14px;"></div>` +
        // 2.8.0：开锁前提示位（get_lock_info 异步填充失败尝试次数）
        `<div id="dlg-lock-hint" style="color:#8a6d1a;font-size:12px;margin-top:2px;min-height:0;"></div>`,
        [
            { text: '确定', cls: 'btn-ok', action: () => callback($('dlg-input').value) },
            { text: '取消', cls: 'btn-cancel', action: () => { if (onCancel) onCancel(); } }
        ]
    );
    // 2.8.1：注册取消回调 —— 遮罩点击关对话框时同样触发（回调内部自带
    // 重置 _startupProcessing / 重弹启动窗的逻辑）
    _activeCancelHandler = onCancel || null;
    if (gen) attachPwTools($('dlg-input'));
    setTimeout(() => { const inp = $('dlg-input'); if (inp) { inp.focus(); inp.select(); } }, 50);
}

// 2.8.0：异步查询保险柜头部锁定区的失败尝试计数，填充到密码框提示位。
// 让用户在开锁前看到「这个文件已被试错 N 次」—— 察觉有人动过自己的保险柜。
let _lockHintSeq = 0;
function fetchLockHint(filePath) {
    // 2.8.2：对话框代次守卫 —— 用户取消 A 密码框、快速打开 B 后，迟到的
    // A 结果不再写进 B 的提示位
    const seq = ++_lockHintSeq;
    invoke('get_lock_info', { path: filePath }).then(info => {
        if (seq !== _lockHintSeq) return;
        const el = $('dlg-lock-hint');
        if (!el || !info) return;
        if (info.locked) {
            const until = new Date((info.lockUntilEpoch || 0) * 1000).toLocaleTimeString('zh-CN');
            el.textContent = `⛔ 已因连续 ${info.failedCount} 次错误尝试锁定，至 ${until}`;
        } else if (info.failedCount > 0) {
            el.textContent = `⚠ 该保险柜已记录 ${info.failedCount} 次解锁失败尝试`;
        }
    }).catch(() => { /* 锁定区损坏等错误不打断密码输入流程 */ });
}

// R2 修复：在密码框内联显示错误，不销毁密码框 DOM
// Q7 修复：同时清空密码输入框，避免用户直接点确定又错一次
function showInlineInputError(msg) {
    const el = $('dlg-input-error');
    if (el) {
        el.textContent = msg;
    } else {
        // fallback：如果找不到内联错误区域，用原生消息框（不破坏 DOM）
        try { uiMessage(String(msg), { title: '错误', type: 'error' }); } catch (e) { /* ignore */ }
    }
    // Q7：清空输入框并重新聚焦
    const inp = $('dlg-input');
    if (inp) {
        inp.value = '';
        inp.focus();
    }
}

// 3.0.0：内置确认 / 消息对话框 —— 替代 tauriAsk / tauriMessage（原生
// MessageBox 每次弹出自带 Windows 系统提示音）。支持嵌套：打开前快照
// 当前 #dialog（若在别的对话框 action 内被调用），结束后恢复原界面；
// 消息文本统一转义，换行符渲染为 <br>。
function _uiBody(msg, icon) {
    const safe = escapeHtml(String(msg)).split(String.fromCharCode(10)).join('<br>');
    return '<p style="white-space:pre-wrap;margin:0 0 8px"><b style="font-size:15px">' + icon + '</b>' + safe + '</p>';
}

// 3.3.3（L-19）：快照对话框输入框的**实时值**与挂起的取消回调 —— innerHTML
// 只序列化 value 初始属性，用户已输入的内容在 uiAsk/uiMessage 叠加后恢复
// 即丢失；_activeCancelHandler 不保存则恢复后的输入框按 Esc 取消时外层
// Promise 悬挂。
function _snapshotDialogInputs() {
    return [...$('dialog-body').querySelectorAll('input, select, textarea')].map(el => el.value);
}

function _restoreDialogInputs(values) {
    const els = [...$('dialog-body').querySelectorAll('input, select, textarea')];
    els.forEach((el, i) => {
        if (i < values.length && el.value !== values[i]) el.value = values[i];
    });
}

function uiAsk(msg, opts = {}) {
    return new Promise(resolve => {
        const prev = {
            title: $('dialog-title').textContent,
            body: $('dialog-body').innerHTML,
            inputValues: _snapshotDialogInputs(),
            cancelHandler: _activeCancelHandler,
            visible: !$('dialog').classList.contains('hidden'),
            buttons: [...$('dialog-buttons').querySelectorAll('button')].map(b => ({
                text: b.textContent, cls: b.className, onclick: b.onclick, disabled: b.disabled,
            })),
        };
        const finish = (val) => {
            if (prev.visible && prev.buttons.length) {
                showDialog(prev.title, prev.body, prev.buttons.map(b => ({
                    text: b.text,
                    cls: b.cls,
                    action: b.onclick ? () => b.onclick({ preventDefault() {} }) : undefined,
                })));
                [...$('dialog-buttons').querySelectorAll('button')].forEach((b, i) => {
                    if (prev.buttons[i]) b.disabled = prev.buttons[i].disabled;
                });
                _restoreDialogInputs(prev.inputValues);
                _activeCancelHandler = prev.cancelHandler;
            } else {
                hideDialog();
            }
            resolve(val);
        };
        const icon = opts.type === 'error' ? '❌ ' : opts.type === 'warning' ? '⚠️ ' : '';
        showDialog((opts.title || '确认'), _uiBody(msg, icon), [
            { text: '确定', cls: 'btn-ok', action: () => { finish(true); } },
            { text: '取消', cls: 'btn-cancel', action: () => { finish(false); } },
        ]);
    });
}

function uiMessage(msg, opts = {}) {
    return new Promise(resolve => {
        const prev = {
            title: $('dialog-title').textContent,
            body: $('dialog-body').innerHTML,
            inputValues: _snapshotDialogInputs(),
            cancelHandler: _activeCancelHandler,
            visible: !$('dialog').classList.contains('hidden'),
            buttons: [...$('dialog-buttons').querySelectorAll('button')].map(b => ({
                text: b.textContent, cls: b.className, onclick: b.onclick, disabled: b.disabled,
            })),
        };
        const finish = () => {
            if (prev.visible && prev.buttons.length) {
                showDialog(prev.title, prev.body, prev.buttons.map(b => ({
                    text: b.text,
                    cls: b.cls,
                    action: b.onclick ? () => b.onclick({ preventDefault() {} }) : undefined,
                })));
                [...$('dialog-buttons').querySelectorAll('button')].forEach((b, i) => {
                    if (prev.buttons[i]) b.disabled = prev.buttons[i].disabled;
                });
                _restoreDialogInputs(prev.inputValues);
                _activeCancelHandler = prev.cancelHandler;
            } else {
                hideDialog();
            }
            resolve();
        };
        showDialog((opts.title || '提示'), _uiBody(msg, opts.type === 'error' ? '❌ ' : ''), [
            { text: '确定', cls: 'btn-ok', action: () => { finish(); } },
        ]);
    });
}

function showError(msg) {
    uiMessage(msg, { title: '错误', type: 'error' });
}

// 2.8.2（P2-20）：密码框回车确认 —— 此前密码框未包 <form> 也未绑 Enter，
// 必须手点「确定」。在 #dialog 上做统一 Enter 委托：
// - 单行输入框 Enter 触发主按钮（最后一个 btn-ok）；
// - 多字段对话框（修改密码/设置）按 DOM 顺序依次跳字段，最后字段提交；
// - TEXTAREA / 组合键 / 按钮焦点不拦截（textarea 的 Enter 是换行）；
// - 异步执行期间按钮已禁用，自然防重。
(function initDialogEnterKey() {
    document.addEventListener('DOMContentLoaded', () => {
        const dlg = $('dialog');
        if (!dlg) return;
        dlg.addEventListener('keydown', (e) => {
            if (e.key !== 'Enter' || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey) return;
            const t = e.target;
            if (!t || t.tagName !== 'INPUT' || t.type === 'textarea') return;
            const inputs = Array.from(dlg.querySelectorAll('#dialog-body input'));
            const idx = inputs.indexOf(t);
            if (idx >= 0 && idx < inputs.length - 1) {
                // 多字段：跳到下一个输入框
                e.preventDefault();
                inputs[idx + 1].focus();
                return;
            }
            // 单字段 / 最后字段：触发第一个未禁用的 btn-ok
            const okBtn = dlg.querySelector('#dialog-buttons button.btn-ok:not(:disabled)');
            if (okBtn) {
                e.preventDefault();
                okBtn.click();
            }
        });
    });
})();

// 3.3.2：禁用 WebView 默认 HTML 右键菜单（解锁页等未开柜界面同样生效）；
// 文件列表的自定义右键菜单在自己 handler 中已 stopPropagation，不受影响
document.addEventListener('contextmenu', (e) => e.preventDefault());

// ───────────────── 右键菜单（2.3.0 起动态构建）─────────────────
// 文件/文件夹右键：打开/查看、提取（支持多选）、重命名、安全删除（支持多选）
// 空白区右键：新建文件夹、导入文件、导入文件夹
function renderCtxMenu(items) {
    const menu = $('ctx-menu');
    menu.innerHTML = '';
    items.forEach(it => {
        if (it.sep) {
            const s = document.createElement('div');
            s.className = 'ctx-sep';
            menu.appendChild(s);
        } else {
            const d = document.createElement('div');
            d.dataset.act = it.act;
            d.textContent = it.label;
            if (it.danger) d.className = 'danger';
            menu.appendChild(d);
        }
    });
    return menu;
}

// 显示菜单并防止溢出窗口边缘
function positionMenu(x, y) {
    const menu = $('ctx-menu');
    menu.classList.remove('hidden');
    const rect = menu.getBoundingClientRect();
    const vw = window.innerWidth, vh = window.innerHeight;
    const mx = Math.max(4, Math.min(x, vw - rect.width - 4));
    const my = Math.max(4, Math.min(y, vh - rect.height - 4));
    menu.style.left = mx + 'px';
    menu.style.top = my + 'px';
}

function showItemMenu(x, y, item, count) {
    const isFolder = item.type === 'folder';
    const items = [
        { act: 'open', label: isFolder ? '打开文件夹' : '安全查看' },
        { act: 'extract', label: count > 1 ? `提取（${count} 项）` : '提取' },
        { act: 'move', label: count > 1 ? `移动到…（${count} 项）` : '移动到…' },
        { act: 'rename', label: '重命名', sep: true },
        { act: 'delete', label: count > 1 ? `安全删除（${count} 项）` : '安全删除', danger: true },
    ];
    const menu = renderCtxMenu(items);
    menu._item = item;
    menu._context = 'item';
    positionMenu(x, y);
}

function showBlankMenu(x, y) {
    const items = [
        { act: 'select-all', label: state.selectedItems.length > 0 ? `全选（${state.selectedItems.length} 项已选）` : '全选' },
        { act: 'new-folder', label: '新建文件夹', sep: true },
        { act: 'import-file', label: '导入文件' },
        { act: 'import-folder', label: '导入文件夹' },
    ];
    const menu = renderCtxMenu(items);
    menu._item = null;
    menu._context = 'blank';
    positionMenu(x, y);
}

function hideCtxMenu() {
    $('ctx-menu').classList.add('hidden');
}

// ───────────────── 列表渲染 ─────────────────
// 2.8.1（性能）：共享行构建 + DocumentFragment + 事件委托。
// 旧实现每项 3 个闭包 + 逐项 appendChild（2000 项 ≈ 6000 闭包、整页回流多次），
// 现在每项一次 innerHTML 构建进 fragment、一次挂载，交互事件统一委托到 #file-list。
function buildFileRow(f) {
    const isFolder = f.type === 'folder';
    const div = document.createElement('div');
    div.className = 'file-item';
    div.draggable = false;
    div.dataset.vpath = f.vpath;
    div.dataset.type = f.type;
    div.dataset.name = f.name;
    const fallbackEmoji = isFolder ? '📁' : getIcon(f.name, false);
    div.innerHTML = `<span class="fi-icon"></span><span class="fi-name">${escapeHtml(f.name)}</span><span class="fi-size">${isFolder ? '-' : formatSize(f.size)}</span>`;
    const iconSpan = div.querySelector('.fi-icon');
    if (isFolder) {
        iconSpan.textContent = fallbackEmoji;
    } else {
        applySysIcon(iconSpan, f.name, fallbackEmoji);
    }
    return div;
}

function mountRows(rows, emptyHintHtml) {
    const list = $('file-list');
    list.innerHTML = '';
    state.selectedItems = [];
    if (!rows.length) {
        list.innerHTML = emptyHintHtml;
        return;
    }
    const frag = document.createDocumentFragment();
    rows.forEach(r => frag.appendChild(r));
    list.appendChild(frag);
}

function renderList(data) {
    const rows = (data || []).map(f => buildFileRow(f));
    mountRows(rows, '<div class="empty-hint">' +
        '<svg width="45" height="55" viewBox="0 0 45 55" fill="none" style="display:block;margin:0 auto 12px auto;opacity:0.5">' +
        '<path d="M0 0H33L45 12V55H0Z" fill="#a0a0a0"/>' +
        '<path d="M33 0V12H45Z" fill="#828282"/>' +
        '</svg>' +
        '<span>将文件拖放至此（右键可新建文件夹 / 导入）</span>' +
        '</div>');
}

// 事件委托：单次绑定，取代旧 per-item 闭包（点击选择 / 双击打开 / 右键菜单）
function bindListDelegation() {
    const list = $('file-list');
    list.addEventListener('click', (e) => {
        const el = e.target.closest('.file-item');
        if (el) selectItem(el, e);
    });
    list.addEventListener('dblclick', (e) => {
        const el = e.target.closest('.file-item');
        if (!el) return;
        if (el.dataset.type === 'folder') navigateTo(el.dataset.vpath);
        else viewFile(el.dataset.vpath, el.dataset.name);
    });
    list.addEventListener('contextmenu', (e) => {
        const el = e.target.closest('.file-item');
        if (!el) return;
        e.preventDefault();
        e.stopPropagation(); // 防止触发空白区菜单
        // 2.3.0：若该条目已在多选中，保留整组选择（提取/删除作用于全部选中项）；
        // 否则仅选中该条目
        if (!el.classList.contains('selected')) {
            selectItem(el, e);
        }
        showItemMenu(e.clientX, e.clientY, { vpath: el.dataset.vpath, type: el.dataset.type, name: el.dataset.name }, state.selectedItems.length);
    });
}

// 3.3.3：从列表直接拖拽文件 / 文件夹到系统（Windows 原生 OLE CF_HDROP）。
// HTML5 DataTransfer 无法向 Explorer 提供真实文件路径，因此拖动超过阈值后
// 调用后端 start_extract_drag：后端提取到临时目录并接管原生拖放循环。
function startExtractDrag(vpaths) {
    setStatus('正在准备拖出...');
    // 3.3.3（H-04 修复）：拖出前先经**原生**确认框授权并取得绑定本次拖出
    // 范围的短时令牌（begin_drag_export）—— 旧实现把「WebView 发来一组
    // vpaths」等同于「用户正在亲手拖拽」，脚本注入即可静默把保险柜明文
    // 解密落盘。会话内确认过一次后后端不再重复弹窗。
    return invoke('begin_drag_export', { vpaths })
        .then(token => {
            if (!token) throw new Error('拖出未获授权');
            return invoke('start_extract_drag', { vpaths, token });
        })
        .then(raw => {
        const res = data_of(raw);
        if (res && res.status === 'dropped') {
            setStatus(`已拖出 ${res.ok} 个文件（临时明文将自动擦除）`);
            if (res.fail > 0 && res.errors && res.errors.length) {
                showInlineListError(`拖出时有 ${res.fail} 个文件失败：`, res.errors);
            }
        } else {
            setStatus('已取消拖出');
        }
    }).catch(e => {
        setStatus('拖出失败');
        showError(String(e));
    });
}

function bindDragOut() {
    if (!IS_WINDOWS) return; // 非 Windows 平台请走「提取」按钮
    const list = $('file-list');
    let candidate = null;
    let active = false;
    let suppressClick = false;

    // 禁止 WebView2 启动 HTML5 文本/图标拖动，避免与原生拖出抢手势
    list.addEventListener('dragstart', e => e.preventDefault());

    // 吞掉拖出结束后的合成 click（OLE 拖放期间不保证产生 mouseup/click）
    list.addEventListener('click', (e) => {
        if (!suppressClick) return;
        suppressClick = false;
        e.stopPropagation();
        e.preventDefault();
    }, true);

    list.addEventListener('mousedown', (e) => {
        if (e.button !== 0 || !state.vaultOpen || active) return;
        const el = e.target.closest('.file-item');
        if (!el) return;
        const vpaths = el.classList.contains('selected') && state.selectedItems.length
            ? state.selectedItems.map(i => i.vpath)
            : [el.dataset.vpath];
        candidate = { x: e.clientX, y: e.clientY, vpaths };
    });

    document.addEventListener('mousemove', (e) => {
        if (!candidate || active) return;
        if (Math.abs(e.clientX - candidate.x) < 8 && Math.abs(e.clientY - candidate.y) < 8) return;
        const vpaths = candidate.vpaths;
        candidate = null;
        active = true;
        suppressClick = true;
        setTimeout(() => { suppressClick = false; }, 300);
        startExtractDrag(vpaths).then(() => { active = false; }, () => { active = false; });
    });

    document.addEventListener('mouseup', () => { candidate = null; });
}

function selectItem(el, e) {
    const items = Array.from(document.querySelectorAll('#file-list .file-item'));
    // 3.3.0：Shift+点击范围选择（锚点 = 上次普通/加选点击的条目）
    if (e.shiftKey && state._anchorVpath) {
        const a = items.findIndex(x => x.dataset.vpath === state._anchorVpath);
        const b = items.indexOf(el);
        if (a >= 0 && b >= 0) {
            if (!e.ctrlKey && !e.metaKey) {
                items.forEach(d => d.classList.remove('selected'));
                state.selectedItems = [];
            }
            const [lo, hi] = a <= b ? [a, b] : [b, a];
            for (let i = lo; i <= hi; i++) {
                const d = items[i];
                d.classList.add('selected');
                const item = { vpath: d.dataset.vpath, type: d.dataset.type, name: d.dataset.name };
                if (!state.selectedItems.some(x => x.vpath === item.vpath)) state.selectedItems.push(item);
            }
            setStatus(`已选中 ${state.selectedItems.length} 个项目`);
            return;
        }
    }
    if (!e.ctrlKey && !e.metaKey) {
        document.querySelectorAll('.file-item.selected').forEach(d => d.classList.remove('selected'));
        state.selectedItems = [];
    }
    el.classList.toggle('selected');
    const item = { vpath: el.dataset.vpath, type: el.dataset.type, name: el.dataset.name };
    if (el.classList.contains('selected')) {
        state.selectedItems.push(item);
    } else {
        state.selectedItems = state.selectedItems.filter(s => s.vpath !== item.vpath);
    }
    state._anchorVpath = el.dataset.vpath;
    const count = state.selectedItems.length;
    setStatus(count > 0 ? `已选中 ${count} 个项目` : '就绪');
}

// 2.3.0 新增：全选当前目录下的所有文件/文件夹
function selectAllItems() {
    const items = document.querySelectorAll('#file-list .file-item');
    if (!items.length) return;
    items.forEach(d => d.classList.add('selected'));
    state.selectedItems = Array.from(items).map(d => ({
        vpath: d.dataset.vpath,
        type: d.dataset.type,
        name: d.dataset.name,
    }));
    setStatus(`已选中 ${state.selectedItems.length} 个项目`);
}

// ───────────────── 核心操作 ─────────────────

// 2.8.2：工具栏批量操作防重入 —— Q6 修复只覆盖了对话框按钮，
// 导入/提取/删除/整理的 await 期间按钮不禁用，双击/并发操作会同时打进后端
let _busyCount = 0;
function setBusy(on) {
    _busyCount += on ? 1 : -1;
    if (_busyCount < 0) _busyCount = 0;
    const ids = ['btn-close', 'btn-advanced', 'btn-add-part', 'btn-del-part', 'btn-import-file',
        'btn-import-folder', 'btn-newfolder', 'btn-extract-all', 'btn-defrag', 'btn-destroy',
        'btn-duress', 'btn-file-key',
        // 3.0.1（#37 修复）：长操作期间这三个键同样冻结（后端串行化兜底之外
        // 的 UI 一致性）
        'btn-change-pwd', 'btn-audit', 'btn-verify'];
    ids.forEach(id => { const el = $(id); if (el) el.disabled = on || !state.vaultOpen; });
}

// 非破坏性错误显示：在当前对话框内追加/更新错误条，不整体替换 #dialog-body
//（saveEdit 等场景下旧 showError 会连用户未保存的编辑一起销毁）
function showDialogError(msg) {
    let el = $('dlg-inline-error');
    if (!el) {
        el = document.createElement('div');
        el.id = 'dlg-inline-error';
        el.style.cssText = 'color:#ff6666;font-size:12px;margin-top:6px;white-space:pre-wrap;';
        $('dialog-body').appendChild(el);
    }
    el.textContent = String(msg);
}

// 2.7.1 修复：路径框输入先按与后端一致的规则归一化再进入列表，
// state.currentFolder 存储的始终是实际显示的目录（后端 list_folder 已按
// 归一化目录返回内容，旧实现存原始输入导致状态与显示不一致）
function normalizeVPath(v) {
    if (typeof v !== 'string' || v.includes('\\') || v.includes('\0')) return null;
    const parts = [];
    for (const seg of v.split('/')) {
        if (!seg || seg === '.') continue;
        if (seg === '..') {
            // 2.8.2：越过根的 '..' 拒绝（与后端 normalize_vpath 收紧一致）
            if (!parts.pop()) return null;
            continue;
        }
        parts.push(seg);
    }
    return '/' + parts.join('/');
}

let _folderSeq = 0; // 2.8.2：目录请求序号守卫 —— 慢响应晚到不得覆盖新状态
async function listFolder(folder) {
    const norm = normalizeVPath(folder);
    if (!norm) {
        showError('无效的目录路径');
        return;
    }
    // 3.3.0（V-10）：目录导航会使进行中的搜索/内容搜索结果失效
    _searchSeq++;
    if (state.searchContentMode) cancelContentSearch();
    const seq = ++_folderSeq;
    try {
        const raw = await invoke('list_folder', { folder: norm });
        if (seq !== _folderSeq) return; // 已有更新的目录请求，丢弃过期结果
        // 2.8.0：目录导航会覆盖搜索视图（仅在响应确实被应用时清理，
        // 陈旧的目录响应不再顶掉用户刚发起的搜索）
        state.searchMode = false;
        const si = $('search-input');
        if (si && si.value) si.value = '';
        state.currentFolder = norm;
        $('path-input').value = norm;
        const data = data_of(raw);
        renderList(data);
        setStatus(`共 ${data.length} 个项目`);
    } catch (e) {
        if (seq === _folderSeq) showError(String(e));
    }
}

// 2.8.2：统一解包 invoke 返回（typeof raw === 'string' ? JSON.parse(raw) : raw
// 在全文件重复 11 次且散落各处，收敛为单一入口）
function data_of(raw) {
    return typeof raw === 'string' ? JSON.parse(raw) : raw;
}

async function navigateTo(vpath) {
    await listFolder(vpath);
}

// 3.3.1：新建保险柜密码输入（含「使用文件密钥」勾选框）。
// 主界面工具栏与启动弹窗「新建保险柜」共用，保证两条入口行为一致。
function showCreateVaultPassword(filePath, saveToken, onCancel, onCreated) {
    const extraHtml =
        '<label class="create-fk-check"><input type="checkbox" id="dlg-use-file-key"> 使用文件密钥（二次密钥）</label>' +
        '<div class="create-fk-hint">勾选后需选择一个本地文件作为二次密钥；以后打开本分区除主密码外还需提供该文件，' +
        '丢失或内容改动后无法恢复。可在「高级功能 → 文件密钥」中生成随机密钥文件。</div>';
    showInput('创建保险柜', '输入主密码：', '', async (pwd) => {
        if (!pwd) {
            // 2.7.1 修复：空密码点确定不再静默关闭对话框 —— 内联提示并保留
            // 输入框，与启动弹窗路径行为一致
            showInlineInputError('密码不能为空');
            return false;
        }
        // 3.3.0（V-03）：前端先校验长度，避免无效请求浪费一次性保存令牌
        if ([...pwd].length < 12) {
            showInlineInputError('密码长度至少 12 位');
            return false;
        }
        // 3.3.1：勾选后通过原生文件对话框选择二次密钥（不替换当前 HTML 对话框，
        // 密码框与令牌均保留；取消选择时内联提示并允许重试）。
        let fk = null;
        const box = $('dlg-use-file-key');
        if (box && box.checked) {
            fk = await pickFileKey();
            if (!fk) {
                showInlineInputError('未选择文件密钥（已取消）');
                return false;
            }
        }
        try {
            await invoke('create_vault', {
                path: filePath, password: pwd, keyFilePath: null, token: saveToken,
                fileKeyPath: fk ? fk.path : null,
                fileKeyToken: fk ? fk.token : null,
            });
            if (onCreated) await onCreated();
            return true;
        } catch (e) {
            showInlineInputError(String(e));
            return false; // R2 修复：内联错误，保留密码框重试
        }
    }, true, onCancel, { generate: true, extraHtml });
}

async function createVault() {
    // 3.0.0（H-1 审计修复）：保存对话框改由后端弹出并签发一次性令牌 ——
    // 覆盖分支（目标已存在）在 create_vault 命令侧强制核对令牌，
    // 被攻陷的 WebView 无法再绕过用户确认直接清零任意可写文件。
    let picked;
    try {
        picked = data_of(await invoke('dialog_pick_save'));
    } catch (e) {
        showError(String(e));
        return;
    }
    if (!picked || !picked.paths || picked.paths.length === 0) return;
    showCreateVaultPassword(picked.paths[0], picked.token, null, async () => {
        toggleUI(true);
        await listFolder('/');
        setStatus('保险柜已创建');
    });
}

async function openVault() {
    const filePath = await tauriOpen({
        title: '选择保险柜文件',
        filters: VAULT_OPEN_FILTERS,
    });
    if (!filePath) return;
    showInput('打开保险柜', '输入主密码：', '', async (pwd) => {
        if (!pwd) {
            // 2.7.1：与创建路径一致，空密码内联提示并保留输入框
            showInlineInputError('密码不能为空');
            return false;
        }
        try {
            await invokeOpenVault(filePath, pwd);
            toggleUI(true);
            await listFolder('/');
            setStatus('保险柜已打开');
            return true;
        } catch (e) {
            showInlineInputError(String(e));
            return false; // R2 修复：内联错误，保留密码框重试
        }
    }, true);
    // 2.8.0：开锁前展示该保险柜的历史失败尝试次数
    fetchLockHint(filePath);
}

async function closeVault() {
    try {
        await invoke('close_vault');
        toggleUI(false);
        setStatus('保险柜已关闭');
    } catch (e) {
        showError(String(e));
    }
}

async function importFiles() {
    // 2.8.2（H2）：文件选择改由后端对话框完成，凭一次性令牌调用导入命令
    const pick = await invoke('dialog_pick_files').catch(e => { showError(String(e)); return null; });
    if (!pick || !pick.token || !pick.paths.length) return;
    const decision = await askImportConflictResolution({
        paths: pick.paths,
        destBase: state.currentFolder,
        mode: 'files',
        token: pick.token,
    });
    if (!decision) return;
    setBusy(true);
    setStatus(`正在导入 ${pick.paths.length} 个文件...`);
    try {
        // 2.4.1：后端批量导入（单次索引加密落盘）
        const res = data_of(await invoke('import_files_batch', {
            token: pick.token,
            srcPaths: pick.paths,
            destBase: state.currentFolder,
            conflictAction: decision.action,
            overwriteToken: decision.overwriteToken || null,
        }));
        await listFolder(state.currentFolder);
        setStatus((res.fail > 0
            ? `导入完成: 成功 ${res.ok} 个，失败 ${res.fail} 个`
            : `导入完成: ${res.ok} 个文件`) + conflictSkipSuffix(res) + wipeSummarySuffix(res));
        if (res.fail > 0 && res.errors && res.errors.length) {
            showInlineListError(`以下 ${res.fail} 个文件导入失败：`, res.errors);
        }
        showWipeWarnings(res);
    } catch (e) {
        showError(String(e));
        await listFolder(state.currentFolder);
    } finally {
        setBusy(false);
    }
}

// 3.3.0：导入结果中的源文件擦除摘要（未开启擦除时返回空串）
function wipeSummarySuffix(res) {
    if (!res || !res.wiped) return '';
    let s = `；已擦除源文件 ${res.wiped} 个`;
    if (res.wipeDirs) s += `、移除空目录 ${res.wipeDirs} 个`;
    return s;
}

function showWipeWarnings(res) {
    if (res && res.wipeWarnings && res.wipeWarnings.length) {
        showInlineListError('源文件擦除告警（以下文件可能未完全擦除）：', res.wipeWarnings);
    }
}

// 3.3.3：导入前重复文件检测与覆盖确认弹窗。
// 返回 { action: 'overwrite'|'skip'|'reject', overwriteToken? }；用户取消返回 null。
// 预检失败时退回后端默认 Reject 策略（冲突项报错，不静默覆盖）。
function askImportConflictResolution(opts) {
    return new Promise(resolve => {
        (async () => {
            let check;
            try {
                check = data_of(await invoke('check_import_conflicts', opts));
            } catch (e) {
                resolve({ action: 'reject' });
                return;
            }
            const conflicts = (check && check.conflicts) || [];
            if (!conflicts.length) {
                resolve({ action: 'reject' });
                return;
            }
            const limit = 15;
            const list = conflicts.slice(0, limit).map(c => escapeHtml(c)).join('<br>');
            const more = conflicts.length > limit
                ? `<br>…… 另有 ${conflicts.length - limit} 项` : '';
            const body =
                `<p>发现 ${conflicts.length} 个重复目标（保险柜中已存在同名项目）：</p>` +
                `<div style="max-height:34vh;overflow:auto;font-size:12px;line-height:1.7;padding:6px 8px;background:rgba(0,0,0,.04);border-radius:6px">${list}${more}</div>` +
                `<p style="margin-top:10px;font-size:12px;color:var(--muted)">` +
                `「覆盖」替换同名文件内容；「跳过重复项」仅导入不冲突的项目；「取消」放弃本次导入。</p>`;
            // 3.3.3（M-16 修复）：注册取消回调 —— 旧实现 Promise 只由三个按钮
            // resolve，用户按 Esc / 点遮罩 / 锁屏触发 hideDialog() 时 resolve
            // 永不调用：importFiles()/importFolder()/拖放 handler 永久停在
            // await，闭包里的对话框令牌与源路径数组泄漏。取消语义与 showInput
            // 一致（resolve(null) → 调用方安全中止导入），按钮 resolve 后清除。
            const done = (val) => {
                _activeCancelHandler = null;
                resolve(val);
            };
            _activeCancelHandler = () => done(null);
            showDialog('重复文件提示', body, [
                {
                    text: '覆盖', cls: 'btn-ok',
                    action: () => done({ action: 'overwrite', overwriteToken: check.overwriteToken || null }),
                },
                {
                    text: '跳过重复项',
                    action: () => done({ action: 'skip' }),
                },
                {
                    text: '取消', cls: 'btn-cancel',
                    action: () => done(null),
                },
            ]);
        })();
    });
}

function conflictSkipSuffix(res) {
    return res && res.skippedConflicts ? `，跳过重复 ${res.skippedConflicts} 个` : '';
}

// 2.8.2：批量操作失败明细的展示（转义后进对话框，不再只有干巴巴的计数）
function showInlineListError(title, lines) {
    const safe = lines.slice(0, 20).map(l => '<li>' + escapeHtml(l) + '</li>').join('');
    const more = lines.length > 20 ? `<li>…… 其余 ${lines.length - 20} 项省略</li>` : '';
    showDialog('操作结果', `<p>${escapeHtml(title)}</p><ul style="max-height:40vh;overflow:auto;">${safe}${more}</ul>`,
        [{ text: '确定', cls: 'btn-ok' }]);
}

async function importFolder() {
    // 2.8.2（H2）：目录选择改由后端对话框完成
    const pick = await invoke('dialog_pick_folder').catch(e => { showError(String(e)); return null; });
    if (!pick || !pick.token || !pick.paths.length) return;
    const folder = pick.paths[0];
    const decision = await askImportConflictResolution({
        paths: [folder],
        destBase: state.currentFolder,
        mode: 'folder',
        token: pick.token,
    });
    if (!decision) return;
    setBusy(true);
    setStatus('正在导入文件夹...');
    try {
        const res = data_of(await invoke('import_folder', {
            token: pick.token,
            srcFolder: folder,
            destBase: state.currentFolder,
            conflictAction: decision.action,
            overwriteToken: decision.overwriteToken || null,
        }));
        await listFolder(state.currentFolder);
        setStatus(`文件夹导入完成（成功 ${res.ok}，失败 ${res.fail}` +
            (res.skippedSymlinks ? `，跳过符号链接 ${res.skippedSymlinks}` : '') +
            (res.skippedConflicts ? `，跳过重复 ${res.skippedConflicts}` : '') + '）' + wipeSummarySuffix(res));
        showWipeWarnings(res);
    } catch (e) {
        showError(String(e));
        await listFolder(state.currentFolder);
    } finally {
        setBusy(false);
    }
}

async function extractSelected() {
    if (!state.selectedItems.length) return;
    // 2.8.2（H2/M7）：目标目录改由后端对话框选择（令牌 + 保护目录拒绝）
    const pick = await invoke('dialog_pick_folder').catch(e => { showError(String(e)); return null; });
    if (!pick || !pick.token || !pick.paths.length) return;
    const dest = pick.paths[0];
    setBusy(true);
    setStatus('正在提取...');
    try {
        const vpaths = state.selectedItems.map(i => i.vpath);
        const res = data_of(await invoke('extract_files', { vpaths, token: pick.token, destFolder: dest }));
        setStatus(res.fail > 0
            ? `提取完成: 成功 ${res.ok} 个，失败 ${res.fail} 个 → ${dest}`
            : `提取完成: ${res.ok} 个文件 → ${dest}`);
        if (res.fail > 0 && res.errors && res.errors.length) {
            showInlineListError(`以下 ${res.fail} 个文件提取失败：`, res.errors);
        }
    } catch (e) {
        showError(String(e));
    } finally {
        setBusy(false);
    }
}

async function extractAllFiles() {
    // 2.8.2（H2/M7）：目标父目录改由后端对话框选择（令牌两段式：预检不焚、提取焚）
    const pick = await invoke('dialog_pick_folder').catch(e => { showError(String(e)); return null; });
    if (!pick || !pick.token || !pick.paths.length) return;
    const dest = pick.paths[0];

    // N8 修复：预检目标子文件夹是否已存在，存在时提示用户确认覆盖
    try {
        const check = data_of(await invoke('check_extract_all_dest', { destParentFolder: dest, token: pick.token }));
        if (check && check.exists) {
            const ok = await uiAsk(
                `目标文件夹已存在：
${check.dest_name}

继续提取将覆盖同名文件。是否继续？`,
                { title: '确认覆盖', type: 'warning' }
            );
            if (!ok) return;
        }
    } catch (e) {
        // 预检失败不阻断流程，继续提取
        console.warn('check_extract_all_dest 失败:', e);
    }

    setBusy(true);
    setStatus('正在提取全部文件...');
    try {
        const res = data_of(await invoke('extract_all_files', { destParentFolder: dest, token: pick.token }));
        if (res.fail > 0) {
            setStatus(`提取完成：成功 ${res.ok} 个，失败 ${res.fail} 个，输出到 ${res.dest}`);
            if (res.errors && res.errors.length) {
                showInlineListError(`以下 ${res.fail} 个文件提取失败：`, res.errors);
            }
        } else {
            setStatus(`提取完成：共 ${res.ok} 个文件，输出到 ${res.dest}`);
        }
    } catch (e) {
        showError(String(e));
    } finally {
        setBusy(false);
    }
}

async function deleteSelected() {
    if (!state.selectedItems.length) return;
    const names = state.selectedItems.map(i => i.name).join('\n');
    const ok = await uiAsk(`确认安全删除以下项目？\n\n${names}\n\n此操作不可撤销（DoD 7-pass 擦除）。`, { title: '确认删除', type: 'warning' });
    if (!ok) return;
    setBusy(true);
    try {
        const vpaths = state.selectedItems.map(i => i.vpath);
        // N1 修复：delete_files 能同时处理文件和文件夹（后端 secure_delete_files_batch 展开）
        // 2.4.1：返回结构化 { files, folders }，精确反馈删除数量
        const raw = await invoke('delete_files', { vpaths });
        const res = data_of(raw);
        await listFolder(state.currentFolder);
        const parts = [];
        if (res.files) parts.push(`${res.files} 个文件`);
        if (res.folders) parts.push(`${res.folders} 个文件夹`);
        let status = `已安全删除 ${parts.join('、') || '0 个项目'}`;
        // 2.7.0：死空间达到阈值时后端自动整理保险柜,提示回收量
        if (res.reclaimed) status += `，已自动整理回收 ${formatSize(res.reclaimed)}`;
        setStatus(status);
    } catch (e) {
        showError(String(e));
    } finally {
        setBusy(false);
    }
}

async function newFolder() {
    showInput('新建文件夹', '文件夹名称：', '', async (name) => {
        if (!name) return;
        // 2.8.2：客户端先过归一化（与 listFolder 一致）。3.3.3（M-09 修正）：
        // 后端 add_folder 对多级路径（"a/b" 归一化为子路径）会**自动补齐缺失
        // 父目录**并拒绝祖先穿越文件 —— 不再是旧注释声称的「兜底拒绝」。
        const norm = normalizeVPath(state.currentFolder);
        if (norm === null) { showError('当前目录路径无效'); return false; }
        try {
            await invoke('new_folder', { vpath: (norm === '/' ? '' : norm) + '/' + name });
            await listFolder(state.currentFolder);
        } catch (e) {
            showError(String(e));
        }
    });
}

// 2.7.0：加密 Office 文档的口令输入循环。成功返回预览文本；取消返回 null
async function promptEncryptedOffice(vpath, fileName) {
    while (true) {
        const pwd = await new Promise(resolve => {
            showInput('🔒 ' + fileName, '该文档已加密，输入文档打开密码：', '', (v) => {
                resolve(v);
                return true;
            }, true, () => resolve(null));
        });
        if (!pwd) return null; // 取消或空口令
        try {
            return await invoke('preview_office_file', { vpath, password: pwd });
        } catch (e) {
            const msg = String(e);
            if (!msg.includes('密码错误')) {
                showError(msg);
                return null;
            }
            const retry = await uiAsk('密码错误，是否重试？', { title: '口令验证失败', type: 'warning' });
            if (!retry) return null;
        }
    }
}

// ───────────────── 3.0.0（优化2）：媒体流式预览 ─────────────────
// URL 安全 base64（vpath 可能含中文 —— 先转 UTF-8 字节再编码）
function _b64url(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// 自定义协议 URL：Windows 走 http://<scheme>.localhost，其他平台走 <scheme>://
function _mediaUrl(token, vpathB64) {
    const payload = token + '/' + vpathB64;
    const isWin = navigator.userAgent.includes('Windows');
    return isWin
        ? 'http://lynvault-media.localhost/' + payload
        : 'lynvault-media://localhost/' + payload;
}

async function previewMedia(vpath, fileName, ext) {
    let token;
    try {
        token = await invoke('mint_media_token', { vpath });
    } catch (e) {
        showError(String(e));
        return;
    }
    const url = _mediaUrl(token, _b64url(vpath));
    const isAudio = ['mp3', 'ogg', 'oga', 'opus', 'wav', 'flac', 'm4a', 'aac'].includes(ext);
    const media = isAudio
        ? `<audio controls autoplay style="width:100%" src="${escapeAttr(url)}"></audio>`
        : `<video controls style="width:100%;max-height:70vh" src="${escapeAttr(url)}"></video>`;
    const html = '<div style="text-align:center">' + media +
        '<p class="audit-note">流式预览：内容按需解密播放，全程不落盘、不完整加载（拖动进度条仅解密所需片段）</p></div>';
    showDialog('🎬 ' + fileName, html, [{ text: '关闭', cls: 'btn-ok' }], true);
}

let _viewBusy = false; // 2.8.2：文件双击防抖 —— 快速双击触发两次全量 base64 传输
async function viewFile(vpath, fileName) {
    if (_viewBusy) return;
    _viewBusy = true;
    try {
        await viewFileInner(vpath, fileName);
    } finally {
        _viewBusy = false;
    }
}

async function viewFileInner(vpath, fileName) {
    const ext = fileName.split('.').pop().toLowerCase();
    const imgExts = ['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'tiff', 'tif'];
    const textExts = ['txt', 'md', 'py', 'log', 'json', 'csv', 'xml', 'ini', 'cfg', 'yaml', 'yml', 'rs', 'js', 'go', 'toml', 'html', 'css', 'sh', 'bat', 'ps1'];
    const officeExts = ['docx', 'doc', 'xlsx', 'xls'];
    // 3.0.0（优化2）：流式预览的音视频白名单（与后端 media_mime 一致）
    const mediaExts = ['mp4', 'm4v', 'webm', 'mkv', 'mov', 'mp3', 'ogg', 'oga', 'opus', 'wav', 'flac', 'm4a', 'aac'];

    try {
        // 3.0.0（优化2）：音视频流式预览 —— 自定义协议 + Range 请求，
        // 按需分块解密，明文仅存在于播放器内存（no-store 禁止磁盘缓存）
        if (mediaExts.includes(ext)) {
            await previewMedia(vpath, fileName, ext);
            return;
        }

        if (officeExts.includes(ext)) {
            let text;
            try {
                text = await invoke('preview_office_file', { vpath, password: null });
            } catch (e) {
                if (String(e).includes('OFFICE_ENCRYPTED')) {
                    // 2.7.0：加密 Office 文档 —— 弹出口令输入框（可重试）
                    text = await promptEncryptedOffice(vpath, fileName);
                    if (text === null) return;
                } else {
                    showError(String(e));
                    return;
                }
            }
            const pre = document.createElement('pre');
            pre.textContent = text;
            showDialog('📄 ' + fileName, pre.outerHTML, [{ text: '关闭', cls: 'btn-ok' }], true);
            return;
        }

        // 3.3.2：load_file_content 仅用于图片（原始字节）；文本改走 load_text_content
        // 一次解密 + 编码探测，避免重复解密与双倍 IPC 传输。
        if (imgExts.includes(ext)) {
            // 2.4.1：base64 字符串（旧版 JSON 数字数组膨胀严重）
            const b64 = await invoke('load_file_content', { vpath });
            const imageMimeTypes = {
                png: 'image/png',
                jpg: 'image/jpeg',
                jpeg: 'image/jpeg',
                gif: 'image/gif',
                bmp: 'image/bmp',
                webp: 'image/webp',
                tif: 'image/tiff',
                tiff: 'image/tiff',
            };
            const imageUrl = `data:${imageMimeTypes[ext]};base64,${b64}`;
            const zoomId = 'img-zoom-' + Date.now();
            showDialog('🖼️ ' + fileName, `<div style="overflow:auto;max-height:60vh;text-align:center;"><img id="${zoomId}" src="${imageUrl}" style="max-width:100%;cursor:zoom-in;transition:transform 0.1s;"></div>`, [{ text: '关闭', cls: 'btn-ok' }], true);
            // 滚轮缩放
            setTimeout(() => {
                const img = document.getElementById(zoomId);
                if (!img) return;
                let scale = 1;
                img.parentElement.addEventListener('wheel', (e) => {
                    e.preventDefault();
                    scale += e.deltaY < 0 ? 0.15 : -0.15;
                    scale = Math.max(0.1, Math.min(scale, 10));
                    img.style.transform = `scale(${scale})`;
                    img.style.cursor = scale > 1 ? 'zoom-out' : 'zoom-in';
                });
            }, 50);
            return;
        }

        if (textExts.includes(ext)) {
            // 3.3.2：后端统一探测编码（BOM / UTF-8 / UTF-16 / GB18030 等）并返回可编辑文本
            const info = await invoke('load_text_content', { vpath });
            const text = info.text || '';
            if (!info.editable) {
                const pre = document.createElement('pre');
                pre.textContent = text;
                const note = document.createElement('p');
                note.className = 'txt-enc-note';
                note.textContent = info.note || '该文件仅支持只读预览';
                showDialog('📄 ' + fileName + '（只读）', pre.outerHTML + note.outerHTML,
                    [{ text: '关闭', cls: 'btn-ok' }], true);
                return;
            }
            const origEnc = info.encoding || 'UTF-8';
            const origBom = !!info.bom;
            const taId = 'txt-edit-' + Date.now();
            const encId = 'txt-enc-' + Date.now();
            const ta = document.createElement('textarea');
            ta.id = taId;
            ta.className = 'txt-editor';
            ta.readOnly = true;
            ta.spellcheck = false;
            // 2.8.0 / 3.3.2：记录 vpath 与原编码 —— 空闲自动锁定自动保存时按同编码写回
            ta.dataset.vpath = vpath;
            ta.dataset.original = text;
            ta.dataset.encoding = origEnc;
            ta.dataset.bom = origBom ? '1' : '0';
            ta.dataset.saveEncoding = origEnc;
            // 内容用文本子节点承载：.value 属性不会序列化进 outerHTML，
            // 经 dialog-body.innerHTML 重建后会丢失；文本节点会被正确转义并还原
            ta.appendChild(document.createTextNode(text));

            const encList = [...new Set([origEnc, 'UTF-8', 'GB18030', 'UTF-16LE', 'Big5', 'Shift_JIS'])];
            const optsHtml = encList.map(e => {
                const label = e === origEnc ? e + '（原编码）' : (e === 'UTF-8' ? 'UTF-8（推荐）' : e);
                return '<option value="' + escapeAttr(e) + '">' + escapeHtml(label) + '</option>';
            }).join('');
            const barHtml = '<div class="txt-enc-bar"><span>原编码：' + escapeHtml(origEnc)
                + (origBom ? '（含 BOM）' : '') + '</span><label>保存编码 <select id="'
                + encId + '" class="txt-enc-select">' + optsHtml + '</select></label>'
                + (info.note ? '<span class="txt-enc-tip">' + escapeHtml(info.note) + '</span>' : '')
                + '</div>';

            const currentSaveEncoding = () => {
                const sel = document.getElementById(encId);
                const enc = sel ? sel.value : (ta.dataset.saveEncoding || origEnc);
                ta.dataset.saveEncoding = enc;
                return enc;
            };
            const startEdit = () => {
                const el = document.getElementById(taId);
                if (!el) return false;
                el.readOnly = false;
                el.classList.add('editing');
                el.focus();
                // 按钮顺序与数组一致：[编辑, 保存, 关闭]
                const btns = document.querySelectorAll('#dialog-buttons button');
                if (btns[0]) btns[0].disabled = true;
                if (btns[1]) btns[1].disabled = false;
                return false; // 保持对话框打开
            };
            const saveEdit = async () => {
                const el = document.getElementById(taId);
                if (!el) return true;
                const enc = currentSaveEncoding();
                const bom = origBom && enc === origEnc;
                try {
                    await invoke('update_text_content', {
                        vpath, contentB64: encodeTextToBase64(el.value), encoding: enc, bom
                    });
                    await listFolder(state.currentFolder); // 刷新大小显示
                    setStatus('已保存：' + fileName + '（' + enc + '）');
                    return true; // 关闭对话框
                } catch (e) {
                    // 2.8.2：非破坏性错误 —— 旧 showError 会整体替换 #dialog-body，
                    // textarea 连同用户未保存的编辑一起被清空。改为对话框内追加错误条。
                    showDialogError('保存失败：' + e + '\n（编辑内容已保留，可改选 UTF-8 或复制后关闭）');
                    return false; // 保留编辑内容让用户重试
                }
            };

            showDialog('📄 ' + fileName, ta.outerHTML + barHtml, [
                { text: '编辑', cls: 'btn-cancel', action: startEdit },
                { text: '保存', cls: 'btn-ok', action: saveEdit },
                { text: '关闭', cls: 'btn-cancel' },
            ], true);
            // 初始「保存」禁用，点「编辑」后启用（按钮顺序同上）
            const btns = document.querySelectorAll('#dialog-buttons button');
            if (btns[1]) btns[1].disabled = true;
            return;
        }

        showDialog('提示', '<p>暂不支持预览 .' + ext.replace(/[<>&"']/g, function(c) {
            return {'<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&#39;'}[c] || c;
        }) + ' 格式</p><p>请使用「提取选中」导出后查看。</p>', [{ text: '确定', cls: 'btn-ok' }]);
    } catch (e) {
        showError(String(e));
    }
}

async function renameSelected() {
    if (!state.selectedItems.length) return;
    const sel = state.selectedItems[0];
    showInput('重命名', '新名称：', sel.name, async (newName) => {
        if (!newName || newName === sel.name) return;
        try {
            await invoke('rename_item', { oldVpath: sel.vpath, newName, isFolder: sel.type === 'folder' });
            await listFolder(state.currentFolder);
        } catch (e) {
            showError(String(e));
        }
    });
}

async function defragmentVault() {
    setBusy(true);
    try {
        const msg = await invoke('defragment_vault');
        await listFolder(state.currentFolder);
        setStatus(msg);
    } catch (e) {
        showError(String(e));
    } finally {
        setBusy(false);
    }
}

async function addPartition() {
    // 2.8.2：两个输入框都注册 onCancel —— 用户点遮罩关闭对话框时 resolve
    // 必须被调用，否则 async 函数永久挂起（闭包与已输入内容泄漏）
    const alias = await new Promise(resolve => {
        showInput('添加伪装分区', '分区别名：', '', resolve, false, () => resolve(null));
    });
    if (!alias) return;
    const pwd = await new Promise(resolve => {
        showInput('分区密码', '输入分区密码：', '', resolve, true, () => resolve(null), { generate: true });
    });
    if (!pwd) return;
    try {
        await invoke('add_partition', { alias, password: pwd, keyFilePath: null });
        setStatus('伪装分区已添加: ' + alias);
    } catch (e) {
        showError(String(e));
    }
}

async function removePartition() {
    try {
        const raw = await invoke('list_partitions');
        const partitions = data_of(raw);
        if (!partitions || partitions.length === 0) {
            showDialog('提示', '<p>暂无伪装分区</p>', [{ text: '确定', cls: 'btn-ok' }]);
            return;
        }
        const options = partitions.map(p => `<option value="${escapeAttr(p.alias)}">${escapeHtml(p.alias)}</option>`).join('');
        showDialog('删除伪装分区',
            `<label>选择要删除的分区：</label><select id="dlg-part-select">${options}</select>`,
            [
                { text: '删除', cls: 'btn-ok', action: async () => {
                    const alias = $('dlg-part-select').value;
                    try {
                        await invoke('remove_partition', { alias });
                        setStatus('已删除分区: ' + alias);
                    } catch (e) { showError(String(e)); }
                }},
                { text: '取消', cls: 'btn-cancel' }
            ]
        );
    } catch (e) {
        showError(String(e));
    }
}

function renderStartupList(items) {
    const list = $('startup-list');
    list.innerHTML = '';
    if (!items || items.length === 0) {
        list.innerHTML = '<div class="sd-empty">常用目录与 U 盘中未发现保险柜文件<br>请选择「新建保险柜」或「打开其他保险柜」</div>';
        return;
    }
    for (const it of items) {
        const div = document.createElement('div');
        div.className = 'sd-item';
        const d = new Date((it.mtime || 0) * 1000);
        const ts = d.toLocaleString('zh-CN');
        const sizeStr = formatSize(it.size || 0);
        // 转义防止 XSS
        const safeName = escapeHtml(it.name);
        const safePath = escapeAttr(it.path);
        div.innerHTML = `<span class="sd-icon">🔒</span>` +
            `<div class="sd-info">` +
            `<div class="sd-name" title="${safePath}">${safeName}</div>` +
            `<div class="sd-meta">${ts} · ${sizeStr}</div>` +
            `</div>`;
        div.onclick = () => {
            // N10 修复：防重入，处理中时忽略后续点击
            if (_startupProcessing) return;
            _startupProcessing = true;
            openVaultFromStartup(it.path);
        };
        list.appendChild(div);
    }
}

function hideStartupModal() {
    document.body.classList.remove('has-modal');
    $('overlay').classList.remove('startup-modal');
    $('overlay').classList.add('hidden');
    $('startup-dialog').classList.add('hidden');
    // 恢复 overlay 的正常行为
    $('overlay').onclick = requestHideDialog;
}

function showStartupModal() {
    document.body.classList.add('has-modal');
    $('overlay').classList.add('startup-modal');
    $('overlay').classList.remove('hidden');
    $('startup-dialog').classList.remove('hidden');
    // N9 修复：启动弹窗显示时，遮罩不绑定 hideDialog（保持不可关闭）
    $('overlay').onclick = null;
    _startupProcessing = false;
}

// 3.3.0：全局快捷键（与 egui 备用界面对齐并补全）
// Ctrl+A 全选 / Ctrl+F 聚焦搜索 / Delete 删除 / F2 重命名 / Enter 打开 /
// Backspace 返回上级 / Esc 清菜单·关对话框·清搜索·取消选择。
// 输入框、对话框、启动弹窗打开、busy 期间不触发单键快捷键。
function bindGlobalShortcuts() {
    document.addEventListener('keydown', (e) => {
        const t = e.target;
        const tag = t && t.tagName;
        const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || !!(t && t.isContentEditable);
        const dialogOpen = !$('dialog').classList.contains('hidden');
        const startupOpen = !$('startup-dialog').classList.contains('hidden');
        const key = e.key;

        if (key === 'Escape') {
            if (t && t.id === 'search-input') return; // 搜索框自行处理（清空并恢复目录）
            if (!$('ctx-menu').classList.contains('hidden')) { hideCtxMenu(); return; }
            if (!$('advanced-menu').classList.contains('hidden')) { $('advanced-menu').classList.add('hidden'); return; }
            if (dialogOpen) { requestHideDialog(); return; }
            if (typing) { if (t) t.blur(); return; }
            if (!state.vaultOpen) return;
            if (state.searchMode) {
                const si = $('search-input');
                if (si) si.value = '';
                runSearch();
                return;
            }
            if (state.selectedItems.length) {
                document.querySelectorAll('.file-item.selected').forEach(d => d.classList.remove('selected'));
                state.selectedItems = [];
                state._anchorVpath = null;
                setStatus('就绪');
            }
            return;
        }

        if (!state.vaultOpen) return;
        if (e.ctrlKey || e.metaKey) {
            const k = String(key).toLowerCase();
            if (k === 'a') {
                if (typing || dialogOpen || startupOpen) return;
                e.preventDefault();
                selectAllItems();
            } else if (k === 'f') {
                if (dialogOpen || startupOpen) return;
                e.preventDefault();
                const si = $('search-input');
                if (si) { si.focus(); si.select(); }
            }
            return;
        }
        if (typing || dialogOpen || startupOpen || e.altKey) return;
        if (_busyCount > 0) return;

        if (key === 'Delete') {
            if (state.selectedItems.length) { e.preventDefault(); deleteSelected(); }
        } else if (key === 'F2') {
            if (state.selectedItems.length === 1) { e.preventDefault(); renameSelected(); }
        } else if (key === 'Enter') {
            if (state.selectedItems.length === 1) {
                const sel = state.selectedItems[0];
                e.preventDefault();
                if (sel.type === 'folder') navigateTo(sel.vpath);
                else viewFile(sel.vpath, sel.name);
            }
        } else if (key === 'Backspace') {
            e.preventDefault();
            if (state.currentFolder !== '/') {
                const parent = state.currentFolder.substring(0, state.currentFolder.lastIndexOf('/')) || '/';
                listFolder(parent);
            }
        }
    });
}

function bindEvents() {
    bindWindowControls();
    // 2.4.1：标题栏右侧开源仓库链接 —— 调系统默认浏览器打开。
    // 优先走 __TAURI__.shell.open（需 tauri.conf.json 开 shell.open 白名单），
    // 旧注入不可用时退回 plugin:shell|open 命令；两者都失败则不拦截 <a> 默认行为。
    const repoLink = $('repo-link');
    if (repoLink) {
        repoLink.onclick = async (e) => {
            const url = repoLink.href;
            // 3.0.0（Tauri 2）：shell → opener 插件（capabilities 白名单限定 GitHub 仓库 URL）
            // 3.0.1（#35 修复）：await 成功后才 preventDefault —— 旧实现先拦截
            // 再 await，opener 失败时「保留默认行为」永不成立
            try {
                if (window.__TAURI__ && window.__TAURI__.opener && window.__TAURI__.opener.openUrl) {
                    await window.__TAURI__.opener.openUrl(url);
                    e.preventDefault();
                } else {
                    await invoke('plugin:opener|open_url', { url });
                    e.preventDefault();
                }
            } catch (err) {
                console.warn('打开外部链接失败（回退浏览器默认行为）:', err);
            }
        };
    }
    $('btn-create').onclick = createVault;
    $('btn-open').onclick = openVault;
    $('btn-close').onclick = closeVault;
    $('btn-import-file').onclick = importFiles;
    $('btn-import-folder').onclick = importFolder;
    $('btn-newfolder').onclick = newFolder;
    $('btn-extract-all').onclick = extractAllFiles;
    $('btn-defrag').onclick = defragmentVault;
    $('btn-destroy').onclick = destroyVault;
    // 3.3.1：「高级功能」下拉菜单（伪装分区 / 胁迫密码 / 文件密钥）
    const advMenu = $('advanced-menu');
    const hideAdvancedMenu = () => advMenu.classList.add('hidden');
    $('btn-advanced').onclick = (e) => {
        e.stopPropagation();
        advMenu.classList.toggle('hidden');
    };
    document.addEventListener('click', (e) => {
        if (advMenu.classList.contains('hidden')) return;
        if (e.target && e.target.closest && e.target.closest('.advanced-wrap')) return;
        hideAdvancedMenu();
    });
    // 3.2.0：胁迫密码 / 文件密钥管理（菜单项点击后自动收起菜单）
    const advAction = (id, fn) => {
        const el = $(id);
        if (el) el.onclick = () => { hideAdvancedMenu(); fn(); };
    };
    advAction('btn-duress', manageDuress);
    advAction('btn-file-key', manageFileKey);
    advAction('btn-add-part', addPartition);
    advAction('btn-del-part', removePartition);
    // 2.8.0：改密码 / 操作记录 / 完整性体检 / 设置
    $('btn-change-pwd').onclick = changePassword;
    $('btn-audit').onclick = showAuditLog;
    $('btn-verify').onclick = verifyIntegrity;
    $('btn-settings').onclick = openSettings;
    // 2.8.0：搜索框
    bindSearch();
    // 3.3.0：搜索范围切换（文件名 / 文件内容）
    const smBtn = $('btn-search-mode');
    if (smBtn) smBtn.onclick = toggleSearchContentMode;
    // 3.3.0：全局键盘快捷键
    bindGlobalShortcuts();
    // 2.8.1：列表事件委托（配合 fragment 渲染）
    bindListDelegation();
    // 3.3.3：拖拽提取到系统
    bindDragOut();
    // 2.8.0：空闲自动锁定的活动监听（mousemove 高频，noteActivity 内部节流）
    ['pointerdown', 'keydown', 'wheel', 'mousemove', 'touchstart'].forEach(evt => {
        document.addEventListener(evt, noteActivity, { passive: true });
    });

    // 导航
    $('btn-up').onclick = () => {
        const cur = state.currentFolder;
        if (cur === '/') return;
        const parent = cur.substring(0, cur.lastIndexOf('/')) || '/';
        listFolder(parent);
    };
    $('path-input').onkeydown = e => {
        if (e.key === 'Enter') {
            const v = e.target.value.trim();
            if (v) listFolder(v);
        }
    };

    // 右键菜单（2.3.0：委托分发，内容由 showItemMenu/showBlankMenu 动态构建）
    $('ctx-menu').onclick = async (e) => {
        const el = e.target.closest('[data-act]');
        if (!el) return;
        const act = el.dataset.act;
        const menu = $('ctx-menu');
        const item = menu._item;
        hideCtxMenu();
        switch (act) {
            case 'open':
                if (!item) break;
                if (item.type === 'folder') navigateTo(item.vpath);
                else viewFile(item.vpath, item.name);
                break;
            case 'extract':
                // 多选时作用于全部选中项（右键时若该条目已在多选中则保留整组选择）
                await extractSelected();
                break;
            case 'move':
                // 2.8.0：移动到柜内其他文件夹（多选支持）
                await moveSelected();
                break;
            case 'rename':
                if (!item) break;
                state.selectedItems = [item]; // 重命名为单项操作
                await renameSelected();
                break;
            case 'delete':
                // 多选时作用于全部选中项
                await deleteSelected();
                break;
            case 'new-folder':
                await newFolder();
                break;
            case 'import-file':
                await importFiles();
                break;
            case 'import-folder':
                await importFolder();
                break;
            case 'select-all':
                selectAllItems();
                break;
        }
    };

    // 空白区右键：全选 / 新建文件夹 / 导入（仅保险柜打开时）
    $('file-list').addEventListener('contextmenu', (e) => {
        if (!state.vaultOpen) return;
        if (e.target.closest('.file-item')) return; // 条目右键已由条目自身处理
        e.preventDefault();
        showBlankMenu(e.clientX, e.clientY);
    });

    // 全局点击关闭右键菜单
    document.addEventListener('click', hideCtxMenu);
    $('overlay').onclick = requestHideDialog;

    // ────────── 拖放导入 ──────────
    const fileList = $('file-list');

    // HTML5 dragover 让 drop 光标出现（必须 preventDefault）
    fileList.addEventListener('dragover', (e) => {
        if (!state.vaultOpen) return;
        e.preventDefault();
        fileList.classList.add('drag-over');
    });
    fileList.addEventListener('dragleave', () => {
        fileList.classList.remove('drag-over');
    });

    // 用 Tauri Window API 捕获 dropped 文件路径（比 event.listen 更可靠）
    if (window.__TAURI__ && window.__TAURI__.window) {
        const appWindow = (window.__TAURI__.window.getCurrentWindow || window.__TAURI__.window.getCurrent).call(window.__TAURI__.window);
        // 3.0.0（Tauri 2）：onFileDropEvent → onDragDropEvent（hover 拆分为 enter/over），
        // 回调载荷同构（{ payload: { type, paths } }）—— 优先 v2 API，退回 v1
        const dragHandler = async (evt) => {
            const p = evt.payload;
            try {
                if (p.type === 'enter' || p.type === 'over') {
                    if (state.vaultOpen) fileList.classList.add('drag-over');
                } else if (p.type === 'drop') {
                    fileList.classList.remove('drag-over');
                    const paths = p.paths;
                    if (!paths || paths.length === 0) return;

                    // ── 2.4.1 新功能：拖入 .lyt 保险柜文件自动识别 ──
                    // 保险柜文件不是待加密数据：识别成功直接进入「打开保险柜」
                    // 密码流程，而不是把它导入当前保险柜。
                    if (!state.vaultOpen) {
                        const candidates = paths.filter(x => /\.(lyt|vault)$/i.test(String(x)));
                        if (candidates.length > 0) {
                            // 后端双重校验（扩展名 + magic bytes），避免误识别
                            const checks = await Promise.all(candidates.map(x =>
                                invoke('check_vault_file', { path: x }).catch(() => false)
                            ));
                            const confirmed = candidates.filter((x, i) => checks[i] === true);
                            if (confirmed.length > 0) {
                                const skipped = paths.length - confirmed.length;
                                if (skipped > 0) setStatus(`已识别保险柜文件；另有 ${skipped} 个项目未导入（请打开后再拖入）`);
                                openVaultFromExternal(confirmed[0]);
                                return;
                            }
                        }
                        return; // 保险柜未打开且拖入的不是保险柜文件：忽略
                    }

                    const decision = await askImportConflictResolution({
                        paths,
                        destBase: state.currentFolder,
                        mode: 'dropped',
                    });
                    if (!decision) return;
                    setStatus(`正在导入 ${paths.length} 个项目...`);
                    const raw = await invoke('import_dropped_paths', {
                        paths,
                        destBase: state.currentFolder,
                        conflictAction: decision.action,
                        overwriteToken: decision.overwriteToken || null,
                    });
                    const res = data_of(raw);
                    await listFolder(state.currentFolder);

                    // 2.4.1：后端会把误拖入的保险柜文件分流出来（不导入）
                    let summary = res.summary || '拖放导入完成';
                    summary += conflictSkipSuffix(res);
                    summary += wipeSummarySuffix(res);
                    if (res.vault_files && res.vault_files.length > 0) {
                        summary += `\n已跳过 ${res.vault_files.length} 个保险柜文件（不能嵌套导入，请先关闭当前保险柜再打开它）`;
                    }
                    setStatus(summary);
                    if (res.wipeWarnings && res.wipeWarnings.length) {
                        showInlineListError('源文件擦除告警（以下文件可能未完全擦除）：', res.wipeWarnings);
                    }
                } else {
                    // cancel / leave
                    fileList.classList.remove('drag-over');
                }
            } catch (e) {
                fileList.classList.remove('drag-over');
                setStatus('拖放导入失败');
                showError(String(e));
                await listFolder(state.currentFolder);
            }
        };
        if (typeof appWindow.onDragDropEvent === 'function') {
            appWindow.onDragDropEvent(dragHandler);
        } else if (typeof appWindow.onFileDropEvent === 'function') {
            appWindow.onFileDropEvent(dragHandler);
        }
    }
}

function bindWindowControls() {
    const tauriWindow = window.__TAURI__ && window.__TAURI__.window;
    if (!tauriWindow) return;
    const appWindow = (tauriWindow.getCurrentWindow || tauriWindow.getCurrent).call(tauriWindow);

    $('btn-minimize').onclick = () => appWindow.minimize();
    // I12（审计修复）：直接关窗前先正常关闭保险柜 —— 未落盘的审计条目
    //（audit_dirty）随 close_vault 补写；锁屏/睡眠/注销路径已由后端覆盖
    $('btn-window-close').onclick = async () => {
        try {
            if (state.vaultOpen) await invoke('close_vault');
        } catch (e) { console.warn('关柜失败（仍将关闭窗口）:', e); }
        appWindow.close();
    };
    $('btn-maximize').onclick = async () => {
        try {
            const max = await appWindow.isMaximized();
            if (max) await appWindow.unmaximize();
            else await appWindow.maximize();
            document.body.classList.toggle('window-maximized', !max);
        } catch (e) { console.warn('[LynVault] Window maximize failed:', e); }
    };
    // 同步双击标题栏 / 系统贴靠等途径触发的最大化状态，避免最大化后仍显示缩放边缘手柄
    window.addEventListener('resize', () => {
        appWindow.isMaximized()
            .then(max => document.body.classList.toggle('window-maximized', !!max))
            .catch(() => {});
    });
}

async function autoLockVault() {
    if (!state.vaultOpen) return;
    _idleTimer = null;
    // 2.8.1：触发前复查最近 30 秒内是否有过活动（noteActivity 的 5 秒节流
    // 存在理论上漏记的可能）—— 有则顺延计时而不是关柜
    if (Date.now() - _lastActivity < 30000) {
        resetIdleTimer();
        return;
    }
    let savedNote = '';
    const ta = document.querySelector('#dialog-body textarea.txt-editor');
    if (ta && !ta.readOnly && ta.dataset.vpath && ta.value !== ta.dataset.original) {
        try {
            const origEnc = ta.dataset.encoding || 'UTF-8';
            const saveEnc = ta.dataset.saveEncoding || origEnc;
            const bom = ta.dataset.bom === '1' && saveEnc === origEnc;
            await invoke('update_text_content', {
                vpath: ta.dataset.vpath,
                contentB64: encodeTextToBase64(ta.value),
                encoding: saveEnc,
                bom
            });
            savedNote = '（编辑内容已自动保存）';
        } catch (e) {
            // 2.8.2：自动保存失败 → 不关柜（旧实现仅状态栏一句话就继续关柜，
            // 未保存编辑直接丢失）。柜保持打开，60 秒后重试（含保存）。
            setStatus('空闲自动锁定暂停：编辑内容自动保存失败（' + e + '），60 秒后重试');
            _idleTimer = setTimeout(autoLockVault, 60 * 1000);
            return;
        }
    }
    try {
        await invoke('close_vault');
        toggleUI(false);
        hideDialog();
        hideCtxMenu();
        setStatus(`空闲超时，保险柜已自动锁定${savedNote}`);
        // 回到启动弹窗（快速重新打开）
        detectAndShowStartup();
    } catch (e) {
        // 2.8.2：关柜失败不再让 _idleTimer 悬空（旧实现失败后无人重建计时器，
        // 柜保持打开但失去自动锁，直到下一次用户活动才恢复）
        showError(String(e));
        resetIdleTimer();
    }
}

function noteActivity() {
    // mousemove 高频触发：仅每 5 秒真正重置一次计时器
    const now = Date.now();
    if (_idleTimer && now - _lastActivity < 5000) return;
    _lastActivity = now;
    resetIdleTimer();
}

function resetIdleTimer() {
    if (_idleTimer) { clearTimeout(_idleTimer); _idleTimer = null; }
    const mins = idleMinutes();
    if (!state.vaultOpen || mins <= 0) return;
    _idleTimer = setTimeout(autoLockVault, mins * 60 * 1000);
}

function idleMinutes() {
    const m = Number(appSettings && appSettings.autolock_minutes);
    return Number.isFinite(m) && m >= 0 ? m : IDLE_DEFAULT_MINUTES;
}

async function openSettings() {
    let data;
    try {
        data = await invoke('get_settings');
    } catch (e) {
        showError(String(e));
        return;
    }
    const s = data.settings || { ...DEFAULT_SETTINGS };
    // 3.2.1：无论是否启用持久化，都直接展示完整设置界面；未启用时调整结果
    // 仅存进程内会话（本次运行有效），持久化位置作为设置内可选项
    settingsEnabled = !!data.enabled;
    appSettings = s;
    const themeSwatches = KNOWN_THEMES.map(t =>
        `<label class="theme-swatch" title="${t}"><input type="radio" name="cfg-theme" value="${t}" ${s.theme === t ? 'checked' : ''}><span class="swatch swatch-${t}"></span></label>`
    ).join('');
    const persistGroup = data.enabled
        ? '<div class="settings-group">' +
          '<div class="sg-title">配置持久化</div>' +
          '<div class="sg-desc">已启用，自动锁定 / 窗口尺寸 / 防截屏等设置会随程序保存。</div>' +
          '</div>'
        : '<div class="settings-group">' +
          '<div class="sg-title">配置持久化</div>' +
          '<div class="sg-desc">当前未启用持久化，设置仅在本次运行内有效（不写配置文件）。<br>需要跨重启保留时，可选择保存位置：</div>' +
          '<div class="sg-persist-actions">' +
          '<button id="btn-persist-portable" class="sg-persist-btn" title="配置文件写在程序所在目录，可随 U 盘携带">启用为便携模式</button>' +
          '<button id="btn-persist-appdata" class="sg-persist-btn" title="配置文件写在用户配置目录，适配固定安装">启用为固定安装</button>' +
          '</div>' +
          '</div>';

    function collectForm() {
        const err = $('cfg-error');
        err.textContent = '';
        const w = parseFloat($('cfg-w').value);
        const h = parseFloat($('cfg-h').value);
        const mins = parseInt($('cfg-autolock').value, 10);
        if (!Number.isFinite(w) || w < 480 || w > 3840 || !Number.isFinite(h) || h < 360 || h > 2160) {
            err.textContent = '窗口尺寸无效（允许 480-3840 × 360-2160）';
            return null;
        }
        if (!Number.isFinite(mins) || mins < 0 || mins > 240) {
            err.textContent = '自动锁定时长无效（0-240 分钟）';
            return null;
        }
        const checked = document.querySelector('input[name="cfg-theme"]:checked');
        return {
            theme: checked ? checked.value : 'blue',
            autolock_minutes: mins,
            window_width: w,
            window_height: h,
            anti_screenshot: $('cfg-anti').checked,
            wipe_source_after_import: $('cfg-wipe').checked,
        };
    }

    function applyLocal(newSettings, statusMsg) {
        appSettings = newSettings;
        applyTheme(newSettings.theme);
        applyWindowSize(newSettings.window_width, newSettings.window_height);
        resetIdleTimer();
        setStatus(statusMsg);
    }

    async function saveWithGuard(newSettings, statusMsg) {
        // 3.3.0：首次开启「导入后擦除源文件」前的强警告确认（默认关闭）
        if (newSettings.wipe_source_after_import && !(appSettings && appSettings.wipe_source_after_import)) {
            const okWipe = await uiAsk(
                '开启后，每次导入成功都会对源文件执行 DoD 7-pass 覆写并删除，源文件将无法恢复！\n\n' +
                '· 仅擦除成功导入的普通文件；失败或跳过的项目不会被擦除\n' +
                '· 局限：SSD / 写时复制文件系统（ZFS、Btrfs、APFS）/ 网络盘上覆写无法保证抹除物理块\n' +
                '· 擦除会增加磁盘 I/O；擦除失败只告警，不影响已入库数据',
                { title: '开启导入后擦除源文件', type: 'warning' }
            );
            if (!okWipe) return false;
        }
        // 3.0.1（#8 前端）：保险柜打开期间降低安全等级（关防截屏 /
        // 禁用自动锁）需当前分区口令确认 —— 与后端强制验证配对
        const lowersSecurity = (!!appSettings && appSettings.anti_screenshot && !newSettings.anti_screenshot) ||
            (!!appSettings && Number(appSettings.autolock_minutes) > 0 && newSettings.autolock_minutes === 0);
        if (lowersSecurity && state.vaultOpen) {
            return await new Promise(resolve => {
                showInput('降低安全设置', '输入当前分区密码确认：', '', async (pwd) => {
                    try {
                        await invoke('save_settings', { settings: newSettings, confirmPassword: pwd || '' });
                        applyLocal(newSettings, statusMsg);
                        resolve(true);
                        return true;
                    } catch (e2) {
                        showInlineInputError(String(e2));
                        resolve(false);
                        return false;
                    }
                }, true, null);
            });
        }
        try {
            await invoke('save_settings', { settings: newSettings });
            applyLocal(newSettings, statusMsg);
            return true;
        } catch (e) {
            const err = $('cfg-error');
            if (err) err.textContent = String(e);
            return false;
        }
    }

    showDialog('设置',
        '<div class="settings-group">' +
        '<div class="sg-title">主题</div>' +
        `<div class="theme-swatches">${themeSwatches}</div>` +
        '<div class="sg-desc">选择界面配色，保存后应用。</div>' +
        '</div>' +
        '<div class="settings-group">' +
        '<div class="sg-title">自动锁定</div>' +
        `<div class="settings-row"><label>空闲时长（分钟，0=禁用）</label><input type="text" id="cfg-autolock" value="${escapeAttr(String(s.autolock_minutes))}"></div>` +
        '<div class="sg-desc">长时间无键鼠输入后自动关闭保险柜（密钥清零 + 审计落盘）。</div>' +
        '</div>' +
        '<div class="settings-group">' +
        '<div class="sg-title">窗口尺寸</div>' +
        `<div class="settings-row"><label>宽度 × 高度</label><span class="win-size"><input type="text" id="cfg-w" value="${escapeAttr(String(Math.round(s.window_width)))}"> × <input type="text" id="cfg-h" value="${escapeAttr(String(Math.round(s.window_height)))}"></span></div>` +
        `<div class="sg-desc">保存后立即应用到当前窗口${data.enabled ? '，下次启动沿用' : '，下次启动恢复默认'}（480-3840 × 360-2160）。</div>` +
        '</div>' +
        '<div class="settings-group">' +
        '<div class="sg-title">防截屏保护</div>' +
        `<label class="sg-check"><input type="checkbox" id="cfg-anti" ${s.anti_screenshot ? 'checked' : ''}> 开启防截屏（Win10 2004+ 完全隐藏）</label>` +
        '<div class="sg-desc">开启后本窗口不会出现在截屏 / 录屏 / 远程共享画面中；无法阻止物理拍摄。</div>' +
        '</div>' +
        '<div class="settings-group">' +
        '<div class="sg-title">导入后擦除源文件</div>' +
        `<label class="sg-check"><input type="checkbox" id="cfg-wipe" ${s.wipe_source_after_import ? 'checked' : ''}> 导入成功后对源文件执行 DoD 7-pass 安全擦除（默认关闭）</label>` +
        '<div class="sg-desc">仅擦除成功导入的普通文件；SSD / 写时复制文件系统 / 网络盘上无法保证物理擦除；擦除失败仅告警，不影响已入库数据。</div>' +
        '</div>' +
        persistGroup +
        '<div id="cfg-error" style="color:#c73f5b;font-size:12px;min-height:14px;margin-top:4px;"></div>',
        [
            { text: '保存', cls: 'btn-ok', action: async () => {
                const newSettings = collectForm();
                if (!newSettings) return false;
                return await saveWithGuard(newSettings, data.enabled ? '设置已保存' : '设置已生效（仅本次运行，未持久化）');
            }},
            ...(data.enabled ? [{ text: '关闭持久化', cls: 'btn-cancel', action: async () => {
                const ok = await uiAsk('关闭并删除配置文件？所有设置将恢复默认。', { title: '确认', type: 'warning' });
                if (!ok) return false;
                try {
                    await invoke('disable_persistence');
                    settingsEnabled = false;
                    appSettings = null;
                    setStatus('已关闭持久化');
                    setTimeout(() => openSettings(), 50); // 关闭后回到「未启用」视图
                    return true;
                } catch (e) {
                    showError(String(e));
                    return false;
                }
            }}] : []),
            { text: '取消', cls: 'btn-cancel' },
        ],
        false, 'settings-dialog'
    );

    if (!data.enabled) {
        const bindPersist = (id, location) => {
            const btn = $(id);
            if (!btn) return;
            btn.onclick = async () => {
                const newSettings = collectForm();
                if (!newSettings) return;
                // 先把当前表单值应用到会话内，再由 enable_persistence 迁移写入所选位置
                const ok = await saveWithGuard(newSettings, '设置已生效（仅本次运行）');
                if (!ok) return;
                try {
                    await invoke('enable_persistence', { location });
                    settingsEnabled = true;
                    setStatus('已启用持久化');
                    setTimeout(() => openSettings(), 50);
                } catch (e) {
                    const err = $('cfg-error');
                    if (err) err.textContent = String(e);
                }
            };
        };
        bindPersist('btn-persist-portable', 'portable');
        bindPersist('btn-persist-appdata', 'appdata');
    }
}

async function changePassword() {
    showDialog('修改保险柜密码',
        `<label>当前密码：</label><input type="password" id="cp-current">` +
        `<label>新密码（至少 12 位）：</label><input type="password" id="cp-new">` +
        pwToolsHtml() +
        `<label>确认新密码：</label><input type="password" id="cp-new2">` +
        `<div id="cp-error" style="color:#ff6666;font-size:12px;min-height:14px;"></div>` +
        `<p class="audit-note">v5/v6 保险柜仅重写头部，瞬间完成（v5 会同时升级为 v6）；旧格式（v4）保险柜将自动升级并全库重加密（需要一些时间）。升级后旧版本 LynVault 将无法打开该保险柜。</p>`,
        [
            { text: '修改', cls: 'btn-ok', action: async () => {
                const cur = $('cp-current').value;
                const np = $('cp-new').value;
                const np2 = $('cp-new2').value;
                const err = $('cp-error');
                if (!cur || !np) { err.textContent = '请填写完整'; return false; }
                if (np !== np2) { err.textContent = '两次输入的新密码不一致'; return false; }
                if ([...np].length < 12) { err.textContent = '新密码长度至少 12 位（按字符计）'; return false; }
                try {
                    setStatus('正在修改密码…（v4 老保险柜会自动升级并重加密，可能耗时较长）');
                    // 3.0.1（F2）：二因子分区的响应由后端现场挑战硬件 —— 前端不传响应字节
                    await invoke('change_password', { currentPassword: cur, newPassword: np, keyFilePath: null });
                    setStatus('密码修改成功');
                    return true;
                } catch (e) {
                    err.textContent = String(e);
                    return false;
                }
            }},
            { text: '取消', cls: 'btn-cancel' },
        ]
    );
    attachPwTools($('cp-new'));
    setTimeout(() => { const el = $('cp-current'); if (el) el.focus(); }, 50);
}

async function verifyIntegrity() {
    showDialog('完整性体检',
        '<div class="verify-box"><div id="verify-status">正在逐文件校验认证标签…（大保险柜需要一些时间）</div>' +
        '<div class="progress-track"><div id="verify-bar" class="progress-fill" style="width:0%"></div></div></div>' +
        '<p class="audit-note">体检为只读操作，期间其他保险柜操作将排队等待扫描完成。</p>',
        [{ text: '关闭', cls: 'btn-cancel', action: () => true }]);
    try {
        const raw = await invoke('verify_vault_integrity');
        const res = data_of(raw);
        const box = document.querySelector('#dialog-body .verify-box');
        if (!box) return; // 对话框已被用户关闭
        if (!res.broken || !res.broken.length) {
            box.innerHTML = `<div class="verify-ok">✓ 全部 ${res.total} 个文件校验通过，未发现损坏</div>`;
        } else {
            const rows = res.broken.map(b =>
                `<div class="audit-row"><span class="audit-event">${escapeHtml(b.vpath)}</span><span class="audit-ts">${escapeHtml(b.reason)}</span></div>`
            ).join('');
            box.innerHTML = `<div class="verify-bad">✗ 发现 ${res.broken.length} / ${res.total} 个文件异常：</div><div class="audit-list">${rows}</div>` +
                '<p class="audit-note">异常文件可能已损坏（位腐 / 云同步冲突），建议从外部备份重新导入。请勿删除保险柜文件。</p>';
        }
    } catch (e) {
        const box = document.querySelector('#dialog-body .verify-box');
        if (box) box.innerHTML = `<div class="verify-bad">体检失败：${escapeHtml(String(e))}</div>`;
    }
}

async function showAuditLog() {
    try {
        const raw = await invoke('get_audit_log', { limit: 500 });
        const entries = data_of(raw);
        let body;
        if (!entries || !entries.length) {
            body = '<p class="audit-note">暂无记录</p>';
        } else {
            const rows = entries.map(e => {
                const d = new Date((e.ts || 0) * 1000);
                return `<div class="audit-row"><span class="audit-ts">${escapeHtml(d.toLocaleString('zh-CN'))}</span><span class="audit-event">${escapeHtml(e.event)}</span></div>`;
            }).join('');
            body = `<div class="audit-list">${rows}</div>`;
        }
        showDialog('操作记录（最近 500 条，最新在前）',
            body + '<p class="audit-note">记录由链式 HMAC 保护：任何篡改都会被检测并截断。</p>',
            [{ text: '关闭', cls: 'btn-ok' }], true);
    } catch (e) {
        showError(String(e));
    }
}

async function moveSelected() {
    if (!state.selectedItems.length) return;
    const count = state.selectedItems.length;
    let folders = [];
    try {
        folders = await invoke('list_all_folders');
    } catch (e) {
        showError(String(e));
        return;
    }
    const options = ['<option value="/">/（根目录）</option>']
        .concat((folders || []).map(f => `<option value="${escapeAttr(f)}">${escapeHtml(f)}</option>`))
        .join('');
    showDialog('移动到…',
        `<label>目标文件夹（${count} 项）：</label><select id="dlg-move-select">${options}</select>` +
        `<div id="dlg-move-preview" style="color:#657589;font-size:12px;margin-top:2px;"></div>`,
        [
            { text: '移动', cls: 'btn-ok', action: async () => {
                const dest = $('dlg-move-select').value;
                const vpaths = state.selectedItems.map(i => i.vpath);
                try {
                    const raw = await invoke('move_items', { vpaths, destFolder: dest });
                    const res = data_of(raw);
                    await listFolder(state.currentFolder);
                    setStatus(res.fail > 0
                        ? `移动完成: 成功 ${res.ok} 个，失败 ${res.fail} 个`
                        : `已移动 ${res.ok} 个项目 → ${dest}`);
                    if (res.fail > 0 && res.errors && res.errors.length) showError(res.errors.join('\n'));
                    return true;
                } catch (e) {
                    showError(String(e));
                    return false;
                }
            }},
            { text: '取消', cls: 'btn-cancel' },
        ]
    );
    const sel = $('dlg-move-select');
    const preview = $('dlg-move-preview');
    const updatePreview = () => {
        const dest = sel.value;
        const names = state.selectedItems.map(i => dest === '/' ? '/' + i.name : dest + '/' + i.name);
        preview.textContent = '→ ' + names.join('，');
    };
    sel.onchange = updatePreview;
    updatePreview();
}

function renderSearchResults(hits) {
    const list = $('file-list');
    list.innerHTML = '';
    state.selectedItems = [];
    if (!hits || !hits.length) {
        list.innerHTML = '<div class="empty-hint"><span>无匹配结果</span></div>';
        setStatus('搜索：无匹配结果');
        return;
    }
    // 2.8.1：与 renderList 相同的 fragment + 委托模式（交互由 bindListDelegation 统一处理）
    const frag = document.createDocumentFragment();
    for (const f of hits) {
        const isFolder = !!f.is_dir;
        const div = document.createElement('div');
        div.className = 'file-item';
        div.dataset.vpath = f.vpath;
        div.dataset.type = isFolder ? 'folder' : 'file';
        div.dataset.name = f.name;
        const fallbackEmoji = isFolder ? '📁' : getIcon(f.name, false);
        // 搜索结果两行展示：名称 + 完整 vpath
        div.innerHTML = `<span class="fi-icon"></span>` +
            `<span class="fi-main"><span class="fi-name">${escapeHtml(f.name)}</span><span class="fi-path">${escapeHtml(f.vpath)}</span></span>` +
            `<span class="fi-size">${isFolder ? '-' : formatSize(f.size)}</span>`;
        const iconSpan = div.querySelector('.fi-icon');
        if (isFolder) iconSpan.textContent = fallbackEmoji;
        else applySysIcon(iconSpan, f.name, fallbackEmoji);
        frag.appendChild(div);
    }
    list.appendChild(frag);
    setStatus(`搜索：${hits.length} 个匹配（双击进入目录 / 打开文件）`);
}

// ───────────────── 3.3.0：内容搜索（按需解密，不落盘）─────────────────
function applySearchModeUi() {
    const smb = $('btn-search-mode');
    if (smb) {
        smb.classList.toggle('active', !!state.searchContentMode);
        smb.textContent = state.searchContentMode ? '搜内容 ✓' : '搜内容';
    }
    const si = $('search-input');
    if (si) si.placeholder = state.searchContentMode ? '🔍 搜索文件内容…' : '🔍 搜索文件名…';
}

function toggleSearchContentMode() {
    if (!state.vaultOpen) return;
    state.searchContentMode = !state.searchContentMode;
    // 3.3.0（V-10）：切换模式即作废旧搜索结果；离开内容模式时取消后端扫描
    _searchSeq++;
    if (!state.searchContentMode) cancelContentSearch();
    applySearchModeUi();
    const si = $('search-input');
    if (si) {
        si.focus();
        if (si.value.trim()) {
            clearTimeout(_searchDebounce);
            runSearch();
        }
    }
}

async function cancelContentSearch() {
    try { await invoke('cancel_content_search'); } catch (e) { /* 非致命 */ }
}

function renderContentSearchResults(hits) {
    const list = $('file-list');
    list.innerHTML = '';
    state.selectedItems = [];
    if (!hits || !hits.length) {
        list.innerHTML = '<div class="empty-hint"><span>无匹配内容</span></div>';
        setStatus('内容搜索：无匹配结果');
        return;
    }
    const frag = document.createDocumentFragment();
    for (const h of hits) {
        const div = document.createElement('div');
        div.className = 'file-item content-hit';
        div.dataset.vpath = h.vpath;
        div.dataset.type = 'file';
        div.dataset.name = h.name;
        const fallbackEmoji = getIcon(h.name, false);
        const snippet = `第 ${h.line} 行：…${escapeHtml(h.prefix)}<mark>${escapeHtml(h.matched)}</mark>${escapeHtml(h.suffix)}`;
        div.innerHTML = `<span class="fi-icon"></span>` +
            `<span class="fi-main"><span class="fi-name">${escapeHtml(h.name)}</span>` +
            `<span class="fi-path">${escapeHtml(h.vpath)}</span>` +
            `<span class="fi-snippet">${snippet}</span></span>` +
            `<span class="fi-size">${formatSize(h.size)}</span>`;
        const iconSpan = div.querySelector('.fi-icon');
        applySysIcon(iconSpan, h.name, fallbackEmoji);
        frag.appendChild(div);
    }
    list.appendChild(frag);
    setStatus(`内容搜索：${hits.length} 个文件命中（双击打开；Esc 恢复目录）`);
}

async function runSearch() {
    // 3.3.0（V-10）：任何一次搜索入口（含清空查询）都递增序号，
    // 让仍在途的旧内容搜索响应必定过期，不会渲染到当前目录/查询上
    const seq = ++_searchSeq;
    const q = $('search-input').value.trim();
    if (!q) {
        if (state.searchContentMode) await cancelContentSearch();
        if (state.searchMode) {
            state.searchMode = false;
            await listFolder(state.currentFolder);
        }
        return;
    }
    if (!state.vaultOpen) return;
    if (!state.searchContentMode) {
        try {
            const hits = await invoke('search_files', { query: q, limit: 200 });
            if (seq !== _searchSeq) return; // 已有更新的查询发出，丢弃过期结果
            state.searchMode = true;
            renderSearchResults(hits);
        } catch (e) {
            if (seq === _searchSeq) showError(String(e));
        }
        return;
    }
    // 内容搜索：按需解密文本文件（扩展名白名单、≤2MB），明文不落盘
    setStatus('正在搜索文件内容…（按需解密，不落盘）');
    try {
        const hits = await invoke('search_contents', { query: q, limit: 200 });
        if (seq !== _searchSeq) return;
        state.searchMode = true;
        renderContentSearchResults(hits);
    } catch (e) {
        if (seq !== _searchSeq) return;
        const msg = String(e);
        if (msg.includes('取消')) return; // 被新查询 / Esc / 关柜取消：静默
        showError(msg);
    }
}

function bindSearch() {
    const input = $('search-input');
    if (!input) return;
    applySearchModeUi();
    input.addEventListener('input', () => {
        clearTimeout(_searchDebounce);
        // 内容搜索较重：输入停止稍久再触发
        _searchDebounce = setTimeout(runSearch, state.searchContentMode ? 450 : 300);
    });
    input.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            input.value = '';
            clearTimeout(_searchDebounce);
            runSearch();
        } else if (e.key === 'Enter') {
            clearTimeout(_searchDebounce);
            runSearch();
        }
    });
}

async function destroyVault() {
    const ok = await uiAsk('此操作将不可逆地销毁当前保险柜及其所有数据！\n\n确定继续？', { title: '销毁保险箱', type: 'warning' });
    if (!ok) return;
    const ok2 = await uiAsk('再次确认：销毁整个保险柜？', { title: '最终确认', type: 'error' });
    if (!ok2) return;
    try {
        await invoke('destroy_vault');
        toggleUI(false);
        setStatus('保险柜已销毁');
    } catch (e) {
        showError(String(e));
    }
}

// ───────────────── 3.0.0：胁迫密码 ─────────────────
// 标记存于胁迫分区自己的加密索引（外部不可见）。设置流程：在当前会话中
// 「新建胁迫分区」或「标记已有分区」—— 后端用目标分区口令解写其索引内的
// 标记，无需先打开该分区。设置/触发不写审计。
async function manageDuress() {
    let status;
    try {
        status = data_of(await invoke('get_duress_status'));
    } catch (e) {
        showError(String(e));
        return;
    }
    if (!status) {
        showError('状态查询失败');
        return;
    }
    const parts = status.partitions || [];
    const active = status.active || '';
    const html =
        '<p>分区列表：<b>' + (parts.length ? parts.map(escapeHtml).join('、') : '无') + '</b></p>' +
        '<p style="color:var(--danger,#e05555)">被标记为「胁迫分区」的密码在被胁迫交出后：其他所有分区的头部条目将被<b>永久随机化</b>' +
        '（数据从此不可达、不可找回），胁迫分区正常呈现（诱饵），操作记录不留痕迹，标记对外完全不可见。</p>' +
        // 3.0.1（#3 修复）：如实声明「元数据级销毁」语义 —— 密文本体默认原地残留
        '<p style="color:#8a6d1a"><b>如实说明：</b>触发属<b>元数据级销毁</b> —— 其他分区的密文本体默认<b>原地残留</b>' +
        '（持有旧文件快照者可尝试嫁接，但仍需对应分区口令才能解密）。需要物理级清理请使用' +
        '「物理清理死密文」（会放弃隐蔽性、产生批量 I/O，仅适合主动交出设备前使用）。</p>' +
        '<p><b>注意：</b>请选择/新建一个专门用作诱饵的分区 —— 若误标存放真实数据的分区，正常开柜即触发销毁。</p>';
    const buttons = [];
    if (parts.length >= 1) {
        buttons.push({ text: '新建胁迫分区', cls: 'btn-ok', action: flowNewDuress });
        if (parts.length >= 2) {
            buttons.push({ text: '标记已有分区', cls: 'btn-ok', action: () => flowMarkExisting(parts, active) });
            buttons.push({ text: '解除标记', cls: 'btn-cancel', action: () => flowClearDuress(parts) });
            buttons.push({ text: '演练触发', cls: 'btn-cancel', action: () => flowRehearseDuress(parts) });
            // 3.0.1（#3 修复）：可选的物理级清理（显式调用，非自动执行）
            buttons.push({ text: '物理清理死密文', cls: 'btn-cancel', action: () => flowScrubDuress() });
        }
    }
    buttons.push({ text: '关闭', cls: 'btn-cancel' });
    showDialog('胁迫密码管理', html, buttons);
}

async function _inputPassword(title, label, allowGenerate) {
    return new Promise(resolve => {
        showInput(title, label, '', resolve, true, () => resolve(null), allowGenerate ? { generate: true } : undefined);
    });
}

// 3.0.1（#3 修复）：胁迫物理清理 —— 随机化其他分区条目 + 覆写其密文残留。
// 双重确认 + 当前分区口令验证（后端强制）。显式调用、绝不自动执行。
async function flowScrubDuress() {
    const ok1 = await uiAsk(
        '即将随机化其他分区的头部条目，并对其密文残留做覆写清理。\n' +
        '其他分区的数据将立即永久销毁（不可找回），且覆写期间产生批量 I/O（放弃隐蔽性）。\n确定继续？',
        { title: '胁迫物理清理', type: 'error' }
    );
    if (!ok1) return;
    const ok2 = await uiAsk('最终确认：我已理解此操作不可恢复。', { title: '最终确认', type: 'error' });
    if (!ok2) return;
    const pwd = await _inputPassword('胁迫物理清理', '输入当前分区密码验证：');
    if (!pwd) return;
    setStatus('正在清理其他分区死密文…');
    try {
        const r = data_of(await invoke('duress_scrub_partitions', { confirmPassword: pwd, keyFilePath: null }));
        setStatus('物理清理完成（覆写 ' + formatSize(r.scrubbed || 0) + ' 死密文）');
    } catch (e) {
        showError(String(e));
    }
}

async function _confirmDuressTwice() {
    const ok1 = await uiAsk(
        '即将把该分区标记为胁迫分区。\n之后用该分区密码开柜时，其他所有分区的数据将被永久销毁（不可找回）。\n确定继续？',
        { title: '胁迫密码设置', type: 'warning' }
    );
    if (!ok1) return false;
    const ok2 = await uiAsk('最终确认：我已理解触发后其他分区的数据无法恢复。', { title: '最终确认', type: 'error' });
    return ok2;
}

// 新建胁迫分区：别名 + 密码 → add_partition → 标记 → 引导添加诱饵文件
// 3.2.0（F2）：响应不再经前端 —— 后端从用户通过原生对话框选定的文件内容
// 现场派生（必须凭一次性令牌使用路径），WebView 全程不接触响应字节。

// 3.2.0：文件密钥管理（把本地文件设为当前分区二次密钥 / 解除）。
async function manageFileKey() {
    let status;
    try {
        status = data_of(await invoke('file_key_status'));
    } catch (e) {
        showError(String(e));
        return;
    }
    const enabled = !!(status && status.enabled);
    const ready = !!(status && status.ready);
    const html =
        '<p>当前分区：<b>' + (enabled ? '已启用文件密钥二因子' : '未启用') + '</b></p>' +
        '<p>会话响应：<b>' + (ready ? '已就绪' : '未就绪') + '</b></p>' +
        '<p>可将任意一个本地文件设为二次密钥：以后打开本分区除主密码外，还需选择同一个文件。' +
        '二次密钥响应由后端根据<b>文件内容 + 保险柜挑战盐</b>确定性派生，不离开后端、不落盘；' +
        '口令 + 文件构成两段独立因子。<b>文件丢失或内容被改动后，本分区数据将无法打开</b>' +
        '（其他分区不受影响）。建议选用高熵随机文件并另行备份，避免编辑或云同步改动内容。</p>';
    const buttons = [];
    if (!enabled) {
        buttons.push({ text: '生成随机密钥文件…', cls: 'btn-ok', action: flowGenerateKeyFile });
        buttons.push({ text: '选择文件并启用', cls: 'btn-ok', action: () => enableFileKey2fa() });
    } else {
        buttons.push({ text: '解除当前分区', cls: 'btn-ok', action: disableFileKey2fa });
    }
    buttons.push({ text: '关闭', cls: 'btn-cancel' });
    showDialog('文件密钥（二次密钥）', html, buttons);
}

// 通过后端原生对话框选择文件密钥，返回一次性令牌与路径（取消返回 null）
async function pickFileKey() {
    const pick = await invoke('dialog_pick_file_key').catch(e => { showError(String(e)); return null; });
    if (!pick || !pick.token || !pick.paths || !pick.paths.length) return null;
    return { path: pick.paths[0], token: pick.token };
}

// 3.3.0：生成随机密钥文件（保存对话框令牌 → 后端 OsRng 64 字节 + fsync 原子写入）
// 生成成功后直接拿到新令牌，立即进入启用二因子的确认流程。
async function flowGenerateKeyFile() {
    let pick;
    try {
        pick = data_of(await invoke('dialog_pick_key_file_save'));
    } catch (e) { showError(String(e)); return; }
    if (!pick || !pick.token || !pick.paths || !pick.paths.length) return;
    const target = pick.paths[0];
    let gen;
    try {
        gen = data_of(await invoke('generate_key_file', { token: pick.token, path: target }));
    } catch (e) { showError(String(e)); return; }
    if (!gen || !gen.path || !gen.token) { showError('密钥文件生成失败'); return; }
    setStatus('已生成随机密钥文件：' + gen.path + '（请另行备份；丢失后启用二因子的分区无法打开）');
    await enableFileKey2fa({ path: gen.path, token: gen.token });
}

async function enableFileKey2fa(preset) {
    const fk = preset || await pickFileKey();
    if (!fk) return;
    const pwd = await new Promise(resolve => {
        showInput('验证当前分区密码', '输入当前分区密码：', '', resolve, true, () => resolve(null));
    });
    if (!pwd) return;
    setStatus('正在启用文件密钥二因子…');
    try {
        await invoke('enable_file_key_2fa', {
            confirmPassword: pwd, keyFilePath: null,
            fileKeyPath: fk.path, fileKeyToken: fk.token,
        });
        setStatus('文件密钥二因子已启用（本分区）；请妥善保存所选文件');
    } catch (e) {
        showError(String(e));
    }
}

async function disableFileKey2fa() {
    const pwd = await new Promise(resolve => {
        showInput('验证当前分区密码', '输入当前分区密码：', '', resolve, true, () => resolve(null));
    });
    if (!pwd) return;
    setStatus('正在解除文件密钥二因子…');
    try {
        await invoke('disable_file_key_2fa', { confirmPassword: pwd, keyFilePath: null });
        setStatus('文件密钥二因子已解除（本分区）');
    } catch (e) {
        showError(String(e));
    }
}

async function flowNewDuress() {
    const alias = await new Promise(resolve => {
        showInput('新建胁迫分区（1/3）', '分区别名（字母/数字/_- ，≤16 字符）：', '', resolve, false, () => resolve(null));
    });
    if (!alias) return;
    if (!/^[A-Za-z0-9_\- ]{1,16}$/.test(alias)) {
        showError('别名只能包含字母、数字、下划线、短横线和空格（1-16 字符）');
        return;
    }
    const pwd = await _inputPassword('新建胁迫分区（2/3）', '设置胁迫分区密码（至少 12 位）：', true);
    if (!pwd) return;
    if ([...pwd].length < 12) {
        showError('胁迫分区密码长度至少 12 位');
        return;
    }
    if (!(await _confirmDuressTwice())) return;
    try {
        await invoke('add_partition', { alias, password: pwd, keyFilePath: null });
        // 3.0.0（M-4 兼容）：二因子分区的验证需要响应（由后端设备挑战）
        await invoke('set_duress_mark', { targetAlias: alias, targetPassword: pwd, keyFilePath: null });
        setStatus('胁迫分区已创建并标记');
        showDialog('胁迫分区已就绪',
            '<p>分区 <b>' + escapeHtml(alias) + '</b> 已创建并标记为胁迫分区。</p>' +
            '<p>下一步：<b>关闭保险柜，用刚设置的胁迫密码打开它</b>，往里面放入经受得起检查的诱饵文件 ' +
            '（普通文档/照片等）。之后对外只交出胁迫密码即可。</p>',
            [{ text: '知道了', cls: 'btn-ok' }]);
    } catch (e) {
        showError(String(e));
    }
}

// 标记已有分区（排除当前活跃分区）：选择 + 该分区密码 + 双确认
async function flowMarkExisting(parts, active) {
    // 允许标记当前分区（打开诱饵分区原地标记是自然流程）
    const candidates = parts;
    if (candidates.length === 0) {
        showError('没有可标记的其他分区');
        return;
    }
    const options = candidates.map(a => `<option value="${escapeAttr(a)}">${escapeHtml(a)}</option>`).join('');
    showDialog('标记胁迫分区（1/3）',
        '<label>选择要作为胁迫分区的分区：</label>' +
        `<select id="dlg-duress-target">${options}</select>`,
        [
            { text: '下一步', cls: 'btn-ok', action: async () => {
                const target = $('dlg-duress-target').value;
                const pwd = await _inputPassword('标记胁迫分区（2/3）', `输入「${target}」分区的密码：`);
                if (!pwd) return false;
                if (!(await _confirmDuressTwice())) return false;
                try {
                    await invoke('set_duress_mark', { targetAlias: target, targetPassword: pwd, keyFilePath: null });
                    setStatus(`分区「${target}」已标记为胁迫分区`);
                } catch (e) {
                    showError(String(e));
                    return false;
                }
            }},
            { text: '取消', cls: 'btn-cancel' },
        ]
    );
}

// 解除标记：选择分区 + 该分区密码（不是胁迫分区会明确报错）
async function flowClearDuress(parts) {
    const options = parts.map(a => `<option value="${escapeAttr(a)}">${escapeHtml(a)}</option>`).join('');
    showDialog('解除胁迫标记',
        '<label>选择分区：</label>' +
        `<select id="dlg-duress-target">${options}</select>`,
        [
            { text: '下一步', cls: 'btn-ok', action: async () => {
                const target = $('dlg-duress-target').value;
                const pwd = await _inputPassword('解除胁迫标记', `输入「${target}」分区的密码：`);
                if (!pwd) return false;
                try {
                    await invoke('clear_duress_mark', { targetAlias: target, targetPassword: pwd, keyFilePath: null });
                    setStatus(`分区「${target}」的胁迫标记已解除`);
                } catch (e) {
                    showError(String(e));
                    return false;
                }
            }},
            { text: '取消', cls: 'btn-cancel' },
        ]
    );
}

// 演练：选择分区 + 胁迫密码（副本上完整触发，原件零接触）
async function flowRehearseDuress(parts) {
    // 3.3.3（M-11 修复）：演练副本开柜时按输入口令撞「任意带胁迫标记的
    // 分区」—— 下拉框选择根本不参与执行（后端 duress_rehearsal 不接收
    // target），列出全部分区是误导性控件。改为只列出**已带标记**的分区作
    // 提示，并在文案中如实说明「输入任一带胁迫标记分区的密码」。
    // 已带标记分区的清单由 get_duress_status 无法逐个判别（标记藏在各自
    // 加密索引内）—— 因此直接删掉下拉框，只保留提示文案。
    void parts;
    showDialog('胁迫演练（1/2）',
        '<p class="audit-note">演练对保险柜临时副本执行完整触发（真实开柜 + 真实覆写 + 重开验证），' +
        '副本用后安全擦除，原件零接触。大保险柜耗时较长。</p>' +
        '<p class="audit-note">请输入任一<b>已带胁迫标记</b>分区的密码；副本上该分区将正常解锁并触发' +
        '其他分区销毁。未带标记的密码会被明确拒绝。</p>',
        [
            { text: '下一步', cls: 'btn-ok', action: async () => {
                const pwd = await _inputPassword('胁迫演练（2/2）', '输入带胁迫标记分区的密码：');
                if (!pwd) return false;
                setStatus('演练进行中：创建临时副本并完整触发…');
                try {
                    // 演练无需指定目标：副本开柜时「带标记的分区」自动触发；
                    // 若所选分区未带标记，验证阶段会明确报错
                    const r = data_of(await invoke('duress_rehearsal', {
                        duressPassword: pwd,
                        keyFilePath: null,
                    }));
                    showDialog('演练完成',
                        '<p>机制验证通过：副本上 <b>' + (r ? r.wiped : '?') + '</b> 个其他分区条目已被随机覆写' +
                        '（重开副本仅剩胁迫分区可开）。</p><p>演练副本已安全擦除，原件未受任何影响。</p>',
                        [{ text: '确定', cls: 'btn-ok' }]);
                    setStatus('胁迫演练完成（原件未受影响）');
                } catch (e) {
                    showError(String(e));
                    return false;
                }
            }},
            { text: '取消', cls: 'btn-cancel' },
        ]
    );
}

// ───────────────── 3.2.0：文件密钥（可选二因子）─────────────────
// 先走普通口令；失败时引导选择文件密钥重试（启用二因子的分区需要，
// 未启用的分区两种路径都可开）。零格式变更设计。
async function invokeOpenVault(filePath, pwd) {
    try {
        return await invoke('open_vault', { path: filePath, password: pwd, keyFilePath: null });
    } catch (e) {
        const msg = String(e || '');
        // 3.3.3（M-01 修复）：只在确认是「密码/密钥错误」或「二因子锁定」时
        // 才引导文件密钥重试 —— 旧实现捕获**任何**错误（扩展名门 / 冷却中 /
        // 文件不可用）都弹「是否选择文件密钥重试」，用户花几秒选密钥后第二
        // 次 open_vault 仍在冷却窗口内被拒，正常流程必失败。
        const isAuthError = msg.includes('密码或密钥文件不正确')
            || msg.includes('保险柜已锁定');
        if (msg.includes('请稍后再试')) {
            throw new Error(msg + '（冷却中，请等待几秒后再试）');
        }
        if (!isAuthError) throw e;
        const useKey = await uiAsk(
            '解锁失败。\n\n是否选择文件密钥重试开柜？（启用文件密钥二因子的分区需要；须选择与启用时一致的文件）',
            { title: '文件密钥', type: 'info' }
        );
        if (!useKey) throw e;
        const fk = await pickFileKey();
        if (!fk) throw e;
        // 3.2.0：只传意图 + 对话框令牌路径，响应由后端现场从文件内容派生
        return await invoke('open_vault', {
            path: filePath, password: pwd, keyFilePath: null,
            useFileKey: true, fileKeyPath: fk.path, fileKeyToken: fk.token,
        });
    }
}

function openVaultFromStartup(filePath) {
    if (!filePath) { _startupProcessing = false; return; }
    showInput('打开保险柜', '输入主密码：', '', async (pwd) => {
        if (!pwd) {
            // 空密码点确定，等同于取消
            _startupProcessing = false;
            // Q2：若启动弹窗已隐藏（来自 sd-open-other），重新显示
            if ($('startup-dialog').classList.contains('hidden')) {
                showStartupModal();
            }
            return true;
        }
    try {
        await invokeOpenVault(filePath, pwd);
        hideStartupModal();
        toggleUI(true);
        await listFolder('/');
        setStatus('保险柜已打开');
        _startupProcessing = false;
        return true; // 成功，关闭密码框
    } catch (e) {
        // R2 修复：内联显示错误，不销毁密码框
        showInlineInputError(String(e));
        return false; // 保留密码框让用户重试
    }
}, true, () => {
    // R1 修复：取消按钮回调，重置状态
    _startupProcessing = false;
    // Q2 修复：若启动弹窗已隐藏（来自 sd-open-other 流程），重新显示
    if ($('startup-dialog').classList.contains('hidden')) {
        showStartupModal();
    }
});
    // 2.8.0：开锁前展示该保险柜的历史失败尝试次数
    fetchLockHint(filePath);
}

// ───────────────── 2.4.1：外部来源打开保险柜 ─────────────────
// 统一处理三种来源：双击 .lyt 启动参数、已运行实例转发的请求、拖放到窗口。
// 已有保险柜打开时提示先关闭；取消时回到启动检测弹窗。
function openVaultFromExternal(filePath) {
    if (!filePath) return;
    if (state.vaultOpen) {
        showDialog('提示',
            '<p>已打开一个保险柜。</p><p>请先关闭当前保险柜，再打开新的保险柜文件。</p>',
            [{ text: '确定', cls: 'btn-ok' }]);
        return;
    }
    if (_startupProcessing) return; // 防重入
    _startupProcessing = true;
    // 2.7.1 安全修复：先把完整目标路径显示给用户确认，拒绝即不采集口令 ——
    // 单实例端口接受任意本地进程连接，路径由对端指定；不确认就让用户输入口令，
    // 恶意进程可用候选口令预建 .lyt 来验证用户口令（口令验证预言机）。
    uiAsk(
        `收到打开保险柜的请求：\n${filePath}\n\n是否打开该保险柜？\n若非您本人的操作，请选择「否」。`,
        { title: '打开保险柜请求', type: 'warning' }
    ).then(ok => {
        if (!ok) {
            _startupProcessing = false;
            // 拒绝：回到启动检测弹窗（若此前已隐藏）
            if ($('startup-dialog').classList.contains('hidden')) {
                showStartupModal();
            }
            return;
        }
        hideStartupModal();
        openVaultFromStartup(filePath);
    }).catch(e => {
        // 2.8.2：对话框 invoke 失败必须复位 _startupProcessing（否则启动列表软锁）
        console.warn('tauriAsk 失败:', e);
        _startupProcessing = false;
        if ($('startup-dialog').classList.contains('hidden')) {
            showStartupModal();
        }
    });
}

// 2.4.1：silent 参数 —— 只填充列表不弹窗。用于「双击 .lyt 启动」场景的
// 后台预扫描：用户取消密码输入回到启动弹窗时，列表已有内容。
async function detectAndShowStartup(silent) {
    // 并行扫描多个候选目录（桌面、文档、下载、主目录、U 盘可移动磁盘）
    const candidates = ['$DESKTOP', '$DOCUMENT', '$DOWNLOAD', '$HOME', '$REMOVABLE'];
    const results = await Promise.all(candidates.map(c =>
        invoke('scan_vault_files', { dir: c }).catch(() => [])
    ));
    // 合并 + 去重（按 path）
    const seen = new Set();
    const found = results.flat().filter(it => {
        if (!it || !it.path || seen.has(it.path)) return false;
        seen.add(it.path);
        return true;
    });
    // 按修改时间倒序
    found.sort((a, b) => (b.mtime || 0) - (a.mtime || 0));

    renderStartupList(found);
    if (!silent) showStartupModal();
}

// ───────────────── 启动 ─────────────────
// 2.4.1 修复：回调必须为 async —— 内部有 await（事件注册 / 启动参数查询）。
// 旧写法在非 async 回调里用 await 是语法错误，整个 app.js 解析失败，
// 表现为：按钮全部点不动、启动扫描不运行。
window.addEventListener('DOMContentLoaded', async () => {
    if (!initTauri()) {
        document.body.innerHTML = '<div style="padding:40px;color:#ff6666">Tauri API 不可用，请确保从 Tauri 启动应用。</div>';
        return;
    }
    // 2.8.0：先加载设置持久化（主题 / 自动锁定时长），再决定窗口尺寸策略
    await loadSettings();
    // 2.3.0 修复：窗口由「屏幕短边 75% 正方形」改为横屏 3:2 比例，
    // 并整体按比例缩小（宽度 ≤ 屏幕 60%，上限 1024；高度 ≤ 屏幕 80%），
    // 避免在常见 16:9 屏幕上窗口过高过大。
    // 2.8.0：已启用设置持久化时跳过 —— 后端启动时已按配置尺寸创建窗口
    if (!settingsEnabled) {
        try {
            const w = window.__TAURI__ && window.__TAURI__.window;
            if (w) {
                const appWin = (w.getCurrentWindow || w.getCurrent).call(w);
                const LogicalSize = w.LogicalSize;
                const { width, height } = adaptiveWindowSize();
                if (LogicalSize) {
                    appWin.setSize(new LogicalSize(width, height));
                } else {
                    appWin.setSize({ width, height });
                }
                appWin.center();
            }
        } catch (e) { /* 非致命：尺寸调整失败不影响功能 */ }
    }
    bindEvents();
    toggleUI(false);
    // N7 修复：扫描期间禁用新建/打开按钮，防止用户在启动弹窗弹出前操作
    $('btn-create').disabled = true;
    $('btn-open').disabled = true;

    // 启动弹窗按钮事件
    // 3.1.1：GUI启动 —— 拉起内置 GUI（egui）版并关闭当前主窗口
    $('sd-gui').onclick = async () => {
        if (_startupProcessing) return;
        _startupProcessing = true;
        const btn = $('sd-gui');
        btn.disabled = true;
        try {
            await invoke('launch_gui_mode');
            // 后端会随即退出主窗口；若退出被延迟，保持按钮禁用以防重复拉起
        } catch (e) {
            btn.disabled = false;
            _startupProcessing = false;
            showError('GUI 版启动失败：' + String(e));
        }
    };
    $('sd-create').onclick = async () => {
        if (_startupProcessing) return;
        _startupProcessing = true;
        hideStartupModal();
        // L6（审计修复）：改走后端 dialog_pick_save —— 保存对话框由后端弹出
        // 并签发一次性令牌，与主界面「新建保险柜」同一令牌体系；旧实现前端
        // tauriSave 直调游离在令牌体系外，目标已存在时被后端 H-1 校验拒绝，
        // 用户看到莫名其妙的「缺少对话框令牌」
        let picked = null;
        try {
            picked = data_of(await invoke('dialog_pick_save'));
        } catch (e) {
            console.warn('dialog_pick_save 失败:', e);
            picked = null;
        }
        const filePath = picked && picked.paths && picked.paths[0];
        const saveToken = picked ? picked.token : null;
        if (!filePath) {
            // 用户取消 / 对话框失败：复位标志并重新显示启动弹窗
            //（2.8.2：旧实现裸 await，invoke reject 时 _startupProcessing
            // 永久为 true，启动列表全被守卫拦死 —— 软锁到重启）
            _startupProcessing = false;
            showStartupModal();
            return;
        }
        // 进入密码输入流程（与主界面共用「使用文件密钥」勾选框）
        showCreateVaultPassword(filePath, saveToken, () => {
            // R1 修复：取消按钮，回到启动弹窗
            _startupProcessing = false;
            showStartupModal();
        }, async () => {
            hideStartupModal();
            toggleUI(true);
            await listFolder('/');
            setStatus('保险柜已创建');
            _startupProcessing = false;
        });
    };
    $('sd-open-other').onclick = async () => {
        if (_startupProcessing) return;
        _startupProcessing = true;
        hideStartupModal();
        let filePath;
        try {
            filePath = await tauriOpen({
                title: '选择保险柜文件',
                filters: VAULT_OPEN_FILTERS,
            });
        } catch (e) {
            console.warn('tauriOpen 失败:', e);
            filePath = null;
        }
        if (!filePath) {
            // 2.8.2：同 sd-create —— 失败也复位标志，避免启动列表软锁
            _startupProcessing = false;
            showStartupModal();
            return;
        }
        // 复用 openVaultFromStartup（已处理取消/错误重试逻辑）
        openVaultFromStartup(filePath);
    };
    // ── 2.4.1 新功能：.lyt 文件导航到软件后自动识别 ──
    // 顺序很重要：先注册事件监听器、再通知后端就绪、最后查询启动参数，
    // 保证「双击 .lyt 启动」与「运行中双击 .lyt 转发」两条路径都不丢事件。
    try {
        if (window.__TAURI__ && window.__TAURI__.event && window.__TAURI__.event.listen) {
            await window.__TAURI__.event.listen('vault-file-requested', (evt) => {
                // 已运行实例收到第二个实例双击的 .lyt 文件
                openVaultFromExternal(evt.payload);
            });
            // 2.8.0：系统锁屏 / 睡眠 / 注销 → 后端已关闭保险柜，前端回启动弹窗。
            // 3.3.3（L-26 修正）：system_lock_vault 无条件发射本事件（当前靠
            // 下方 vaultOpen 守卫兜底，注释按真实行为修正）
            // 2.8.1：仅 vaultOpen 时处理 —— 未开柜时忽略，避免把正在输入的
            // 密码框 / 设置对话框无理由关掉
            await window.__TAURI__.event.listen('vault-locked', () => {
                if (!state.vaultOpen) return;
                toggleUI(false);
                hideDialog();
                hideCtxMenu();
                setStatus('系统已锁定 / 睡眠，保险柜已自动关闭');
                detectAndShowStartup();
            });
            // 3.3.3（M-06 修复）：后端空闲看门狗 / 关窗流程先通知前端走
            // 「保存脏编辑 → 成功再关柜」流程（旧实现直接关柜，未保存文本
            // 被前端销毁）；前端 8 秒未响应时后端兜底强制关柜。
            await window.__TAURI__.event.listen('auto-lock-requested', () => {
                if (!state.vaultOpen) return;
                autoLockVault();
            });
            await window.__TAURI__.event.listen('close-requested', () => {
                // 标题栏 / Alt+F4 / 托盘关闭：先保存脏编辑再关柜（后端 3 秒兜底）
                if (state.vaultOpen) {
                    autoLockVault().catch(() => {});
                }
            });
            // 2.8.0：完整性体检进度（verify-bar 元素存在时刷新）
            // 3.0.0（优化1）：导入 / 提取进度事件 → 状态栏
            await window.__TAURI__.event.listen('import-progress', (evt) => {
                const p = evt.payload || {};
                if (p.filesTotal) setStatus(`正在导入 ${p.filesDone || 0} / ${p.filesTotal}…`);
            });
            await window.__TAURI__.event.listen('extract-progress', (evt) => {
                const p = evt.payload || {};
                if (p.filesTotal) setStatus(`正在提取 ${p.filesDone || 0} / ${p.filesTotal}…`);
            });
            // 3.0.1（#3 修复）：胁迫物理清理进度
            await window.__TAURI__.event.listen('scrub-progress', (evt) => {
                const p = evt.payload || {};
                if (p.total) setStatus(`正在清理死密文 ${Math.floor((p.done / p.total) * 100)}%`);
            });
            await window.__TAURI__.event.listen('integrity-progress', (evt) => {
                const p = evt.payload || {};
                const bar = $('verify-bar');
                const st = $('verify-status');
                if (bar && p.total) bar.style.width = Math.floor((p.done / p.total) * 100) + '%';
                if (st) st.textContent = `正在校验 ${p.done || 0} / ${p.total || '?'}：${p.current || ''}`;
            });
        }
    } catch (e) { console.warn('事件监听注册失败:', e); }
    invoke('frontend_ready').catch(() => { /* 非致命 */ });

    // 双击 .lyt 文件启动（文件关联）：直接进入该文件的密码输入，跳过启动弹窗
    try {
        const launch = await invoke('get_launch_vault_arg');
        if (launch) {
            console.log('[LynVault] 检测到启动参数中的保险柜文件:', launch);
            openVaultFromExternal(launch);
            // 后台静默预扫描：用户取消密码输入回到启动弹窗时列表已就绪
            detectAndShowStartup(true).catch(() => {});
            console.log('[LynVault] UI ready');
            return;
        }
    } catch (e) { console.warn('读取启动参数失败:', e); }

    // 启动检测：扫描附近目录的 .lyt / .vault 文件
    detectAndShowStartup();
    console.log('[LynVault] UI ready');
});
