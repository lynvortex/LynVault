// LynVault 3.3.3 — wry + tao 兼容层（在 app.js 之前加载）
//
// 仅提供 app.js 实际使用的 window.__TAURI__ 子集：
//   __TAURI__.core.invoke
//   __TAURI__.event.listen
//   __TAURI__.window.getCurrentWindow() / LogicalSize / onDragDropEvent
//   __TAURI__.dialog.open / save
//   __TAURI__.opener.openUrl
// 底层：window.ipc.postMessage(JSON) → Rust bridge 白名单 RPC 分发器；
// Rust 侧通过 evaluate_script 调用 window.__LYNV__.onResponse / onEvent。
(function () {
    'use strict';

    if (window.__TAURI__ && window.__TAURI__.core) return; // 防重复加载

    const pending = new Map();
    let nextId = 1;

    // 3.3.3（M-16 修复）：invoke 默认超时 —— 旧实现 pending Map 无任何超时
    // 机制，后端丢弃请求（载荷超限 / JSON 解析失败 / 线程创建失败）时
    // Promise 永久悬挂、界面一直转圈。普通命令 60s；超时后从 pending 删除
    // 条目并 reject。长任务（导入 / 体检 / 整理 / 拖出）可传 opt.longTask
    // 禁用死超时（自身有进度事件兜底）。
    const DEFAULT_INVOKE_TIMEOUT_MS = 60000;

    function invoke(cmd, args, opt) {
        return new Promise(function (resolve, reject) {
            const id = nextId++;
            const longTask = !!(opt && opt.longTask);
            const entry = { resolve: resolve, reject: reject };
            if (!longTask) {
                entry.timer = setTimeout(function () {
                    if (pending.delete(id)) {
                        reject('请求超时（' + String(cmd) + '）：后端未在时限内回执');
                    }
                }, DEFAULT_INVOKE_TIMEOUT_MS);
            }
            pending.set(id, entry);
            try {
                if (!window.ipc || typeof window.ipc.postMessage !== 'function') {
                    throw new Error('WebView IPC 不可用');
                }
                window.ipc.postMessage(JSON.stringify({
                    id: id,
                    cmd: String(cmd),
                    args: args === undefined ? {} : args,
                }));
            } catch (e) {
                if (entry.timer) clearTimeout(entry.timer);
                pending.delete(id);
                reject(String(e && e.message ? e.message : e));
            }
        });
    }

    const listeners = Object.create(null);
    const dragHandlers = [];

    function onEvent(name, payload) {
        if (name === 'lynvault://drag-drop') {
            dragHandlers.slice().forEach(function (h) {
                try { h({ payload: payload }); } catch (e) { console.error('[LynVault] drag handler:', e); }
            });
            return;
        }
        const list = listeners[name];
        if (!list) return;
        list.slice().forEach(function (h) {
            try { h({ event: name, id: 0, payload: payload }); }
            catch (e) { console.error('[LynVault] event handler:', e); }
        });
    }

    window.__LYNV__ = {
        onResponse: function (id, ok, data) {
            const p = pending.get(id);
            if (!p) return;
            pending.delete(id);
            if (p.timer) clearTimeout(p.timer);
            if (ok) p.resolve(data);
            else p.reject(data);
        },
        onEvent: onEvent,
    };

    function eventListen(name, handler) {
        if (!listeners[name]) listeners[name] = [];
        listeners[name].push(handler);
        return Promise.resolve(function () {
            const arr = listeners[name];
            if (!arr) return;
            const i = arr.indexOf(handler);
            if (i >= 0) arr.splice(i, 1);
        });
    }

    function LogicalSize(width, height) {
        this.width = width;
        this.height = height;
        this.type = 'Logical';
    }

    function makeWindowApi() {
        return {
            minimize: function () { return invoke('plugin:window|minimize'); },
            maximize: function () { return invoke('plugin:window|maximize'); },
            unmaximize: function () { return invoke('plugin:window|unmaximize'); },
            close: function () { return invoke('plugin:window|close'); },
            isMaximized: function () { return invoke('plugin:window|is_maximized'); },
            center: function () { return invoke('plugin:window|center'); },
            setFocus: function () { return invoke('plugin:window|set_focus'); },
            show: function () { return invoke('plugin:window|show'); },
            unminimize: function () { return invoke('plugin:window|unminimize'); },
            setAlwaysOnTop: function (v) {
                return invoke('plugin:window|set_always_on_top', { value: !!v });
            },
            startDragging: function () { return invoke('plugin:window|start_dragging'); },
            startResizeDrag: function (direction) {
                return invoke('plugin:window|start_resize_drag', { direction: String(direction) });
            },
            setSize: function (size) {
                const w = size && (size.width !== undefined ? size.width : size.w);
                const h = size && (size.height !== undefined ? size.height : size.h);
                return invoke('plugin:window|set_size', { width: Number(w), height: Number(h) });
            },
            onDragDropEvent: function (handler) {
                dragHandlers.push(handler);
                return Promise.resolve(function () {
                    const i = dragHandlers.indexOf(handler);
                    if (i >= 0) dragHandlers.splice(i, 1);
                });
            },
        };
    }

    window.__TAURI__ = {
        core: { invoke: invoke },
        event: { listen: eventListen },
        window: {
            getCurrentWindow: makeWindowApi,
            getCurrent: makeWindowApi,
            LogicalSize: LogicalSize,
        },
        dialog: {
            open: function (opts) {
                return invoke('plugin:dialog|open', { options: opts || {} });
            },
            save: function (opts) {
                return invoke('plugin:dialog|save', { options: opts || {} });
            },
        },
        opener: {
            openUrl: function (url) {
                return invoke('plugin:opener|open_url', { url: String(url) });
            },
        },
    };

    // ── 无边框窗口边缘拖拽缩放（data-window-resize="n|s|e|w|nw|ne|sw|se"）──
    // WebView2 子窗口会吞掉系统对非客户区的命中测试，因此边缘手柄显式调用
    // 后端 plugin:window|start_resize_drag，由 tao 对顶层 HWND 发起缩放拖拽。
    document.addEventListener('mousedown', function (e) {
        if (e.button !== 0) return;
        const target = e.target;
        if (!target || typeof target.closest !== 'function') return;
        const handle = target.closest('[data-window-resize]');
        if (!handle) return;
        const dir = handle.getAttribute('data-window-resize');
        if (!dir) return;
        e.preventDefault();
        e.stopPropagation();
        invoke('plugin:window|start_resize_drag', { direction: dir }).catch(function () {});
    }, true);

    // ── 无边框窗口拖拽区域（data-tauri-drag-region 兼容）──
    // Tauri 原生处理该属性；这里在捕获阶段模拟：按住非交互区域拖动窗口，
    // 双击切换最大化 / 还原；按钮、链接、输入框不触发。
    document.addEventListener('mousedown', function (e) {
        if (e.button !== 0 || e.detail > 1) return;
        const target = e.target;
        if (!target || typeof target.closest !== 'function') return;
        const region = target.closest('[data-tauri-drag-region]');
        if (!region) return;
        if (target.closest('button, a, input, select, textarea, [data-no-drag]')) return;
        e.preventDefault();
        invoke('plugin:window|start_dragging').catch(function () {});
    }, true);

    document.addEventListener('dblclick', function (e) {
        const target = e.target;
        if (!target || typeof target.closest !== 'function') return;
        const region = target.closest('[data-tauri-drag-region]');
        if (!region) return;
        if (target.closest('button, a, input, select, textarea, [data-no-drag]')) return;
        invoke('plugin:window|is_maximized')
            .then(function (max) {
                document.body.classList.toggle('window-maximized', !max);
                return invoke(max ? 'plugin:window|unmaximize' : 'plugin:window|maximize');
            })
            .catch(function () {});
    }, true);
})();
