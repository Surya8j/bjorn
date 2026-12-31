/* extension-esm.js — GNOME Shell 45+ Thin Compositor Bridge for bjorn-agent */
/* Connects to $XDG_RUNTIME_DIR/bjorn.sock for all detection, session parsing, and logging. */

import GObject from 'gi://GObject';
import St from 'gi://St';
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Meta from 'gi://Meta';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

const SCREENSHOT_WM_CLASSES = [
    'gnome-screenshot', 'flameshot', 'shutter', 'spectacle',
    'ksnip', 'peek', 'kazam', 'obs', 'simplescreenrecorder',
    'kooha', 'xfce4-screenshooter', 'mate-screenshot',
];

const BROWSER_WM_CLASSES = [
    'google-chrome', 'chromium', 'firefox', 'brave-browser',
    'microsoft-edge', 'vivaldi', 'opera', 'zen', 'librewolf',
];

const PIP_WM_CLASSES = ['toolkit', 'picture-in-picture'];

const BjornIndicator = GObject.registerClass(
class BjornIndicator extends PanelMenu.Button {

    _init() {
        super._init(0.0, 'bjorn');

        this._warningDuration = 5;
        this._dismissTimeoutId = null;
        this._windowSignalId = null;
        this._focusWindowSignalId = null;
        this._trackedWindowSignals = new Map();
        this._dbusWatchId = null;
        this._portalWatchId = null;
        this._screencastWatchId = null;
        this._selectionSignalId = null;
        this._pollId = null;
        this._blockOverlays = [];
        this._blockMessage = '';
        this._monitorsChangedId = null;
        this._isWarning = false;
        this._inFlight = false;
        this._dndPending = false;
        this._wasDragging = false;
        this._dragStartX = 0;
        this._dragStartY = 0;
        this._deferredWinCheck = false;
        this._deferredClipCheck = false;
        this._dragWatchId = null;
        this._dndDropDelayId = null;

        this._box = new St.BoxLayout({style_class: 'panel-status-menu-box'});
        this._icon = new St.Label({
            text: ':)',
            y_align: Clutter.ActorAlign.CENTER,
            style: 'font-weight: bold; font-size: 14px; color: #aaaaaa;',
        });
        this._box.add_child(this._icon);
        this.add_child(this._box);

        this._startWindowHooks();
        this._startScreenshotHooks();
        this._startDragWatcher();
        this._pollId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
            this._sendWindows();
            return GLib.SOURCE_CONTINUE;
        });
        this._sendWindows();
    }

    _getSocketPath() {
        const rt = GLib.get_user_runtime_dir();
        return GLib.build_filenamev([rt, 'bjorn.sock']);
    }

    _isPointerDragging() {
        try {
            const [, , mods] = global.get_pointer();
            const mask = Clutter.ModifierType.BUTTON1_MASK |
                         Clutter.ModifierType.BUTTON2_MASK |
                         Clutter.ModifierType.BUTTON3_MASK;
            return (mods & mask) !== 0;
        } catch (_e) {
            return false;
        }
    }

    _sendToAgent(payloadObj, callback) {
        if (this._inFlight && payloadObj.type === 'windows') return;
        try {
            const sockPath = this._getSocketPath();
            if (!Gio.File.new_for_path(sockPath).query_exists(null)) return;

            if (payloadObj.type === 'windows') this._inFlight = true;
            const client = new Gio.SocketClient();
            const addr = Gio.UnixSocketAddress.new(sockPath);
            client.connect_async(addr, null, (src, res) => {
                let conn = null;
                try {
                    conn = src.connect_finish(res);
                    const out = conn.get_output_stream();
                    const msg = JSON.stringify(payloadObj) + '\n';
                    out.write_all(msg, null);
                    out.flush(null);

                    const din = new Gio.DataInputStream({base_stream: conn.get_input_stream()});
                    din.read_line_async(GLib.PRIORITY_DEFAULT, null, (dsrc, dres) => {
                        try {
                            const [line] = dsrc.read_line_finish_utf8(dres);
                            try { conn.close(null); } catch (_e) { }
                            if (payloadObj.type === 'windows') this._inFlight = false;
                            if (line && callback) {
                                callback(JSON.parse(line));
                            }
                        } catch (_e) {
                            try { conn.close(null); } catch (_e2) { }
                            if (payloadObj.type === 'windows') this._inFlight = false;
                        }
                    });
                } catch (_e) {
                    if (conn) {
                        try { conn.close(null); } catch (_e2) { }
                    }
                    if (payloadObj.type === 'windows') this._inFlight = false;
                }
            });
        } catch (_e) {
            if (payloadObj.type === 'windows') this._inFlight = false;
        }
    }

    _collectVisibleWindows() {
        const out = [];
        const actors = global.get_window_actors();
        const activeWorkspace = global.workspace_manager.get_active_workspace();
        const occludedMonitors = new Set();

        // Iterate top-to-bottom (stacking order) so maximized/fullscreen windows occlude windows underneath on the same monitor
        for (let i = actors.length - 1; i >= 0; i--) {
            const mw = actors[i].get_meta_window();
            if (!mw) continue;
            if (!mw.is_on_all_workspaces() && mw.get_workspace() !== activeWorkspace) continue;
            if (mw.minimized) continue;
            if (mw.get_window_type && mw.get_window_type() !== Meta.WindowType.NORMAL && mw.get_window_type() !== Meta.WindowType.DIALOG) continue;

            const wmClass = (mw.get_wm_class() || '').toLowerCase();
            if (!this._isBrowserWindow(mw) && SCREENSHOT_WM_CLASSES.some(s => wmClass.indexOf(s) !== -1)) continue;

            const mon = mw.get_monitor ? mw.get_monitor() : 0;
            if (occludedMonitors.has(mon)) continue;

            out.push({
                id: String(mw.get_stable_sequence()),
                wm_class: mw.get_wm_class() || '',
                title: mw.get_title() || '',
                focused: Boolean(mw.has_focus && mw.has_focus()),
            });

            let isMax = (mw.get_maximized && mw.get_maximized() === Meta.MaximizeFlags.BOTH) ||
                        (mw.is_fullscreen && mw.is_fullscreen());
            if (!isMax && mw.get_frame_rect) {
                try {
                    const rect = mw.get_frame_rect();
                    const monitors = Main.layoutManager.monitors || [];
                    const mGeom = monitors[mon];
                    if (rect && mGeom && mGeom.width > 0 && mGeom.height > 0) {
                        if (rect.width >= mGeom.width * 0.96 && rect.height >= mGeom.height * 0.92) {
                            isMax = true;
                        }
                    }
                } catch (_e) { }
            }
            if (isMax) {
                occludedMonitors.add(mon);
            }
        }
        return out;
    }

    _isBrowserWindow(mw) {
        const wmClass = (mw.get_wm_class() || '').toLowerCase();
        const title = (mw.get_title() || '').toLowerCase();
        if (BROWSER_WM_CLASSES.some(b => wmClass.indexOf(b) !== -1)) return true;
        if (PIP_WM_CLASSES.some(p => wmClass.indexOf(p) !== -1) && title.indexOf('picture-in-picture') !== -1) return true;
        return false;
    }

    _getWindowAtPointer(px, py) {
        const actors = global.get_window_actors();
        const activeWorkspace = global.workspace_manager.get_active_workspace();
        for (let i = actors.length - 1; i >= 0; i--) {
            const mw = actors[i].get_meta_window();
            if (!mw) continue;
            if (!mw.is_on_all_workspaces() && mw.get_workspace() !== activeWorkspace) continue;
            if (mw.minimized) continue;
            if (mw.get_window_type && mw.get_window_type() !== Meta.WindowType.NORMAL && mw.get_window_type() !== Meta.WindowType.DIALOG) continue;
            if (mw.get_frame_rect) {
                try {
                    const r = mw.get_frame_rect();
                    if (r && px >= r.x && px <= r.x + r.width && py >= r.y && py <= r.y + r.height) {
                        return mw;
                    }
                } catch (_e) { }
            }
        }
        return global.display.get_focus_window ? global.display.get_focus_window() : null;
    }

    _startDragWatcher() {
        if (this._dragWatchId) return;
        this._dragWatchId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 150, () => {
            const dragging = this._isPointerDragging();
            if (dragging && !this._wasDragging) {
                this._wasDragging = true;
                try {
                    const [sx, sy] = global.get_pointer();
                    this._dragStartX = sx;
                    this._dragStartY = sy;
                } catch (_e) {
                    this._dragStartX = 0;
                    this._dragStartY = 0;
                }
                this._sendToAgent({type: 'dnd_start'});
                return GLib.SOURCE_CONTINUE;
            }
            if (!dragging && (this._wasDragging || this._dndPending || this._deferredWinCheck || this._deferredClipCheck)) {
                const hadDrag = this._wasDragging || this._dndPending;
                const wasWin = this._deferredWinCheck;
                const wasClip = this._deferredClipCheck;
                this._wasDragging = false;
                this._dndPending = false;
                this._deferredWinCheck = false;
                this._deferredClipCheck = false;

                if (wasWin) {
                    this._sendWindows();
                }
                if (wasClip) {
                    try {
                        const selection = global.display.get_selection();
                        const mimeTypes = selection.get_mimetypes(Meta.SelectionType.SELECTION_CLIPBOARD) || [];
                        if (mimeTypes.some(m => m.startsWith('image/'))) {
                            this._sendScreenshot('clipboard_monitor', 'clipboard-image');
                        }
                    } catch (_e) { }
                }
                if (hadDrag) {
                    try {
                        const [ex, ey] = global.get_pointer();
                        const dx = ex - this._dragStartX;
                        const dy = ey - this._dragStartY;
                        const moved = Math.sqrt(dx * dx + dy * dy);
                        if (moved >= 30) {
                            const targetMw = this._getWindowAtPointer(ex, ey);
                            const targetWmClass = targetMw ? (targetMw.get_wm_class() || '') : '';
                            if (targetWmClass) {
                                if (this._dndDropDelayId) GLib.source_remove(this._dndDropDelayId);
                                this._dndDropDelayId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 150, () => {
                                    this._dndDropDelayId = null;
                                    this._sendToAgent({
                                        type: 'dnd_drop',
                                        source: 'drag_and_drop',
                                        tool: targetWmClass,
                                        windows: this._collectVisibleWindows(),
                                    }, resp => {
                                        if (resp && resp.warn) {
                                            this._showWarning();
                                        }
                                    });
                                    return GLib.SOURCE_REMOVE;
                                });
                            }
                        }
                    } catch (_e) { }
                }
            }
            return GLib.SOURCE_CONTINUE;
        });
    }

    _sendWindows() {
        // Never inspect windows or perform IPC while a mouse button is held (e.g. during drag-and-drop)
        if (this._isPointerDragging()) {
            this._deferredWinCheck = true;
            return;
        }

        this._sendToAgent({
            type: 'windows',
            windows: this._collectVisibleWindows(),
        }, resp => {
            if (!resp) return;

            if (resp.show_icon !== undefined) {
                if (resp.show_icon) this.show();
                else this.hide();
            }
            if (resp.warning_duration) {
                this._warningDuration = Number(resp.warning_duration) || 5;
            }
            if (resp.block) {
                this._showBlockOverlay(resp.message || 'This site is blocked by your organization.');
            } else {
                this._dismissBlockOverlay();
            }
            if (resp.warn) {
                this._showWarning();
            }
        });
    }

    _sendScreenshot(source, tool) {
        this._sendToAgent({
            type: 'screenshot',
            source,
            tool,
            windows: this._collectVisibleWindows(),
        }, resp => {
            if (resp && resp.warn) {
                this._showWarning();
            }
        });
    }

    _startWindowHooks() {
        const display = global.display;
        if (!this._windowSignalId) {
            this._windowSignalId = display.connect('window-created', (_d, mw) => {
                if (!mw) return;
                this._attachWindowSignals(mw);
                const wmClass = (mw.get_wm_class() || '').toLowerCase();
                const title = (mw.get_title() || '').toLowerCase();
                if (!this._isBrowserWindow(mw)) {
                    for (let i = 0; i < SCREENSHOT_WM_CLASSES.length; i++) {
                        if (wmClass.indexOf(SCREENSHOT_WM_CLASSES[i]) !== -1) {
                            this._sendScreenshot('window_monitor', SCREENSHOT_WM_CLASSES[i]);
                            break;
                        }
                    }
                }
                if (title.indexOf('print') !== -1 || title.indexOf('save page') !== -1 || title.indexOf('save as') !== -1) {
                    const parent = mw.get_transient_for();
                    if (parent && this._isBrowserWindow(parent)) {
                        this._sendScreenshot('dialog_monitor', 'browser-dialog');
                    }
                }
                this._sendWindows();
            });
        }
        if (!this._focusWindowSignalId) {
            this._focusWindowSignalId = display.connect('notify::focus-window', () => {
                this._sendWindows();
            });
        }
        const actors = global.get_window_actors();
        for (let i = 0; i < actors.length; i++) {
            const mw = actors[i].get_meta_window();
            if (mw) this._attachWindowSignals(mw);
        }
    }

    _attachWindowSignals(mw) {
        const seq = mw.get_stable_sequence();
        if (this._trackedWindowSignals.has(seq)) return;
        const titleSigId = mw.connect('notify::title', () => this._sendWindows());
        const unmanageSigId = mw.connect('unmanaged', () => this._trackedWindowSignals.delete(seq));
        this._trackedWindowSignals.set(seq, {mw, titleSigId, unmanageSigId});
    }

    _startScreenshotHooks() {
        try {
            const bus = Gio.DBus.session;
            this._dbusWatchId = bus.signal_subscribe(
                null, 'org.gnome.Shell.Screenshot', null,
                '/org/gnome/Shell/Screenshot', null, Gio.DBusSignalFlags.NONE,
                () => this._sendScreenshot('dbus_screenshot', 'gnome-shell-screenshot')
            );
            this._portalWatchId = bus.signal_subscribe(
                null, 'org.freedesktop.portal.Request', 'Response',
                null, null, Gio.DBusSignalFlags.NONE,
                (_conn, _sender, _path, _iface, _sig, params) => {
                    try {
                        if (!params) return;
                        const [respCode, results] = params.deep_unpack ? params.deep_unpack() : params.recursiveUnpack();
                        if (respCode !== 0 || !results || !results.uri) return;
                        const uriVal = results.uri.deep_unpack ? results.uri.deep_unpack() : String(results.uri);
                        if (typeof uriVal === 'string' && uriVal.indexOf('file://') === 0) {
                            this._sendScreenshot('xdg_portal', 'portal-screenshot');
                        }
                    } catch (_e) { }
                }
            );
            this._screencastWatchId = bus.signal_subscribe(
                null, 'org.gnome.Shell.Screencast', null,
                '/org/gnome/Shell/Screencast', null, Gio.DBusSignalFlags.NONE,
                () => this._sendScreenshot('dbus_screencast', 'gnome-shell-screencast')
            );
        } catch (_e) { }

        try {
            const selection = global.display.get_selection();
            this._selectionSignalId = selection.connect('owner-changed', (_sel, selType, _src) => {
                if (Meta.SelectionType && selType === Meta.SelectionType.SELECTION_DND) {
                    this._dndPending = true;
                    this._sendToAgent({type: 'dnd_start'});
                    return;
                }
                if (selType !== Meta.SelectionType.SELECTION_CLIPBOARD) return;
                if (this._isPointerDragging()) {
                    this._deferredClipCheck = true;
                    return;
                }
                try {
                    const mimeTypes = selection.get_mimetypes(selType) || [];
                    if (mimeTypes.some(m => m.startsWith('image/'))) {
                        this._sendScreenshot('clipboard_monitor', 'clipboard-image');
                    }
                } catch (_e) { }
            });
        } catch (_e) { }
    }

    _showWarning() {
        this._isWarning = true;
        this._icon.set_text(':(');
        this._icon.set_style('font-weight: bold; font-size: 14px; color: #ff3333;');
        if (this._dismissTimeoutId) {
            GLib.source_remove(this._dismissTimeoutId);
            this._dismissTimeoutId = null;
        }
        this._dismissTimeoutId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, this._warningDuration, () => {
            this._isWarning = false;
            this._icon.set_text(':)');
            this._icon.set_style('font-weight: bold; font-size: 14px; color: #aaaaaa;');
            this._dismissTimeoutId = null;
            return GLib.SOURCE_REMOVE;
        });
    }

    _showBlockOverlay(msg) {
        if (this._blockOverlays.length > 0 && this._blockMessage === msg) return;
        this._dismissBlockOverlay();
        this._blockMessage = msg;

        const monitors = Main.layoutManager.monitors || [];
        const targets = monitors.length > 0
            ? monitors
            : [{x: 0, y: 0, width: global.stage.width, height: global.stage.height}];

        for (let i = 0; i < targets.length; i++) {
            const m = targets[i];
            const overlay = new St.Widget({
                style: 'background-color: rgba(15, 15, 20, 0.98);',
                reactive: true,
                x: m.x,
                y: m.y,
                width: m.width,
                height: m.height,
            });
            const vbox = new St.BoxLayout({
                vertical: true,
                x_align: Clutter.ActorAlign.CENTER,
                y_align: Clutter.ActorAlign.CENTER,
                width: m.width,
                height: m.height,
            });
            vbox.add_child(new St.Label({
                text: 'Access Blocked',
                style: 'font-size: 32px; font-weight: bold; color: #ff4444; margin-bottom: 16px;',
                x_align: Clutter.ActorAlign.CENTER,
            }));
            vbox.add_child(new St.Label({
                text: msg,
                style: 'font-size: 18px; color: #cccccc; margin-bottom: 24px;',
                x_align: Clutter.ActorAlign.CENTER,
            }));
            vbox.add_child(new St.Label({
                text: 'Press Ctrl + W to close the blocked tab.',
                style: 'font-size: 15px; color: #999999;',
                x_align: Clutter.ActorAlign.CENTER,
            }));
            overlay.add_child(vbox);
            Main.layoutManager.addChrome(overlay, {affectsInputRegion: true, trackFullscreen: false});
            this._blockOverlays.push(overlay);
        }

        if (!this._monitorsChangedId) {
            this._monitorsChangedId = Main.layoutManager.connect('monitors-changed', () => {
                if (this._blockOverlays.length > 0) {
                    const currentMsg = this._blockMessage;
                    this._dismissBlockOverlay();
                    this._showBlockOverlay(currentMsg);
                }
            });
        }
    }

    _dismissBlockOverlay() {
        if (this._monitorsChangedId) {
            try { Main.layoutManager.disconnect(this._monitorsChangedId); } catch (_e) { }
            this._monitorsChangedId = null;
        }
        for (let i = 0; i < this._blockOverlays.length; i++) {
            const overlay = this._blockOverlays[i];
            try { Main.layoutManager.removeChrome(overlay); } catch (_e) { }
            try { overlay.destroy(); } catch (_e) { }
        }
        this._blockOverlays = [];
        this._blockMessage = '';
    }

    destroy() {
        if (this._pollId) GLib.source_remove(this._pollId);
        if (this._dragWatchId) GLib.source_remove(this._dragWatchId);
        if (this._dndDropDelayId) GLib.source_remove(this._dndDropDelayId);
        if (this._dismissTimeoutId) GLib.source_remove(this._dismissTimeoutId);
        if (this._windowSignalId) global.display.disconnect(this._windowSignalId);
        if (this._focusWindowSignalId) global.display.disconnect(this._focusWindowSignalId);
        for (const [, rec] of this._trackedWindowSignals.entries()) {
            try { rec.mw.disconnect(rec.titleSigId); } catch (_e) { }
            try { rec.mw.disconnect(rec.unmanageSigId); } catch (_e) { }
        }
        this._trackedWindowSignals.clear();
        if (this._dbusWatchId) Gio.DBus.session.signal_unsubscribe(this._dbusWatchId);
        if (this._portalWatchId) Gio.DBus.session.signal_unsubscribe(this._portalWatchId);
        if (this._screencastWatchId) Gio.DBus.session.signal_unsubscribe(this._screencastWatchId);
        if (this._selectionSignalId) global.display.get_selection().disconnect(this._selectionSignalId);
        this._dismissBlockOverlay();
        super.destroy();
    }
});

export default class BjornExtension extends Extension {
    enable() {
        this._indicator = new BjornIndicator();
        Main.panel.addToStatusArea('bjorn-indicator', this._indicator);
    }

    disable() {
        if (this._indicator) {
            this._indicator.destroy();
            this._indicator = null;
        }
    }
}
