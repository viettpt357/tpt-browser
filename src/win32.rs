use std::path::{Path, PathBuf};
use std::time::Instant;

use tao::dpi::PhysicalSize;
use tao::event_loop::{EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::{EventLoopBuilderExtWindows, WindowExtWindows};
use tao::window::{Window, WindowId};

use tpt_browser::shortcuts::{
    claim_native_shortcut_dispatch, match_app_command, match_browser_shortcut,
};

use crate::{UserEvent, WindowEventKind};

const COPYDATA_OPEN_URL: usize = 0x5450_5431;
const MAX_COPYDATA_URL_BYTES: usize = 4096;

thread_local! {
    static SESSION_END_CALLBACK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

pub fn set_session_end_callback(cb: impl FnMut() + 'static) {
    SESSION_END_CALLBACK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(cb));
    });
}

fn validate_copydata_url_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > MAX_COPYDATA_URL_BYTES {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_string())
}

fn host_prop_wide() -> Vec<u16> {
    "TptBrowserHost\0".encode_utf16().collect()
}

pub struct SingleInstanceGuard(isize);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            extern "system" {
                fn CloseHandle(h_object: isize) -> i32;
            }
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

impl SingleInstanceGuard {
    /// Ensures only one normal (non-incognito) browser process owns `%LOCALAPPDATA%\TptBrowser`.
    /// Returns `None` if an active instance already exists and was notified/focused.
    pub fn acquire_or_forward(initial_url: Option<&str>) -> Option<Self> {
        const ERROR_ALREADY_EXISTS: u32 = 183;
        extern "system" {
            fn CreateMutexW(
                lp_mutex_attributes: *const std::ffi::c_void,
                b_initial_owner: i32,
                lp_name: *const u16,
            ) -> isize;
            fn GetLastError() -> u32;
            fn CloseHandle(h_object: isize) -> i32;
        }
        let name: Vec<u16> = "Local\\TptBrowser.SingleInstance.Mutex\0"
            .encode_utf16()
            .collect();
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle == 0 {
            return Some(Self(0));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            for _ in 0..8 {
                if forward_to_existing_host(initial_url) {
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            unsafe {
                let _ = CloseHandle(handle);
            }
            return None;
        }
        Some(Self(handle))
    }
}

fn find_existing_host_hwnd() -> Option<isize> {
    extern "system" {
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn GetPropW(hwnd: isize, lp_string: *const u16) -> isize;
    }

    struct EnumState {
        prop: Vec<u16>,
        found: isize,
    }

    unsafe extern "system" fn enum_proc(hwnd: isize, lparam: isize) -> i32 {
        let st = &mut *(lparam as *mut EnumState);
        if GetPropW(hwnd, st.prop.as_ptr()) == 1 {
            st.found = hwnd;
            return 0;
        }
        1
    }

    let mut state = EnumState {
        prop: host_prop_wide(),
        found: 0,
    };
    unsafe {
        EnumWindows(enum_proc, (&mut state as *mut EnumState) as isize);
    }
    (state.found != 0).then_some(state.found)
}

fn forward_to_existing_host(initial_url: Option<&str>) -> bool {
    const SW_RESTORE: i32 = 9;
    const WM_COPYDATA: u32 = 0x004A;
    #[repr(C)]
    struct CopyDataStruct {
        dw_data: usize,
        cb_data: u32,
        lp_data: *const u8,
    }
    extern "system" {
        fn IsIconic(hwnd: isize) -> i32;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    }

    let Some(hwnd) = find_existing_host_hwnd() else {
        return false;
    };
    unsafe {
        if IsIconic(hwnd) != 0 {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
        if let Some(url) = initial_url {
            let bytes = url.as_bytes();
            if !bytes.is_empty() && bytes.len() <= MAX_COPYDATA_URL_BYTES {
                let cds = CopyDataStruct {
                    dw_data: COPYDATA_OPEN_URL,
                    cb_data: bytes.len() as u32,
                    lp_data: bytes.as_ptr(),
                };
                let _ = SendMessageW(
                    hwnd,
                    WM_COPYDATA,
                    0,
                    (&cds as *const CopyDataStruct) as isize,
                );
            }
        }
    }
    true
}

pub fn send_window_to_bottom(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    extern "system" {
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }
    const HWND_BOTTOM: isize = 1;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_BOTTOM,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

pub fn mark_host_window(window: &Window) {
    extern "system" {
        fn SetPropW(hwnd: isize, lp_string: *const u16, h_data: isize) -> i32;
    }
    let prop = host_prop_wide();
    unsafe {
        let _ = SetPropW(window.hwnd(), prop.as_ptr(), 1);
    }
}

pub fn apply_embedded_window_icon(window: &Window) {
    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x0000_8000;
    const LR_DEFAULTSIZE: u32 = 0x0000_0040;
    const WM_SETICON: u32 = 0x0080;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;
    extern "system" {
        fn GetModuleHandleW(module_name: *const u16) -> isize;
        fn LoadImageW(
            hinst: isize,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            fu_load: u32,
        ) -> isize;
        fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    }
    let hwnd = window.hwnd();
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        if hinst == 0 {
            return;
        }
        // Resource ID 1 matches `1 ICON "icon.ico"` in src/ui/app.rc.
        let res_id = std::ptr::without_provenance::<u16>(1);
        let big = LoadImageW(hinst, res_id, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED);
        if big != 0 {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, big);
        }
        let small = LoadImageW(hinst, res_id, IMAGE_ICON, 16, 16, LR_DEFAULTSIZE | LR_SHARED);
        if small != 0 {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, small);
        }
    }
}

pub fn ensure_parent_clip_children(window: &Window) {
    const GWL_STYLE: i32 = -16;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
    }
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const std::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    let hwnd = window.hwnd();
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let target = style | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
        if style != target {
            SetWindowLongPtrW(hwnd, GWL_STYLE, target);
        }
        let dark_mode: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_mode as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let border_none: u32 = DWMWA_COLOR_NONE;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&border_none as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

pub fn should_skip_translate_message(
    msg: u32,
    wparam: usize,
    ctrl: bool,
    alt: bool,
    shift: bool,
) -> bool {
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;
    const WM_SYSKEYDOWN: u32 = 0x0104;
    const WM_SYSKEYUP: u32 = 0x0105;
    matches!(msg, WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP)
        && match_browser_shortcut(wparam as u32, ctrl, alt, shift).is_some()
}

pub fn host_window_char_response(msg: u32, wparam: usize) -> Option<isize> {
    const WM_CHAR: u32 = 0x0102;
    const WM_DEADCHAR: u32 = 0x0103;
    const WM_SYSCHAR: u32 = 0x0106;
    const WM_SYSDEADCHAR: u32 = 0x0107;
    const WM_MENUCHAR: u32 = 0x0120;
    const MNC_CLOSE: isize = 2;

    match msg {
        WM_MENUCHAR => Some(MNC_CLOSE << 16),
        // Preserve Alt+Space (0x20) so the standard Windows window system menu still works.
        WM_SYSCHAR if wparam == 0x20 => None,
        WM_CHAR | WM_DEADCHAR | WM_SYSCHAR | WM_SYSDEADCHAR => Some(0),
        _ => None,
    }
}

/// Bypasses `TranslateMessage` for browser shortcuts so Win32 never synthesizes
/// unhandled `WM_CHAR`/`WM_SYSCHAR` control characters that trigger `MessageBeep`.
pub fn install_event_loop_msg_hook(builder: &mut EventLoopBuilder<UserEvent>) {
    #[repr(C)]
    struct WinPoint {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct WinMsg {
        hwnd: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: WinPoint,
    }
    const VK_SHIFT: i32 = 0x10;
    const VK_CONTROL: i32 = 0x11;
    const VK_MENU: i32 = 0x12;
    extern "system" {
        fn GetKeyState(n_virt_key: i32) -> i16;
        fn DispatchMessageW(lp_msg: *const WinMsg) -> isize;
    }

    builder.with_msg_hook(|raw_msg| {
        if raw_msg.is_null() {
            return false;
        }
        unsafe {
            let msg = &*(raw_msg as *const WinMsg);
            let (ctrl, alt, shift) = (
                GetKeyState(VK_CONTROL) < 0,
                GetKeyState(VK_MENU) < 0,
                GetKeyState(VK_SHIFT) < 0,
            );
            if should_skip_translate_message(msg.message, msg.wparam, ctrl, alt, shift) {
                let _ = DispatchMessageW(msg);
                return true;
            }
        }
        false
    });
}

const ATTACHED_TAB_DRAG_TIMER_ID: usize = 0x5450_5401;

pub fn install_window_subclass(window: &Window, proxy: EventLoopProxy<UserEvent>) {
    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    struct NccalcsizeParams {
        rgrc: [WinRect; 3],
        lppos: *mut std::ffi::c_void,
    }
    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: WinRect,
        rc_work: WinRect,
        dw_flags: u32,
    }
    #[repr(C)]
    struct AppBarData {
        cb_size: u32,
        hwnd: isize,
        u_callback_message: u32,
        u_edge: u32,
        rc: WinRect,
        l_param: isize,
    }
    #[repr(C)]
    struct CopyDataStruct {
        dw_data: usize,
        cb_data: u32,
        lp_data: *const u8,
    }

    struct SubclassState {
        window_id: WindowId,
        proxy: EventLoopProxy<UserEvent>,
        was_moving: std::cell::Cell<bool>,
        last_move_cursor: std::cell::Cell<(i32, i32)>,
    }

    const WM_ACTIVATE: u32 = 0x0006;
    const WA_ACTIVE: usize = 1;
    const WM_QUERYENDSESSION: u32 = 0x0011;
    const WM_ENDSESSION: u32 = 0x0016;
    const WM_COPYDATA: u32 = 0x004A;
    const WM_NCDESTROY: u32 = 0x0082;
    const WM_NCCALCSIZE: u32 = 0x0083;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;
    const WM_SYSKEYDOWN: u32 = 0x0104;
    const WM_SYSKEYUP: u32 = 0x0105;
    const WM_TIMER: u32 = 0x0113;
    const WM_SIZING: u32 = 0x0214;
    const WM_MOVING: u32 = 0x0216;
    const WM_ENTERSIZEMOVE: u32 = 0x0231;
    const WM_EXITSIZEMOVE: u32 = 0x0232;
    const WM_APPCOMMAND: u32 = 0x0319;
    const VK_SHIFT: i32 = 0x10;
    const VK_CONTROL: i32 = 0x11;
    const VK_MENU: i32 = 0x12;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    const ABM_GETAUTOHIDEBAR: u32 = 0x0000_0007;
    const ABE_LEFT: u32 = 0;
    const ABE_TOP: u32 = 1;
    const ABE_RIGHT: u32 = 2;
    const ABE_BOTTOM: u32 = 3;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    extern "system" {
        fn GetKeyState(n_virt_key: i32) -> i16;
        fn IsZoomed(hwnd: isize) -> i32;
        fn MonitorFromRect(lprc: *const WinRect, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn RemovePropW(hwnd: isize, lp_string: *const u16) -> isize;
        fn IsWindow(hwnd: isize) -> i32;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHAppBarMessage(dw_message: u32, p_data: *mut AppBarData) -> usize;
    }
    #[link(name = "comctl32")]
    extern "system" {
        fn SetWindowSubclass(
            hwnd: isize,
            pfn_subclass: unsafe extern "system" fn(
                isize,
                u32,
                usize,
                isize,
                usize,
                usize,
            ) -> isize,
            uid_subclass: usize,
            dw_ref_data: usize,
        ) -> i32;
        fn RemoveWindowSubclass(
            hwnd: isize,
            pfn_subclass: unsafe extern "system" fn(
                isize,
                u32,
                usize,
                isize,
                usize,
                usize,
            ) -> isize,
            uid_subclass: usize,
        ) -> i32;
        fn DefSubclassProc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    }

    unsafe extern "system" fn subclass_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
        _uid_subclass: usize,
        dw_ref_data: usize,
    ) -> isize {
        if msg == WM_QUERYENDSESSION {
            return 1;
        }
        if msg == WM_ENDSESSION && wparam != 0 {
            SESSION_END_CALLBACK.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut() {
                    if let Some(cb) = guard.as_mut() {
                        cb();
                    }
                }
            });
            if IsWindow(hwnd) == 0 {
                return 0;
            }
            return DefSubclassProc(hwnd, msg, wparam, lparam);
        }
        if msg == WM_COPYDATA && lparam != 0 && dw_ref_data != 0 {
            let cds = &*(lparam as *const CopyDataStruct);
            if cds.dw_data == COPYDATA_OPEN_URL
                && !cds.lp_data.is_null()
                && cds.cb_data > 0
                && (cds.cb_data as usize) <= MAX_COPYDATA_URL_BYTES
            {
                let slice = std::slice::from_raw_parts(cds.lp_data, cds.cb_data as usize);
                if let Some(url) = validate_copydata_url_bytes(slice) {
                    let state = &*(dw_ref_data as *const SubclassState);
                    let _ = state.proxy.send_event(UserEvent::OpenExternalUrl(url));
                }
                return 1;
            }
        }
        if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN || msg == WM_KEYUP || msg == WM_SYSKEYUP)
            && dw_ref_data != 0
        {
            let (ctrl, alt, shift) = (
                GetKeyState(VK_CONTROL) < 0,
                GetKeyState(VK_MENU) < 0,
                GetKeyState(VK_SHIFT) < 0,
            );
            if let Some(action) = match_browser_shortcut(wparam as u32, ctrl, alt, shift) {
                if msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN {
                    let is_repeat = (lparam & (1isize << 30)) != 0;
                    if claim_native_shortcut_dispatch(action, is_repeat) {
                        let state = &*(dw_ref_data as *const SubclassState);
                        let _ = state.proxy.send_event(UserEvent::Window {
                            window_id: state.window_id,
                            kind: WindowEventKind::Shortcut {
                                action: action.to_string(),
                                queued_at: Instant::now(),
                            },
                        });
                    }
                }
                return 0;
            }
        }
        if msg == WM_APPCOMMAND && dw_ref_data != 0 {
            if let Some(action) = match_app_command(lparam) {
                if claim_native_shortcut_dispatch(action, false) {
                    let state = &*(dw_ref_data as *const SubclassState);
                    let _ = state.proxy.send_event(UserEvent::Window {
                        window_id: state.window_id,
                        kind: WindowEventKind::Shortcut {
                            action: action.to_string(),
                            queued_at: Instant::now(),
                        },
                    });
                }
                return 1;
            }
        }
        if let Some(ret) = host_window_char_response(msg, wparam) {
            return ret;
        }
        if msg == WM_ACTIVATE && dw_ref_data != 0 {
            let restore_target = if (wparam & 0xFFFF) == WA_ACTIVE {
                let state = &*(dw_ref_data as *const SubclassState);
                Some((state.proxy.clone(), state.window_id))
            } else {
                None
            };
            let ret = DefSubclassProc(hwnd, msg, wparam, lparam);
            if let Some((proxy, window_id)) = restore_target {
                if IsWindow(hwnd) != 0 {
                    let _ = proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::RestoreWebviewFocus,
                    });
                }
            }
            return ret;
        }
        if msg == WM_NCCALCSIZE && wparam != 0 && lparam != 0 && IsZoomed(hwnd) != 0 {
            let params = &mut *(lparam as *mut NccalcsizeParams);
            let hmon = MonitorFromRect(&params.rgrc[0], MONITOR_DEFAULTTONEAREST);
            let mut mi = MonitorInfo {
                cb_size: std::mem::size_of::<MonitorInfo>() as u32,
                rc_monitor: WinRect::default(),
                rc_work: WinRect::default(),
                dw_flags: 0,
            };
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                let mut rect = mi.rc_work;
                let has_autohide = |edge: u32| -> bool {
                    let mut abd = AppBarData {
                        cb_size: std::mem::size_of::<AppBarData>() as u32,
                        hwnd: 0,
                        u_callback_message: 0,
                        u_edge: edge,
                        rc: WinRect::default(),
                        l_param: 0,
                    };
                    SHAppBarMessage(ABM_GETAUTOHIDEBAR, &mut abd) != 0
                };
                if has_autohide(ABE_BOTTOM) {
                    rect.bottom -= 1;
                }
                if has_autohide(ABE_LEFT) {
                    rect.left += 1;
                }
                if has_autohide(ABE_TOP) {
                    rect.top += 1;
                }
                if has_autohide(ABE_RIGHT) {
                    rect.right -= 1;
                }
                params.rgrc[0] = rect;
                return 0;
            }
        }
        if msg == WM_TIMER && wparam == ATTACHED_TAB_DRAG_TIMER_ID && dw_ref_data != 0 {
            let state = &*(dw_ref_data as *const SubclassState);
            let _ = state
                .proxy
                .send_event(UserEvent::AttachedTabDragTick(state.window_id));
            return 0;
        }
        if (msg == WM_ENTERSIZEMOVE || msg == WM_SIZING) && dw_ref_data != 0 {
            let state = &*(dw_ref_data as *const SubclassState);
            state.was_moving.set(false);
            state.last_move_cursor.set((i32::MIN, i32::MIN));
        } else if msg == WM_MOVING && dw_ref_data != 0 {
            let state = &*(dw_ref_data as *const SubclassState);
            state.was_moving.set(true);
            if let Some(pt) = cursor_screen_pos() {
                if state.last_move_cursor.replace(pt) != pt {
                    let _ = state.proxy.send_event(UserEvent::WindowMoving(state.window_id));
                }
            }
        } else if msg == WM_EXITSIZEMOVE && dw_ref_data != 0 {
            let (proxy, window_id) = {
                let state = &*(dw_ref_data as *const SubclassState);
                state.last_move_cursor.set((i32::MIN, i32::MIN));
                state.was_moving.set(false);
                (state.proxy.clone(), state.window_id)
            };
            let ret = DefSubclassProc(hwnd, msg, wparam, lparam);
            if IsWindow(hwnd) != 0 {
                let _ = proxy.send_event(UserEvent::WindowMoveFinished(window_id));
            }
            return ret;
        }
        if msg == WM_NCDESTROY {
            let prop = host_prop_wide();
            let _ = RemovePropW(hwnd, prop.as_ptr());
            let _ = RemoveWindowSubclass(hwnd, subclass_proc, 1);
            let ret = DefSubclassProc(hwnd, msg, wparam, lparam);
            if dw_ref_data != 0 {
                drop(Box::from_raw(dw_ref_data as *mut SubclassState));
            }
            return ret;
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }

    let hwnd = window.hwnd();
    let ref_data = Box::into_raw(Box::new(SubclassState {
        window_id: window.id(),
        proxy,
        was_moving: std::cell::Cell::new(false),
        last_move_cursor: std::cell::Cell::new((i32::MIN, i32::MIN)),
    })) as usize;
    unsafe {
        if SetWindowSubclass(hwnd, subclass_proc, 1, ref_data) == 0 {
            drop(Box::from_raw(ref_data as *mut SubclassState));
            return;
        }
        SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

pub fn is_non_default_desktop() -> bool {
    const UOI_NAME: i32 = 2;
    extern "system" {
        fn GetCurrentThreadId() -> u32;
        fn GetThreadDesktop(thread_id: u32) -> isize;
        fn GetUserObjectInformationW(
            obj: isize,
            index: i32,
            info: *mut u16,
            len: u32,
            needed: *mut u32,
        ) -> i32;
    }
    unsafe {
        let desk = GetThreadDesktop(GetCurrentThreadId());
        if desk == 0 {
            return false;
        }
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = GetUserObjectInformationW(
            desk,
            UOI_NAME,
            buf.as_mut_ptr(),
            (buf.len() * 2) as u32,
            &mut needed,
        );
        if ok == 0 {
            return false;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..len]);
        !name.eq_ignore_ascii_case("Default")
    }
}

/// Real client-area size of the parent window in physical pixels.
/// `tao::Window::inner_size()` subtracts the 1px "undecorated shadow" inset, which left an
/// uncovered strip on the right/bottom edges; children must cover the full client rect.
pub fn client_size_px(window: &Window) -> (i32, i32) {
    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    extern "system" {
        fn GetClientRect(hwnd: isize, rect: *mut WinRect) -> i32;
    }
    let mut rc = WinRect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetClientRect(window.hwnd(), &mut rc) } != 0 {
        ((rc.right - rc.left).max(0), (rc.bottom - rc.top).max(0))
    } else {
        let s: PhysicalSize<u32> = window.inner_size();
        (s.width as i32, s.height as i32)
    }
}

pub fn format_external_protocol_prompt(requesting_origin: &str, raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let scheme = trimmed
        .split_once(':')
        .map(|(s, _)| s)
        .unwrap_or("external");
    let origin = requesting_origin
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect::<String>();
    let origin_label = if origin.is_empty() {
        "An unknown page".to_string()
    } else {
        origin
    };
    let preview: String = if trimmed.chars().count() > 240 {
        format!("{}...", trimmed.chars().take(240).collect::<String>())
    } else {
        trimmed.to_string()
    };
    Some(format!(
        "{origin_label} wants to open an external application ({scheme}:).\n\n{preview}\n\nOpen this link?"
    ))
}

pub fn confirm_external_protocol_launch(requesting_origin: &str, raw_url: &str) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_YESNO,
    };
    use windows_core::{w, HSTRING};

    let Some(body) = format_external_protocol_prompt(requesting_origin, raw_url) else {
        return false;
    };
    let hbody = HSTRING::from(body);
    let result = unsafe {
        MessageBoxW(
            None,
            &hbody,
            w!("Open external application?"),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND,
        )
    };
    result == IDYES
}

pub fn shell_open_path(path: &Path) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows_core::{w, HSTRING};

    let Some(raw) = path.to_str() else {
        return;
    };
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return;
    }
    let hpath = HSTRING::from(raw);
    // SAFETY: `hpath` and the literal verb `"open"` are valid null-terminated UTF-16 strings
    // living for the duration of the synchronous `ShellExecuteW` call.
    unsafe {
        let _ = ShellExecuteW(None, w!("open"), &hpath, None, None, SW_SHOWNORMAL);
    }
}

fn explorer_executable_path() -> Option<PathBuf> {
    ["SystemRoot", "WINDIR"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|root| PathBuf::from(root).join("explorer.exe"))
        .find(|candidate| candidate.is_file())
}

pub fn reveal_file_in_explorer(path: &Path) {
    use std::os::windows::process::CommandExt;

    if !path.is_file() {
        return;
    }
    let Some(raw) = path.to_str() else {
        return;
    };
    if raw.contains('"') || raw.chars().any(|c| c.is_control()) {
        return;
    }
    let Some(explorer) = explorer_executable_path() else {
        return;
    };
    let _ = std::process::Command::new(explorer)
        .raw_arg(format!("/select,\"{raw}\""))
        .spawn();
}

pub fn user_downloads_dir() -> Option<PathBuf> {
    use windows::Win32::UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath, KNOWN_FOLDER_FLAG};

    if let Ok(pwstr) =
        unsafe { SHGetKnownFolderPath(&FOLDERID_Downloads, KNOWN_FOLDER_FLAG(0), None) }
    {
        if !pwstr.is_null() {
            let p = PathBuf::from(webview2_com::take_pwstr(pwstr));
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    std::env::var_os("USERPROFILE")
        .map(|home| PathBuf::from(home).join("Downloads"))
        .filter(|p| p.is_dir())
}

struct ComStaGuard(bool);

impl ComStaGuard {
    fn enter() -> Self {
        use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        Self(hr.is_ok())
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.0 {
            use windows::Win32::System::Com::CoUninitialize;
            unsafe { CoUninitialize() };
        }
    }
}

pub fn pick_folder_dialog(owner_hwnd: Option<isize>) -> Option<String> {
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST,
        FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
    };

    let _com = ComStaGuard::enter();
    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(
                opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR,
            )
            .ok()?;
        let owner = owner_hwnd.map(|h| windows::Win32::Foundation::HWND(h as *mut _));
        if dialog.Show(owner).is_err() {
            return None;
        }
        let item = dialog.GetResult().ok()?;
        let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        if pwstr.is_null() {
            return None;
        }
        let chosen = webview2_com::take_pwstr(pwstr);
        (!chosen.is_empty() && Path::new(&chosen).is_dir()).then_some(chosen)
    }
}

pub fn is_process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return false;
    }
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(handle) => {
                let mut exit_code: u32 = 0;
                let ok = GetExitCodeProcess(handle, &mut exit_code).is_ok();
                let _ = CloseHandle(handle);
                ok && exit_code == STILL_ACTIVE.0 as u32
            }
            Err(err) => err.code() == ERROR_ACCESS_DENIED.to_hresult(),
        }
    }
}

pub fn pick_extension_file_dialog(owner_hwnd: Option<isize>) -> Option<String> {
    pick_open_file_dialog(
        owner_hwnd,
        "Chrome Extensions (*.crx;*.zip)",
        "*.crx;*.zip",
    )
}

pub fn pick_open_file_dialog(
    owner_hwnd: Option<isize>,
    filter_name: &str,
    filter_spec: &str,
) -> Option<String> {
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR,
        SIGDN_FILESYSPATH,
    };
    use windows_core::{HSTRING, PCWSTR};

    let _com = ComStaGuard::enter();
    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_NOCHANGEDIR)
            .ok()?;
        let name_w = HSTRING::from(filter_name);
        let spec_w = HSTRING::from(filter_spec);
        let filters = [COMDLG_FILTERSPEC {
            pszName: PCWSTR(name_w.as_ptr()),
            pszSpec: PCWSTR(spec_w.as_ptr()),
        }];
        let _ = dialog.SetFileTypes(&filters);
        let owner = owner_hwnd.map(|h| windows::Win32::Foundation::HWND(h as *mut _));
        if dialog.Show(owner).is_err() {
            return None;
        }
        let item = dialog.GetResult().ok()?;
        let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        if pwstr.is_null() {
            return None;
        }
        let chosen = webview2_com::take_pwstr(pwstr);
        (!chosen.is_empty() && Path::new(&chosen).is_file()).then_some(chosen)
    }
}

pub fn pick_save_file_dialog(
    owner_hwnd: Option<isize>,
    default_name: &str,
    filter_name: &str,
    filter_spec: &str,
) -> Option<String> {
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FileSaveDialog, IFileSaveDialog, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_OVERWRITEPROMPT,
        SIGDN_FILESYSPATH,
    };
    use windows_core::{HSTRING, PCWSTR};

    let _com = ComStaGuard::enter();
    unsafe {
        let dialog: IFileSaveDialog =
            CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_NOCHANGEDIR)
            .ok()?;
        let name_w = HSTRING::from(filter_name);
        let spec_w = HSTRING::from(filter_spec);
        let filters = [COMDLG_FILTERSPEC {
            pszName: PCWSTR(name_w.as_ptr()),
            pszSpec: PCWSTR(spec_w.as_ptr()),
        }];
        let _ = dialog.SetFileTypes(&filters);
        let def_w = HSTRING::from(default_name);
        let _ = dialog.SetFileName(PCWSTR(def_w.as_ptr()));
        let owner = owner_hwnd.map(|h| windows::Win32::Foundation::HWND(h as *mut _));
        if dialog.Show(owner).is_err() {
            return None;
        }
        let item = dialog.GetResult().ok()?;
        let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        if pwstr.is_null() {
            return None;
        }
        let chosen = webview2_com::take_pwstr(pwstr);
        (!chosen.is_empty()).then_some(chosen)
    }
}

pub fn set_window_enabled(hwnd: isize, enabled: bool) {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
        use windows::Win32::UI::WindowsAndMessaging::SetForegroundWindow;
        let h = HWND(hwnd as *mut _);
        let _ = EnableWindow(h, enabled);
        if enabled {
            let _ = SetForegroundWindow(h);
        }
    }
}

pub fn harden_dll_search_path() -> bool {
    use windows::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_core::w;

    // Remove the current working directory from the legacy search path and restrict
    // runtime LoadLibrary calls to System32.
    let _ = unsafe { SetDllDirectoryW(w!("")) };
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.is_ok()
}

pub fn set_process_app_user_model_id() {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
        use windows_core::w;
        let _ = unsafe { SetCurrentProcessExplicitAppUserModelID(w!("TptBrowser.Browser")) };
    }
}

fn alloc_clipboard_global(bytes: &[u8]) -> isize {
    const GMEM_MOVEABLE: u32 = 0x0002;
    extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
        fn GlobalLock(h_mem: isize) -> *mut u8;
        fn GlobalUnlock(h_mem: isize) -> i32;
        fn GlobalFree(h_mem: isize) -> isize;
    }
    if bytes.is_empty() {
        return 0;
    }
    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if hmem == 0 {
            return 0;
        }
        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            return 0;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        let _ = GlobalUnlock(hmem);
        hmem
    }
}

pub fn get_clipboard_sequence_number() -> u32 {
    extern "system" {
        fn GetClipboardSequenceNumber() -> u32;
    }
    unsafe { GetClipboardSequenceNumber() }
}

pub fn png_bytes_to_dib(png_bytes: &[u8]) -> Option<Vec<u8>> {
    use windows_core::Interface;

    const PIXEL_FORMAT_32BPP_ARGB: i32 = 0x0026_200A;
    const IMAGE_LOCK_MODE_READ: u32 = 1;

    #[repr(C)]
    struct GdiplusStartupInput {
        gdiplus_version: u32,
        debug_event_callback: usize,
        suppress_background_thread: i32,
        suppress_external_codecs: i32,
    }
    #[repr(C)]
    struct GpRect {
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    }
    #[repr(C)]
    struct BitmapData {
        width: u32,
        height: u32,
        stride: i32,
        pixel_format: i32,
        scan0: *const u8,
        reserved: usize,
    }
    #[link(name = "gdiplus")]
    extern "system" {
        fn GdiplusStartup(
            token: *mut usize,
            input: *const GdiplusStartupInput,
            output: *mut std::ffi::c_void,
        ) -> i32;
        fn GdipCreateBitmapFromStream(
            stream: *mut std::ffi::c_void,
            bitmap: *mut isize,
        ) -> i32;
        fn GdipGetImageWidth(image: isize, width: *mut u32) -> i32;
        fn GdipGetImageHeight(image: isize, height: *mut u32) -> i32;
        fn GdipBitmapLockBits(
            bitmap: isize,
            rect: *const GpRect,
            flags: u32,
            format: i32,
            locked_data: *mut BitmapData,
        ) -> i32;
        fn GdipBitmapUnlockBits(bitmap: isize, locked_data: *mut BitmapData) -> i32;
        fn GdipDisposeImage(image: isize) -> i32;
    }

    static GDIPLUS_OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let initialized = *GDIPLUS_OK.get_or_init(|| {
        let mut token = 0usize;
        let input = GdiplusStartupInput {
            gdiplus_version: 1,
            debug_event_callback: 0,
            suppress_background_thread: 0,
            suppress_external_codecs: 0,
        };
        unsafe { GdiplusStartup(&mut token, &input, std::ptr::null_mut()) == 0 }
    });
    if !initialized || png_bytes.is_empty() {
        return None;
    }

    let stream = unsafe { windows::Win32::UI::Shell::SHCreateMemStream(Some(png_bytes)) }?;
    let mut bitmap: isize = 0;
    if unsafe { GdipCreateBitmapFromStream(stream.as_raw(), &mut bitmap) } != 0 || bitmap == 0 {
        return None;
    }

    let mut width = 0u32;
    let mut height = 0u32;
    let dims_ok = unsafe { GdipGetImageWidth(bitmap, &mut width) } == 0
        && unsafe { GdipGetImageHeight(bitmap, &mut height) } == 0;
    if !dims_ok || width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        unsafe {
            let _ = GdipDisposeImage(bitmap);
        }
        return None;
    }

    let lock_rect = GpRect {
        x: 0,
        y: 0,
        width: width as i32,
        height: height as i32,
    };
    let mut data = BitmapData {
        width: 0,
        height: 0,
        stride: 0,
        pixel_format: 0,
        scan0: std::ptr::null(),
        reserved: 0,
    };
    if unsafe {
        GdipBitmapLockBits(
            bitmap,
            &lock_rect,
            IMAGE_LOCK_MODE_READ,
            PIXEL_FORMAT_32BPP_ARGB,
            &mut data,
        )
    } != 0
    {
        unsafe {
            let _ = GdipDisposeImage(bitmap);
        }
        return None;
    }

    let row_bytes = (width as usize).checked_mul(4);
    let total_bytes = row_bytes.and_then(|rb| rb.checked_mul(height as usize));
    let mut dib = None;
    if let (Some(rb), Some(data_size)) = (row_bytes, total_bytes) {
        let stride = data.stride as isize;
        let alloc_size = 40usize.checked_add(data_size);
        let data_size_u32 = u32::try_from(data_size).ok();
        let max_offset = (height as isize).checked_mul(stride);
        if !data.scan0.is_null()
            && data.stride > 0
            && (data.stride as usize) >= rb
            && alloc_size.is_some()
            && data_size_u32.is_some()
            && max_offset.is_some()
        {
            let mut out = Vec::with_capacity(alloc_size.unwrap_or(40));
            out.extend_from_slice(&40u32.to_le_bytes());
            out.extend_from_slice(&(width as i32).to_le_bytes());
            out.extend_from_slice(&(height as i32).to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&32u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&data_size_u32.unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            for y in (0..height as isize).rev() {
                let row = unsafe { std::slice::from_raw_parts(data.scan0.offset(y * stride), rb) };
                out.extend_from_slice(row);
            }
            dib = Some(out);
        }
    }

    unsafe {
        let _ = GdipBitmapUnlockBits(bitmap, &mut data);
        let _ = GdipDisposeImage(bitmap);
    }
    dib
}

pub fn set_clipboard_png_bytes(png_bytes: &[u8]) -> bool {
    const CF_DIB: u32 = 8;

    extern "system" {
        fn OpenClipboard(hwnd_new_owner: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, h_mem: isize) -> isize;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
        fn GlobalFree(h_mem: isize) -> isize;
    }

    let Some(dib) = png_bytes_to_dib(png_bytes) else {
        return false;
    };
    let h_dib = alloc_clipboard_global(&dib);
    if h_dib == 0 {
        return false;
    }
    let png_fmt_name = to_wide_nul("PNG");

    unsafe {
        if OpenClipboard(0) == 0 {
            let _ = GlobalFree(h_dib);
            return false;
        }
        if EmptyClipboard() == 0 {
            let _ = GlobalFree(h_dib);
            let _ = CloseClipboard();
            return false;
        }
        let dib_ok = SetClipboardData(CF_DIB, h_dib) != 0;
        if !dib_ok {
            let _ = GlobalFree(h_dib);
        }
        let cf_png = RegisterClipboardFormatW(png_fmt_name.as_ptr());
        if cf_png != 0 {
            let h_png = alloc_clipboard_global(png_bytes);
            if h_png != 0 && SetClipboardData(cf_png, h_png) == 0 {
                let _ = GlobalFree(h_png);
            }
        }
        let _ = CloseClipboard();
        dib_ok
    }
}

pub fn set_clipboard_text(text: &str) -> bool {
    const CF_UNICODETEXT: u32 = 13;

    extern "system" {
        fn OpenClipboard(hwnd_new_owner: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, h_mem: isize) -> isize;
        fn GlobalFree(h_mem: isize) -> isize;
    }

    let utf16 = to_wide_nul(text);
    let byte_len = utf16.len().saturating_mul(std::mem::size_of::<u16>());
    if byte_len == 0 {
        return false;
    }
    let raw_bytes = unsafe { std::slice::from_raw_parts(utf16.as_ptr().cast::<u8>(), byte_len) };
    let hmem = alloc_clipboard_global(raw_bytes);
    if hmem == 0 {
        return false;
    }

    unsafe {
        if OpenClipboard(0) == 0 {
            let _ = GlobalFree(hmem);
            return false;
        }
        if EmptyClipboard() == 0 {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }
        let ok = SetClipboardData(CF_UNICODETEXT, hmem) != 0;
        if !ok {
            let _ = GlobalFree(hmem);
        }
        let _ = CloseClipboard();
        ok
    }
}

pub fn to_wide_nul(s: &str) -> Vec<u16> {
    tpt_browser::vpn::to_wide_null(s)
}

fn reg_set_sz(subkey: &str, value_name: Option<&str>, data: &str) -> bool {
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_WRITE: u32 = 0x0002_0006;
    const REG_SZ: u32 = 1;
    const REG_OPTION_NON_VOLATILE: u32 = 0;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hkey: isize,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const std::ffi::c_void,
            phk_result: *mut isize,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hkey: isize,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    let subkey_w = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    let create_status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if create_status != 0 || hkey == 0 {
        return false;
    }

    let val_name_w = value_name.map(to_wide_nul);
    let val_ptr = val_name_w
        .as_ref()
        .map_or(std::ptr::null(), |v| v.as_ptr());
    let data_w = to_wide_nul(data);
    let set_status = unsafe {
        RegSetValueExW(
            hkey,
            val_ptr,
            0,
            REG_SZ,
            data_w.as_ptr().cast(),
            (data_w.len() * 2) as u32,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    set_status == 0
}

fn reg_query_sz(subkey: &str, value_name: &str) -> Option<String> {
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const REG_SZ: u32 = 1;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    let subkey_w = to_wide_nul(subkey);
    let mut hkey: isize = 0;
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if open_status != 0 || hkey == 0 {
        return None;
    }

    let val_w = to_wide_nul(value_name);
    let mut buf = [0u16; 256];
    let mut cb = (buf.len() * 2) as u32;
    let mut reg_type = 0u32;
    let query_status = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut cb,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if query_status != 0 || reg_type != REG_SZ || cb < 2 {
        return None;
    }
    let mut len = (cb as usize / 2).min(buf.len());
    while len > 0 && buf[len - 1] == 0 {
        len -= 1;
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Registers TPT Browser per-user (`HKCU`) URL/HTML handlers and capabilities for Windows Default Apps.
pub fn register_default_browser_capabilities() -> bool {
    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const std::ffi::c_void,
            dw_item2: *const std::ffi::c_void,
        );
    }

    let Ok(exe_path) = std::env::current_exe() else {
        return false;
    };
    let Some(exe) = exe_path.to_str() else {
        return false;
    };
    if exe.is_empty() || exe.contains('"') || exe.chars().any(char::is_control) {
        return false;
    }

    let icon_val = format!("\"{exe}\",0");
    let open_cmd = format!("\"{exe}\" \"%1\"");

    let entries: &[(&str, Option<&str>, &str)] = &[
        (
            r"Software\RegisteredApplications",
            Some("TPTBrowser"),
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities",
        ),
        (r"Software\Classes\TPTBrowserURL", None, "TPT Web Document"),
        (
            r"Software\Classes\TPTBrowserURL",
            Some("FriendlyTypeName"),
            "TPT Web Document",
        ),
        (r"Software\Classes\TPTBrowserURL", Some("URL Protocol"), ""),
        (
            r"Software\Classes\TPTBrowserURL\DefaultIcon",
            None,
            &icon_val,
        ),
        (
            r"Software\Classes\TPTBrowserURL\shell\open\command",
            None,
            &open_cmd,
        ),
        (r"Software\Classes\TPTBrowserHTML", None, "TPT HTML Document"),
        (
            r"Software\Classes\TPTBrowserHTML",
            Some("FriendlyTypeName"),
            "TPT HTML Document",
        ),
        (
            r"Software\Classes\TPTBrowserHTML\DefaultIcon",
            None,
            &icon_val,
        ),
        (
            r"Software\Classes\TPTBrowserHTML\shell\open\command",
            None,
            &open_cmd,
        ),
        (r"Software\Clients\StartMenuInternet\TPTBrowser", None, "TPT"),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\DefaultIcon",
            None,
            &icon_val,
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\shell\open\command",
            None,
            &open_cmd,
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities",
            Some("ApplicationName"),
            "TPT",
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities",
            Some("ApplicationDescription"),
            "TPT — Fast, Private Web Browser",
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities",
            Some("ApplicationIcon"),
            &icon_val,
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities\URLAssociations",
            Some("http"),
            "TPTBrowserURL",
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities\URLAssociations",
            Some("https"),
            "TPTBrowserURL",
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities\FileAssociations",
            Some(".htm"),
            "TPTBrowserHTML",
        ),
        (
            r"Software\Clients\StartMenuInternet\TPTBrowser\Capabilities\FileAssociations",
            Some(".html"),
            "TPTBrowserHTML",
        ),
    ];

    let mut all_ok = true;
    for &(key, val_name, data) in entries {
        if !reg_set_sz(key, val_name, data) {
            all_ok = false;
        }
    }

    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
    all_ok
}

fn query_url_association_prog_id(scheme: &str) -> Option<String> {
    let latest_key = format!(
        r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoiceLatest\ProgId"
    );
    if let Some(prog_id) = reg_query_sz(&latest_key, "ProgId") {
        return Some(prog_id);
    }
    let legacy_key = format!(
        r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoice"
    );
    reg_query_sz(&legacy_key, "ProgId")
}

pub fn is_default_browser() -> bool {
    let http = query_url_association_prog_id("http");
    let https = query_url_association_prog_id("https");
    http.is_some_and(|p| p.eq_ignore_ascii_case("TPTBrowserURL"))
        && https.is_some_and(|p| p.eq_ignore_ascii_case("TPTBrowserURL"))
}

pub fn prompt_set_default_browser() -> bool {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows_core::{w, HSTRING};

    let _ = register_default_browser_capabilities();
    // SAFETY: All HSTRING / literal UTF-16 parameters remain valid for the synchronous ShellExecuteW call.
    let res = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &HSTRING::from("ms-settings:defaultapps?registeredAppUser=TPTBrowser"),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) > 32 {
        return true;
    }
    // SAFETY: Static null-terminated UTF-16 literals are valid for the synchronous ShellExecuteW call.
    let fallback = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            w!("ms-settings:defaultapps"),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    (fallback.0 as isize) > 32
}

#[allow(clippy::too_many_arguments)]
pub fn clamp_rect_to_work_area(
    desired_x: i32,
    desired_y: i32,
    width: i32,
    height: i32,
    work_left: i32,
    work_top: i32,
    work_right: i32,
    work_bottom: i32,
) -> (i32, i32) {
    let w = width.max(1);
    let h = height.max(1);
    let max_x = (work_right - w).max(work_left);
    let max_y = (work_bottom - h).max(work_top);
    (desired_x.clamp(work_left, max_x), desired_y.clamp(work_top, max_y))
}

pub fn clamp_popup_size_to_work_area(
    width: i32,
    height: i32,
    work_left: i32,
    work_top: i32,
    work_right: i32,
    work_bottom: i32,
) -> (i32, i32) {
    let max_w = (work_right - work_left).max(1);
    let max_h = (work_bottom - work_top).max(1);
    (width.max(1).min(max_w), height.max(1).min(max_h))
}

fn monitor_work_area_from_handle(hmon: isize) -> Option<(i32, i32, i32, i32)> {
    if hmon == 0 {
        return None;
    }
    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: WinRect,
        rc_work: WinRect,
        dw_flags: u32,
    }
    extern "system" {
        fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    }
    let mut mi = MonitorInfo {
        cb_size: std::mem::size_of::<MonitorInfo>() as u32,
        rc_monitor: WinRect::default(),
        rc_work: WinRect::default(),
        dw_flags: 0,
    };
    if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
        Some((
            mi.rc_work.left,
            mi.rc_work.top,
            mi.rc_work.right,
            mi.rc_work.bottom,
        ))
    } else {
        None
    }
}

pub fn monitor_work_area_for_owner(owner_hwnd: isize) -> Option<(i32, i32, i32, i32)> {
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    extern "system" {
        fn MonitorFromWindow(hwnd: isize, dw_flags: u32) -> isize;
    }
    let hmon = unsafe { MonitorFromWindow(owner_hwnd, MONITOR_DEFAULTTONEAREST) };
    monitor_work_area_from_handle(hmon)
}

pub fn monitor_work_area_for_point(x: i32, y: i32) -> Option<(i32, i32, i32, i32)> {
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    extern "system" {
        fn MonitorFromPoint(pt: Point, dw_flags: u32) -> isize;
    }
    let hmon = unsafe { MonitorFromPoint(Point { x, y }, MONITOR_DEFAULTTONEAREST) };
    monitor_work_area_from_handle(hmon)
}

pub fn window_client_origin_px(window: &Window) -> (i32, i32) {
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    extern "system" {
        fn ClientToScreen(hwnd: isize, lp_point: *mut Point) -> i32;
    }
    let mut pt = Point { x: 0, y: 0 };
    if unsafe { ClientToScreen(window.hwnd(), &mut pt) } != 0 {
        (pt.x, pt.y)
    } else if let Ok(pos) = window.inner_position() {
        (pos.x, pos.y)
    } else {
        (0, 0)
    }
}

pub fn is_hwnd_tree_focused(hwnd: isize) -> bool {
    #[repr(C)]
    struct GuiThreadInfo {
        cb_size: u32,
        flags: u32,
        hwnd_active: isize,
        hwnd_focus: isize,
        hwnd_capture: isize,
        hwnd_menu_owner: isize,
        hwnd_move_size: isize,
        hwnd_caret: isize,
        rc_caret: [i32; 4],
    }
    extern "system" {
        fn GetGUIThreadInfo(id_thread: u32, pgui: *mut GuiThreadInfo) -> i32;
        fn IsChild(hwnd_parent: isize, hwnd: isize) -> i32;
    }
    if hwnd == 0 {
        return false;
    }
    let mut info = GuiThreadInfo {
        cb_size: std::mem::size_of::<GuiThreadInfo>() as u32,
        flags: 0,
        hwnd_active: 0,
        hwnd_focus: 0,
        hwnd_capture: 0,
        hwnd_menu_owner: 0,
        hwnd_move_size: 0,
        hwnd_caret: 0,
        rc_caret: [0; 4],
    };
    unsafe {
        if GetGUIThreadInfo(0, &mut info) == 0 || info.hwnd_focus == 0 {
            return false;
        }
        info.hwnd_focus == hwnd || IsChild(hwnd, info.hwnd_focus) != 0
    }
}

pub fn is_window_still_focused_or_active(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    extern "system" {
        fn GetForegroundWindow() -> isize;
        fn GetFocus() -> isize;
        fn IsChild(hwnd_parent: isize, hwnd: isize) -> i32;
    }
    unsafe {
        if GetForegroundWindow() == hwnd {
            return true;
        }
        let focused = GetFocus();
        focused != 0 && (focused == hwnd || IsChild(hwnd, focused) != 0)
    }
}

pub fn apply_popup_dark_rounded_dwm(window: &Window, is_dark: bool) {
    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;
    const WS_CAPTION: isize = 0x00C0_0000;
    const WS_THICKFRAME: isize = 0x0004_0000;
    const WS_SYSMENU: isize = 0x0008_0000;
    const WS_POPUP: isize = 0x8000_0000u32 as i32 as isize;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const WS_EX_DLGMODALFRAME: isize = 0x0000_0001;
    const WS_EX_WINDOWEDGE: isize = 0x0000_0100;
    const WS_EX_CLIENTEDGE: isize = 0x0000_0200;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const POPUP_BORDER_BGR_DARK: u32 = 0x0044_3F3D;
    const POPUP_BORDER_BGR_LIGHT: u32 = 0x00DF_D5CF;

    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const std::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    let hwnd = window.hwnd();
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let next_style = (style & !(WS_CAPTION | WS_THICKFRAME | WS_SYSMENU))
            | WS_POPUP
            | WS_CLIPCHILDREN
            | WS_CLIPSIBLINGS;
        if next_style != style {
            SetWindowLongPtrW(hwnd, GWL_STYLE, next_style);
        }

        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let next_ex_style = ex_style & !(WS_EX_WINDOWEDGE | WS_EX_CLIENTEDGE | WS_EX_DLGMODALFRAME);
        if next_ex_style != ex_style {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, next_ex_style);
        }

        let dark_mode: i32 = i32::from(is_dark);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_mode as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let corner_round: u32 = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner_round as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let border_color: u32 = if is_dark {
            POPUP_BORDER_BGR_DARK
        } else {
            POPUP_BORDER_BGR_LIGHT
        };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&border_color as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

pub fn apply_popup_noactivate_style(window: &Window, click_through: bool) {
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TRANSPARENT: isize = 0x0000_0020;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_NOACTIVATE: isize = 0x0800_0000;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }

    let hwnd = window.hwnd();
    unsafe {
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let mut next = ex_style | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
        if click_through {
            next |= WS_EX_TRANSPARENT;
        }
        if next != ex_style {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, next);
            let _ = SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
}

/// Renders an anti-aliased, premultiplied-BGRA Edge-style circular `×` button bitmap.
/// Every pixel outside the circle has alpha == 0 so `UpdateLayeredWindow(ULW_ALPHA)`
/// produces a pure translucent circle with zero rectangular box or border artifacts.
fn render_fullscreen_exit_bgra(size: i32, hovered: bool) -> Vec<u8> {
    let s = size.max(8) as usize;
    let sf = s as f32;
    let cx = sf * 0.5;
    let cy = sf * 0.5;
    let radius = sf * 0.5 - 1.25;
    let arm = sf * 0.175;
    let stroke_half = (sf * 0.021).max(0.75);

    let (bg_r, bg_g, bg_b, bg_a) = if hovered {
        (60.0_f32, 62.0_f32, 68.0_f32, 0.86_f32)
    } else {
        (40.0_f32, 41.0_f32, 45.0_f32, 0.72_f32)
    };

    fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
        let vx = bx - ax;
        let vy = by - ay;
        let wx = px - ax;
        let wy = py - ay;
        let len_sq = vx * vx + vy * vy;
        let t = if len_sq > 0.0 {
            ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let dx = px - (ax + t * vx);
        let dy = py - (ay + t * vy);
        (dx * dx + dy * dy).sqrt()
    }

    let mut out = vec![0u8; s * s * 4];
    for y in 0..s {
        let py = y as f32 + 0.5;
        let dy = py - cy;
        for x in 0..s {
            let px = x as f32 + 0.5;
            let dx = px - cx;
            let dist_c = (dx * dx + dy * dy).sqrt() - radius;
            let cov = (0.5 - dist_c).clamp(0.0, 1.0);
            if cov <= 0.0 {
                continue;
            }
            let d1 = dist_to_segment(dx, dy, -arm, -arm, arm, arm);
            let d2 = dist_to_segment(dx, dy, -arm, arm, arm, -arm);
            let x_cov = (0.5 + stroke_half - d1.min(d2)).clamp(0.0, 1.0);

            // Composite crisp white `×` over translucent dark circle (Porter-Duff src-over).
            let dst_a = bg_a * cov;
            let src_a = x_cov * cov;
            let out_a = src_a + dst_a * (1.0 - src_a);
            let (r, g, b) = if out_a > 0.0 {
                let inv = 1.0 - src_a;
                let r = (255.0 * src_a + bg_r * dst_a * inv) / out_a;
                let g = (255.0 * src_a + bg_g * dst_a * inv) / out_a;
                let b = (255.0 * src_a + bg_b * dst_a * inv) / out_a;
                (r, g, b)
            } else {
                (0.0, 0.0, 0.0)
            };

            let idx = (y * s + x) * 4;
            out[idx] = (b * out_a).round().clamp(0.0, 255.0) as u8;
            out[idx + 1] = (g * out_a).round().clamp(0.0, 255.0) as u8;
            out[idx + 2] = (r * out_a).round().clamp(0.0, 255.0) as u8;
            out[idx + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    out
}

struct FullscreenExitHwndState {
    size_px: i32,
    x: i32,
    y: i32,
    const_alpha: u8,
    hovered: bool,
    tracking_leave: bool,
    on_click: Box<dyn Fn() + Send + Sync>,
}

/// Native Win32 `UpdateLayeredWindow(ULW_ALPHA)` fullscreen exit `×` overlay
/// matching Microsoft Edge's anti-aliased circular button with zero WebView2 box.
pub struct FullscreenExitOverlay {
    hwnd: isize,
    visible: bool,
}

impl FullscreenExitOverlay {
    pub fn new(owner_hwnd: isize, on_click: impl Fn() + Send + Sync + 'static) -> Option<Self> {
        use std::sync::Once;
        const WS_POPUP: u32 = 0x8000_0000;
        const WS_EX_LAYERED: u32 = 0x0008_0000;
        const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
        const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
        const WS_EX_TOPMOST: u32 = 0x0000_0008;
        const GWLP_USERDATA: i32 = -21;

        #[repr(C)]
        struct WndClassExW {
            cb_size: u32,
            style: u32,
            lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
            cb_cls_extra: i32,
            cb_wnd_extra: i32,
            h_instance: isize,
            h_icon: isize,
            h_cursor: isize,
            h_br_background: isize,
            lpsz_menu_name: *const u16,
            lpsz_class_name: *const u16,
            h_icon_sm: isize,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetModuleHandleW(name: *const u16) -> isize;
            fn RegisterClassExW(wc: *const WndClassExW) -> u16;
            fn CreateWindowExW(
                ex_style: u32,
                class_name: *const u16,
                window_name: *const u16,
                style: u32,
                x: i32,
                y: i32,
                w: i32,
                h: i32,
                parent: isize,
                menu: isize,
                instance: isize,
                param: *const core::ffi::c_void,
            ) -> isize;
            fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        }

        static REGISTER: Once = Once::new();
        let class_name: Vec<u16> = "TptFullscreenExitCircle\0".encode_utf16().collect();
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            REGISTER.call_once(|| {
                let wc = WndClassExW {
                    cb_size: std::mem::size_of::<WndClassExW>() as u32,
                    style: 0,
                    lpfn_wnd_proc: fullscreen_exit_wnd_proc,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: hinst,
                    h_icon: 0,
                    h_cursor: 0,
                    h_br_background: 0,
                    lpsz_menu_name: std::ptr::null(),
                    lpsz_class_name: class_name.as_ptr(),
                    h_icon_sm: 0,
                };
                let _ = RegisterClassExW(&wc);
            });
            let hwnd = CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
                class_name.as_ptr(),
                std::ptr::null(),
                WS_POPUP,
                0,
                0,
                44,
                44,
                owner_hwnd,
                0,
                hinst,
                std::ptr::null(),
            );
            if hwnd == 0 {
                return None;
            }
            let state = Box::new(FullscreenExitHwndState {
                size_px: 44,
                x: 0,
                y: 0,
                const_alpha: 255,
                hovered: false,
                tracking_leave: false,
                on_click: Box::new(on_click),
            });
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
            Some(Self {
                hwnd,
                visible: false,
            })
        }
    }

    pub fn is_visible(&self) -> bool {
        self.visible
    }

    pub fn show_at(&mut self, x: i32, y: i32, size_px: i32, const_alpha: u8) {
        const GWLP_USERDATA: i32 = -21;
        const HWND_TOPMOST: isize = -1;
        const SWP_NOSIZE: u32 = 0x0001;
        const SWP_NOMOVE: u32 = 0x0002;
        const SWP_NOACTIVATE: u32 = 0x0010;
        const SWP_SHOWWINDOW: u32 = 0x0040;
        #[link(name = "user32")]
        extern "system" {
            fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
            fn SetWindowPos(
                hwnd: isize,
                hwnd_insert_after: isize,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                flags: u32,
            ) -> i32;
        }
        let s = size_px.max(16);
        unsafe {
            let ptr = GetWindowLongPtrW(self.hwnd, GWLP_USERDATA) as *mut FullscreenExitHwndState;
            if let Some(st) = ptr.as_mut() {
                st.size_px = s;
                st.x = x;
                st.y = y;
                st.const_alpha = const_alpha;
                st.hovered = false;
                st.tracking_leave = false;
                paint_fullscreen_exit_layered(self.hwnd, st);
            }
            let _ = SetWindowPos(
                self.hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        self.visible = true;
    }

    pub fn set_pos_and_alpha(&self, x: i32, y: i32, const_alpha: u8) {
        if !self.visible {
            return;
        }
        const GWLP_USERDATA: i32 = -21;
        #[link(name = "user32")]
        extern "system" {
            fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        }
        unsafe {
            let ptr = GetWindowLongPtrW(self.hwnd, GWLP_USERDATA) as *mut FullscreenExitHwndState;
            if let Some(st) = ptr.as_mut() {
                st.x = x;
                st.y = y;
                st.const_alpha = const_alpha;
                paint_fullscreen_exit_layered(self.hwnd, st);
            }
        }
    }

    pub fn hide(&mut self) {
        if !self.visible {
            return;
        }
        const SW_HIDE: i32 = 0;
        #[link(name = "user32")]
        extern "system" {
            fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
        }
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_HIDE);
        }
        self.visible = false;
    }
}

impl Drop for FullscreenExitOverlay {
    fn drop(&mut self) {
        #[link(name = "user32")]
        extern "system" {
            fn IsWindow(hwnd: isize) -> i32;
            fn DestroyWindow(hwnd: isize) -> i32;
        }
        if self.hwnd != 0 {
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = DestroyWindow(self.hwnd);
                }
            }
            self.hwnd = 0;
        }
    }
}

unsafe fn paint_fullscreen_exit_layered(hwnd: isize, st: &FullscreenExitHwndState) {
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;
    const AC_SRC_OVER: u8 = 0;
    const AC_SRC_ALPHA: u8 = 1;
    const ULW_ALPHA: u32 = 0x0000_0002;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct Size {
        cx: i32,
        cy: i32,
    }
    #[repr(C)]
    struct BlendFunction {
        blend_op: u8,
        blend_flags: u8,
        source_constant_alpha: u8,
        alpha_format: u8,
    }
    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }
    #[repr(C)]
    struct BitmapInfo {
        header: BitmapInfoHeader,
        colors: [u32; 1],
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
        fn UpdateLayeredWindow(
            hwnd: isize,
            hdc_dst: isize,
            ppt_dst: *const Point,
            psize: *const Size,
            hdc_src: isize,
            ppt_src: *const Point,
            cr_key: u32,
            pblend: *const BlendFunction,
            dw_flags: u32,
        ) -> i32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn CreateDIBSection(
            hdc: isize,
            pbmi: *const BitmapInfo,
            usage: u32,
            ppv_bits: *mut *mut u8,
            h_section: isize,
            offset: u32,
        ) -> isize;
        fn SelectObject(hdc: isize, h: isize) -> isize;
        fn DeleteObject(ho: isize) -> i32;
    }

    let s = st.size_px.max(16);
    let pixels = render_fullscreen_exit_bgra(s, st.hovered);
    let screen_dc = GetDC(0);
    if screen_dc == 0 {
        return;
    }
    let mem_dc = CreateCompatibleDC(screen_dc);
    if mem_dc == 0 {
        let _ = ReleaseDC(0, screen_dc);
        return;
    }
    let bmi = BitmapInfo {
        header: BitmapInfoHeader {
            bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: s,
            bi_height: -s,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: BI_RGB,
            bi_size_image: 0,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        },
        colors: [0],
    };
    let mut bits: *mut u8 = std::ptr::null_mut();
    let dib = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
    if dib != 0 && !bits.is_null() {
        std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits, pixels.len());
        let old = SelectObject(mem_dc, dib);
        let pt_dst = Point { x: st.x, y: st.y };
        let pt_src = Point { x: 0, y: 0 };
        let sz = Size { cx: s, cy: s };
        let blend = BlendFunction {
            blend_op: AC_SRC_OVER,
            blend_flags: 0,
            source_constant_alpha: st.const_alpha,
            alpha_format: AC_SRC_ALPHA,
        };
        let _ = UpdateLayeredWindow(
            hwnd,
            screen_dc,
            &pt_dst,
            &sz,
            mem_dc,
            &pt_src,
            0,
            &blend,
            ULW_ALPHA,
        );
        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(dib);
    }
    let _ = DeleteDC(mem_dc);
    let _ = ReleaseDC(0, screen_dc);
}

unsafe extern "system" fn fullscreen_exit_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    const GWLP_USERDATA: i32 = -21;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_MOUSELEAVE: u32 = 0x02A3;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_MOUSEACTIVATE: u32 = 0x0021;
    const WM_SETCURSOR: u32 = 0x0020;
    const WM_NCDESTROY: u32 = 0x0082;
    const MA_NOACTIVATE: isize = 3;
    const TME_LEAVE: u32 = 0x0000_0002;
    const IDC_HAND: usize = 32649;

    #[repr(C)]
    struct TrackMouseEventStruct {
        cb_size: u32,
        dw_flags: u32,
        hwnd_track: isize,
        dw_hover_time: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn TrackMouseEvent(tme: *mut TrackMouseEventStruct) -> i32;
        fn LoadCursorW(hinst: isize, name: *const u16) -> isize;
        fn SetCursor(hcursor: isize) -> isize;
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut FullscreenExitHwndState;
    match msg {
        WM_MOUSEMOVE => {
            if let Some(st) = ptr.as_mut() {
                if !st.tracking_leave {
                    let mut tme = TrackMouseEventStruct {
                        cb_size: std::mem::size_of::<TrackMouseEventStruct>() as u32,
                        dw_flags: TME_LEAVE,
                        hwnd_track: hwnd,
                        dw_hover_time: 0,
                    };
                    let _ = TrackMouseEvent(&mut tme);
                    st.tracking_leave = true;
                }
                if !st.hovered {
                    st.hovered = true;
                    paint_fullscreen_exit_layered(hwnd, st);
                }
            }
            0
        }
        WM_MOUSELEAVE => {
            if let Some(st) = ptr.as_mut() {
                st.tracking_leave = false;
                if st.hovered {
                    st.hovered = false;
                    paint_fullscreen_exit_layered(hwnd, st);
                }
            }
            0
        }
        WM_SETCURSOR => {
            let hand = LoadCursorW(0, std::ptr::without_provenance::<u16>(IDC_HAND));
            if hand != 0 {
                let _ = SetCursor(hand);
                return 1;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_MOUSEACTIVATE => MA_NOACTIVATE,
        WM_LBUTTONDOWN => {
            if let Some(st) = ptr.as_ref() {
                (st.on_click)();
            }
            0
        }
        WM_NCDESTROY => {
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(ptr));
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn set_window_bounds_px(window: &Window, x: i32, y: i32, width: i32, height: i32) {
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_NOOWNERZORDER: u32 = 0x0200;
    extern "system" {
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }
    unsafe {
        let _ = SetWindowPos(
            window.hwnd(),
            0,
            x,
            y,
            width.max(1),
            height.max(1),
            SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER,
        );
    }
}

pub fn show_window_no_activate(window: &Window) {
    const SW_SHOWNOACTIVATE: i32 = 4;
    extern "system" {
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
    }
    unsafe {
        let _ = ShowWindow(window.hwnd(), SW_SHOWNOACTIVATE);
    }
}

pub fn hide_window_direct(window: &Window) {
    const SW_HIDE: i32 = 0;
    extern "system" {
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
    }
    unsafe {
        let _ = ShowWindow(window.hwnd(), SW_HIDE);
    }
}

pub fn open_path_in_explorer(path: &Path) {
    if path.is_file() {
        reveal_file_in_explorer(path);
    } else if path.is_dir() {
        shell_open_path(path);
    }
}

pub fn point_in_rect(px: i32, py: i32, rect: (i32, i32, i32, i32)) -> bool {
    px >= rect.0 && px <= rect.2 && py >= rect.1 && py <= rect.3
}

pub fn cursor_screen_pos() -> Option<(i32, i32)> {
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    extern "system" {
        fn GetCursorPos(lp_point: *mut Point) -> i32;
    }
    let mut pt = Point { x: 0, y: 0 };
    if unsafe { GetCursorPos(&mut pt) } != 0 {
        Some((pt.x, pt.y))
    } else {
        None
    }
}

pub fn is_left_mouse_button_down() -> bool {
    const VK_LBUTTON: i32 = 0x01;
    extern "system" {
        fn GetAsyncKeyState(v_key: i32) -> i16;
    }
    unsafe { GetAsyncKeyState(VK_LBUTTON) < 0 }
}

pub fn is_escape_key_down() -> bool {
    const VK_ESCAPE: i32 = 0x1B;
    extern "system" {
        fn GetAsyncKeyState(v_key: i32) -> i16;
    }
    unsafe { GetAsyncKeyState(VK_ESCAPE) < 0 }
}

pub fn cancel_window_move(window: &Window) {
    const WM_CANCELMODE: u32 = 0x001F;
    extern "system" {
        fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn ReleaseCapture() -> i32;
    }
    unsafe {
        let _ = SendMessageW(window.hwnd(), WM_CANCELMODE, 0, 0);
        let _ = ReleaseCapture();
    }
}

pub fn set_attached_tab_drag_timer(window: &Window, active: bool) {
    extern "system" {
        fn SetTimer(hwnd: isize, id_event: usize, elapse_ms: u32, timer_func: usize) -> usize;
        fn KillTimer(hwnd: isize, id_event: usize) -> i32;
    }
    unsafe {
        if active {
            let _ = SetTimer(window.hwnd(), ATTACHED_TAB_DRAG_TIMER_ID, 16, 0);
        } else {
            let _ = KillTimer(window.hwnd(), ATTACHED_TAB_DRAG_TIMER_ID);
        }
    }
}

pub fn bring_window_to_front(window: &Window) {
    extern "system" {
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn BringWindowToTop(hwnd: isize) -> i32;
    }
    unsafe {
        let _ = SetForegroundWindow(window.hwnd());
        let _ = BringWindowToTop(window.hwnd());
    }
}

pub fn is_cursor_in_screen_rect(rect: (i32, i32, i32, i32)) -> bool {
    cursor_screen_pos().is_some_and(|(x, y)| point_in_rect(x, y, rect))
}

/// Returns the index in `windows` of whichever window is highest in the Win32 Z-order.
pub fn topmost_window_index(windows: &[&Window]) -> Option<usize> {
    if windows.is_empty() {
        return None;
    }
    if windows.len() == 1 {
        return Some(0);
    }
    const GW_HWNDNEXT: u32 = 2;
    extern "system" {
        fn GetTopWindow(hwnd: isize) -> isize;
        fn GetWindow(hwnd: isize, u_cmd: u32) -> isize;
    }
    let hwnds: Vec<isize> = windows.iter().map(|w| w.hwnd()).collect();
    let mut cur = unsafe { GetTopWindow(0) };
    for _ in 0..8192 {
        if cur == 0 {
            break;
        }
        if let Some(idx) = hwnds.iter().position(|&h| h == cur) {
            return Some(idx);
        }
        cur = unsafe { GetWindow(cur, GW_HWNDNEXT) };
    }
    Some(0)
}

pub fn process_private_memory_bytes(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    #[repr(C)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }
    extern "system" {
        fn OpenProcess(access: u32, inherit_handle: i32, process_id: u32) -> isize;
        fn CloseHandle(object: isize) -> i32;
        fn K32GetProcessMemoryInfo(
            process: isize,
            ppsmem_counters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> i32;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return None;
        }
        let mut counters: ProcessMemoryCountersEx = std::mem::zeroed();
        counters.cb = std::mem::size_of::<ProcessMemoryCountersEx>() as u32;
        let ok = K32GetProcessMemoryInfo(handle, &mut counters, counters.cb) != 0;
        let _ = CloseHandle(handle);
        if !ok {
            return None;
        }
        Some(if counters.private_usage > 0 {
            counters.private_usage as u64
        } else {
            counters.working_set_size as u64
        })
    }
}

pub fn is_valid_window(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    extern "system" {
        fn IsWindow(h_wnd: isize) -> i32;
    }
    unsafe { IsWindow(hwnd) != 0 }
}

pub fn is_valid_visible_window(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    extern "system" {
        fn IsWindow(h_wnd: isize) -> i32;
        fn IsWindowVisible(h_wnd: isize) -> i32;
        fn IsIconic(h_wnd: isize) -> i32;
    }
    unsafe { IsWindow(hwnd) != 0 && IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 }
}

pub fn set_hwnd_visible(hwnd: isize, visible: bool) {
    if hwnd == 0 {
        return;
    }
    const SW_HIDE: i32 = 0;
    const SW_SHOWNOACTIVATE: i32 = 4;
    extern "system" {
        fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
    }
    unsafe {
        let _ = ShowWindow(hwnd, if visible { SW_SHOWNOACTIVATE } else { SW_HIDE });
    }
}

fn is_devtools_window_candidate(class_name: &str, title: &str) -> bool {
    class_name == "Chrome_WidgetWin_1"
        && title.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("devtools"))
}

pub fn find_devtools_hwnd(expected_pid: Option<u32>, exclude: &[isize]) -> Option<isize> {
    let expected_pid = expected_pid?;
    extern "system" {
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn IsWindowVisible(h_wnd: isize) -> i32;
        fn GetClassNameW(h_wnd: isize, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowTextW(h_wnd: isize, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowThreadProcessId(h_wnd: isize, lpdw_process_id: *mut u32) -> u32;
    }

    struct SearchState<'a> {
        expected_pid: u32,
        exclude: &'a [isize],
        found: Option<isize>,
    }

    unsafe extern "system" fn enum_proc(hwnd: isize, lparam: isize) -> i32 {
        let st = &mut *(lparam as *mut SearchState<'_>);
        if st.exclude.contains(&hwnd) || IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut win_pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut win_pid);
        if win_pid != st.expected_pid {
            return 1;
        }
        let mut cls = [0u16; 64];
        let cls_len = GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32);
        if cls_len <= 0 {
            return 1;
        }
        let cls_name = String::from_utf16_lossy(&cls[..cls_len as usize]);
        let mut title = [0u16; 128];
        let title_len = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
        if title_len <= 0 {
            return 1;
        }
        let t = String::from_utf16_lossy(&title[..title_len as usize]);
        if is_devtools_window_candidate(&cls_name, &t) {
            st.found = Some(hwnd);
            return 0;
        }
        1
    }

    let mut st = SearchState {
        expected_pid,
        exclude,
        found: None,
    };
    unsafe {
        let _ = EnumWindows(enum_proc, (&mut st as *mut SearchState<'_>) as isize);
    }
    st.found
}

pub fn position_docked_devtools_hwnd(
    hwnd: isize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    bring_to_top: bool,
) {
    if hwnd == 0 || w <= 0 || h <= 0 {
        return;
    }
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_NOZORDER: u32 = 0x0004;
    const HWND_TOP: isize = 0;
    extern "system" {
        fn SetWindowPos(
            h_wnd: isize,
            h_wnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
    }
    let flags = if bring_to_top {
        SWP_NOACTIVATE
    } else {
        SWP_NOACTIVATE | SWP_NOZORDER
    };
    unsafe {
        let _ = SetWindowPos(hwnd, HWND_TOP, x, y, w, h, flags);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemMemoryPowerState {
    pub memory_load_pct: u32,
    pub avail_phys_mb: u64,
    pub total_phys_mb: u64,
    pub os_throttling: bool,
    pub on_battery: bool,
}

// 0 = unset, 1 = off (OS-managed), 2 = on (self-enabled EcoQoS)
static EFFICIENCY_MODE_STATE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn query_system_memory_power_state() -> Option<SystemMemoryPowerState> {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }
    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }
    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4;
    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
        fn GetCurrentProcess() -> isize;
        fn GetProcessInformation(
            h_process: isize,
            process_information_class: u32,
            process_information: *mut std::ffi::c_void,
            process_information_size: u32,
        ) -> i32;
    }

    let mut mem = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) } == 0 {
        return None;
    }

    let mut power = SystemPowerStatus {
        ac_line_status: 255,
        battery_flag: 0,
        battery_life_percent: 255,
        system_status_flag: 0,
        battery_life_time: u32::MAX,
        battery_full_life_time: u32::MAX,
    };
    let power_ok = unsafe { GetSystemPowerStatus(&mut power) } != 0;
    let on_battery = power_ok && power.ac_line_status == 0;
    let battery_saver = power_ok && power.system_status_flag != 0;

    let mut throttle = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: 0,
        state_mask: 0,
    };
    let self_ecoqos = EFFICIENCY_MODE_STATE.load(std::sync::atomic::Ordering::Relaxed) == 2;
    let proc_throttled = !self_ecoqos
        && unsafe {
            GetProcessInformation(
                GetCurrentProcess(),
                PROCESS_POWER_THROTTLING_INFO_CLASS,
                (&mut throttle as *mut ProcessPowerThrottlingState).cast(),
                std::mem::size_of::<ProcessPowerThrottlingState>() as u32,
            ) != 0
        }
        && (throttle.control_mask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
        && (throttle.state_mask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0;

    Some(SystemMemoryPowerState {
        memory_load_pct: mem.dw_memory_load.min(100),
        avail_phys_mb: mem.ull_avail_phys / (1024 * 1024),
        total_phys_mb: mem.ull_total_phys / (1024 * 1024),
        os_throttling: battery_saver || proc_throttled,
        on_battery,
    })
}

pub fn is_rect_fully_covered(
    target: (i32, i32, i32, i32),
    occluders: &[(i32, i32, i32, i32)],
) -> bool {
    let (tl, tt, tr, tb) = target;
    if tr <= tl || tb <= tt {
        return true;
    }
    const MAX_UNCOVERED_RECTS: usize = 256;
    let mut uncovered = vec![target];
    for &(ol, ot, or_, ob) in occluders {
        if or_ <= ol || ob <= ot {
            continue;
        }
        let mut next = Vec::with_capacity(uncovered.len());
        for (l, t, r, b) in uncovered {
            let il = l.max(ol);
            let it = t.max(ot);
            let ir = r.min(or_);
            let ib = b.min(ob);
            if ir <= il || ib <= it {
                next.push((l, t, r, b));
                continue;
            }
            if t < it {
                next.push((l, t, r, it));
            }
            if ib < b {
                next.push((l, ib, r, b));
            }
            if l < il {
                next.push((l, it, il, ib));
            }
            if ir < r {
                next.push((ir, it, r, ib));
            }
            if next.len() > MAX_UNCOVERED_RECTS {
                return false;
            }
        }
        uncovered = next;
        if uncovered.is_empty() {
            return true;
        }
    }
    false
}

pub fn is_window_occluded(window: &Window) -> bool {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
    const DWMWA_CLOAKED: u32 = 14;
    const GW_HWNDPREV: u32 = 3;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TRANSPARENT: isize = 0x0000_0020;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_LAYERED: isize = 0x0008_0000;
    const WS_EX_NOREDIRECTIONBITMAP: isize = 0x0020_0000;
    const LWA_COLORKEY: u32 = 0x0000_0001;
    const LWA_ALPHA: u32 = 0x0000_0002;
    const ERROR: i32 = 0;
    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;

    #[link(name = "user32")]
    extern "system" {
        fn IsIconic(hwnd: isize) -> i32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn GetWindow(hwnd: isize, u_cmd: u32) -> isize;
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn GetWindowRect(hwnd: isize, lp_rect: *mut Rect) -> i32;
        fn GetWindowRgnBox(hwnd: isize, lprc: *mut Rect) -> i32;
        fn GetLayeredWindowAttributes(
            hwnd: isize,
            pcr_key: *mut u32,
            pb_alpha: *mut u8,
            pdw_flags: *mut u32,
        ) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
    }
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmGetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *mut std::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    let hwnd = window.hwnd();
    if hwnd == 0 {
        return true;
    }
    unsafe {
        if IsIconic(hwnd) != 0 || IsWindowVisible(hwnd) == 0 {
            return true;
        }
        let mut cloaked: u32 = 0;
        if DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&mut cloaked as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
        ) == 0
            && cloaked != 0
        {
            return true;
        }
        let frame_rect = |h: isize, fallback: Option<Rect>| -> Option<Rect> {
            let mut r = Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if DwmGetWindowAttribute(
                h,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&mut r as *mut Rect).cast(),
                std::mem::size_of::<Rect>() as u32,
            ) == 0
            {
                Some(r)
            } else if let Some(fb) = fallback {
                Some(fb)
            } else if GetWindowRect(h, &mut r) != 0 {
                Some(r)
            } else {
                None
            }
        };
        let Some(mut target) = frame_rect(hwnd, None) else {
            return false;
        };
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if vw > 0 && vh > 0 {
            target.left = target.left.max(vx);
            target.top = target.top.max(vy);
            target.right = target.right.min(vx.saturating_add(vw));
            target.bottom = target.bottom.min(vy.saturating_add(vh));
        }
        if target.right <= target.left || target.bottom <= target.top {
            return true;
        }

        let mut occluders: Vec<(i32, i32, i32, i32)> = Vec::new();
        let mut cur = GetWindow(hwnd, GW_HWNDPREV);
        for _ in 0..512 {
            if cur == 0 {
                break;
            }
            let next = GetWindow(cur, GW_HWNDPREV);
            if IsWindowVisible(cur) == 0 || IsIconic(cur) != 0 {
                cur = next;
                continue;
            }
            let ex_style = GetWindowLongPtrW(cur, GWL_EXSTYLE);
            if (ex_style & (WS_EX_TOOLWINDOW | WS_EX_TRANSPARENT | WS_EX_NOREDIRECTIONBITMAP)) != 0
            {
                cur = next;
                continue;
            }
            if (ex_style & WS_EX_LAYERED) != 0 {
                let mut key: u32 = 0;
                let mut alpha: u8 = 0;
                let mut flags: u32 = 0;
                let ok = GetLayeredWindowAttributes(cur, &mut key, &mut alpha, &mut flags) != 0;
                if !ok
                    || (flags & LWA_COLORKEY) != 0
                    || ((flags & LWA_ALPHA) != 0 && alpha < 255)
                {
                    cur = next;
                    continue;
                }
            }
            let mut rgn_rc = Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRgnBox(cur, &mut rgn_rc) != ERROR {
                cur = next;
                continue;
            }
            let mut coarse = Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(cur, &mut coarse) == 0
                || coarse.right <= target.left
                || coarse.left >= target.right
                || coarse.bottom <= target.top
                || coarse.top >= target.bottom
            {
                cur = next;
                continue;
            }
            let mut c_cloaked: u32 = 0;
            if DwmGetWindowAttribute(
                cur,
                DWMWA_CLOAKED,
                (&mut c_cloaked as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
            ) == 0
                && c_cloaked != 0
            {
                cur = next;
                continue;
            }
            if let Some(r) = frame_rect(cur, Some(coarse)) {
                if r.right > target.left
                    && r.left < target.right
                    && r.bottom > target.top
                    && r.top < target.bottom
                {
                    if r.left <= target.left
                        && r.top <= target.top
                        && r.right >= target.right
                        && r.bottom >= target.bottom
                    {
                        return true;
                    }
                    occluders.push((r.left, r.top, r.right, r.bottom));
                }
            }
            cur = next;
        }
        !occluders.is_empty()
            && is_rect_fully_covered(
                (target.left, target.top, target.right, target.bottom),
                &occluders,
            )
    }
}

pub fn set_current_process_efficiency_mode(enabled: bool) {
    use std::sync::atomic::Ordering;
    let desired = if enabled { 2u8 } else { 1u8 };
    if EFFICIENCY_MODE_STATE.load(Ordering::Relaxed) == desired {
        return;
    }
    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    const PROCESS_POWER_THROTTLING_INFO_CLASS: u32 = 4;
    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetProcessInformation(
            h_process: isize,
            process_information_class: u32,
            process_information: *const std::ffi::c_void,
            process_information_size: u32,
        ) -> i32;
    }
    let mask = if enabled {
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED
    } else {
        0
    };
    let throttle = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: mask,
        state_mask: mask,
    };
    let ok = unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            PROCESS_POWER_THROTTLING_INFO_CLASS,
            (&throttle as *const ProcessPowerThrottlingState).cast(),
            std::mem::size_of::<ProcessPowerThrottlingState>() as u32,
        ) != 0
    };
    if ok {
        EFFICIENCY_MODE_STATE.store(desired, Ordering::Relaxed);
    }
}

pub fn close_hwnd(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    const WM_CLOSE: u32 = 0x0010;
    extern "system" {
        fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    }
    unsafe {
        let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clamp_rect_to_work_area() {
        assert_eq!(
            clamp_rect_to_work_area(1800, 1000, 260, 220, 0, 0, 1920, 1040),
            (1660, 820)
        );
        assert_eq!(
            clamp_rect_to_work_area(-20, -10, 260, 220, 0, 0, 1920, 1040),
            (0, 0)
        );
        // Smaller work area than popup size clamps cleanly to work origin.
        assert_eq!(
            clamp_rect_to_work_area(50, 50, 500, 500, 10, 20, 300, 200),
            (10, 20)
        );
        assert_eq!(
            clamp_popup_size_to_work_area(320, 750, 0, 0, 1366, 720),
            (320, 720)
        );
        assert_eq!(
            clamp_popup_size_to_work_area(0, -10, 0, 0, 1366, 720),
            (1, 1)
        );
        assert_eq!(
            clamp_popup_size_to_work_area(800, 500, 100, 50, 500, 450),
            (400, 400)
        );
        assert!(!is_window_still_focused_or_active(0));
        assert!(point_in_rect(10, 20, (10, 20, 100, 50)));
        assert!(!point_in_rect(9, 20, (10, 20, 100, 50)));
        assert!(!point_in_rect(101, 20, (10, 20, 100, 50)));
        assert!(!point_in_rect(50, 51, (10, 20, 100, 50)));
    }

    #[test]
    fn test_should_skip_translate_message_for_browser_shortcuts() {
        const WM_KEYDOWN: u32 = 0x0100;
        const WM_KEYUP: u32 = 0x0101;
        const WM_CHAR: u32 = 0x0102;
        const WM_SYSKEYDOWN: u32 = 0x0104;
        const WM_SYSKEYUP: u32 = 0x0105;

        assert!(should_skip_translate_message(WM_KEYDOWN, 0x54, true, false, false)); // Ctrl+T
        assert!(should_skip_translate_message(WM_KEYUP, 0x54, true, false, false));
        assert!(should_skip_translate_message(WM_KEYDOWN, 0x57, true, false, false)); // Ctrl+W
        assert!(should_skip_translate_message(WM_SYSKEYDOWN, 0x53, false, true, false)); // Alt+S
        assert!(should_skip_translate_message(WM_SYSKEYUP, 0x53, false, true, false));

        // Normal typing, copy shortcut (Ctrl+C), and non-key messages pass through TranslateMessage.
        assert!(!should_skip_translate_message(WM_KEYDOWN, 0x54, false, false, false));
        assert!(!should_skip_translate_message(WM_KEYDOWN, 0x43, true, false, false));
        assert!(!should_skip_translate_message(WM_CHAR, 0x14, true, false, false));
    }

    #[test]
    fn test_host_window_char_response_silences_unhandled_chars() {
        const WM_ACTIVATE: u32 = 0x0006;
        const WM_CHAR: u32 = 0x0102;
        const WM_DEADCHAR: u32 = 0x0103;
        const WM_SYSCHAR: u32 = 0x0106;
        const WM_SYSDEADCHAR: u32 = 0x0107;
        const WM_MENUCHAR: u32 = 0x0120;

        assert_eq!(host_window_char_response(WM_CHAR, 0x14), Some(0)); // Ctrl+T
        assert_eq!(host_window_char_response(WM_CHAR, 0x17), Some(0)); // Ctrl+W
        assert_eq!(host_window_char_response(WM_DEADCHAR, b'a' as usize), Some(0));
        assert_eq!(host_window_char_response(WM_SYSDEADCHAR, b'a' as usize), Some(0));
        assert_eq!(host_window_char_response(WM_SYSCHAR, b's' as usize), Some(0));
        assert_eq!(host_window_char_response(WM_SYSCHAR, 0x20), None); // Alt+Space menu
        assert_eq!(host_window_char_response(WM_MENUCHAR, 0), Some(2 << 16));
        assert_eq!(host_window_char_response(WM_ACTIVATE, 1), None);
    }

    #[test]
    fn test_explorer_executable_path_prefers_system_root() {
        let resolved = explorer_executable_path().expect("explorer.exe");
        assert!(resolved
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("explorer.exe")));
        if let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
            let candidate = PathBuf::from(root).join("explorer.exe");
            if candidate.is_file() {
                assert_eq!(resolved, candidate);
                assert!(resolved.is_file());
            }
        }
    }

    #[test]
    fn test_png_bytes_to_dib_decodes_valid_png() {
        const VALID_1X1_PNG: &[u8] = &[
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1,
            8, 6, 0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 13, 73, 68, 65, 84, 120, 156, 99, 16, 84, 50,
            254, 15, 0, 2, 20, 1, 102, 4, 224, 222, 127, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96,
            130,
        ];
        let dib = png_bytes_to_dib(VALID_1X1_PNG).expect("expected 1x1 PNG to decode to DIB");
        assert_eq!(dib.len(), 44);
        assert!(png_bytes_to_dib(&[]).is_none());
        assert!(png_bytes_to_dib(b"not-a-png").is_none());
    }

    #[test]
    fn test_process_private_memory_bytes_queries_self_and_rejects_zero() {
        assert!(process_private_memory_bytes(0).is_none());
        assert!(process_private_memory_bytes(std::process::id()).is_some_and(|b| b > 0));
        let sys = query_system_memory_power_state().expect("GlobalMemoryStatusEx must succeed");
        assert!(sys.total_phys_mb > 0);
        assert!(sys.memory_load_pct <= 100);
    }

    #[test]
    fn test_render_fullscreen_exit_bgra_transparent_corners_and_white_center() {
        let size = 44i32;
        let buf = render_fullscreen_exit_bgra(size, false);
        assert_eq!(buf.len(), (size * size * 4) as usize);
        // Corner pixel (0, 0) must be 100% transparent so no square box appears.
        assert_eq!(buf[3], 0);
        // Center pixel lies on the `×` intersection and must be opaque white.
        let mid = ((size / 2) * size + (size / 2)) as usize * 4;
        assert!(buf[mid + 3] >= 250);
        assert!(buf[mid] >= 245 && buf[mid + 1] >= 245 && buf[mid + 2] >= 245);
    }

    #[test]
    fn test_validate_copydata_url_bytes_bounds_utf8_and_control_chars() {
        assert_eq!(
            validate_copydata_url_bytes(b"https://example.com/"),
            Some("https://example.com/".to_string())
        );
        assert_eq!(validate_copydata_url_bytes(b""), None);
        assert_eq!(validate_copydata_url_bytes(b"   "), None);
        assert_eq!(validate_copydata_url_bytes(&[0xFF, 0xFE]), None);
        assert_eq!(
            validate_copydata_url_bytes(b"https://example.com/\r\n"),
            Some("https://example.com/".to_string())
        );
        assert_eq!(
            validate_copydata_url_bytes(b"https://example.com/\0evil"),
            None
        );
        assert_eq!(
            validate_copydata_url_bytes(&vec![b'a'; MAX_COPYDATA_URL_BYTES + 1]),
            None
        );
    }

    #[test]
    fn test_is_devtools_window_candidate() {
        assert!(is_devtools_window_candidate("Chrome_WidgetWin_1", "DevTools - example.com"));
        assert!(is_devtools_window_candidate("Chrome_WidgetWin_1", "devtools"));
        assert!(!is_devtools_window_candidate("OtherClass", "DevTools"));
        assert!(!is_devtools_window_candidate("Chrome_WidgetWin_1", "Example - TPT Browser"));
        assert!(!is_devtools_window_candidate("Chrome_WidgetWin_1", "日本語テスト"));
        assert!(!is_devtools_window_candidate("Chrome_WidgetWin_1", "あいうえお"));
        assert_eq!(find_devtools_hwnd(None, &[]), None);
    }

    #[test]
    fn test_is_rect_fully_covered() {
        // Single covering window
        assert!(is_rect_fully_covered((10, 10, 110, 110), &[(0, 0, 200, 200)]));
        // 2x2 tiled windows covering target exactly
        assert!(is_rect_fully_covered(
            (0, 0, 100, 100),
            &[(0, 0, 50, 50), (50, 0, 100, 50), (0, 50, 50, 100), (50, 50, 100, 100)]
        ));
        // Partial coverage leaving a 1px sliver
        assert!(!is_rect_fully_covered((0, 0, 100, 100), &[(0, 0, 99, 100)]));
        // Empty target rect is trivially covered
        assert!(is_rect_fully_covered((50, 50, 50, 100), &[]));
        // 20 disjoint interior holes fail safe (false) without exponential blowup
        let holes: Vec<(i32, i32, i32, i32)> = (0..20)
            .map(|i| {
                let x = 10 + (i % 5) * 20;
                let y = 10 + (i / 5) * 20;
                (x, y, x + 5, y + 5)
            })
            .collect();
        assert!(!is_rect_fully_covered((0, 0, 200, 200), &holes));
    }
}
