use std::path::{Path, PathBuf};
use std::time::Instant;

use tao::dpi::PhysicalSize;
use tao::event_loop::{EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::{EventLoopBuilderExtWindows, WindowExtWindows};
use tao::window::{Window, WindowId};

use tpt_browser::shortcuts::{claim_native_shortcut_dispatch, match_browser_shortcut};

use crate::{UserEvent, WindowEventKind};

const COPYDATA_OPEN_URL: usize = 0x5450_5431;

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
    true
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
        let res_id = 1usize as *const u16;
        let big = LoadImageW(hinst, res_id, IMAGE_ICON, 32, 32, LR_SHARED);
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
    }

    const WM_ACTIVATE: u32 = 0x0006;
    const WA_ACTIVE: usize = 1;
    const WM_COPYDATA: u32 = 0x004A;
    const WM_NCDESTROY: u32 = 0x0082;
    const WM_NCCALCSIZE: u32 = 0x0083;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;
    const WM_SYSKEYDOWN: u32 = 0x0104;
    const WM_SYSKEYUP: u32 = 0x0105;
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
        if msg == WM_COPYDATA && lparam != 0 && dw_ref_data != 0 {
            let cds = &*(lparam as *const CopyDataStruct);
            if cds.dw_data == COPYDATA_OPEN_URL && !cds.lp_data.is_null() && cds.cb_data > 0 {
                let slice = std::slice::from_raw_parts(cds.lp_data, (cds.cb_data as usize).min(4096));
                if let Ok(url) = std::str::from_utf8(slice) {
                    let state = &*(dw_ref_data as *const SubclassState);
                    let _ = state
                        .proxy
                        .send_event(UserEvent::OpenExternalUrl(url.to_string()));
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
        if let Some(ret) = host_window_char_response(msg, wparam) {
            return ret;
        }
        if msg == WM_ACTIVATE && dw_ref_data != 0 {
            let ret = DefSubclassProc(hwnd, msg, wparam, lparam);
            if (wparam & 0xFFFF) == WA_ACTIVE {
                let state = &*(dw_ref_data as *const SubclassState);
                let _ = state.proxy.send_event(UserEvent::Window {
                    window_id: state.window_id,
                    kind: WindowEventKind::RestoreWebviewFocus,
                });
            }
            return ret;
        }
        if msg == WM_NCCALCSIZE && wparam != 0 && IsZoomed(hwnd) != 0 {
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
        if msg == WM_NCDESTROY {
            let prop = host_prop_wide();
            let _ = RemovePropW(hwnd, prop.as_ptr());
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
    })) as usize;
    unsafe {
        SetWindowSubclass(hwnd, subclass_proc, 1, ref_data);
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
    if unsafe { GetClientRect(window.hwnd() as isize, &mut rc) } != 0 {
        ((rc.right - rc.left).max(0), (rc.bottom - rc.top).max(0))
    } else {
        let s: PhysicalSize<u32> = window.inner_size();
        (s.width as i32, s.height as i32)
    }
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
    unsafe {
        let _ = ShellExecuteW(None, w!("open"), &hpath, None, None, SW_SHOWNORMAL);
    }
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
    let _ = std::process::Command::new("explorer.exe")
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

pub fn pick_folder_dialog() -> Option<String> {
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
        SIGDN_FILESYSPATH,
    };

    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)
            .ok()?;
        if dialog.Show(None).is_err() {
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

pub fn pick_image_file_dialog() -> Option<PathBuf> {
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST,
        SIGDN_FILESYSPATH,
    };
    use windows_core::PCWSTR;

    let img_name = to_wide_nul("Images");
    let img_spec = to_wide_nul("*.png;*.jpg;*.jpeg;*.webp;*.gif;*.bmp");
    let all_name = to_wide_nul("All Files");
    let all_spec = to_wide_nul("*.*");
    let specs = [
        COMDLG_FILTERSPEC {
            pszName: PCWSTR(img_name.as_ptr()),
            pszSpec: PCWSTR(img_spec.as_ptr()),
        },
        COMDLG_FILTERSPEC {
            pszName: PCWSTR(all_name.as_ptr()),
            pszSpec: PCWSTR(all_spec.as_ptr()),
        },
    ];

    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST)
            .ok()?;
        let _ = dialog.SetFileTypes(&specs);
        if dialog.Show(None).is_err() {
            return None;
        }
        let item = dialog.GetResult().ok()?;
        let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        if pwstr.is_null() {
            return None;
        }
        let chosen = webview2_com::take_pwstr(pwstr);
        if chosen.is_empty() {
            return None;
        }
        let path = PathBuf::from(chosen);
        path.is_file().then_some(path)
    }
}

pub fn set_process_app_user_model_id() {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
        use windows_core::w;
        let _ = unsafe { SetCurrentProcessExplicitAppUserModelID(w!("TptBrowser.Browser")) };
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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
    if exe.is_empty() {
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

pub fn clamp_popup_origin(
    owner_hwnd: isize,
    desired_x: i32,
    desired_y: i32,
    width: i32,
    height: i32,
) -> (i32, i32) {
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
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
        fn MonitorFromWindow(hwnd: isize, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    }

    let hmon = unsafe { MonitorFromWindow(owner_hwnd, MONITOR_DEFAULTTONEAREST) };
    if hmon != 0 {
        let mut mi = MonitorInfo {
            cb_size: std::mem::size_of::<MonitorInfo>() as u32,
            rc_monitor: WinRect::default(),
            rc_work: WinRect::default(),
            dw_flags: 0,
        };
        if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
            return clamp_rect_to_work_area(
                desired_x,
                desired_y,
                width,
                height,
                mi.rc_work.left,
                mi.rc_work.top,
                mi.rc_work.right,
                mi.rc_work.bottom,
            );
        }
    }
    (desired_x.max(0), desired_y.max(0))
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
    if unsafe { ClientToScreen(window.hwnd() as isize, &mut pt) } != 0 {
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

pub fn apply_popup_dark_rounded_dwm(window: &Window) {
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
    const POPUP_BORDER_BGR: u32 = 0x0044_3F3D;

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

        let dark_mode: i32 = 1;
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
        let border_color: u32 = POPUP_BORDER_BGR;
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
        assert!(!is_window_still_focused_or_active(0));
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
}
