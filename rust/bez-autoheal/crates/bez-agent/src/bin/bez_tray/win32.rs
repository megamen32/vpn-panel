//! Small Win32 surface used by the desktop tray. No policy or network effects.
#![allow(non_snake_case, dead_code)]
use std::ffi::c_void;

pub type Handle = *mut c_void;
pub type Hwnd = Handle;
pub type Menu = Handle;
pub type Icon = Handle;
pub type WndProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}
#[repr(C)]
pub struct MonitorInfo {
    pub size: u32,
    pub whole: Rect,
    pub work: Rect,
    pub flags: u32,
}
/// TTTOOLINFOW
#[repr(C)]
pub struct ToolInfo {
    pub size: u32,
    pub flags: u32,
    pub hwnd: Hwnd,
    pub id: usize,
    pub rect: Rect,
    pub instance: Handle,
    pub text: *const u16,
    pub param: isize,
    pub reserved: *mut c_void,
}
#[repr(C)]
pub struct Message {
    pub hwnd: Hwnd,
    pub message: u32,
    pub wparam: usize,
    pub lparam: isize,
    pub time: u32,
    pub point: Point,
    pub private: u32,
}
#[repr(C)]
pub struct WindowClass {
    pub style: u32,
    pub proc: Option<WndProc>,
    pub class_extra: i32,
    pub window_extra: i32,
    pub instance: Handle,
    pub icon: Icon,
    pub cursor: Handle,
    pub background: Handle,
    pub menu_name: *const u16,
    pub class_name: *const u16,
}
#[repr(C)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}
#[repr(C)]
pub struct NotifyIconData {
    pub size: u32,
    pub hwnd: Hwnd,
    pub id: u32,
    pub flags: u32,
    pub callback: u32,
    pub icon: Icon,
    pub tip: [u16; 128],
    pub state: u32,
    pub state_mask: u32,
    pub info: [u16; 256],
    pub timeout_or_version: u32,
    pub info_title: [u16; 64],
    pub info_flags: u32,
    pub guid: Guid,
    pub balloon_icon: Icon,
}

pub const WM_DESTROY: u32 = 0x0002;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_MENUSELECT: u32 = 0x011f;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_CONTEXTMENU: u32 = 0x007b;
pub const WM_APP: u32 = 0x8000;
pub const NIM_ADD: u32 = 0;
pub const NIM_MODIFY: u32 = 1;
pub const NIM_DELETE: u32 = 2;
pub const NIM_SETVERSION: u32 = 4;
pub const NIF_MESSAGE: u32 = 1;
pub const NIF_ICON: u32 = 2;
pub const NIF_TIP: u32 = 4;
pub const NIF_INFO: u32 = 0x10;
pub const NIF_SHOWTIP: u32 = 0x80;
pub const MF_STRING: u32 = 0;
pub const MF_GRAYED: u32 = 1;
pub const MF_CHECKED: u32 = 8;
pub const MF_POPUP: u32 = 0x10;
pub const MF_SEPARATOR: u32 = 0x800;
pub const TPM_RETURNCMD: u32 = 0x100;
pub const TPM_RIGHTBUTTON: u32 = 2;
pub const WS_POPUP: u32 = 0x8000_0000;
pub const WS_EX_TOPMOST: u32 = 8;
pub const TTS_ALWAYSTIP: u32 = 1;
pub const TTS_NOPREFIX: u32 = 2;
pub const TTF_TRACK: u32 = 0x20;
pub const TTF_ABSOLUTE: u32 = 0x80;
pub const TTF_TRANSPARENT: u32 = 0x100;
pub const TTM_TRACKACTIVATE: u32 = 0x411;
pub const TTM_TRACKPOSITION: u32 = 0x412;
pub const TTM_SETMAXTIPWIDTH: u32 = 0x418;
pub const TTM_GETBUBBLESIZE: u32 = 0x41e;
pub const TTM_ADDTOOLW: u32 = 0x432;
pub const TTM_UPDATETIPTEXTW: u32 = 0x439;
pub const IMAGE_ICON: u32 = 1;
pub const SM_CXSMICON: i32 = 49;
pub const SM_CYSMICON: i32 = 50;

#[link(name = "comctl32")]
unsafe extern "system" {
    pub fn InitCommonControls();
}
#[link(name = "user32")]
unsafe extern "system" {
    pub fn SendMessageW(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize;
    pub fn SetWindowPos(
        hwnd: Hwnd,
        after: Hwnd,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> i32;
    pub fn GetWindow(hwnd: Hwnd, relation: u32) -> Hwnd;
    pub fn EndMenu() -> i32;
    pub fn IsWindow(hwnd: Hwnd) -> i32;
    pub fn IsWindowVisible(hwnd: Hwnd) -> i32;
    pub fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    pub fn GetDpiForSystem() -> u32;
    pub fn MonitorFromPoint(point: Point, flags: u32) -> Handle;
    pub fn GetMonitorInfoW(monitor: Handle, info: *mut MonitorInfo) -> i32;
    pub fn RegisterClassW(class: *const WindowClass) -> u16;
    pub fn FindWindowW(class: *const u16, title: *const u16) -> Hwnd;
    pub fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: Menu,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    pub fn DefWindowProcW(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize;
    pub fn GetMessageW(message: *mut Message, hwnd: Hwnd, min: u32, max: u32) -> i32;
    pub fn TranslateMessage(message: *const Message) -> i32;
    pub fn DispatchMessageW(message: *const Message) -> isize;
    pub fn PostMessageW(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> i32;
    pub fn PostQuitMessage(exit_code: i32);
    pub fn DestroyWindow(hwnd: Hwnd) -> i32;
    pub fn CreatePopupMenu() -> Menu;
    pub fn AppendMenuW(menu: Menu, flags: u32, id_or_submenu: usize, label: *const u16) -> i32;
    pub fn DestroyMenu(menu: Menu) -> i32;
    pub fn TrackPopupMenu(
        menu: Menu,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: Hwnd,
        rect: *const c_void,
    ) -> i32;
    pub fn GetCursorPos(point: *mut Point) -> i32;
    pub fn SetForegroundWindow(hwnd: Hwnd) -> i32;
    pub fn RegisterWindowMessageW(name: *const u16) -> u32;
    pub fn LoadIconW(instance: Handle, name: *const u16) -> Icon;
    pub fn LoadImageW(
        instance: Handle,
        name: *const u16,
        kind: u32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> Handle;
    pub fn GetSystemMetrics(index: i32) -> i32;
    pub fn DestroyIcon(icon: Icon) -> i32;
    pub fn SetTimer(hwnd: Hwnd, id: usize, milliseconds: u32, callback: *const c_void) -> usize;
    pub fn KillTimer(hwnd: Hwnd, id: usize) -> i32;
    pub fn MessageBoxW(hwnd: Hwnd, message: *const u16, title: *const u16, flags: u32) -> i32;
}
#[link(name = "shell32")]
unsafe extern "system" {
    pub fn Shell_NotifyIconW(message: u32, data: *const NotifyIconData) -> i32;
    pub fn ShellExecuteW(
        hwnd: Hwnd,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
    ) -> Handle;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn GetModuleHandleW(name: *const u16) -> Handle;
    pub fn GetLastError() -> u32;
    pub fn SetLastError(error: u32);
    pub fn CreateMutexW(attributes: *const c_void, initial_owner: i32, name: *const u16) -> Handle;
    pub fn CloseHandle(handle: Handle) -> i32;
}

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}
pub fn set_text<const N: usize>(buffer: &mut [u16; N], text: &str) {
    buffer.fill(0);
    for (slot, unit) in buffer
        .iter_mut()
        .take(N.saturating_sub(1))
        .zip(text.encode_utf16())
    {
        *slot = unit;
    }
}
