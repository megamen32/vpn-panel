//! The hint of a menu row. A Win32 menu has none of its own, so this is a
//! tooltip window that follows the row under the mouse.
use super::api::*;
use bez_platform::ui::tray::hints;
use std::{cell::RefCell, collections::BTreeMap, ptr};

/// Its own timer, next to the one that asks for news.
pub const TIMER: usize = 2;
const PAUSE_MS: u32 = 500;
const WIDTH: isize = 340;

/// How a menu names a row: its command, or for a submenu the menu and the place.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Row {
    Command(u32),
    Submenu(usize, u32),
}

struct Hints {
    window: Hwnd,
    owner: Hwnd,
    texts: BTreeMap<Row, String>,
    waiting: Option<Row>,
    shown: Option<Row>,
}
thread_local! { static HINTS: RefCell<Option<Hints>> = const { RefCell::new(None) }; }

/// The row that WM_MENUSELECT speaks of; None when it left the menu.
fn row(wparam: usize, lparam: isize) -> Option<Row> {
    let (id, flags) = (wparam as u32 & 0xffff, (wparam as u32) >> 16);
    if lparam == 0 || flags & MF_SEPARATOR != 0 {
        None
    } else if flags & MF_POPUP != 0 {
        Some(Row::Submenu(lparam as usize, id))
    } else {
        Some(Row::Command(id))
    }
}

unsafe fn tool(owner: Hwnd, text: *const u16) -> ToolInfo {
    let mut info: ToolInfo = std::mem::zeroed();
    // Without the last field: the version of the library that every program gets.
    info.size = std::mem::offset_of!(ToolInfo, reserved) as u32;
    info.flags = TTF_TRACK | TTF_ABSOLUTE | TTF_TRANSPARENT;
    info.hwnd = owner;
    info.id = 1;
    info.text = text;
    info
}

/// A menu is about to open with these rows. Without the window it opens too.
pub unsafe fn begin(owner: Hwnd, texts: BTreeMap<Row, String>) {
    end();
    InitCommonControls();
    let window = CreateWindowExW(
        WS_EX_TOPMOST,
        wide("tooltips_class32").as_ptr(),
        ptr::null(),
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        0,
        0,
        0,
        0,
        owner,
        ptr::null_mut(),
        GetModuleHandleW(ptr::null()),
        ptr::null_mut(),
    );
    if window.is_null() {
        return;
    }
    let empty = wide("");
    let info = tool(owner, empty.as_ptr());
    SendMessageW(window, TTM_ADDTOOLW, 0, &info as *const _ as isize);
    // A width of its own makes the tooltip break long lines.
    let dpi = GetDpiForSystem() as isize;
    SendMessageW(window, TTM_SETMAXTIPWIDTH, 0, WIDTH * dpi / 96);
    HINTS.with(|slot| {
        *slot.borrow_mut() = Some(Hints {
            window,
            owner,
            texts,
            waiting: None,
            shown: None,
        });
    });
}

pub unsafe fn end() {
    if let Some(hints) = HINTS.with(|slot| slot.borrow_mut().take()) {
        KillTimer(hints.owner, TIMER);
        DestroyWindow(hints.window);
    }
}

/// Hides the hint of the row before and lets the new one wait a moment.
pub unsafe fn selected(wparam: usize, lparam: isize) {
    let Some((window, owner, wait)) = HINTS.with(|slot| {
        let mut slot = slot.borrow_mut();
        let hints = slot.as_mut()?;
        let row = row(wparam, lparam).filter(|row| hints.texts.contains_key(row));
        // A menu names the same row again while the mouse moves over it.
        if row.is_some() && (row == hints.shown || row == hints.waiting) {
            return None;
        }
        hints.waiting = row;
        hints.shown = None;
        Some((hints.window, hints.owner, row.is_some()))
    }) else {
        return;
    };
    let empty = wide("");
    let info = tool(owner, empty.as_ptr());
    SendMessageW(window, TTM_TRACKACTIVATE, 0, &info as *const _ as isize);
    if wait {
        SetTimer(owner, TIMER, PAUSE_MS, ptr::null());
    } else {
        KillTimer(owner, TIMER);
    }
}

/// The mouse rested long enough.
pub unsafe fn show() {
    let Some((window, owner, text)) = HINTS.with(|slot| {
        let mut slot = slot.borrow_mut();
        let hints = slot.as_mut()?;
        KillTimer(hints.owner, TIMER);
        let row = hints.waiting.take()?;
        hints.shown = Some(row);
        Some((hints.window, hints.owner, wide(hints.texts.get(&row)?)))
    }) else {
        return;
    };
    let info = tool(owner, text.as_ptr());
    let info = &info as *const _ as isize;
    SendMessageW(window, TTM_UPDATETIPTEXTW, 0, info);
    let mut mouse = Point::default();
    GetCursorPos(&mut mouse);
    let (mouse, area) = ((mouse.x, mouse.y), area(mouse));
    let put = |size| {
        let (x, y) = hints::place(mouse, size, area);
        let place = (x as u16 as u32 | ((y as u16 as u32) << 16)) as isize;
        SendMessageW(window, TTM_TRACKPOSITION, 0, place);
    };
    // It has a size only once it is shown: Windows crashes when asked before.
    put((0, 0));
    SendMessageW(window, TTM_TRACKACTIVATE, 1, info);
    let mut shown = Rect::default();
    GetWindowRect(window, &mut shown);
    put((shown.right - shown.left, shown.bottom - shown.top));
    // Above the menu, which opened later: topmost, same place, not activated.
    SetWindowPos(
        window,
        -1isize as Hwnd,
        0,
        0,
        0,
        0,
        0x0001 | 0x0002 | 0x0010,
    );
}

/// The screen under the mouse without the taskbar.
unsafe fn area(mouse: Point) -> hints::Area {
    let mut info: MonitorInfo = std::mem::zeroed();
    info.size = std::mem::size_of::<MonitorInfo>() as u32;
    if GetMonitorInfoW(MonitorFromPoint(mouse, 2), &mut info) == 0 {
        return (0, 0, GetSystemMetrics(0), GetSystemMetrics(1));
    }
    let work = info.work;
    (work.left, work.top, work.right, work.bottom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_menu_names_its_rows() {
        let select = |id: usize, flags: u32| id | (flags as usize) << 16;
        assert_eq!(row(select(7, 0x80), 5), Some(Row::Command(7)));
        // A grey row has a hint too.
        assert_eq!(row(select(7, 0x81), 5), Some(Row::Command(7)));
        assert_eq!(row(select(2, 0x90), 5), Some(Row::Submenu(5, 2)));
        assert_eq!(row(select(0, 0x800), 5), None);
        assert_eq!(row(0xffff_0000, 0), None);
    }

    #[test]
    fn the_hint_appears_for_the_row_under_the_mouse_and_goes_away() {
        unsafe {
            let owner = CreateWindowExW(
                0,
                wide("STATIC").as_ptr(),
                ptr::null(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                GetModuleHandleW(ptr::null()),
                ptr::null_mut(),
            );
            assert!(!owner.is_null());
            let long = "Сайты идут напрямую, без VPN. ".repeat(8);
            begin(owner, BTreeMap::from([(Row::Command(1), long)]));
            let window = HINTS.with(|slot| slot.borrow().as_ref().unwrap().window);
            assert_eq!(IsWindowVisible(window), 0);
            selected(1, 5);
            assert_eq!(IsWindowVisible(window), 0, "it waits for the mouse to rest");
            show();
            assert_ne!(IsWindowVisible(window), 0);
            let mut at = Rect::default();
            GetWindowRect(window, &mut at);
            let mut mouse = Point::default();
            GetCursorPos(&mut mouse);
            let free = area(mouse);
            assert!(at.left >= free.0 && at.top >= free.1);
            assert!(at.right <= free.2 && at.bottom <= free.3);
            // Several lines, not one across the whole screen.
            assert!(at.bottom - at.top > 40 && at.right - at.left < 1200);
            selected(1, 5);
            assert_ne!(IsWindowVisible(window), 0, "the same row keeps it");
            selected(2, 5);
            assert_eq!(IsWindowVisible(window), 0);
            end();
            assert_eq!(IsWindow(window), 0);
            DestroyWindow(owner);
        }
    }

    thread_local! { static SEEN: RefCell<Vec<&'static str>> = const { RefCell::new(vec![]) }; }

    /// Is the hint above the open menu?
    unsafe fn above_the_menu(hint: Hwnd) -> bool {
        let mut window = FindWindowW(wide("#32768").as_ptr(), ptr::null());
        while !window.is_null() && window != hint {
            window = GetWindow(window, 3);
        }
        !window.is_null()
    }

    unsafe extern "system" fn person(hwnd: Hwnd, message: u32, w: usize, l: isize) -> isize {
        const DOWN: u32 = 0x0100;
        let see = |what| SEEN.with(|seen| seen.borrow_mut().push(what));
        match (message, w) {
            (WM_MENUSELECT, _) => selected(w, l),
            (WM_TIMER, TIMER) => {
                show();
                let window = HINTS.with(|slot| slot.borrow().as_ref().unwrap().window);
                if IsWindowVisible(window) != 0 && above_the_menu(window) {
                    see("hint");
                }
                EndMenu();
            }
            (WM_TIMER, 8) => {
                KillTimer(hwnd, 8);
                PostMessageW(hwnd, DOWN, 0x28, 0);
            }
            (WM_TIMER, 9) => {
                see("nothing came");
                EndMenu();
            }
            _ => return DefWindowProcW(hwnd, message, w, l),
        }
        0
    }

    #[test]
    fn an_open_menu_shows_the_hint_of_its_row_above_itself() {
        unsafe {
            let class = wide("BezHintTest");
            let mut description: WindowClass = std::mem::zeroed();
            description.proc = Some(person);
            description.instance = GetModuleHandleW(ptr::null());
            description.class_name = class.as_ptr();
            assert_ne!(RegisterClassW(&description), 0);
            let owner = CreateWindowExW(
                0,
                class.as_ptr(),
                ptr::null(),
                0,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                description.instance,
                ptr::null_mut(),
            );
            let menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, 1, wide("Выключен").as_ptr());
            begin(
                owner,
                BTreeMap::from([(Row::Command(1), "Подсказка".into())]),
            );
            SetForegroundWindow(owner);
            SetTimer(owner, 8, 300, ptr::null());
            SetTimer(owner, 9, 8000, ptr::null());
            let flags = TPM_RETURNCMD | TPM_RIGHTBUTTON;
            TrackPopupMenu(menu, flags, 300, 300, 0, owner, ptr::null());
            end();
            DestroyMenu(menu);
            DestroyWindow(owner);
            assert_eq!(SEEN.with(|seen| seen.borrow().clone()), ["hint"]);
        }
    }
}
