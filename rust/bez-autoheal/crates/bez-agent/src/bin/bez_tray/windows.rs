//! Win32 notification-area renderer for the same menu and HTTP owner as macOS.
//! Opening the tray only reads the local API; mutations require a menu click.
use super::http::{self, ActionOutcome, Client};
use super::registration::{self, Command};
use bez_platform::{
    adapters::windows_native as os,
    ui::tray::{DesktopMenuNode, DesktopTraySnapshot},
};
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::PathBuf,
    ptr,
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
#[path = "win32.rs"]
mod api;
use api::*;

const ICON_EVENT: u32 = WM_APP + 1;
const WORK_EVENT: u32 = WM_APP + 2;
enum Work {
    Refresh,
    Action(Value),
    Stop,
}
enum Event {
    Snapshot(Result<DesktopTraySnapshot, String>),
    Action(Result<ActionOutcome, String>),
}
struct State {
    hwnd: Hwnd,
    icon: Icon,
    custom_icon: bool,
    registered: bool,
    notification_operation: Value,
    notification_first_operation: Value,
    notification_attempts: u64,
    notification_accepted_attempts: u64,
    taskbar_created: u32,
    client: Client,
    snapshot: Option<DesktopTraySnapshot>,
    api_error: Option<String>,
    last_action: Option<String>,
    action_failed: bool,
    busy: bool,
    menu_open: bool,
    sender: Sender<Work>,
    receiver: Receiver<Event>,
}
thread_local! { static STATE: RefCell<Option<State>> = const { RefCell::new(None) }; }
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn receipt_path() -> Result<PathBuf, String> {
    Ok(std::env::var_os("BEZ_TRAY_STATE_FILE")
        .map(PathBuf::from)
        .unwrap_or(os::default_state_dir()?.join("tray-state.json")))
}
fn title(state: &State) -> String {
    state
        .snapshot
        .as_ref()
        .map(|s| s.button_title().into())
        .unwrap_or_else(|| "Bez · ?".into())
}
fn tooltip(state: &State) -> String {
    if let Some(error) = &state.api_error {
        format!("Bez: {}", http::display_text(error))
    } else {
        state
            .snapshot
            .as_ref()
            .map(|s| format!("{} · {}", s.status_label, s.connection_status))
            .unwrap_or_else(|| "Bez: получаю состояние…".into())
    }
}
fn local_node(id: &str, label: &str, action: &str) -> DesktopMenuNode {
    DesktopMenuNode {
        id: id.into(),
        kind: "action".into(),
        label: label.into(),
        enabled: true,
        checked: false,
        payload: None,
        local: Some(action.into()),
        children: vec![],
    }
}
fn nodes(state: &State) -> Vec<DesktopMenuNode> {
    let mut nodes = state
        .snapshot
        .as_ref()
        .map(|s| s.menu.clone())
        .unwrap_or_else(|| {
            vec![
                local_node("windows-open", "Открыть Bez", "open"),
                local_node("windows-refresh", "Обновить состояние", "refresh"),
                local_node("windows-quit", "Закрыть значок", "quit"),
            ]
        });
    if let Some(message) = state.api_error.as_ref().or(state.last_action.as_ref()) {
        nodes.insert(
            0,
            DesktopMenuNode {
                id: "windows-result".into(),
                kind: "status".into(),
                label: http::display_text(message),
                enabled: false,
                checked: false,
                payload: None,
                local: None,
                children: vec![],
            },
        );
    }
    fn availability(nodes: &mut [DesktopMenuNode], unavailable: bool, busy: bool) {
        for node in nodes {
            if node.payload.is_some() && (unavailable || busy) {
                node.enabled = false;
            }
            availability(&mut node.children, unavailable, busy);
        }
    }
    availability(&mut nodes, state.api_error.is_some(), state.busy);
    nodes
}
fn receipt(state: &State) -> Result<(), String> {
    let body = json!({"schema":"bez.tray.state.v1","renderer":"rust-win32","pid":std::process::id(),
        "observedAtMs":now_ms(),"nativeIconRegistered":state.registered,"statusItemVisible":state.registered,
        "notificationAreaPresent":unsafe { !FindWindowW(wide("Shell_TrayWnd").as_ptr(),ptr::null()).is_null() },
        "notificationOperation":state.notification_operation,"notificationFirstOperation":state.notification_first_operation,
        "notificationAttempts":state.notification_attempts,"notificationAcceptedAttempts":state.notification_accepted_attempts,"nativeWindow":state.hwnd as usize,
        "buttonWindowVisible":Value::Null,"visibility":"notification-area-or-overflow",
        "title":title(state),"tooltip":tooltip(state),"apiConnected":state.snapshot.is_some()&&state.api_error.is_none(),
        "connection":state.snapshot.as_ref().map(|s|&s.connection),"clientVersion":state.snapshot.as_ref().map(|s|&s.client_version),
        "busy":state.busy,"menuOpen":state.menu_open,"menu":nodes(state),"lastAction":state.last_action,"lastActionFailed":state.action_failed});
    os::atomic_write(&receipt_path()?, body.to_string().as_bytes())
}
pub fn inspect() -> Result<(), String> {
    let path = receipt_path()?;
    os::reject_reparse(&path)?;
    let mut bytes = vec![];
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("tray receipt exceeds limit".into());
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let pid = value["pid"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or("invalid tray PID")?;
    let observed = value["observedAtMs"]
        .as_u64()
        .ok_or("missing tray timestamp")?;
    if value["schema"] != "bez.tray.state.v1"
        || value["renderer"] != "rust-win32"
        || now_ms().saturating_sub(observed) > 30_000
        || !os::process_running(pid)
        || value["nativeIconRegistered"] != true
    {
        return Err(format!(
            "native Windows tray unavailable: registered={}, alive={}, ageMs={}, notificationAreaPresent={}, shellOperation={}",
            value["nativeIconRegistered"], os::process_running(pid),
            now_ms().saturating_sub(observed), value["notificationAreaPresent"], value["notificationOperation"]
        ));
    }
    println!("{value}");
    Ok(())
}
unsafe fn icon_data(state: &State) -> NotifyIconData {
    let mut data: NotifyIconData = std::mem::zeroed();
    data.size = std::mem::size_of::<NotifyIconData>() as u32;
    data.hwnd = state.hwnd;
    data.id = 1;
    data.flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.callback = ICON_EVENT;
    data.icon = state.icon;
    set_text(&mut data.tip, &tooltip(state));
    data
}
unsafe fn refresh_icon(state: &mut State, add: bool) {
    let data = icon_data(state);
    let operation = match registration::command(state.registered, add) {
        Command::Add => NIM_ADD,
        Command::Modify => NIM_MODIFY,
    };
    // A failed MODIFY may mean Explorer lost the icon. Clear the claim and let
    // the existing refresh retry ADD, just as after a rejected initial ADD.
    let started = Instant::now();
    SetLastError(0);
    let accepted = Shell_NotifyIconW(operation, &data) != 0;
    let raw_error = GetLastError();
    state.registered = accepted;
    // Shell_NotifyIcon does not promise an extended Win32 error. Retain the
    // immediate raw value only as diagnostics; the BOOL remains authoritative.
    state.notification_operation = json!({
        "operation":if operation == NIM_ADD { "add" } else { "modify" },
        "accepted":accepted,"lastErrorRaw":raw_error,
        "elapsedMs":started.elapsed().as_millis() as u64,
        "structureSize":data.size,"iconPresent":!data.icon.is_null()
    });
    if state.notification_first_operation.is_null() {
        state.notification_first_operation = state.notification_operation.clone();
    }
    state.notification_attempts = state.notification_attempts.saturating_add(1);
    if accepted {
        state.notification_accepted_attempts =
            state.notification_accepted_attempts.saturating_add(1);
    }
}
fn post(tx: &Sender<Event>, hwnd: isize, event: Event) -> bool {
    let ok = tx.send(event).is_ok();
    if ok {
        unsafe {
            PostMessageW(hwnd as Hwnd, WORK_EVENT, 0, 0);
        }
    }
    ok
}
fn worker(client: Client, hwnd: isize, rx: Receiver<Work>, tx: Sender<Event>) {
    if !post(&tx, hwnd, Event::Snapshot(client.snapshot())) {
        return;
    }
    // The action runs on its own thread so the stages of the change show.
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    loop {
        let interval = http::poll_interval(running.load(std::sync::atomic::Ordering::Acquire));
        match rx.recv_timeout(interval) {
            Ok(Work::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Ok(Work::Action(payload)) => {
                running.store(true, std::sync::atomic::Ordering::Release);
                let (tx, running) = (tx.clone(), std::sync::Arc::clone(&running));
                std::thread::spawn(move || {
                    let result = client.action(payload);
                    running.store(false, std::sync::atomic::Ordering::Release);
                    post(&tx, hwnd, Event::Action(result));
                    post(&tx, hwnd, Event::Snapshot(client.snapshot()));
                });
            }
            Ok(Work::Refresh) | Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if !post(&tx, hwnd, Event::Snapshot(client.snapshot())) {
            return;
        }
    }
}
unsafe fn drain_events() {
    let mut confirmations = vec![];
    STATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(state) = slot.as_mut() else {
            return;
        };
        while let Ok(event) = state.receiver.try_recv() {
            match event {
                Event::Snapshot(Ok(snapshot)) => {
                    state.snapshot = Some(snapshot);
                    state.api_error = None;
                }
                Event::Snapshot(Err(error)) => state.api_error = Some(error),
                Event::Action(Ok(ActionOutcome::Complete(message))) => {
                    state.busy = false;
                    state.last_action = Some(message);
                    state.action_failed = false;
                }
                Event::Action(Err(error)) => {
                    state.busy = false;
                    state.last_action = Some(error);
                    state.action_failed = true;
                }
                Event::Action(Ok(ActionOutcome::Confirmation {
                    payload,
                    message,
                    confirmation,
                })) => confirmations.push((payload, message, confirmation)),
            }
        }
        refresh_icon(state, false);
        let _ = receipt(state);
    });
    for (payload, message, confirmation) in confirmations {
        let hwnd = STATE.with(|s| {
            s.borrow()
                .as_ref()
                .map(|s| s.hwnd)
                .unwrap_or(ptr::null_mut())
        });
        let approved = MessageBoxW(
            hwnd,
            wide(&http::display_text(&message)).as_ptr(),
            wide("Bez").as_ptr(),
            4 | 0x20 | 0x100,
        ) == 6;
        STATE.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                if approved {
                    state.busy = true;
                    let _ = state.sender.send(Work::Action(http::confirmed_payload(
                        payload,
                        &confirmation,
                    )));
                } else {
                    state.busy = false;
                    state.last_action = Some("Действие отменено".into());
                    let _ = state.sender.send(Work::Refresh);
                }
            }
        });
    }
}
unsafe fn append_nodes(
    menu: Menu,
    nodes: &[DesktopMenuNode],
    commands: &mut BTreeMap<u32, DesktopMenuNode>,
    next: &mut u32,
) {
    for node in nodes {
        if node.kind == "separator" {
            AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
            continue;
        }
        let label = wide(&node.label.replace('&', "&&"));
        if node.kind == "submenu" {
            let child = CreatePopupMenu();
            if child.is_null() {
                continue;
            }
            append_nodes(child, &node.children, commands, next);
            AppendMenuW(menu, MF_POPUP, child as usize, label.as_ptr());
        } else {
            let id = *next;
            *next += 1;
            let actionable =
                node.kind == "action" && (node.payload.is_some() || node.local.is_some());
            let flags = MF_STRING
                | if node.enabled && actionable {
                    0
                } else {
                    MF_GRAYED
                }
                | if node.checked { MF_CHECKED } else { 0 };
            AppendMenuW(menu, flags, id as usize, label.as_ptr());
            if actionable && node.enabled {
                commands.insert(id, node.clone());
            }
        }
    }
}
unsafe fn open(client: Client, hwnd: Hwnd) {
    let result = ShellExecuteW(
        hwnd,
        wide("open").as_ptr(),
        wide(&client.url()).as_ptr(),
        ptr::null(),
        ptr::null(),
        1,
    );
    if result as isize <= 32 {
        STATE.with(|slot| {
            if let Some(s) = slot.borrow_mut().as_mut() {
                s.last_action = Some("Не удалось открыть браузер".into());
                s.action_failed = true;
            }
        });
    }
}
unsafe fn popup(hwnd: Hwnd) {
    let rendered = STATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        slot.as_mut().map(|s| {
            s.menu_open = true;
            nodes(s)
        })
    });
    let Some(rendered) = rendered else { return };
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let mut commands = BTreeMap::new();
    let mut next = 1;
    append_nodes(menu, &rendered, &mut commands, &mut next);
    let mut point = Point::default();
    GetCursorPos(&mut point);
    SetForegroundWindow(hwnd);
    let chosen = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
        point.x,
        point.y,
        0,
        hwnd,
        ptr::null(),
    );
    DestroyMenu(menu);
    PostMessageW(hwnd, 0, 0, 0);
    STATE.with(|slot| {
        if let Some(s) = slot.borrow_mut().as_mut() {
            s.menu_open = false;
        }
    });
    let Some(node) = commands.remove(&(chosen as u32)) else {
        return;
    };
    match node.local.as_deref() {
        Some("quit") => {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        Some("open") => {
            let client = STATE.with(|s| s.borrow().as_ref().map(|s| s.client));
            if let Some(client) = client {
                open(client, hwnd);
            }
        }
        Some("refresh") => STATE.with(|slot| {
            if let Some(s) = slot.borrow().as_ref() {
                let _ = s.sender.send(Work::Refresh);
            }
        }),
        _ => {
            if let Some(payload) = node.payload {
                STATE.with(|slot| {
                    if let Some(s) = slot.borrow_mut().as_mut() {
                        if !s.busy {
                            s.busy = true;
                            s.last_action = None;
                            let _ = s.sender.send(Work::Action(payload));
                        }
                    }
                });
            }
        }
    }
}
unsafe extern "system" fn window_proc(
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let taskbar = STATE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|s| s.taskbar_created)
            .unwrap_or(0)
    });
    if taskbar != 0 && message == taskbar {
        STATE.with(|slot| {
            if let Some(s) = slot.borrow_mut().as_mut() {
                refresh_icon(s, true);
            }
        });
        return 0;
    }
    match message {
        ICON_EVENT => {
            match lparam as u32 {
                WM_RBUTTONUP | WM_CONTEXTMENU => popup(hwnd),
                WM_LBUTTONDBLCLK => {
                    let c = STATE.with(|s| s.borrow().as_ref().map(|s| s.client));
                    if let Some(c) = c {
                        open(c, hwnd);
                    }
                }
                _ => {}
            };
            0
        }
        WORK_EVENT | WM_TIMER => {
            drain_events();
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, 1);
            STATE.with(|slot| {
                if let Some(s) = slot.borrow_mut().take() {
                    let _ = s.sender.send(Work::Stop);
                    Shell_NotifyIconW(NIM_DELETE, &icon_data(&s));
                    if s.custom_icon {
                        DestroyIcon(s.icon);
                    }
                }
            });
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, message, wparam, lparam),
    }
}
unsafe fn bez_icon(instance: Handle) -> (Icon, bool) {
    let mut pixels = [0u8; 32 * 32 * 4];
    let mut mask = [0xffu8; 32 * 32 / 8];
    for y in 0..32usize {
        for x in 0..32usize {
            if (3..29).contains(&x) && (3..29).contains(&y) {
                let i = (y * 32 + x) * 4;
                let white = (10..13).contains(&x) && (8..25).contains(&y)
                    || ((8..11).contains(&y) || (15..18).contains(&y) || (22..25).contains(&y))
                        && (10..21).contains(&x)
                    || (19..23).contains(&x) && ((10..15).contains(&y) || (18..22).contains(&y));
                pixels[i..i + 4].copy_from_slice(if white {
                    &[255, 255, 255, 255]
                } else {
                    &[215, 100, 35, 255]
                });
                mask[y * 4 + x / 8] &= !(0x80 >> (x % 8));
            }
        }
    }
    let icon = CreateIcon(instance, 32, 32, 1, 32, mask.as_ptr(), pixels.as_ptr());
    if icon.is_null() {
        (LoadIconW(ptr::null_mut(), 32512usize as *const u16), false)
    } else {
        (icon, true)
    }
}
pub fn run(client: Client) -> Result<(), String> {
    unsafe {
        let identity = format!("{}:{}", os::default_state_dir()?.display(), client.url());
        let mutex_name = format!(
            "Local\\BezTray-{}",
            &bez_platform::runtime_update::hash_bytes(identity.as_bytes())[..24]
        );
        let mutex = CreateMutexW(ptr::null(), 0, wide(&mutex_name).as_ptr());
        if mutex.is_null() {
            return Err("cannot own native tray instance".into());
        }
        struct Mutex(Handle);
        impl Drop for Mutex {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        let _mutex = Mutex(mutex);
        if GetLastError() == 183 {
            return Ok(());
        }
        let instance = GetModuleHandleW(ptr::null());
        let class = wide("BezNativeTrayWindow");
        let wc = WindowClass {
            style: 0,
            proc: Some(window_proc),
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: ptr::null_mut(),
            cursor: ptr::null_mut(),
            background: ptr::null_mut(),
            menu_name: ptr::null(),
            class_name: class.as_ptr(),
        };
        if RegisterClassW(&wc) == 0 {
            return Err(format!(
                "cannot register tray window: {}",
                std::io::Error::last_os_error()
            ));
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            wide("Bez").as_ptr(),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null_mut(),
        );
        if hwnd.is_null() {
            return Err("cannot create tray message window".into());
        }
        let (icon, custom_icon) = bez_icon(instance);
        let (work_tx, work_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let mut state = State {
            hwnd,
            icon,
            custom_icon,
            registered: false,
            notification_operation: Value::Null,
            notification_first_operation: Value::Null,
            notification_attempts: 0,
            notification_accepted_attempts: 0,
            taskbar_created: RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
            client,
            snapshot: None,
            api_error: None,
            last_action: None,
            action_failed: false,
            busy: false,
            menu_open: false,
            sender: work_tx,
            receiver: event_rx,
        };
        refresh_icon(&mut state, true);
        let _ = receipt(&state);
        STATE.with(|slot| *slot.borrow_mut() = Some(state));
        SetTimer(hwnd, 1, 1000, ptr::null());
        let raw = hwnd as isize;
        thread::spawn(move || worker(client, raw, work_rx, event_tx));
        let mut message: Message = std::mem::zeroed();
        loop {
            let status = GetMessageW(&mut message, ptr::null_mut(), 0, 0);
            if status == 0 {
                break;
            }
            if status < 0 {
                DestroyWindow(hwnd);
                return Err("native tray message loop failed".into());
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Ok(())
    }
}
