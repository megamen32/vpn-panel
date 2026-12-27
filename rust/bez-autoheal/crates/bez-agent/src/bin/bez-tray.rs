#![cfg_attr(windows, windows_subsystem = "windows")]
//! Native, read-only-on-startup desktop tray for the shared BezVPN API.
//! Network changes happen only after a menu click and through the API owner.
#[cfg(any(target_os = "macos", windows, test))]
#[path = "bez_tray/commands.rs"]
mod commands;
#[path = "bez_tray/http.rs"]
mod http;
#[cfg(target_os = "macos")]
#[path = "bez_tray/macos_icon.rs"]
mod macos_icon;
#[cfg(any(windows, test))]
#[path = "bez_tray/registration.rs"]
mod registration;
#[cfg(windows)]
#[path = "bez_tray/windows.rs"]
mod windows;

fn main() {
    #[cfg(windows)]
    if let Some(code) = bez_platform::adapters::windows_launcher::dispatch() {
        std::process::exit(code);
    }
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments == ["--help"] {
        println!("bezvpn-tray [--snapshot | --inspect]\nNative BezVPN status bar. Startup only reads the local API.");
        return;
    }
    let client = match http::Client::from_environment() {
        Ok(client) => client,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(64);
        }
    };
    if arguments == ["--snapshot"] {
        match client.snapshot() {
            Ok(mut state) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                state.menu = state.menu_at(now.as_millis() as u64, true);
                println!("{}", serde_json::to_string(&state).expect("tray snapshot"));
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    #[cfg(target_os = "macos")]
    {
        if arguments == ["--inspect"] {
            if let Err(error) = macos::inspect() {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        if !arguments.is_empty() {
            eprintln!("bezvpn-tray: unsupported argument; use --help");
            std::process::exit(64);
        }
        unsafe { macos::run(client) };
    }
    #[cfg(windows)]
    {
        let result = if arguments == ["--inspect"] {
            windows::inspect()
        } else if arguments.is_empty() {
            windows::run(client)
        } else {
            Err("bezvpn-tray: unsupported argument; see --help".into())
        };
        if let Err(error) = result {
            eprintln!("bezvpn-tray: {error}");
            std::process::exit(1);
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        eprintln!("bezvpn-tray requires macOS or Windows (read-only --snapshot is portable)");
        std::process::exit(64);
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::http::{self, ActionOutcome, Client};
    use super::{commands, macos_icon};
    use bez_platform::ui::tray::{
        compact_mac_tray_view, CompactMacTrayView, DesktopMenuNode, DesktopTrayContext,
        DesktopTraySnapshot,
    };
    use serde_json::{json, Value};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::ffi::{c_char, c_void, CStr, CString};
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::mem::transmute;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::ptr;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    type Id = *mut c_void;
    type Sel = *mut c_void;

    enum Work {
        Refresh,
        Action(Value),
    }

    enum Event {
        Snapshot(Result<DesktopTraySnapshot, String>),
        Action(Result<ActionOutcome, String>),
        Probe(Result<ActionOutcome, String>),
    }

    struct NativeState {
        app: Id,
        status_item: Id,
        button: Id,
        menu: Id,
        target: Id,
        client: Client,
        sender: Sender<Work>,
        receiver: Receiver<Event>,
        snapshot: Option<DesktopTraySnapshot>,
        api_error: Option<String>,
        action_message: Option<String>,
        action_failed: bool,
        busy: bool,
        probing: bool,
        pending: Option<Value>,
        menu_open: bool,
        dirty: bool,
        last_render_second: u64,
        last_receipt_second: u64,
        rendered_symbols: Vec<String>,
        icon_error: Option<String>,
    }

    thread_local! {
        static STATE: RefCell<Option<NativeState>> = const { RefCell::new(None) };
    }

    #[link(name = "Cocoa", kind = "framework")]
    extern "C" {
        static NSRunLoopCommonModes: Id;
    }
    #[link(name = "objc", kind = "dylib")]
    extern "C" {
        fn objc_allocateClassPair(superclass: Id, name: *const c_char, extra_bytes: usize) -> Id;
        fn objc_getClass(name: *const c_char) -> Id;
        fn objc_msgSend();
        fn objc_registerClassPair(class: Id);
        fn class_addMethod(
            class: Id,
            selector: Sel,
            implementation: *const c_void,
            types: *const c_char,
        ) -> bool;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn kill(pid: i32, signal: i32) -> i32;
    }

    unsafe fn class(name: &str) -> Id {
        let name = CString::new(name).expect("Objective-C class name");
        objc_getClass(name.as_ptr())
    }
    unsafe fn selector(name: &str) -> Sel {
        let name = CString::new(name).expect("Objective-C selector");
        sel_registerName(name.as_ptr())
    }
    unsafe fn send0<T>(object: Id, selector: Sel) -> T {
        let function: unsafe extern "C" fn(Id, Sel) -> T = transmute(objc_msgSend as *const ());
        function(object, selector)
    }
    unsafe fn send_id<T>(object: Id, selector: Sel, argument: Id) -> T {
        let function: unsafe extern "C" fn(Id, Sel, Id) -> T = transmute(objc_msgSend as *const ());
        function(object, selector, argument)
    }
    unsafe fn send_f64<T>(object: Id, selector: Sel, argument: f64) -> T {
        let function: unsafe extern "C" fn(Id, Sel, f64) -> T =
            transmute(objc_msgSend as *const ());
        function(object, selector, argument)
    }
    unsafe fn send_i64<T>(object: Id, selector: Sel, argument: isize) -> T {
        let function: unsafe extern "C" fn(Id, Sel, isize) -> T =
            transmute(objc_msgSend as *const ());
        function(object, selector, argument)
    }
    unsafe fn send_bool<T>(object: Id, selector: Sel, argument: bool) -> T {
        let function: unsafe extern "C" fn(Id, Sel, bool) -> T =
            transmute(objc_msgSend as *const ());
        function(object, selector, argument)
    }
    unsafe fn send3<T>(object: Id, selector: Sel, first: Id, second: Id, third: Id) -> T {
        let function: unsafe extern "C" fn(Id, Sel, Id, Id, Id) -> T =
            transmute(objc_msgSend as *const ());
        function(object, selector, first, second, third)
    }
    unsafe fn string(value: &str) -> Id {
        let value = CString::new(value).expect("validated tray string");
        let function: unsafe extern "C" fn(Id, Sel, *const c_char) -> Id =
            transmute(objc_msgSend as *const ());
        function(
            class("NSString"),
            selector("stringWithUTF8String:"),
            value.as_ptr(),
        )
    }
    unsafe fn new_object(name: &str) -> Id {
        let object = send0::<Id>(class(name), selector("alloc"));
        send0(object, selector("init"))
    }
    unsafe fn release(object: Id) {
        let _: () = send0(object, selector("release"));
    }

    fn worker(client: Client, receiver: Receiver<Work>, sender: Sender<Event>) {
        if sender.send(Event::Snapshot(client.snapshot())).is_err() {
            return;
        }
        // The action runs on its own thread so state keeps refreshing and the
        // menu bar can show each stage of the change.
        let running = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        loop {
            let interval =
                http::poll_interval(running.load(std::sync::atomic::Ordering::Acquire) != 0);
            match receiver.recv_timeout(interval) {
                Ok(Work::Action(payload)) => {
                    running.fetch_add(1, std::sync::atomic::Ordering::Release);
                    let (sender, running) = (sender.clone(), std::sync::Arc::clone(&running));
                    std::thread::spawn(move || {
                        let probe = commands::is_probe(&payload);
                        let result = client.action(payload);
                        running.fetch_sub(1, std::sync::atomic::Ordering::Release);
                        let _ = sender.send(if probe {
                            Event::Probe(result)
                        } else {
                            Event::Action(result)
                        });
                        let _ = sender.send(Event::Snapshot(client.snapshot()));
                    });
                }
                Ok(Work::Refresh) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if sender
                .send(Event::Snapshot(client.observe(
                    running.load(std::sync::atomic::Ordering::Acquire) != 0,
                )))
                .is_err()
            {
                return;
            }
        }
    }

    unsafe fn add_node(
        menu: Id,
        node: &DesktopMenuNode,
        target: Id,
        tooltips: &BTreeMap<String, String>,
    ) {
        if node.kind == "separator" {
            let item = send0::<Id>(class("NSMenuItem"), selector("separatorItem"));
            let _: () = send_id(menu, selector("addItem:"), item);
            return;
        }
        let actionable = node.kind == "action" && (node.payload.is_some() || node.local.is_some());
        let item = send3::<Id>(
            send0::<Id>(class("NSMenuItem"), selector("alloc")),
            selector("initWithTitle:action:keyEquivalent:"),
            string(&node.label),
            if actionable {
                selector("performBezAction:")
            } else {
                ptr::null_mut()
            },
            string(""),
        );
        let _: () = send_bool(item, selector("setEnabled:"), node.enabled);
        let _: () = send_i64(
            item,
            selector("setState:"),
            if node.checked { 1 } else { 0 },
        );
        let _: () = send_id(item, selector("setIdentifier:"), string(&node.id));
        if let Some(tooltip) = tooltips.get(&node.id) {
            let _: () = send_id(item, selector("setToolTip:"), string(tooltip));
        }
        if actionable {
            let _: () = send_id(item, selector("setTarget:"), target);
            let represented = json!({"payload":node.payload,"local":node.local}).to_string();
            let _: () = send_id(
                item,
                selector("setRepresentedObject:"),
                string(&represented),
            );
        }
        if !node.children.is_empty() {
            let submenu = new_object("NSMenu");
            let _: () = send_bool(submenu, selector("setAutoenablesItems:"), false);
            for child in &node.children {
                add_node(submenu, child, target, tooltips);
            }
            let _: () = send_id(item, selector("setSubmenu:"), submenu);
            release(submenu);
        }
        let _: () = send_id(menu, selector("addItem:"), item);
        release(item);
    }

    fn presentation(state: &NativeState) -> CompactMacTrayView {
        let mut view = compact_mac_tray_view(
            state.snapshot.as_ref(),
            DesktopTrayContext {
                busy: state.busy,
                api_error: state.api_error.as_deref(),
                action_message: state.action_message.as_deref(),
                action_failed: state.action_failed,
                now_unix_ms: now_millis(),
            },
        );
        if let Some(pending) = &state.pending {
            if let Some(row) = view.menu.iter_mut().find(|i| i.id == "compact-busy") {
                row.label = if commands::is_stop(pending) {
                    "Выключу после текущего изменения".into()
                } else {
                    "Следом сменю выход".into()
                };
            }
        }
        if state.probing {
            if let Some(exits) = view.menu.iter_mut().find(|i| i.id == "endpoint") {
                for row in &mut exits.children {
                    if row.payload.as_ref().is_some_and(commands::is_probe) {
                        row.enabled = false;
                    }
                }
            }
            if !view.menu.iter().any(|i| i.id == "probe-progress") {
                let row = DesktopMenuNode {
                    id: "probe-progress".into(),
                    kind: "status".into(),
                    label: "Проверяю выходы…".into(),
                    enabled: false,
                    checked: false,
                    local: None,
                    payload: None,
                    children: vec![],
                };
                view.menu.insert(0, row);
            }
        }
        view
    }

    fn dispatch(state: &mut NativeState, payload: Value) {
        let probe = commands::is_probe(&payload);
        if probe && state.probing {
            return;
        }
        state.dirty = true;
        if state.busy && !probe {
            state.pending = commands::pending(state.pending.as_ref(), &payload);
            return;
        }
        state.action_failed = false;
        state.action_message = None;
        if state.sender.send(Work::Action(payload)).is_err() {
            state.action_failed = true;
            state.action_message = Some("Рабочий поток BezVPN завершился".into());
        } else if probe {
            state.probing = true;
        } else {
            state.busy = true;
        }
    }

    /// Keep observations current while an open menu retains its action targets.
    /// Action payloads are rebuilt only after close, avoiding a changed click target.
    unsafe fn update_open_menu(
        menu: Id,
        nodes: &[DesktopMenuNode],
        tooltips: &BTreeMap<String, String>,
    ) {
        let count = send0::<isize>(menu, selector("numberOfItems"));
        for index in 0..count {
            let item = send_i64::<Id>(menu, selector("itemAtIndex:"), index);
            let identifier = send0::<Id>(item, selector("identifier"));
            if identifier.is_null() {
                continue;
            }
            let raw = send0::<*const c_char>(identifier, selector("UTF8String"));
            if raw.is_null() {
                continue;
            }
            let id = CStr::from_ptr(raw).to_string_lossy();
            let Some(node) = nodes.iter().find(|node| node.id == id.as_ref()) else {
                let _: () = send_bool(item, selector("setEnabled:"), false);
                let _: () = send_id(item, selector("setToolTip:"), ptr::null_mut());
                // A disappeared observation must not retain an old confirmed
                // route. Preserve action objects, but invalidate read-only rows.
                if send0::<Id>(item, selector("representedObject")).is_null() {
                    let _: () = send_id(
                        item,
                        selector("setTitle:"),
                        string("Данные больше недоступны"),
                    );
                    let submenu = send0::<Id>(item, selector("submenu"));
                    if !submenu.is_null() {
                        update_open_menu(submenu, &[], tooltips);
                    }
                }
                continue;
            };
            if matches!(node.kind.as_str(), "status" | "submenu") {
                let _: () = send_id(item, selector("setTitle:"), string(&node.label));
                let tooltip = tooltips
                    .get(&node.id)
                    .map(|tooltip| string(tooltip))
                    .unwrap_or(ptr::null_mut());
                let _: () = send_id(item, selector("setToolTip:"), tooltip);
            }
            // Never enable a stale action while retaining its old represented object.
            if !node.enabled {
                let _: () = send_bool(item, selector("setEnabled:"), false);
            }
            if node.kind == "submenu" {
                let submenu = send0::<Id>(item, selector("submenu"));
                if !submenu.is_null() {
                    update_open_menu(submenu, &node.children, tooltips);
                }
            }
        }
    }

    fn tooltip(state: &NativeState, view: &CompactMacTrayView) -> String {
        match &state.icon_error {
            Some(error) => format!("{}\n{}", view.tooltip, http::display_text(error)),
            None => view.tooltip.clone(),
        }
    }

    unsafe fn render(state: &mut NativeState) {
        let refresh_only = !state.dirty;
        let view = presentation(state);
        let _: () = send_id(
            state.button,
            selector("setTitle:"),
            string(&view.button_title),
        );
        let _: () = send_id(
            state.button,
            selector("setAccessibilityLabel:"),
            string(&view.accessibility_label),
        );
        match macos_icon::compose(&view.icon_plan) {
            Ok(image) => {
                let _: () = send_i64(state.button, selector("setImagePosition:"), 1);
                image.install_on(state.button);
                state.rendered_symbols = image.rendered_symbols.clone();
                state.icon_error = None;
            }
            Err(error) => {
                // AppKit or symbol failure must not make the menu unreachable.
                let _: () = send_i64(state.button, selector("setImagePosition:"), 0);
                let _: () = send_id(state.button, selector("setImage:"), ptr::null_mut());
                let _: () = send_id(state.button, selector("setTitle:"), string("!"));
                state.rendered_symbols.clear();
                state.icon_error = Some(error);
            }
        }
        let _: () = send_id(
            state.button,
            selector("setToolTip:"),
            string(&tooltip(state, &view)),
        );
        if state.menu_open || refresh_only {
            update_open_menu(state.menu, &view.menu, &view.tooltips);
        } else {
            let _: () = send0(state.menu, selector("removeAllItems"));
            for node in &view.menu {
                add_node(state.menu, node, state.target, &view.tooltips);
            }
        }
        state.dirty = false;
        state.last_render_second = now_millis() / 1000;
    }

    fn receipt_path() -> Result<PathBuf, String> {
        if let Some(path) = std::env::var_os("BEZ_TRAY_STATE_FILE") {
            return Ok(PathBuf::from(path));
        }
        std::env::var_os("HOME")
            .map(|home| {
                PathBuf::from(home).join("Library/Application Support/BezVPN/tray-state.json")
            })
            .ok_or_else(|| "HOME is unavailable".into())
    }

    fn now_millis() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    unsafe fn write_receipt(state: &NativeState) -> Result<(), String> {
        let presentation = presentation(state);
        let window = send0::<Id>(state.button, selector("window"));
        let visible = send0::<bool>(state.status_item, selector("isVisible"));
        let window_visible = !window.is_null() && send0::<bool>(window, selector("isVisible"));
        let (has_image, template, width, height) = macos_icon::readback(state.button);
        let title_empty = send0::<usize>(
            send0::<Id>(state.button, selector("title")),
            selector("length"),
        ) == 0;
        let path = receipt_path()?;
        let parent = path.parent().ok_or("invalid tray receipt path")?;
        if !parent.is_dir() {
            return Err("tray state directory is unavailable".into());
        }
        let body = json!({
            "schema":"bez.tray.state.v1", "renderer":"rust-appkit", "pid":std::process::id(),
            "observedAtMs":now_millis(), "statusItemVisible":visible, "buttonWindowVisible":window_visible,
            "title":if title_empty { "" } else { "!" }, "tooltip":tooltip(state, &presentation),
            "accessibilityLabel":presentation.accessibility_label,
            "apiConnected":state.api_error.is_none() && state.snapshot.is_some(),
            "iconOnly":title_empty && has_image, "templateImage":template,
            "imageSize":{"width":width,"height":height},
            "statusItemLength":send0::<f64>(state.status_item, selector("length")),
            "iconPlan":presentation.icon_plan, "renderedSymbols":state.rendered_symbols, "iconError":state.icon_error,
            "connection":state.snapshot.as_ref().map(|value| &value.connection),
            "routing":state.snapshot.as_ref().map(|value| &value.routing),
            "clientVersion":state.snapshot.as_ref().map(|value| &value.client_version),
            "busy":state.busy, "menuOpen":state.menu_open, "menu":presentation.menu,
            "lastRenderedSecond":state.last_render_second,
            "lastAction":state.action_message, "lastActionFailed":state.action_failed
        });
        let temporary = parent.join(format!(".tray-state-{}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        let result = (|| {
            file.write_all(body.to_string().as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, &path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result.map_err(|error| error.to_string())
    }

    pub fn inspect() -> Result<(), String> {
        let path = receipt_path()?;
        let mut bytes = Vec::new();
        fs::File::open(path)
            .map_err(|error| error.to_string())?
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > 2 * 1024 * 1024 {
            return Err("tray receipt exceeds size limit".into());
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        let pid = value
            .get("pid")
            .and_then(Value::as_u64)
            .filter(|pid| *pid > 0 && *pid <= i32::MAX as u64)
            .ok_or("invalid tray process")? as i32;
        let observed = value
            .get("observedAtMs")
            .and_then(Value::as_u64)
            .ok_or("missing tray receipt timestamp")?;
        if value.get("schema").and_then(Value::as_str) != Some("bez.tray.state.v1")
            || now_millis().saturating_sub(observed) > 30_000
            || unsafe { kill(pid, 0) } != 0
        {
            return Err("tray is not running or its native UI receipt is stale".into());
        }
        println!("{value}");
        Ok(())
    }

    unsafe fn confirmation_dialog(message: &str) -> bool {
        let alert = new_object("NSAlert");
        let _: () = send_id(alert, selector("setMessageText:"), string("Предупреждение"));
        let _: () = send_id(alert, selector("setInformativeText:"), string(message));
        let _: Id = send_id(alert, selector("addButtonWithTitle:"), string("Отмена"));
        let _: Id = send_id(
            alert,
            selector("addButtonWithTitle:"),
            string("Продолжить всё равно"),
        );
        let response = send0::<isize>(alert, selector("runModal"));
        release(alert);
        response == 1001
    }

    unsafe extern "C" fn tick(_target: Id, _selector: Sel, _timer: Id) {
        let pool = new_object("NSAutoreleasePool");
        let mut confirmations = Vec::new();
        STATE.with(|slot| {
            let mut slot = slot.borrow_mut();
            let Some(state) = slot.as_mut() else { return };
            while let Ok(event) = state.receiver.try_recv() {
                state.dirty = true;
                match event {
                    Event::Snapshot(Ok(snapshot)) => {
                        state.snapshot = Some(snapshot);
                        state.api_error = None;
                    }
                    Event::Snapshot(Err(error)) => state.api_error = Some(error),
                    Event::Probe(result) => {
                        state.probing = false;
                        if let Err(error) = result {
                            state.action_failed=true;
                            state.action_message=Some(format!("Проверка: {error}"));
                        }
                    }
                    Event::Action(Ok(ActionOutcome::Complete(message))) => {
                        state.busy = false;
                        state.action_failed = false;
                        state.action_message = Some(message);
                    }
                    Event::Action(Err(error)) => {
                        state.busy = false;
                        state.action_failed = true;
                        state.action_message = Some(if error.contains("previous state restored") {
                            "Выход не прошёл проверку. Возвращено прежнее подключение. Проверьте все выходы.".into()
                        } else { format!("Ошибка: {error}") });
                    }
                    Event::Action(Ok(ActionOutcome::Confirmation {
                        payload,
                        message,
                        confirmation,
                    })) => {
                        if state.pending.as_ref().is_some_and(commands::is_stop) {
                            state.busy = false;
                        } else { confirmations.push((payload, message, confirmation)); }
                    }
                }
            }
            if !state.busy {
                if let Some(next) = state.pending.take() {
                    if commands::is_stop(&next) || !state.action_failed { dispatch(state,next); }
                }
            }
            let second = now_millis() / 1000;
            // A long action may delay worker snapshots. Age-sensitive labels and
            // tooltips still expire on the AppKit timer, with stable click targets.
            if state.dirty || state.last_render_second != second {
                render(state);
            }
            if state.last_receipt_second != second {
                let _ = write_receipt(state);
                state.last_receipt_second = second;
            }
        });
        // NSAlert runs a nested event loop: never hold the RefCell borrow.
        for (payload, message, confirmation) in confirmations {
            let approved = confirmation_dialog(&message);
            STATE.with(|slot| {
                let mut slot = slot.borrow_mut();
                let Some(state) = slot.as_mut() else { return };
                if approved {
                    if state
                        .sender
                        .send(Work::Action(http::confirmed_payload(
                            payload,
                            &confirmation,
                        )))
                        .is_err()
                    {
                        state.busy = false;
                        state.action_failed = true;
                        state.action_message = Some("Рабочий поток BezVPN завершился".into());
                    }
                } else {
                    state.busy = false;
                    state.action_failed = false;
                    state.action_message = Some("Действие отменено".into());
                }
                state.dirty = true;
            });
        }
        let _: () = send0(pool, selector("drain"));
    }

    unsafe extern "C" fn menu_opened(_target: Id, _selector: Sel, _menu: Id) {
        STATE.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.menu_open = true;
            }
        });
    }

    unsafe extern "C" fn menu_closed(_target: Id, _selector: Sel, _menu: Id) {
        STATE.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.menu_open = false;
                state.dirty = true;
            }
        });
    }

    unsafe extern "C" fn perform_action(_target: Id, _selector: Sel, item: Id) {
        let represented = send0::<Id>(item, selector("representedObject"));
        if represented.is_null() {
            return;
        }
        let raw = send0::<*const c_char>(represented, selector("UTF8String"));
        if raw.is_null() {
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(&CStr::from_ptr(raw).to_string_lossy())
        else {
            return;
        };
        let mut quit = ptr::null_mut();
        STATE.with(|slot| {
            let mut slot = slot.borrow_mut();
            let Some(state) = slot.as_mut() else { return };
            match value.get("local").and_then(Value::as_str) {
                Some("quit") => quit = state.app,
                Some("logs") => {
                    let path = std::env::var_os("HOME")
                        .map(PathBuf::from)
                        .map(|home| home.join("Library/Logs/BezVPN.log"));
                    if let Some(path) = path.filter(|path| path.is_file()) {
                        if Command::new("/usr/bin/open").arg(&path).spawn().is_ok() {
                            return;
                        }
                    }
                    state.action_failed = true;
                    state.action_message =
                        Some("Не удалось открыть ~/Library/Logs/BezVPN.log".into());
                    state.dirty = true;
                }
                Some("open") => {
                    if let Err(error) = Command::new("/usr/bin/open")
                        .arg(state.client.url())
                        .spawn()
                    {
                        state.action_failed = true;
                        state.action_message = Some(format!("Не удалось открыть BezVPN: {error}"));
                        state.dirty = true;
                    }
                }
                Some("refresh") => {
                    let _ = state.sender.send(Work::Refresh);
                }
                None => {
                    if let Some(payload) = value.get("payload").filter(|value| value.is_object()) {
                        dispatch(state, payload.clone());
                    }
                }
                _ => {}
            }
        });
        if !quit.is_null() {
            let _: () = send_id(quit, selector("terminate:"), ptr::null_mut());
        }
    }

    unsafe fn delegate() -> Id {
        let name = CString::new("BezRustTrayDelegate").expect("delegate class");
        let class = objc_allocateClassPair(class("NSObject"), name.as_ptr(), 0);
        assert!(!class.is_null(), "cannot create tray delegate");
        let types = CString::new("v@:@").expect("delegate signature");
        for (name, implementation) in [
            ("performBezAction:", perform_action as *const c_void),
            ("pollBezState:", tick as *const c_void),
            ("menuWillOpen:", menu_opened as *const c_void),
            ("menuDidClose:", menu_closed as *const c_void),
        ] {
            assert!(
                class_addMethod(class, selector(name), implementation, types.as_ptr()),
                "cannot register tray delegate method"
            );
        }
        objc_registerClassPair(class);
        let object = send0::<Id>(class, selector("alloc"));
        send0(object, selector("init"))
    }

    pub unsafe fn run(client: Client) {
        let pool = new_object("NSAutoreleasePool");
        let app = send0::<Id>(class("NSApplication"), selector("sharedApplication"));
        let _: bool = send_i64(app, selector("setActivationPolicy:"), 1);
        let status_bar = send0::<Id>(class("NSStatusBar"), selector("systemStatusBar"));
        let status_item = send_f64::<Id>(status_bar, selector("statusItemWithLength:"), 30.0);
        assert!(!status_item.is_null(), "cannot create BezVPN status item");
        let _: Id = send0(status_item, selector("retain"));
        let _: () = send_bool(status_item, selector("setVisible:"), true);
        let button = send0::<Id>(status_item, selector("button"));
        assert!(!button.is_null(), "cannot create BezVPN status button");
        let _: () = send_id(button, selector("setAccessibilityLabel:"), string("BezVPN"));
        // NSImageOnly: the two symbols occupy a fixed 30-point status item.
        let _: () = send_i64(button, selector("setImagePosition:"), 1);
        let menu = new_object("NSMenu");
        let target = delegate();
        let _: () = send_bool(menu, selector("setAutoenablesItems:"), false);
        let _: () = send_id(menu, selector("setDelegate:"), target);
        let _: () = send_id(status_item, selector("setMenu:"), menu);
        let (work_sender, work_receiver) = mpsc::channel();
        let (event_sender, event_receiver) = mpsc::channel();
        STATE.with(|slot| {
            let mut state = NativeState {
                app,
                status_item,
                button,
                menu,
                target,
                client,
                sender: work_sender,
                receiver: event_receiver,
                snapshot: None,
                api_error: None,
                action_message: None,
                action_failed: false,
                busy: false,
                probing: false,
                pending: None,
                menu_open: false,
                dirty: true,
                last_render_second: 0,
                last_receipt_second: 0,
                rendered_symbols: Vec::new(),
                icon_error: None,
            };
            render(&mut state);
            *slot.borrow_mut() = Some(state);
        });
        thread::Builder::new()
            .name("bezvpn-tray-api".into())
            .spawn(move || worker(client, work_receiver, event_sender))
            .expect("tray API worker");
        let timer_function: unsafe extern "C" fn(Id, Sel, f64, Id, Sel, Id, bool) -> Id =
            transmute(objc_msgSend as *const ());
        let timer = timer_function(
            class("NSTimer"),
            selector("scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:"),
            0.2,
            target,
            selector("pollBezState:"),
            ptr::null_mut(),
            true,
        );
        let run_loop = send0::<Id>(class("NSRunLoop"), selector("mainRunLoop"));
        let add_timer: unsafe extern "C" fn(Id, Sel, Id, Id) = transmute(objc_msgSend as *const ());
        add_timer(
            run_loop,
            selector("addTimer:forMode:"),
            timer,
            NSRunLoopCommonModes,
        );
        // Retained native objects and the AppKit run loop own the visible item.
        // No CLI, update, healing, proxy or DNS operation occurs at startup.
        let _: () = send0(app, selector("run"));
        STATE.with(|slot| {
            *slot.borrow_mut() = None;
        });
        release(target);
        release(menu);
        release(status_item);
        let _: () = send0(pool, selector("drain"));
    }
}
