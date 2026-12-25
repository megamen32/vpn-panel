//! Thin AppKit adapter for a pure two-axis template-image plan.
// Symbol lookup, copying cached images before mutation, and the template-image
// lifecycle follow vpnuserfrom100's f6deb141dd9328c8806fe90f61f7d1ac8b56cee4.
// Only those mechanics are reused; its traffic/browser and icon policy are not.
use bez_platform::ui::tray::icon::IconPlan;
use std::ffi::{c_char, c_void, CString};
use std::mem::transmute;
use std::ptr;

type Id = *mut c_void;
type Sel = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Size {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    origin: Point,
    size: Size,
}

#[link(name = "Cocoa", kind = "framework")]
extern "C" {}

#[link(name = "objc", kind = "dylib")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn objc_msgSend();
    fn sel_registerName(name: *const c_char) -> Sel;
}

unsafe fn class(name: &str) -> Id {
    let name = CString::new(name).expect("Objective-C class");
    objc_getClass(name.as_ptr())
}

unsafe fn selector(name: &str) -> Sel {
    let name = CString::new(name).expect("Objective-C selector");
    sel_registerName(name.as_ptr())
}

unsafe fn send0<T>(object: Id, action: Sel) -> T {
    let function: unsafe extern "C" fn(Id, Sel) -> T = transmute(objc_msgSend as *const ());
    function(object, action)
}

unsafe fn send_id<T>(object: Id, action: Sel, value: Id) -> T {
    let function: unsafe extern "C" fn(Id, Sel, Id) -> T = transmute(objc_msgSend as *const ());
    function(object, action, value)
}

unsafe fn send_bool(object: Id, action: Sel, value: bool) {
    let function: unsafe extern "C" fn(Id, Sel, bool) = transmute(objc_msgSend as *const ());
    function(object, action, value)
}

unsafe fn string(value: &str) -> Id {
    let value = CString::new(value).expect("static symbol name");
    let function: unsafe extern "C" fn(Id, Sel, *const c_char) -> Id =
        transmute(objc_msgSend as *const ());
    function(
        class("NSString"),
        selector("stringWithUTF8String:"),
        value.as_ptr(),
    )
}

pub(crate) struct NativeImage {
    image: Id,
    pub rendered_symbols: Vec<String>,
}

impl NativeImage {
    pub(crate) unsafe fn install_on(&self, button: Id) {
        let _: () = send_id(button, selector("setImage:"), self.raw());
    }

    pub(crate) fn raw(&self) -> Id {
        self.image
    }
}

impl Drop for NativeImage {
    fn drop(&mut self) {
        unsafe {
            let _: () = send0(self.image, selector("release"));
        }
    }
}

/// The drawing of a sign that belongs to BezVPN and not to the system set.
fn own_drawing(symbol: &str) -> Option<&'static [u8]> {
    match symbol {
        "bez.grave" => Some(include_bytes!("../../../../../assets/icon/tray-off.png")),
        "bez.grave.half" => Some(include_bytes!("../../../../../assets/icon/tray-smart.png")),
        "bez.grave.fill" => Some(include_bytes!("../../../../../assets/icon/tray-full.png")),
        _ => None,
    }
}

unsafe fn own_image(symbol: &str, png: &'static [u8]) -> Result<NativeImage, String> {
    let with_bytes: unsafe extern "C" fn(Id, Sel, *const u8, usize) -> Id =
        transmute(objc_msgSend as *const ());
    let data = with_bytes(
        class("NSData"),
        selector("dataWithBytes:length:"),
        png.as_ptr(),
        png.len(),
    );
    let image: Id = send_id(
        send0(class("NSImage"), selector("alloc")),
        selector("initWithData:"),
        data,
    );
    if image.is_null() {
        return Err("AppKit не прочитал знак BezVPN".into());
    }
    let set_size: unsafe extern "C" fn(Id, Sel, Size) = transmute(objc_msgSend as *const ());
    // Drawn at double density: 36 pixels for 18 points.
    set_size(
        image,
        selector("setSize:"),
        Size {
            width: 18.0,
            height: 18.0,
        },
    );
    send_bool(image, selector("setTemplate:"), true);
    Ok(NativeImage {
        image,
        rendered_symbols: vec![symbol.into()],
    })
}

unsafe fn symbol_image(requested: &str) -> Result<NativeImage, String> {
    if let Some(png) = own_drawing(requested) {
        return own_image(requested, png);
    }
    let image_class = class("NSImage");
    let action = selector("imageWithSystemSymbolName:accessibilityDescription:");
    let supports = send_id::<bool>(image_class, selector("respondsToSelector:"), action);
    let mut image = ptr::null_mut();
    let mut rendered = requested;
    if supports {
        let function: unsafe extern "C" fn(Id, Sel, Id, Id) -> Id =
            transmute(objc_msgSend as *const ());
        image = function(image_class, action, string(requested), string("BezVPN"));
        if image.is_null() {
            rendered = "questionmark.circle";
            image = function(
                image_class,
                action,
                string(rendered),
                string("BezVPN: неизвестный значок"),
            );
        }
    }
    if image.is_null() {
        rendered = "NSCaution";
        image = send_id(image_class, selector("imageNamed:"), string(rendered));
    }
    if image.is_null() {
        return Err("AppKit не предоставил значок состояния".into());
    }
    let image = send0::<Id>(image, selector("copy"));
    if image.is_null() {
        return Err("Не удалось скопировать значок состояния".into());
    }
    send_bool(image, selector("setTemplate:"), true);
    Ok(NativeImage {
        image,
        rendered_symbols: vec![rendered.into()],
    })
}

pub(crate) unsafe fn compose(plan: &IconPlan) -> Result<NativeImage, String> {
    if plan.width != 30
        || plan.height != 18
        || !(1..=2).contains(&plan.glyphs.len())
        || plan.glyphs.iter().any(|glyph| {
            glyph.width == 0
                || glyph.height == 0
                || u16::from(glyph.x) + u16::from(glyph.width) > u16::from(plan.width)
                || u16::from(glyph.y) + u16::from(glyph.height) > u16::from(plan.height)
        })
    {
        return Err("Некорректный план значка состояния".into());
    }
    let glyphs = plan
        .glyphs
        .iter()
        .map(|glyph| symbol_image(glyph.symbol))
        .collect::<Result<Vec<_>, _>>()?;
    let initialize: unsafe extern "C" fn(Id, Sel, Size) -> Id =
        transmute(objc_msgSend as *const ());
    let image = initialize(
        send0(class("NSImage"), selector("alloc")),
        selector("initWithSize:"),
        Size {
            width: f64::from(plan.width),
            height: f64::from(plan.height),
        },
    );
    if image.is_null() {
        return Err("Не удалось создать составной значок".into());
    }
    let mut output = NativeImage {
        image,
        rendered_symbols: Vec::new(),
    };
    let _: () = send0(image, selector("lockFocus"));
    let draw: unsafe extern "C" fn(Id, Sel, Rect, Rect, usize, f64) =
        transmute(objc_msgSend as *const ());
    let source = Rect {
        origin: Point { x: 0.0, y: 0.0 },
        size: Size {
            width: 0.0,
            height: 0.0,
        },
    };
    for (spec, glyph) in plan.glyphs.iter().zip(&glyphs) {
        let destination = Rect {
            origin: Point {
                x: f64::from(spec.x),
                y: f64::from(spec.y),
            },
            size: Size {
                width: f64::from(spec.width),
                height: f64::from(spec.height),
            },
        };
        // NSCompositingOperationSourceOver. A zero source rect uses the complete image.
        draw(
            glyph.image,
            selector("drawInRect:fromRect:operation:fraction:"),
            destination,
            source,
            2,
            1.0,
        );
        output
            .rendered_symbols
            .extend(glyph.rendered_symbols.iter().cloned());
    }
    let _: () = send0(image, selector("unlockFocus"));
    send_bool(image, selector("setTemplate:"), true);
    Ok(output)
}

pub(crate) unsafe fn readback(button: Id) -> (bool, bool, f64, f64) {
    let image = send0::<Id>(button, selector("image"));
    if image.is_null() {
        return (false, false, 0.0, 0.0);
    }
    let size = send0::<Size>(image, selector("size"));
    (
        true,
        send0::<bool>(image, selector("isTemplate")),
        size.width,
        size.height,
    )
}
