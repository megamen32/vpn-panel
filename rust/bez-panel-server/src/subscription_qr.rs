//! QR presentation over an already-authorized plain subscription URL.
pub const CONTENT_TYPE: &str = "image/svg+xml";
pub const CACHE_CONTROL: &str = "private, no-store";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SvgOptions {
    pub width: u16,
    pub margin_modules: u8,
}

pub const SVG_OPTIONS: SvgOptions = SvgOptions {
    width: 400,
    margin_modules: 1,
};

/// An established encoder renders the QR and owns escaping of all SVG data.
/// The opaque URL must not be logged, cached, or fetched by the encoder.
pub trait QrSvgEncoder {
    type Error;
    fn encode_svg(
        &self,
        authorized_plain_url: &str,
        options: SvgOptions,
    ) -> Result<String, Self::Error>;
}

pub fn qr_subscription_svg<E: QrSvgEncoder>(url: &str, encoder: &E) -> Result<String, E::Error> {
    encoder.encode_svg(url, SVG_OPTIONS)
}
