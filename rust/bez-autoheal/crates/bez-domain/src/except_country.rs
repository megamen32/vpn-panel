//! The whole-country lists supported by BezVPN, not the VPN exit country.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ExceptCountry {
    #[default]
    Russia,
    China,
    Iran,
}

impl ExceptCountry {
    pub fn from_profile(profile: &str) -> Option<Self> {
        match profile {
            "ru" | "except" | "except-ru" => Some(Self::Russia),
            "except-cn" => Some(Self::China),
            "except-ir" => Some(Self::Iran),
            _ => None,
        }
    }

    pub const fn profile(self) -> &'static str {
        match self {
            Self::Russia => "ru",
            Self::China => "except-cn",
            Self::Iran => "except-ir",
        }
    }

    pub const fn mode(self) -> &'static str {
        match self {
            Self::Russia => "except-ru",
            _ => self.profile(),
        }
    }
}

pub const GEOIP_ASSET: &str = "bez-country-geoip.dat";
pub const GEOSITE_ASSET: &str = "bez-country-geosite.dat";
