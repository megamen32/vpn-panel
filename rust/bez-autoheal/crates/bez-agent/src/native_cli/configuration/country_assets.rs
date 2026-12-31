//! Optional v2fly databases. Separate names leave the legacy RU-only assets
//! and installer-owned Xray files untouched.
use super::*;
use bez_domain::except_country::{GEOIP_ASSET, GEOSITE_ASSET};

const ASSETS: [(&str, &str, &str); 2] = [
    (
        GEOIP_ASSET,
        "https://github.com/v2fly/geoip/releases/download/202612300344/geoip.dat",
        "abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579",
    ),
    (
        GEOSITE_ASSET,
        "https://github.com/v2fly/domain-list-community/releases/download/20261231063245/dlc.dat",
        "1348511b7f8711e7c6f533847884f62c48269d86950663f58126c8ff0053468b",
    ),
];

pub(super) fn ensure(root: &Path, offline: bool) -> Result<()> {
    for (name, url, sha256) in ASSETS {
        let path = root.join("bin").join(name);
        if read_geo_asset(&path).is_ok_and(|bytes| bez_core::digest::sha256(&bytes) == sha256) {
            continue;
        }
        if offline {
            return Err("country profile requires the verified country databases".into());
        }
        check_stop()?;
        let stage = root.join(format!(".country-geo-{}", secure_token()?));
        atomic_write(&stage, b"")?;
        let result = (|| -> Result<()> {
            asked(
                &[
                    "-q",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--location",
                    "--connect-timeout",
                    "8",
                    "--max-time",
                    "25",
                    "--max-filesize",
                    &MAX_GEO_ASSET.to_string(),
                    "--output",
                    stage.to_str().ok_or("invalid asset path")?,
                    url,
                ],
                None,
                28,
            )?;
            let bytes = read_geo_asset(&stage)?;
            if bez_core::digest::sha256(&bytes) != sha256 {
                return Err("country database checksum does not match".into());
            }
            atomic_write(&path, &bytes)?;
            Ok(())
        })();
        let _ = fs::remove_file(stage);
        result?;
    }
    Ok(())
}
