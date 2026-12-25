pub use bez_domain::service_catalog::LegacyServiceCompilePools;
use bez_domain::service_catalog::{
    admit_service_catalog_draft, lower_legacy_service_catalog, DraftAdmissionError,
};
use serde_json::Value;
use std::{fs, io, path::Path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DraftCatalogError {
    PathNotAbsolute,
    ReadFailed,
    InvalidJson,
    InvalidCatalog,
    UnsupportedRevisionFormat,
    FallbackUnavailable,
}

#[derive(Debug)]
pub struct DraftServiceCatalog {
    catalog: Value,
    persisted: bool,
}

impl DraftServiceCatalog {
    pub fn catalog(&self) -> &Value {
        &self.catalog
    }

    pub fn persisted(&self) -> bool {
        self.persisted
    }
}

pub(crate) fn prepare(
    catalog: Value,
    persisted: bool,
) -> Result<DraftServiceCatalog, DraftCatalogError> {
    admit_service_catalog_draft(&catalog, |input| {
        url::Url::parse(input).is_ok_and(|value| value.scheme() == "https")
    })
    .map_err(|error| match error {
        DraftAdmissionError::InvalidCatalog => DraftCatalogError::InvalidCatalog,
        DraftAdmissionError::UnsupportedRevisionFormat => {
            DraftCatalogError::UnsupportedRevisionFormat
        }
    })?;
    Ok(DraftServiceCatalog { catalog, persisted })
}

/// Use an explicit trusted legacy compiler only when the saved draft does not exist.
pub fn read_draft_service_catalog(
    path: &Path,
    compile_approved_fallback: impl FnOnce() -> Result<Value, DraftCatalogError>,
) -> Result<DraftServiceCatalog, DraftCatalogError> {
    if !path.is_absolute() {
        return Err(DraftCatalogError::PathNotAbsolute);
    }
    match fs::read(path) {
        Ok(bytes) => {
            let catalog = serde_json::from_str(&String::from_utf8_lossy(&bytes))
                .map_err(|_| DraftCatalogError::InvalidJson)?;
            prepare(catalog, true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            prepare(compile_approved_fallback()?, false)
        }
        Err(_) => Err(DraftCatalogError::ReadFailed),
    }
}

/// Compile the approved legacy snapshot only when the explicit saved draft is absent.
/// The caller provides already-trusted source data and all three existing pools.
pub fn read_draft_with_legacy_catalog(
    path: &Path,
    approved_legacy: Option<&Value>,
    pools: &LegacyServiceCompilePools<'_>,
) -> Result<DraftServiceCatalog, DraftCatalogError> {
    read_draft_service_catalog(path, || {
        let catalog = approved_legacy.ok_or(DraftCatalogError::FallbackUnavailable)?;
        lower_legacy_service_catalog(catalog, pools).map_err(|_| DraftCatalogError::InvalidCatalog)
    })
}
