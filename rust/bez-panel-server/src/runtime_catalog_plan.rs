//! Explicit startup selection for the native admin catalog preview and writer.
use crate::service_catalog_plan_http::{
    generation_manifest, read_startup_manifest, CatalogDraftWriter, CatalogPlanGenerationSource,
    GenerationOwner,
};
use std::{io, path::Path};

pub struct CatalogPlanRuntime {
    pub source: CatalogPlanGenerationSource,
    pub writer: Option<CatalogDraftWriter>,
}

/// One manifest observation binds both HTTP routes to the exact same file.
/// Schema1 is preview-only. Schema2 with draftOwner=native explicitly selects
/// the write route, and the previous external writer must already be stopped.
pub fn load_runtime(path: &Path) -> io::Result<CatalogPlanRuntime> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid staged catalog preview manifest",
        )
    };
    let manifest = read_startup_manifest(path).map_err(|_| invalid())?;
    let (file, owner) = generation_manifest(&manifest).ok_or_else(invalid)?;
    let root = path.parent().ok_or_else(invalid)?;
    if root.join(file) == path {
        return Err(invalid());
    }
    let source = CatalogPlanGenerationSource::new(root.to_path_buf(), root.join(file))
        .map_err(|_| invalid())?;
    let writer = (owner == GenerationOwner::Native)
        .then(|| CatalogDraftWriter::new(path.to_path_buf(), file.to_owned()));
    Ok(CatalogPlanRuntime { source, writer })
}

/// Retain the read-only library entry point for callers that mount only GET.
pub fn load_manifest(path: &Path) -> io::Result<CatalogPlanGenerationSource> {
    load_runtime(path).map(|config| config.source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn manifest_names_only_one_direct_sibling_generation() {
        let read = |file: &str| {
            generation_manifest(&json!({"schemaVersion":1,"generation":file})).is_some()
        };
        assert!(read("catalog-plan-v1.json"));
        let native =
            json!({"schemaVersion":2,"generation":"catalog-plan-v1.json","draftOwner":"native"});
        assert_eq!(
            generation_manifest(&native),
            Some(("catalog-plan-v1.json", GenerationOwner::Native))
        );
        assert!(generation_manifest(
            &json!({"schemaVersion":2,"generation":"catalog-plan-v1.json","draftOwner":"external"})
        )
        .is_none());
        for bad in [
            "../outside.json",
            "/absolute.json",
            "sub/file.json",
            "hidden..json",
            ".hidden.json",
            "plan",
            "plan.txt",
        ] {
            assert!(!read(bad));
        }
        assert!(
            generation_manifest(&json!({"schemaVersion":2,"generation":"plan.json"})).is_none()
        );
        assert!(generation_manifest(
            &json!({"schemaVersion":1,"generation":"plan.json","extra":false})
        )
        .is_none());
    }
}
