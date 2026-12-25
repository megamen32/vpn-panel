//! The administrator's part of a new version: whether the installed package has it.
use super::*;

pub(super) fn trusted_packaged_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file()
            || metadata.uid() != 0
            || metadata.nlink() != 1
            || metadata.mode() & 0o022 != 0
        {
            return Err("untrusted packaged root component".into());
        }
        let mut ancestor = path.parent();
        while let Some(directory) = ancestor {
            let metadata = fs::symlink_metadata(directory)?;
            if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0
            {
                return Err("untrusted packaged root component directory".into());
            }
            ancestor = directory.parent();
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err("root component verification requires macOS".into())
    }
}
pub(super) const ROOT_COMPONENTS: [&str; 2] = ["bez-native-xray", "bez-native-dns"];
pub(super) const PACKAGE_REQUIRED: &str = "системные компоненты этой сборки требуют актуального пакета BezVPN; установите пакет перед обновлением клиента";
pub(super) const ROOT_PACKAGE: &str = "/Library/Application Support/BezVPN/runtime";

/// Checks that a candidate runtime in `candidate` carries the same root
/// programs as the installed package. Root components run from the package,
/// so a user-only update must not claim newer privileged code; a rebuild of
/// unchanged sources is the same program and needs no new package.
pub(crate) fn verify_privileged_runtime(manifest: &Manifest, candidate: &Path) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let package = Path::new(ROOT_PACKAGE);
    trusted_packaged_file(&package.join(runtime_update::MANIFEST))?;
    let installed = runtime_update::read_manifest(package)?;
    ROOT_COMPONENTS.iter().try_for_each(|name| {
        trusted_packaged_file(&runtime_update::artifact_path(package, name))
    })?;
    changed_root_components(manifest, &installed)
        .and_then(|changed| {
            changed.into_iter().try_for_each(|name| {
                same_root_program(manifest, candidate, &installed, package, name)
            })
        })
        .map_err(|error| refused_for(&installed, error))?;
    // Read the files again against the root-owned package receipt before changing
    // user consumers. Every compared program was checked against `installed`, so
    // the decision holds only while that same package is still in place.
    same_package(&installed, &runtime_update::verify_bundle(package)?)
}
/// The package read at the start of a check must still be the one in place at
/// its end; programs from two packages never add up to one approval.
pub(super) fn same_package(compared: &Manifest, present: &Manifest) -> Result<()> {
    if compared == present {
        Ok(())
    } else {
        Err("пакет BezVPN сменился во время проверки обновления; повторите обновление".into())
    }
}
/// Root components whose recorded file differs from the package. A different
/// platform or a missing component always needs the package.
pub(super) fn changed_root_components(
    candidate: &Manifest,
    installed: &Manifest,
) -> Result<Vec<&'static str>> {
    if candidate.platform != installed.platform {
        return Err(PACKAGE_REQUIRED.into());
    }
    ROOT_COMPONENTS
        .iter()
        .map(|name| {
            let expected = candidate
                .artifacts
                .get(*name)
                .ok_or("native root artifact is absent")?;
            let packaged = installed
                .artifacts
                .get(*name)
                .ok_or("packaged root artifact is absent")?;
            Ok((*name, expected != packaged))
        })
        .collect::<Result<Vec<_>>>()
        .map(|all| {
            all.into_iter()
                .filter(|(_, changed)| *changed)
                .map(|(name, _)| name)
                .collect()
        })
}
pub(super) fn same_root_program(
    manifest: &Manifest,
    candidate: &Path,
    installed: &Manifest,
    package: &Path,
    name: &str,
) -> Result<()> {
    pub(super) const MAX_ROOT_BYTES: u64 = 128 << 20;
    let candidate_bytes = read_small(
        &runtime_update::artifact_path(candidate, name),
        MAX_ROOT_BYTES,
    )?;
    let recorded = manifest
        .artifacts
        .get(name)
        .ok_or("native root artifact is absent")?;
    if runtime_update::hash_bytes(&candidate_bytes) != recorded.sha256 {
        return Err(format!("runtime artifact verification failed: {name}").into());
    }
    let packaged_bytes = read_small(
        &runtime_update::artifact_path(package, name),
        MAX_ROOT_BYTES,
    )?;
    let packaged = installed
        .artifacts
        .get(name)
        .ok_or("packaged root artifact is absent")?;
    if runtime_update::hash_bytes(&packaged_bytes) != packaged.sha256 {
        return Err(
            "пакет BezVPN сменился во время проверки обновления; повторите обновление".into(),
        );
    }
    if root_code::same_program(&candidate_bytes, &packaged_bytes) {
        Ok(())
    } else {
        Err(PACKAGE_REQUIRED.into())
    }
}
/// Before downloading an update: reject a platform change at once, and skip a
/// release whose root programs were already found to differ from the package.
/// The install compares the downloaded files.
pub(super) fn precheck_privileged_runtime(manifest: &Manifest, refusal: &Value) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if macos::package_renews_itself() {
        return Ok(());
    }
    let installed = runtime_update::read_manifest(Path::new(ROOT_PACKAGE))?;
    let changed =
        changed_root_components(manifest, &installed).map_err(|e| refused_for(&installed, e))?;
    if !changed.is_empty() && package_requirement_known(refusal, manifest, &installed) {
        return Err(package_refusal(&installed));
    }
    Ok(())
}
/// A refusal names the package its programs were compared with, so the record
/// kept for the next attempt is the package of that comparison, not whatever
/// package is installed when the record is written. Two builds of one revision
/// differ in their programs, so both sides are identified by their whole
/// receipt, not by the source commit alone.
#[derive(Debug)]
pub(super) struct PackageRefusal {
    pub(super) commit: String,
    pub(super) receipt: String,
}
impl std::fmt::Display for PackageRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{PACKAGE_REQUIRED} (пакет {})", self.commit)
    }
}
impl std::error::Error for PackageRefusal {}
pub(super) fn receipt_digest(manifest: &Manifest) -> String {
    runtime_update::hash_bytes(&serde_json::to_vec(manifest).unwrap_or_default())
}
pub(super) fn package_refusal(installed: &Manifest) -> Error {
    Box::new(PackageRefusal {
        commit: installed.source_commit.clone(),
        receipt: receipt_digest(installed),
    })
}
pub(super) fn refused_for(installed: &Manifest, error: Error) -> Error {
    if error.to_string() == PACKAGE_REQUIRED {
        package_refusal(installed)
    } else {
        error
    }
}
/// The refused release and the package it was compared with live in their own
/// file, so a later check or a failed manifest fetch does not forget them.
pub(super) const PACKAGE_REFUSAL_FILE: &str = "runtime-package-refusal.json";
pub(super) fn refusal_record(release: &Manifest, package: &str) -> Value {
    json!({"schema":2,"release":receipt_digest(release),"package":package})
}
pub(super) fn package_requirement_known(
    refusal: &Value,
    manifest: &Manifest,
    installed: &Manifest,
) -> bool {
    *refusal == refusal_record(manifest, &receipt_digest(installed))
}
pub(super) fn read_package_refusal() -> Value {
    native_cli::state_dir()
        .ok()
        .and_then(|root| read_small(&root.join(PACKAGE_REFUSAL_FILE), 4 * 1024).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null)
}
pub(super) fn remember_package_refusal(release: &Manifest, refusal: &PackageRefusal) -> Result<()> {
    write_private(
        &native_cli::state_dir()?.join(PACKAGE_REFUSAL_FILE),
        &serde_json::to_vec(&refusal_record(release, &refusal.receipt))?,
    )
}
