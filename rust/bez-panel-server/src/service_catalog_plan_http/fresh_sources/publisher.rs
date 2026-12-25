//! Atomic publication of already redacted preview observations. The producer
//! owns their freshness and single-writer ordering. This command never reads
//! production configuration or credentials, and does not change canonical drafts.
use super::{
    directory, generation_input, generation_manifest, read_snapshot, scoped_child, GenerationOwner,
    MAX_SNAPSHOT_BYTES,
};
use serde_json::Value;
use std::{
    ffi::{CStr, CString},
    fs::{File, Permissions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
    time::Duration,
};

mod form;
mod writer;
mod source;
pub(crate) use source::validate_page_display;
mod handoff;
pub use handoff::{catalog_owner_handoff, CatalogOwnerHandoff};
pub use source::{project_admin_display,capture_catalog_sources,publish_catalog_sources,refresh_catalog_sources};
pub(crate) use source::{captured_generation_digest,guarded_catalog_refresh};
pub use writer::{save_catalog_draft,CatalogDraftWriter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogGenerationPublishError {
    InvalidObservation,
    InvalidManifest,
    UnsafeDestination,
    WriteFailed,
    CommitUnknown,
    LockUnavailable,
    NativeOwnedDraft,
    InvalidForm,
    InvalidSource,
}
use CatalogGenerationPublishError::*;

fn fields_only(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|fields| fields.keys().all(|field| allowed.contains(&field.as_str())))
}

fn public_probe(value: &Value) -> bool {
    value.get("probeUrl").is_none_or(|raw| {
        raw.as_str()
            .and_then(|text| url::Url::parse(text).ok())
            .is_some_and(|url| url.username().is_empty() && url.password().is_none())
    })
}

fn redacted_catalog(value: &Value, legacy: bool) -> bool {
    const TOP: &[&str] = &["schemaVersion", "updatedAt", "description", "services"];
    if !fields_only(value, TOP) {
        return false;
    }
    value["services"].as_array().is_some_and(|rows| {
        rows.iter().all(|row| {
            let allowed: &[&str] = if legacy {
                &["id", "label", "probeUrl", "route", "restriction", "domains"]
            } else {
                &[
                    "id",
                    "label",
                    "probeUrl",
                    "restriction",
                    "enabled",
                    "domains",
                    "workIn",
                    "routeTo",
                ]
            };
            fields_only(row, allowed)
                && public_probe(row)
                && (legacy
                    || row["domains"].as_array().is_some_and(|rules| {
                        rules
                            .iter()
                            .all(|rule| fields_only(rule, &["match", "value"]))
                    }))
        })
    })
}

/// The trusted producer passes only approved routing data. Reject structurally
/// unredacted input, including unknown nested fields; do not silently redact or
/// read secure deployment state. Use exactly the existing consumer admission.
fn prepare_observation(value: Value) -> Result<Value, CatalogGenerationPublishError> {
    let edge = &value["edgeState"];
    let draft = &value["draft"];
    if !redacted_catalog(&value["restrictedCatalog"], true)
        || (!draft.is_null() && !redacted_catalog(draft, false))
        || (!edge.is_null()
            && !(fields_only(edge, &["activeEdgeId"])
                && edge
                    .get("activeEdgeId")
                    .is_none_or(|id| id.as_str().is_some_and(|text| !text.trim().is_empty()))))
    {
        return Err(InvalidObservation);
    }
    generation_input(value.clone()).map_err(|_| InvalidObservation)?;
    Ok(value)
}

fn check_target(dir: &File, uid: u32, name: &CStr) -> Result<(), CatalogGenerationPublishError> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: dir pins the directory, name is one NUL-terminated child, and
    // fstatat initializes stat on success without following a symlink.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return if io::Error::last_os_error().kind() == io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(UnsafeDestination)
        };
    }
    // SAFETY: fstatat returned success.
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_uid != uid
        || stat.st_nlink != 1
        || stat.st_mode & 0o022 != 0
    {
        return Err(UnsafeDestination);
    }
    Ok(())
}

struct Pending<'a> {
    dir: &'a File,
    name: CString,
    armed: bool,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: this is our exclusive, same-directory temporary name.
            unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) };
        }
    }
}

fn create_pending(dir: &File) -> Result<(File, Pending<'_>), CatalogGenerationPublishError> {
    for index in 0..64 {
        let name = CString::new(format!(
            ".catalog-generation-{}-{index}.tmp",
            std::process::id()
        ))
        .map_err(|_| WriteFailed)?;
        // SAFETY: same pinned directory, fresh O_EXCL name, and mode supplied.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        };
        if fd >= 0 {
            // SAFETY: successful openat returns an owned descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            return Ok((
                file,
                Pending {
                    dir,
                    name,
                    armed: true,
                },
            ));
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists {
            return Err(WriteFailed);
        }
    }
    Err(WriteFailed)
}

/// Hold one Linux advisory lock on the pinned directory for both operations.
/// The descriptor releases the lock on drop; no lock pathname can be unlinked
/// and replaced by another writer.
fn lock_directory(dir: &File) -> Result<(), CatalogGenerationPublishError> {
    crate::directory_transaction_lock::lock_directory(
        dir,
        Duration::from_secs(5),
        Duration::from_millis(20),
    )
    .map_err(|_| LockUnavailable)
}

struct Location {
    dir: File,
    uid: u32,
    generation: CString,
    owner: GenerationOwner,
}

impl Location {
    fn open(manifest: &Path) -> Result<Self, CatalogGenerationPublishError> {
        let root = manifest.parent().ok_or(InvalidManifest)?;
        let manifest_name = scoped_child(root, manifest).ok_or(InvalidManifest)?;
        let dir = directory(root).map_err(|_| InvalidManifest)?;
        lock_directory(&dir)?;
        let uid = dir.metadata().map_err(|_| InvalidManifest)?.uid();
        let value = read_snapshot(&dir, uid, &manifest_name, false, 8 * 1024)
            .map_err(|_| InvalidManifest)?
            .ok_or(InvalidManifest)?;
        let (basename, owner) = generation_manifest(&value).ok_or(InvalidManifest)?;
        let generation = CString::new(basename).map_err(|_| InvalidManifest)?;
        if generation == manifest_name {
            return Err(InvalidManifest);
        }
        Ok(Self {
            dir,
            uid,
            generation,
            owner,
        })
    }

    fn current(&self) -> Result<Value, CatalogGenerationPublishError> {
        let value = read_snapshot(
            &self.dir,
            self.uid,
            &self.generation,
            false,
            MAX_SNAPSHOT_BYTES,
        )
        .map_err(|_| InvalidObservation)?
        .ok_or(InvalidObservation)?;
        prepare_observation(value)
    }

    fn write(&self, observation: Value) -> Result<(), CatalogGenerationPublishError> {
        let observation = prepare_observation(observation)?;
        self.write_value(&self.generation, observation, MAX_SNAPSHOT_BYTES)
    }

    fn write_value(&self, name: &CStr, observation: Value, max_bytes: u64) -> Result<(), CatalogGenerationPublishError> {
        let encoded = serde_json::to_vec(&observation).map_err(|_| InvalidObservation)?;
        if encoded.len() as u64 > max_bytes {
            return Err(InvalidObservation);
        }
        let dir = &self.dir;
        let generation = name;
        check_target(dir, self.uid, generation)?;
        let (mut file, mut pending) = create_pending(dir)?;
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| WriteFailed)?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_all())
            .map_err(|_| WriteFailed)?;
        let fd = file.into_raw_fd();
        // SAFETY: ownership of the descriptor was transferred once above.
        if unsafe { libc::close(fd) } != 0 {
            return Err(WriteFailed);
        }
        check_target(dir, self.uid, generation)?;
        // SAFETY: both names resolve in the same held directory. renameat
        // changes the directory entry, never follows the old target.
        if unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                pending.name.as_ptr(),
                dir.as_raw_fd(),
                generation.as_ptr(),
            )
        } != 0
        {
            return Err(WriteFailed);
        }
        pending.armed = false;
        // Once rename succeeds, read back rather than replay blindly on error.
        dir.sync_all().map_err(|_| CommitUnknown)?;
        let actual = read_snapshot(dir, self.uid, generation, false, max_bytes)
            .map_err(|_| CommitUnknown)?;
        if actual.as_ref() != Some(&observation) {
            return Err(CommitUnknown);
        }
        Ok(())
    }
}

fn read_input(input: impl Read) -> Result<Value, CatalogGenerationPublishError> {
    let mut bytes = Vec::new();
    input
        .take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| InvalidObservation)?;
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(InvalidObservation);
    }
    serde_json::from_slice(&bytes).map_err(|_| InvalidObservation)
}

/// External mode publishes a complete observation. Native-owned mode accepts
/// only source refreshes (draft:null) and preserves the exact persisted draft
/// under the same lock as the native writer. It cannot bootstrap ownership from
/// a missing or invalid generation. The old external producer must be stopped
/// before switching the manifest to native ownership.
pub fn publish_catalog_generation(
    manifest: &Path,
    input: impl Read,
) -> Result<(), CatalogGenerationPublishError> {
    let input=read_input(input)?;
    if input["schemaVersion"]!=1{return Err(InvalidObservation)}
    let observation = prepare_observation(input)?;
    let location = Location::open(manifest)?;
    publish_observation(location, observation)
}

fn publish_observation(location: Location, mut observation: Value) -> Result<(), CatalogGenerationPublishError> {
    if location.owner == GenerationOwner::Native {
        if !observation["draft"].is_null() {
            return Err(NativeOwnedDraft);
        }
        let current = location.current()?;
        observation["draft"] = current["draft"].clone();
    }
    location.write(observation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Value {
        json!({
            "schemaVersion":1,
            "draft":null,"edgeState":null,
            "restrictedCatalog":{
                "schemaVersion":1,"updatedAt":"2024-02-29","description":"fixture",
                "services":[{"id":"fixture","label":"Fixture","route":"monitor",
                    "probeUrl":"https://example.test/health","restriction":"fixture","domains":["example.test"]}]
            },
            "targetCapabilities":[{"id":"vpn2","publicDnsEdge":false,"lanEgress":false}],
        })
    }

    #[test]
    fn observation_admits_only_redacted_consumer_schema() {
        let good = fixture();
        assert_eq!(prepare_observation(good.clone()), Ok(good.clone()));
        let mut no_draft = good.clone();
        no_draft.as_object_mut().unwrap().remove("draft");
        let mut probe_credentials = good.clone();
        probe_credentials["restrictedCatalog"]["services"][0]["probeUrl"] =
            json!("https://fixture:fixture@example.test/health");
        let mut ambiguous_edge = good.clone();
        ambiguous_edge["edgeState"] = json!({"activeEdgeId": false});
        let mut unknown = good;
        unknown["restrictedCatalog"]["sources"] = json!([]);
        for bad in [no_draft, probe_credentials, ambiguous_edge, unknown] {
            assert_eq!(prepare_observation(bad), Err(InvalidObservation));
        }
    }
}
