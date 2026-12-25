//! Candidate read adapter for already-approved, redacted producer snapshots.
//! Reads each file once per admitted request. It does not create, refresh or
//! install the producer, and reads neither secure config nor raw lane settings.
use super::{active_edge_id, ServiceCatalogPlanInput, ServiceCatalogPlanSource};
use crate::service_catalog_draft_reader::prepare as admit_draft;
use bez_domain::service_catalog::{lower_legacy_service_catalog, LegacyServiceCompilePools};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

const MAX_SNAPSHOT_BYTES: u64 = 1024 * 1024;

mod publisher;
pub use publisher::{project_admin_display,
    publish_catalog_generation, capture_catalog_sources, publish_catalog_sources, refresh_catalog_sources, save_catalog_draft, catalog_owner_handoff, CatalogOwnerHandoff, CatalogGenerationPublishError, CatalogDraftWriter,
};

pub(crate) use publisher::{captured_generation_digest, guarded_catalog_refresh};

/// Hash all admitted dependent projections, excluding only the single native
/// draft which is independently CAS-owned and preserved by the publisher.
pub(crate) fn generation_dependency_digest(mut envelope: Value) -> Result<[u8;32],()> {
    use sha2::{Digest,Sha256};
    generation_input(envelope.clone())?;
    if envelope["schemaVersion"]!=3{return Err(())}
    envelope.as_object_mut().ok_or(())?.remove("draft").ok_or(())?;
    Ok(Sha256::digest(serde_json::to_vec(&envelope).map_err(|_|())?).into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GenerationOwner {
    External,
    Native,
}

pub(crate) fn generation_manifest(manifest: &Value) -> Option<(&str, GenerationOwner)> {
    let fields = manifest.as_object()?;
    let owner = match fields.get("schemaVersion")?.as_u64()? {
        1 if fields.len() == 2 => GenerationOwner::External,
        2 if fields.len() == 3 && fields.get("draftOwner")?.as_str()? == "native" => {
            GenerationOwner::Native
        }
        _ => return None,
    };
    let file = fields.get("generation")?.as_str()?;
    let stem = file.strip_suffix(".json")?;
    (!stem.is_empty()
        && !stem.starts_with('.')
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then_some((file, owner))
}

#[derive(Clone, Debug)]
pub struct CatalogPlanSnapshotPaths {
    /// Canonical schema-v2 saved draft. Missing uses admitted restricted rows.
    pub draft: PathBuf,
    /// Smart Edge state with `activeEdgeId`. Missing keeps existing defaults.
    pub edge_state: PathBuf,
    /// Redacted schema-v1 restricted routing rows; required on every preview.
    pub restricted_catalog: PathBuf,
    /// Prepared, ordered capability array, exposed by the trusted producer.
    pub target_capabilities: PathBuf,
}

#[derive(Clone)]
pub struct FreshServiceCatalogPlanSources {
    root: PathBuf,
    draft: CString,
    edge_state: CString,
    restricted_catalog: CString,
    target_capabilities: CString,
}

/// A pre-admitted generation published as one immutable JSON file. The
/// producer must stage a new inode and atomically rename it, not edit in place.
/// All preview inputs come from one open file for the admitted request.
#[derive(Clone)]
pub struct CatalogPlanGenerationSource {
    root: PathBuf,
    generation: CString,
}

fn scoped_child(root: &Path, path: &Path) -> Option<CString> {
    let relative = path.strip_prefix(root).ok()?;
    let mut components = relative.components();
    let Component::Normal(name) = components.next()? else {
        return None;
    };
    (components.next().is_none() && root.join(name).as_os_str() == path.as_os_str())
        .then(|| CString::new(name.as_bytes()).ok())
        .flatten()
}

fn directory(root: &Path) -> Result<File, ()> {
    if !root.is_absolute()
        || root.canonicalize().ok().as_deref().map(Path::as_os_str) != Some(root.as_os_str())
    {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)
        .map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    // SAFETY: geteuid has no arguments.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(());
    }
    Ok(file)
}

fn read_snapshot(
    root: &File,
    uid: u32,
    name: &CStr,
    allow_replaced_generation: bool,
    max_bytes: u64,
) -> Result<Option<Value>, ()> {
    // SAFETY: the File pins its directory descriptor, name is a NUL-terminated
    // direct child, and no creation flags requiring a mode argument are used.
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return match io::Error::last_os_error().kind() {
            io::ErrorKind::NotFound => Ok(None),
            _ => Err(()),
        };
    }
    // SAFETY: a successful openat returns an owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file()
        || meta.uid() != uid
        // Rename can unlink the old generation after open; the pinned read
        // still sees that complete inode. Multiple hard links stay forbidden.
        || (meta.nlink() != 1 && !(allow_replaced_generation && meta.nlink() == 0))
        || meta.mode() & 0o022 != 0
        || meta.len() > max_bytes
    {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > max_bytes {
        return Err(());
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|_| ())
}

pub(crate) fn read_startup_manifest(path: &Path) -> Result<Value, ()> {
    read_owned_json(path, 8 * 1024)
}

pub(crate) fn read_owned_json(path: &Path, max_bytes: u64) -> Result<Value, ()> {
    let parent = path.parent().ok_or(())?;
    let name = scoped_child(parent, path).ok_or(())?;
    let root = directory(parent)?;
    let uid = root.metadata().map_err(|_| ())?.uid();
    read_snapshot(&root, uid, &name, false, max_bytes)?.ok_or(())
}

fn ready_targets(value: Value) -> Result<Value, ()> {
    const FIELDS: [&str; 5] = [
        "id",
        "publicDnsEdge",
        "lanEgress",
        "lanBalancerTag",
        "dedicatedPublicDnsProfile",
    ];
    let rows = value.as_array().ok_or(())?;
    rows.iter().try_fold(BTreeSet::new(), |mut ids, target| {
        let row = target.as_object().ok_or(())?;
        let id = row
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.trim().is_empty())
            .ok_or(())?;
        if !ids.insert(id)
            || row.keys().any(|field| !FIELDS.contains(&field.as_str()))
            || !target["publicDnsEdge"].is_boolean()
            || !target["lanEgress"].is_boolean()
            || row
                .get("lanBalancerTag")
                .is_some_and(|tag| !tag.as_str().is_some_and(|s| !s.trim().is_empty()))
            || row
                .get("dedicatedPublicDnsProfile")
                .is_some_and(|profile| profile != "vusa")
        {
            return Err(());
        }
        Ok(ids)
    })?;
    Ok(value)
}

fn ready_legacy(value: &Value) -> Result<Value, ()> {
    const FIELDS: [&str; 4] = ["schemaVersion", "updatedAt", "description", "services"];
    if value["schemaVersion"] != 1
        || !value
            .as_object()
            .is_some_and(|row| row.keys().all(|field| FIELDS.contains(&field.as_str())))
    {
        return Err(());
    }
    let catalog = lower_legacy_service_catalog(
        value,
        &LegacyServiceCompilePools {
            default_pool_ids: &["vpn2"],
            local_pool_ids: &["vpn2"],
            vusa_pool_ids: &["vusa"],
        },
    )
    .map_err(|_| ())?;
    admit_draft(catalog, false)
        .map(|catalog| catalog.catalog().clone())
        .map_err(|_| ())
}

impl FreshServiceCatalogPlanSources {
    /// Paths are explicit canonical direct children of an app-owned directory.
    /// The producer's freshness and admission are separate deployment contracts;
    /// this adapter never substitutes a stale startup copy for a failed read.
    pub fn new(
        root: PathBuf,
        paths: CatalogPlanSnapshotPaths,
    ) -> Result<Self, super::InvalidServiceCatalogPlanSources> {
        use super::InvalidServiceCatalogPlanSources as Invalid;
        directory(&root).map_err(|_| Invalid)?;
        let names = [
            &paths.draft,
            &paths.edge_state,
            &paths.restricted_catalog,
            &paths.target_capabilities,
        ]
        .map(|path| scoped_child(&root, path));
        let [Some(draft), Some(edge_state), Some(restricted_catalog), Some(target_capabilities)] =
            names
        else {
            return Err(Invalid);
        };
        let distinct = [
            &draft,
            &edge_state,
            &restricted_catalog,
            &target_capabilities,
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();
        if distinct.len() != 4 {
            return Err(Invalid);
        }
        Ok(Self {
            root,
            draft,
            edge_state,
            restricted_catalog,
            target_capabilities,
        })
    }

    fn read_current(&self) -> Result<ServiceCatalogPlanInput, ()> {
        let root = directory(&self.root)?;
        let uid = root.metadata().map_err(|_| ())?.uid();
        let read = |name| read_snapshot(&root, uid, name, false, MAX_SNAPSHOT_BYTES);
        let restricted = ready_legacy(&read(&self.restricted_catalog)?.ok_or(())?)?;
        let targets = ready_targets(read(&self.target_capabilities)?.ok_or(())?)?;
        let catalog = match read(&self.draft)? {
            Some(saved) => admit_draft(saved, true).map_err(|_| ())?.catalog().clone(),
            None => restricted,
        };
        let edge = read(&self.edge_state)?;
        Ok(ServiceCatalogPlanInput {
            catalog,
            active_public_dns_edge_id: active_edge_id(&targets, edge.as_ref()),
            targets,
        })
    }
}

impl ServiceCatalogPlanSource for FreshServiceCatalogPlanSources {
    async fn read_inputs(&self) -> Result<ServiceCatalogPlanInput, ()> {
        let source = self.clone();
        tokio::task::spawn_blocking(move || source.read_current())
            .await
            .map_err(|_| ())?
    }
}

fn generation_input(mut envelope: Value) -> Result<ServiceCatalogPlanInput, ()> {
    let entries = envelope.as_object_mut().ok_or(())?;
    let len=entries.len();
    let page=match entries.remove("schemaVersion").and_then(|v|v.as_u64()){
        Some(1) if len==5=>None,
        Some(2) if len==6=>Some(entries.remove("adminDisplay").ok_or(())?),
        Some(3) if len==7=>{
            let roster=entries.remove("vpsRoster").ok_or(())?;
            crate::vps_roster::VpsRosterObservation::from_generation(&roster).map_err(|_|())?;
            Some(entries.remove("adminDisplay").ok_or(())?)
        },
        _=>return Err(()),
    };
    let restricted_source=entries.remove("restrictedCatalog").ok_or(())?;
    let restricted = ready_legacy(&restricted_source)?;
    let targets = ready_targets(entries.remove("targetCapabilities").ok_or(())?)?;
    let catalog = match entries.remove("draft").ok_or(())? {
        Value::Null => restricted,
        saved => admit_draft(saved, true).map_err(|_| ())?.catalog().clone(),
    };
    let edge = entries.remove("edgeState").ok_or(())?;
    if let Some(page)=page{publisher::validate_page_display(&page,&restricted_source,&targets,&edge)?;}
    let edge = match &edge {
        Value::Null => None,
        Value::Object(_) => Some(&edge),
        _ => return Err(()),
    };
    Ok(ServiceCatalogPlanInput {
        catalog,
        active_public_dns_edge_id: active_edge_id(&targets, edge),
        targets,
    })
}

pub struct CatalogAdminPageInput {
    pub catalog:Value,
    pub targets:Value,
    pub smart_edge:Value,
    pub restricted_catalog:Value,
    pub control_direct_cidrs:Vec<String>,
}

impl CatalogPlanGenerationSource {
    /// Select a canonical, app-owned directory and its one direct-child bundle.
    /// Schema v1 requires draft and edgeState even when intentionally null,
    /// plus admitted restrictedCatalog and targetCapabilities.
    pub fn new(
        root: PathBuf,
        generation: PathBuf,
    ) -> Result<Self, super::InvalidServiceCatalogPlanSources> {
        use super::InvalidServiceCatalogPlanSources as Invalid;
        directory(&root).map_err(|_| Invalid)?;
        let generation = scoped_child(&root, &generation).ok_or(Invalid)?;
        Ok(Self { root, generation })
    }

    fn read_envelope(&self)->Result<Value,()> {
        let root=directory(&self.root)?;
        let uid=root.metadata().map_err(|_|())?.uid();
        read_snapshot(&root,uid,&self.generation,true,MAX_SNAPSHOT_BYTES)?.ok_or(())
    }
    fn read_current(&self) -> Result<ServiceCatalogPlanInput, ()> {
        generation_input(self.read_envelope()?)
    }

    pub(crate) fn read_linked_generation(&self)->Result<([u8;32],crate::vps_roster::VpsRosterObservation),()>{
        let envelope=self.read_envelope()?;
        let proof=generation_dependency_digest(envelope.clone())?;
        let roster=crate::vps_roster::VpsRosterObservation::from_generation(&envelope["vpsRoster"]).map_err(|_|())?;
        Ok((proof,roster))
    }

    /// Roster is available only in the same whole, validated v3 generation.
    /// No legacy fallback or direct read of protected secure configuration.
    pub async fn read_vps_roster(&self)->Result<crate::vps_roster::VpsRosterObservation,()>{
        let source=self.clone();
        tokio::task::spawn_blocking(move||{
            let envelope=source.read_envelope()?;
            generation_input(envelope.clone())?;
            if envelope["schemaVersion"]!=3{return Err(())}
            crate::vps_roster::VpsRosterObservation::from_generation(&envelope["vpsRoster"]).map_err(|_|())
        }).await.map_err(|_|())?
    }

    /// Whole admitted generation, read once for a single authorized page.
    /// No legacy draft path or independent target display authority.
    pub async fn read_admin_page(&self)->Result<CatalogAdminPageInput,()>{
        let source=self.clone();
        tokio::task::spawn_blocking(move||{
            let envelope=source.read_envelope()?;
            let plan=generation_input(envelope.clone())?;
            let display=envelope.get("adminDisplay").ok_or(())?;
            let control_direct_cidrs=display["controlDirectCidrs"].as_array().ok_or(())?.iter()
                .map(|v|v.as_str().map(str::to_owned).ok_or(())).collect::<Result<Vec<_>,_>>()?;
            Ok(CatalogAdminPageInput{catalog:plan.catalog,targets:plan.targets,
                smart_edge:display["smartEdge"].clone(),restricted_catalog:display["restrictedCatalog"].clone(),control_direct_cidrs})
        }).await.map_err(|_|())?
    }
}

impl ServiceCatalogPlanSource for CatalogPlanGenerationSource {
    async fn read_inputs(&self) -> Result<ServiceCatalogPlanInput, ()> {
        let source = self.clone();
        tokio::task::spawn_blocking(move || source.read_current())
            .await
            .map_err(|_| ())?
    }
}
