//! Digest-bound source capture for the authoritative catalog generation.
//! Protected input bytes never appear in output or error diagnostics.
mod projection;
pub use projection::project_admin_display;
pub(crate) use projection::validate_page_display;
use super::{
    directory, prepare_observation, read_input, scoped_child, CatalogGenerationPublishError,
    GenerationOwner, Location, publish_observation,
};
use super::CatalogGenerationPublishError::*;
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{
    fs::File,
    io::{self, Read},
    os::{fd::{AsRawFd,FromRawFd},unix::fs::MetadataExt},
    path::Path,
};

const MAX_SOURCE_BYTES:u64=4*1024*1024;
const MAX_MANIFEST_BYTES:u64=16*1024;

/// Open only an explicit absolute, canonical, owner-controlled direct child.
/// Protected sources require owner-only file permissions. No symlink, hardlink,
/// device, or group/world-writable source can become authoritative.
fn read_path(path:&Path,protected:bool,max_bytes:u64)->Result<Option<Vec<u8>>,CatalogGenerationPublishError>{
    let parent=path.parent().ok_or(InvalidSource)?;
    let name=scoped_child(parent,path).ok_or(InvalidSource)?;
    let dir=directory(parent).map_err(|_|InvalidSource)?;
    let uid=dir.metadata().map_err(|_|InvalidSource)?.uid();
    read_pinned(&dir,uid,&name,protected,max_bytes)
}

pub(super) fn read_pinned(dir:&File,uid:u32,name:&std::ffi::CStr,protected:bool,max_bytes:u64)
        ->Result<Option<Vec<u8>>,CatalogGenerationPublishError>{
    // SAFETY: pinned directory and one direct child, with no creation flags.
    let fd=unsafe{libc::openat(dir.as_raw_fd(),name.as_ptr(),
        libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0 {
        return if io::Error::last_os_error().kind()==io::ErrorKind::NotFound {Ok(None)}
            else{Err(InvalidSource)}
    }
    // SAFETY: successful openat returns an owned descriptor.
    let file=unsafe{File::from_raw_fd(fd)};
    let meta=file.metadata().map_err(|_|InvalidSource)?;
    let forbidden=if protected{0o077}else{0o022};
    if !meta.is_file()||meta.uid()!=uid||meta.nlink()!=1||meta.mode()&forbidden!=0
        ||meta.len()>max_bytes {return Err(InvalidSource)}
    let mut bytes=Vec::new();
    file.take(max_bytes+1).read_to_end(&mut bytes).map_err(|_|InvalidSource)?;
    if bytes.len() as u64>max_bytes{return Err(InvalidSource)}
    Ok(Some(bytes))
}

/// Each source and its expected absence or digest is part of one approved
/// manifest generation. No fallback on a changed digest, malformed bytes, or
/// read error. A producer can refresh this manifest only after it has validated
/// and serialized its own effective configuration updates.
fn observed(spec:&Value,required:bool,protected:bool)->Result<Option<Value>,CatalogGenerationPublishError>{
    let fields=spec.as_object().filter(|fields|fields.len()==2).ok_or(InvalidSource)?;
    let path=Path::new(fields.get("path").and_then(Value::as_str).ok_or(InvalidSource)?);
    let digest=match fields.get("sha256").ok_or(InvalidSource)? {
        Value::Null if !required=>None,
        Value::String(value) if value.len()==64&&value.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))=>Some(value.as_str()),
        _=>return Err(InvalidSource),
    };
    match (digest,read_path(path,protected,MAX_SOURCE_BYTES)?) {
        (None,None)=>Ok(None),
        (Some(expected),Some(bytes)) if format!("{:x}",Sha256::digest(&bytes))==expected=>
            serde_json::from_slice(&bytes).map(Some).map_err(|_|InvalidSource),
        _=>Err(InvalidSource),
    }
}

/// Capture digests from the existing configuration owner's explicit paths.
/// This requires the caller to quiesce all legacy config/draft writers. The
/// second read rejects detected intervening changes, not all possible races.
pub fn capture_catalog_sources(input:impl Read)->Result<Value,CatalogGenerationPublishError>{
    let selections=read_input(input).map_err(|_|InvalidSource)?;
    let fields=selections.as_object().ok_or(InvalidSource)?;
    let version=source_version(fields)?;
    let mode=fields.get("mode").and_then(Value::as_str).ok_or(InvalidSource)?;
    if !matches!(mode,"external-bootstrap"|"native-refresh"){return Err(InvalidSource)}
    let mut manifest=serde_json::json!({"schemaVersion":version,"mode":mode});
    for (field,required,protected) in [
        ("infrastructure",true,true),("secure",true,true),("overrides",false,false),
        ("edgeState",false,false),("restrictedCatalog",true,false),("draft",false,false),
    ] {
        let selection=fields.get(field).ok_or(InvalidSource)?;
        if mode=="native-refresh"&&field=="draft"{
            if !selection.is_null(){return Err(InvalidSource)}
            manifest[field]=Value::Null;
            continue;
        }
        let path=selection.as_str().ok_or(InvalidSource)?;
        let bytes=read_path(Path::new(path),protected,MAX_SOURCE_BYTES)?;
        if required&&bytes.is_none(){return Err(InvalidSource)}
        let digest=bytes.map(|bytes|format!("{:x}",Sha256::digest(&bytes)));
        manifest[field]=serde_json::json!({"path":path,"sha256":digest});
    }
    if version>=2{
        let selected=fields.get("adminDisplayOutput").ok_or(InvalidSource)?;
        if selected.is_null(){manifest["adminDisplayOutput"]=Value::Null;}
        else {
            let path=selected.as_str().ok_or(InvalidSource)?;
            let bytes=read_path(Path::new(path),true,MAX_SOURCE_BYTES)?.ok_or(InvalidSource)?;
            manifest["adminDisplayOutput"]=serde_json::json!({"path":path,"sha256":format!("{:x}",Sha256::digest(&bytes))});
        }
    }
    // Read all selected paths a second time against their digests; perform the
    // exact publisher projection before returning any manifest bytes.
    load_observation(&manifest)?;
    if serde_json::to_vec(&manifest).map_err(|_|InvalidSource)?.len() as u64>MAX_MANIFEST_BYTES{return Err(InvalidSource)}
    Ok(manifest)
}

fn source_version(fields:&serde_json::Map<String,Value>)->Result<u64,CatalogGenerationPublishError>{
    match (fields.get("schemaVersion").and_then(Value::as_u64),fields.len()){
        (Some(1),8)=>Ok(1),
        (Some(2),9)=>Ok(2),
        (Some(3),9)=>Ok(3),
        _=>Err(InvalidSource),
    }
}
fn load_observation(spec:&Value)->Result<(GenerationOwner,Value),CatalogGenerationPublishError>{
    let fields=spec.as_object().ok_or(InvalidSource)?;
    let version=source_version(fields)?;
    let owner=match fields.get("mode").and_then(Value::as_str) {
        Some("external-bootstrap")=>GenerationOwner::External,
        Some("native-refresh")=>GenerationOwner::Native,
        _=>return Err(InvalidSource),
    };
    let get=|key|fields.get(key).ok_or(InvalidSource);
    let infrastructure=observed(get("infrastructure")?,true,true)?.ok_or(InvalidSource)?;
    let secure=observed(get("secure")?,true,true)?.ok_or(InvalidSource)?;
    let overrides=observed(get("overrides")?,false,false)?;
    let edge=observed(get("edgeState")?,false,false)?;
    let restricted=observed(get("restrictedCatalog")?,true,false)?.ok_or(InvalidSource)?;
    let draft=match owner{
        GenerationOwner::External=>observed(get("draft")?,false,false)?,
        GenerationOwner::Native if get("draft")?.is_null()=>None,
        GenerationOwner::Native=>return Err(InvalidSource),
    };
    let mut observation=projection::compose(&infrastructure,&secure,overrides.as_ref(),
        edge.as_ref(),&restricted,draft.as_ref()).map_err(|_|InvalidSource)?;
    if version>=2{
        let selected=get("adminDisplayOutput")?;
        let approved=if selected.is_null(){None}else{observed(selected,true,true)?};
        let output=approved.as_ref().map(|value|{
            let fields=value.as_object().filter(|fields|fields.len()==1).ok_or(InvalidSource)?;
            fields.get("output").and_then(Value::as_str).ok_or(InvalidSource)
        }).transpose()?;
        let target_path=get("overrides")?["path"].as_str().ok_or(InvalidSource)?;
        let view=projection::project_admin_display(&infrastructure,&secure,overrides.as_ref(),
            edge.as_ref(),target_path,output).map_err(|_|InvalidSource)?;
        if view["capabilities"]!=observation["targetCapabilities"]{return Err(InvalidSource)}
        observation["schemaVersion"]=serde_json::json!(version);
        observation["adminDisplay"]=serde_json::json!({
            "smartEdge":view["display"],
            "restrictedCatalog":projection::project_restricted_display(&restricted,&infrastructure).map_err(|_|InvalidSource)?,
            "controlDirectCidrs":projection::project_control_cidrs(&infrastructure).map_err(|_|InvalidSource)?,
        });
    }
    if version==3{
        // The already admitted protected secure bytes supplied the roster,
        // target capabilities and page display in the same observation.
        let secure_sha=get("secure")?["sha256"].as_str().ok_or(InvalidSource)?;
        observation["vpsRoster"]=crate::vps_roster::VpsRosterObservation::from_source(&secure,secure_sha)
            .map_err(|_|InvalidSource)?.to_json();
    }
    Ok((owner,prepare_observation(observation)?))
}

fn publish_sources(generation_manifest:&Path,source_manifest:&Path,native_only:bool)
    ->Result<(),CatalogGenerationPublishError>{
    let bytes=read_path(source_manifest,true,MAX_MANIFEST_BYTES)?.ok_or(InvalidSource)?;
    let spec:Value=serde_json::from_slice(&bytes).map_err(|_|InvalidSource)?;
    let (owner,observation)=load_observation(&spec)?;
    if native_only&&owner!=GenerationOwner::Native{return Err(InvalidManifest)}
    let location=Location::open(generation_manifest)?;
    if location.owner!=owner{return Err(InvalidManifest)}
    publish_observation(location,observation)
}

/// Publish the already approved source observation via its exact owner mode.
pub fn publish_catalog_sources(generation_manifest:&Path,source_manifest:&Path)
    ->Result<(),CatalogGenerationPublishError>{
    publish_sources(generation_manifest,source_manifest,false)
}

/// An ordinary native restart is not allowed to replay external bootstrap or
/// change draft ownership. Refresh only the already native-owned generation.
pub fn refresh_catalog_sources(generation_manifest:&Path,source_manifest:&Path)
    ->Result<(),CatalogGenerationPublishError>{
    publish_sources(generation_manifest,source_manifest,true)
}

/// Internal fixture correlation: calculate the same redacted projection that
/// the publisher will observe, never return any protected source bytes.
pub(crate) fn captured_generation_digest(spec:&Value)->Result<[u8;32],CatalogGenerationPublishError>{
    let (_,observation)=load_observation(spec)?;
    super::super::generation_dependency_digest(observation).map_err(|_|InvalidSource)
}

/// An already-captured native refresh advances one known dependency projection
/// or reconciles the exact postimage. The actual generation directory lock is
/// held from validation through publication, preserving its newest draft.
pub(crate) fn guarded_catalog_refresh(generation_manifest:&Path,spec:&Value,
    prior:[u8;32],expected:[u8;32])->Result<(),CatalogGenerationPublishError>{
    let (owner,observation)=load_observation(spec)?;
    if owner!=GenerationOwner::Native{return Err(InvalidManifest)}
    let desired=super::super::generation_dependency_digest(observation.clone()).map_err(|_|InvalidSource)?;
    if desired!=expected{return Err(InvalidSource)}
    let location=Location::open(generation_manifest)?;
    if location.owner!=owner{return Err(InvalidManifest)}
    let current=super::super::generation_dependency_digest(location.current()?).map_err(|_|InvalidObservation)?;
    if current==expected{return Ok(())}
    if current!=prior{return Err(InvalidObservation)}
    publish_observation(location,observation)
}
