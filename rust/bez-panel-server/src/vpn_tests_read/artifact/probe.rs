//! Read-only probe history on the already admitted artifact directory.
use super::{ArtifactRoot,ArtifactError};
use crate::vpn_tests_read::probe_projection::{self,Selection};
use serde_json::{json,Value};
use std::{path::Path,os::fd::AsRawFd};

const MAX_FILES:usize=10_000;
const MAX_FILE_BYTES:u64=2*1024*1024;
const MAX_TOTAL_BYTES:u64=64*1024*1024;
fn unavailable(message:&str)->Value{json!({"results":[],"total":0,"error":message})}

/// Reopen the exact legacy results directory through the pinned owner root.
/// Read every selected child through that same pinned directory, not through
/// a newly resolved path. Bad JSON/unreadable files are skipped as before;
/// exceeding a work bound rejects the whole snapshot rather than lying about
/// the total or silently returning an incomplete history.
pub(in crate::vpn_tests_read) fn read_results(root:&ArtifactRoot,selection:Selection)->Value{
    let dir=match root.open_relative_directory(Path::new("vpn-testing/results")){
        Ok(dir)=>dir,Err(_)=>return unavailable("probe results directory is unavailable"),
    };
    let entries=match std::fs::read_dir(format!("/proc/self/fd/{}",dir.as_raw_fd())){
        Ok(entries)=>entries,Err(_)=>return unavailable("probe results directory is unavailable"),
    };
    let mut files=Vec::new();let mut bytes=0u64;let mut selected=0usize;
    for entry in entries{
        let Ok(entry)=entry else{return unavailable("probe results directory is unavailable")};
        let Ok(filename)=entry.file_name().into_string() else{continue};
        if !selection.admits(&filename){continue}
        selected+=1;
        if selected>MAX_FILES{return unavailable("probe result limits exceeded")}
        let content=match root.read_child_bytes(&dir,entry.file_name().as_os_str(),MAX_FILE_BYTES){
            Ok(content)=>content,
            Err(ArtifactError::Limit)=>return unavailable("probe result limits exceeded"),
            Err(_)=>continue,
        };
        bytes=bytes.saturating_add(content.len() as u64);
        if bytes>MAX_TOTAL_BYTES{return unavailable("probe result limits exceeded")}
        if let Ok(value)=serde_json::from_slice::<Value>(&content){files.push((filename,value));}
    }
    probe_projection::project(&selection,files)
}
