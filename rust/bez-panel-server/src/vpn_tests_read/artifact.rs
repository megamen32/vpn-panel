//! Artifact read boundary. The database supplies a path, not filesystem rights.
//! Preserve the old two allowed roots, pin each directory, reject aliases and
//! special files, and never read an operator file outside this authority.
use std::{ffi::{CString,OsStr},fs::{File,OpenOptions},io::{self,Read},
    os::{fd::{AsRawFd,FromRawFd},unix::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt}}},
    path::{Component,Path,PathBuf},sync::Arc};
use sqlx::PgPool;

pub(super) mod probe;

const MAX_ARTIFACT_BYTES:u64=32*1024*1024;
#[derive(Clone)]
pub struct ArtifactRoot{base:PathBuf,root:Arc<File>,uid:u32}

fn resolve(base:&Path,raw:&Path)->Option<PathBuf>{
    let joined=if raw.is_absolute(){raw.to_path_buf()}else{base.join(raw)};
    let mut path=PathBuf::new();
    for component in joined.components(){
        match component{
            Component::RootDir=>path.push("/"),
            Component::CurDir=>{},
            Component::ParentDir=>{path.pop();},
            Component::Normal(name)=>path.push(name),
            _=>return None,
        }
    }
    let relative=path.strip_prefix(base).ok()?;
    for allowed in [Path::new("bench-results"),Path::new("vpn-testing/results")]{
        if relative.strip_prefix(allowed).is_ok_and(|suffix|!suffix.as_os_str().is_empty()){
            return Some(relative.to_path_buf())
        }
    }
    None
}

#[derive(Debug,PartialEq,Eq)]
pub(super) enum ArtifactError{Outside,Unavailable,NotFound,Database,Limit}
impl ArtifactRoot{
    pub fn open(base:&Path)->io::Result<Self>{
        let invalid=||io::Error::other("invalid telemetry artifact root");
        if !base.is_absolute()||base.canonicalize()?.as_os_str()!=base.as_os_str(){return Err(invalid())}
        let root=OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW).open(base)?;
        let metadata=root.metadata()?;
        // SAFETY: geteuid requires no arguments.
        let uid=unsafe{libc::geteuid()};
        if metadata.uid()!=uid||metadata.mode()&0o022!=0{return Err(invalid())}
        Ok(Self{base:base.to_owned(),root:Arc::new(root),uid})
    }
    fn open_child(&self,parent:&File,name:&OsStr,is_dir:bool)->Result<File,ArtifactError>{
        if name.is_empty()||name=="."||name==".."||name.as_bytes().contains(&b'/'){return Err(ArtifactError::Outside)}
        let name=CString::new(name.as_bytes()).map_err(|_|ArtifactError::Unavailable)?;
        let flags=libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK
            |if is_dir{libc::O_DIRECTORY}else{0};
        // SAFETY: pinned parent directory, NUL-terminated single child,
        // no creation flags, and owned returned descriptor.
        let fd=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),flags)};
        if fd<0{return Err(ArtifactError::Unavailable)}
        let file=unsafe{File::from_raw_fd(fd)};
        let metadata=file.metadata().map_err(|_|ArtifactError::Unavailable)?;
        if metadata.uid()!=self.uid||metadata.mode()&0o022!=0
            ||(is_dir&&!metadata.is_dir())||(!is_dir&&(!metadata.is_file()||metadata.nlink()!=1)){
            return Err(ArtifactError::Unavailable)
        }
        Ok(file)
    }
    fn open_relative_directory(&self,path:&Path)->Result<File,ArtifactError>{
        let mut current=self.root.try_clone().map_err(|_|ArtifactError::Unavailable)?;
        for component in path.components(){
            let Component::Normal(name)=component else{return Err(ArtifactError::Outside)};
            current=self.open_child(&current,name,true)?;
        }
        Ok(current)
    }
    fn read_child_bytes(&self,parent:&File,name:&OsStr,limit:u64)->Result<Vec<u8>,ArtifactError>{
        let file=self.open_child(parent,name,false)?;
        if file.metadata().map_err(|_|ArtifactError::Unavailable)?.len()>limit{return Err(ArtifactError::Limit)}
        let mut bytes=Vec::new();
        file.take(limit+1).read_to_end(&mut bytes).map_err(|_|ArtifactError::Unavailable)?;
        if bytes.len() as u64>limit{return Err(ArtifactError::Limit)}
        Ok(bytes)
    }
    fn read(&self,raw:&str)->Result<String,ArtifactError>{
        let relative=resolve(&self.base,Path::new(raw)).ok_or(ArtifactError::Outside)?;
        let dir=self.open_relative_directory(relative.parent().ok_or(ArtifactError::Outside)?)?;
        let bytes=self.read_child_bytes(&dir,relative.file_name().ok_or(ArtifactError::Outside)?,MAX_ARTIFACT_BYTES)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

}
pub(super) async fn read_artifact(pool:&PgPool,root:&ArtifactRoot,id:&str)->Result<String,ArtifactError>{
    let mut tx=pool.begin().await.map_err(|_|ArtifactError::Database)?;
    sqlx::query("set transaction read only").execute(&mut *tx).await.map_err(|_|ArtifactError::Database)?;
    let path=sqlx::query_scalar::<_,Option<String>>("select payload->>'artifactPath' as artifact_path
        from vpn_test_events where run_id=$1 and payload ? 'artifactPath'
        order by sequence desc limit 1")
        .bind(id).fetch_optional(&mut *tx).await.map_err(|_|ArtifactError::Database)?.flatten();
    tx.commit().await.map_err(|_|ArtifactError::Database)?;
    let path=path.filter(|value|!value.is_empty()).ok_or(ArtifactError::NotFound)?;
    let root=root.clone();
    tokio::task::spawn_blocking(move||root.read(&path)).await.map_err(|_|ArtifactError::Unavailable)?
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn exact_root_admission(){
        let base=Path::new("/test/root");
        for (raw,expected) in [("bench-results/a.json",Some("bench-results/a.json")),
            ("vpn-testing/results/a.json",Some("vpn-testing/results/a.json")),
            ("/test/root/bench-results/a.json",Some("bench-results/a.json")),
            ("bench-results/../private.json",None),("bench-results",None),
            ("bench-results-evil/a",None),("/outside/a",None)]{
            assert_eq!(resolve(base,Path::new(raw)),expected.map(PathBuf::from));
        }
    }
}
