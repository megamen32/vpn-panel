//! Fixture compatibility lease. No generic stale age or PID-only cleanup.
use super::{digest, owner_dir, Error, Result, Revision, StateFile};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
pub(super) const LEASE: &str = ".secure.legacy-lease";
pub(super) const CANDIDATE: &str = ".secure.legacy-candidate";
const OWNER: StateFile = StateFile {
    name: c"owner.json",
    pending: c".owner.pending",
    limit: 4096,
};
pub(super) const PENDING: StateFile = StateFile {
    name: c".secure.legacy-candidate",
    pending: c".secure.legacy-candidate.pending",
    limit: 1024 * 1024,
};
pub(super) fn pinned(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{}", dir.as_raw_fd(), name))
}
pub(super) fn absent(dir: &File, name: &str) -> Result<bool> {
    match fs::symlink_metadata(pinned(dir, name)) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(Error::Unsafe),
    }
}
fn open_dir(p: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|_| Error::Unsafe)?;
    owner_dir(&f)?;
    Ok(f)
}
pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for n in bytes {
        write!(&mut s, "{n:02x}").unwrap()
    }
    s
}
fn unhex(s: &str) -> Option<Revision> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, n) in out.iter_mut().enumerate() {
        *n = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
pub(super) fn random() -> Result<[u8; 16]> {
    let mut b = [0u8; 16];
    if unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) } != b.len() as isize {
        return Err(Error::Unsafe);
    }
    Ok(b)
}
fn boot() -> Result<String> {
    let b = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| Error::Unsafe)?;
    let b = b.trim();
    if b.len() != 36
        || !b
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f' | b'-'))
    {
        return Err(Error::Unsafe);
    }
    Ok(b.into())
}
fn start(pid: u32) -> Result<Option<String>> {
    if pid == 0 {
        return Err(Error::Unsafe);
    }
    let s = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Unsafe),
    };
    let t = s
        .rsplit_once(") ")
        .and_then(|(_, tail)| tail.split_whitespace().nth(19))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(Error::Unsafe)?;
    Ok(Some(t.into()))
}
pub(super) struct Lease {
    dir: File,
    identity: (u64, u64),
    bytes: Vec<u8>,
}
impl Lease {
    pub(super) fn acquire(root: &File, expected: Revision) -> Result<Self> {
        Self::acquire_kind(root, expected, expected, "native")
    }
    pub(super) fn acquire_legacy(root: &File, expected: Revision, after: Revision) -> Result<Self> {
        Self::acquire_kind(root, expected, after, "legacy")
    }
    fn acquire_kind(root: &File, expected: Revision, after: Revision, kind: &str) -> Result<Self> {
        let path = pinned(root, LEASE);
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(Error::Busy),
            Err(_) => return Err(Error::Unsafe),
        }
        let dir = open_dir(&path)?;
        let identity = owner_dir(&dir)?;
        let (dev, ino) = owner_dir(root)?;
        let pid = std::process::id();
        let record = json!({"schemaVersion":1,"kind":kind,"rootDev":dev.to_string(),"rootIno":ino.to_string(),"pid":pid,
        "startTicks":start(pid)?.ok_or(Error::Unsafe)?,"bootId":boot()?,"nonce":hex(&random()?),"before":hex(&expected),"after":hex(&after)});
        let bytes = serde_json::to_vec(&record).map_err(|_| Error::Invalid)?;
        OWNER.create(&dir, &bytes)?;
        root.sync_all().map_err(|_| Error::DurabilityUnknown)?;
        Ok(Self {
            dir,
            identity,
            bytes,
        })
    }
    fn open(root: &File) -> Result<Self> {
        let dir = open_dir(&pinned(root, LEASE))?;
        let identity = owner_dir(&dir)?;
        let names = fs::read_dir(pinned(root, LEASE))
            .map_err(|_| Error::Unsafe)?
            .map(|r| r.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()
            .map_err(|_| Error::Unsafe)?;
        if names.len() != 1 || names[0] != "owner.json" {
            return Err(Error::Unsafe);
        }
        let bytes = OWNER.read(&dir)?;
        OWNER.require_no_pending(&dir)?;
        Ok(Self {
            dir,
            identity,
            bytes,
        })
    }
    pub(super) fn release(self, root: &File) -> Result<()> {
        let check = open_dir(&pinned(root, LEASE))?;
        if owner_dir(&check)? != self.identity || OWNER.read(&self.dir)? != self.bytes {
            return Err(Error::Unsafe);
        }
        let names = fs::read_dir(pinned(root, LEASE))
            .map_err(|_| Error::Unsafe)?
            .map(|r| r.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()
            .map_err(|_| Error::Unsafe)?;
        if names.len() != 1 || names[0] != "owner.json" {
            return Err(Error::Unsafe);
        }
        OWNER.remove(&self.dir, digest(&self.bytes))?;
        let check = open_dir(&pinned(root, LEASE))?;
        if owner_dir(&check)? != self.identity {
            return Err(Error::Unsafe);
        }
        fs::remove_dir(pinned(root, LEASE)).map_err(|_| Error::Unsafe)?;
        root.sync_all().map_err(|_| Error::DurabilityUnknown)?;
        Ok(())
    }
}
/// Private, exact observed stale lease and bytes; only produced after the
/// named process is absent (or its kernel start ticks differ).
#[derive(PartialEq, Eq)]
pub struct StaleLegacyProof {
    root: (u64, u64),
    lease: (u64, u64),
    receipt: Revision,
    secure: Revision,
    pending: Option<Revision>,
}
fn receipt(root: &File, lease: &Lease) -> Result<(Revision, Revision)> {
    let v: Value = serde_json::from_slice(&lease.bytes).map_err(|_| Error::Unsafe)?;
    let (dev, ino) = owner_dir(root)?;
    if v.as_object().is_none_or(|o| o.len() != 10)
        || v["schemaVersion"] != 1
        || v["kind"] != "legacy"
        || v["rootDev"] != dev.to_string()
        || v["rootIno"] != ino.to_string()
        || v["bootId"] != boot()?
    {
        return Err(Error::Unsafe);
    }
    let nonce = v["nonce"].as_str().ok_or(Error::Unsafe)?;
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(Error::Unsafe);
    }
    let pid = v["pid"]
        .as_u64()
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p > 0)
        .ok_or(Error::Unsafe)?;
    let ticks = v["startTicks"]
        .as_str()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(Error::Unsafe)?;
    if start(pid)?.as_deref() == Some(ticks) {
        return Err(Error::Busy);
    }
    let before = unhex(v["before"].as_str().ok_or(Error::Unsafe)?).ok_or(Error::Unsafe)?;
    let after = unhex(v["after"].as_str().ok_or(Error::Unsafe)?).ok_or(Error::Unsafe)?;
    Ok((before, after))
}
pub(super) fn inspect(root: &File) -> Result<StaleLegacyProof> {
    let lease = Lease::open(root)?;
    let (before, after) = receipt(root, &lease)?;
    let secure = digest(&super::STATE.read(root)?);
    let pending = if absent(root, CANDIDATE)? {
        None
    } else {
        Some(digest(&PENDING.read(root)?))
    };
    PENDING.require_no_pending(root)?;
    if !((secure == before && (pending.is_none() || pending == Some(after)))
        || (secure == after && pending.is_none()))
    {
        return Err(Error::Unsafe);
    }
    Ok(StaleLegacyProof {
        root: owner_dir(root)?,
        lease: lease.identity,
        receipt: digest(&lease.bytes),
        secure,
        pending,
    })
}
pub(super) fn recover(root: &File, proof: StaleLegacyProof) -> Result<()> {
    if inspect(root)? != proof {
        return Err(Error::Stale);
    }
    let lease = Lease::open(root)?;
    if lease.identity != proof.lease || digest(&lease.bytes) != proof.receipt {
        return Err(Error::Stale);
    }
    // No unknown data is removed. A failed cleanup leaves owner held.
    if let Some(pending) = proof.pending {
        PENDING.remove(root, pending)?;
    }
    lease.release(root)
}
