//! Durable Windows updater role. No launcher or CLI can invoke this until the
//! named-pipe readiness bridge supplies a private authenticated capability.
#![allow(dead_code)]

use super::{
    app_handoff_path, atomic_write, job_path, lock_job, process_snapshot, process_user_sid, record,
    reject_reparse, same_path, secure_updater_launch_directory, user_sid, GetCurrentProcess,
    OwnedHandle, ProcessRecord, Result, WaitForSingleObject, REPARSE,
};
use crate::adapters::updater_handoff_receipt::{Claim, Pending};
use crate::runtime_update::{
    artifact_path, hash_bytes, verify_bundle, with_committed_transition, CommittedTransition,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetProcessId(handle: super::Handle) -> u32;
}

const LABEL: &str = "com.bezrabotnyi.bez-auto-update";

// Private and only minted by the live readiness pipe reader after both
// kernel peer observations and strict frame verification. Disk JSON cannot mint it.
struct AuthenticatedReady<'a> {
    claim: &'a Claim,
    candidate: ProcessRecord,
    retained: &'a OwnedHandle,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadinessFrame {
    nonce: String,
    transaction_id: String,
    generation: u64,
}

/// Continuously bind a single attempt to the exact candidate launch handle,
/// per-attempt challenge, and committed transaction. The pipe must have been
/// created by the old owner before launching this candidate. This is not a
/// public entry point and is not yet called from the updater watcher.
fn receive_and_commit(
    root: &Path,
    runtime: &Path,
    claim: &Claim,
    nonce: &str,
    pipe: super::updater_pipe::OwnedAckPipe,
    retained: &OwnedHandle,
) -> Result<bool> {
    use super::updater_pipe::PeerExpectation;
    use std::time::{Duration, Instant};

    const WAIT_MS: u32 = 3_000;
    if claim.generation == 0
        || !pipe.matches_attempt(&claim.transaction_id, claim.generation, nonce)
        || !verifies_scope(root, runtime, claim)?
    {
        return Ok(false);
    }
    let deadline = Instant::now() + Duration::from_millis(WAIT_MS.into());
    let connected = pipe.connect(WAIT_MS)?;
    let handle = retained.0;
    let pid = unsafe { GetProcessId(handle) };
    if pid == 0 || pid == claim.old_pid {
        return Ok(false);
    }
    let candidate = process_snapshot(handle, pid)?;
    let manifest = verify_bundle(&claim.candidate_slot)?;
    let image = manifest
        .artifacts
        .get("bez")
        .ok_or("missing verified updater")?;
    let actual_digest = hash_bytes(&serde_json::to_vec(&manifest).map_err(|e| e.to_string())?);
    if claim.candidate_manifest_sha256 != actual_digest
        || !same_path(
            &artifact_path(&claim.candidate_slot, "bez"),
            &candidate.executable,
        )
    {
        return Ok(false);
    }
    let verify_peer = || {
        connected.verify_peer(
            // SAFETY: the retained owned spawn handle outlives this call.
            unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(retained.0) },
            PeerExpectation {
                process: &candidate,
                owner_sid: &claim.owner_sid,
                image_sha256: &image.sha256,
            },
        )
    };
    verify_peer()?;
    let payload = connected.read_frame(deadline)?;
    let frame: ReadinessFrame =
        serde_json::from_slice(&payload).map_err(|_| "invalid updater readiness frame")?;
    if frame.nonce != nonce
        || frame.transaction_id != claim.transaction_id
        || frame.generation != claim.generation
    {
        return Ok(false);
    }
    verify_peer()?;
    if Instant::now() >= deadline {
        return Ok(false);
    }
    // The target slot/transaction, old owner, and retained candidate are
    // rechecked again under both locks before any durable ownership change.
    commit_role(
        root,
        runtime,
        AuthenticatedReady {
            claim,
            candidate,
            retained,
        },
    )
}

fn bounded_record<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(info) => info,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !metadata.is_file() || metadata.file_attributes() & REPARSE != 0 || metadata.len() > 8192 {
        return Err("untrusted updater role receipt".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 8192 {
        return Err("oversized updater role receipt".into());
    }
    Ok(Some(
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
    ))
}

fn exact(a: &ProcessRecord, b: &ProcessRecord) -> bool {
    a.schema == "bez.windows.process.v1"
        && b.schema == a.schema
        && a.pid != 0
        && a.created != 0
        && a.pid == b.pid
        && a.created == b.created
        && same_path(&a.executable, &b.executable)
}

fn current_actor() -> Result<ProcessRecord> {
    process_snapshot(unsafe { GetCurrentProcess() }, std::process::id())
}

fn verifies_scope(root: &Path, runtime: &Path, claim: &Claim) -> Result<bool> {
    Ok(claim.role == "updater-watcher"
        && claim.owner_sid == user_sid()?
        && same_path(
            &root.canonicalize().map_err(|e| e.to_string())?,
            &claim.app_root,
        )
        && same_path(
            &runtime.canonicalize().map_err(|e| e.to_string())?,
            &claim.runtime_root,
        ))
}

fn exact_committed(transition: &CommittedTransition, claim: &Claim) -> bool {
    transition.generation == claim.generation
        && transition.transaction_id == claim.transaction_id
        && transition
            .previous_slot
            .as_ref()
            .is_some_and(|prior| same_path(&claim.runtime_root.join(prior), &claim.prior_slot))
        && same_path(
            &claim.runtime_root.join(&transition.current_slot),
            &claim.candidate_slot,
        )
        && transition.previous_manifest_sha256.as_deref()
            == Some(claim.prior_manifest_sha256.as_str())
        && transition.current_manifest_sha256 == claim.candidate_manifest_sha256
}

fn receipt_path(dir: &Path, identity: &ProcessRecord) -> PathBuf {
    dir.join(format!("{}.updater-launch.json", identity.created))
}

fn launch_proof(
    identity: &ProcessRecord,
    claim: &Claim,
    slot: &Path,
    digest: &str,
) -> Result<Value> {
    let manifest = verify_bundle(slot)?;
    let actual_digest = hash_bytes(&serde_json::to_vec(&manifest).map_err(|e| e.to_string())?);
    if digest != actual_digest || !same_path(&artifact_path(slot, "bez"), &identity.executable) {
        return Err("updater identity is not in the exact verified release".into());
    }
    let image = manifest
        .artifacts
        .get("bez")
        .ok_or("missing verified updater")?;
    Ok(json!({
        "schema": "bez.windows.updater-launch.v1",
        "role": claim.role, "ownerSid": claim.owner_sid,
        "appRoot": claim.app_root, "runtimeRoot": claim.runtime_root,
        "slot": slot, "sourceCommit": manifest.source_commit,
        "manifestSha256": actual_digest, "imageSha256": image.sha256,
        "process": identity,
    }))
}

fn record_matches(job: &Path, actor: &ProcessRecord) -> Result<bool> {
    Ok(record(job)?
        .as_ref()
        .is_some_and(|owner| exact(owner, actor)))
}

// Called with both ownership and committed-store fences held. Prepared proof
// must not be interpreted as effective before this exact write succeeds.
fn replace_current_role(
    job: &Path,
    old: &ProcessRecord,
    candidate: &ProcessRecord,
    candidate_live: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    if !candidate_live()? || !record_matches(job, old)? {
        return Ok(false);
    }
    let bytes = serde_json::to_vec(candidate).map_err(|e| e.to_string())?;
    atomic_write(job, &bytes)?;
    Ok(true)
}

// Must only run in the current, independently verified old watcher and with a
// capability backed by the lifetime of the exact spawned candidate handle.
// Prepared launch proof alone is not ownership. The canonical v1 atomic write
// is the sole commit point, as seen by existing stop/start and candidate gate.
fn commit_role(root: &Path, runtime: &Path, auth: AuthenticatedReady<'_>) -> Result<bool> {
    let claim = auth.claim;
    if claim.generation == 0 || !verifies_scope(root, runtime, claim)? {
        return Ok(false);
    }
    let job = job_path(root, LABEL)?;
    let _job_lock = lock_job(&job)?;
    let Some(old) = record(&job)? else {
        return Ok(false);
    };
    if old.pid != claim.old_pid
        || old.created != claim.old_created
        || !exact(&old, &current_actor()?)
    {
        return Ok(false);
    }
    let handle = auth.retained.0;
    let live_candidate = || -> Result<bool> {
        Ok(unsafe { GetProcessId(handle) } == auth.candidate.pid
            && unsafe { WaitForSingleObject(handle, 0) } == 258
            && process_user_sid(handle)? == claim.owner_sid
            && exact(
                &auth.candidate,
                &process_snapshot(handle, auth.candidate.pid)?,
            ))
    };
    if auth.candidate.pid == old.pid || auth.candidate.created == old.created || !live_candidate()?
    {
        return Ok(false);
    }
    let transaction = with_committed_transition(
        runtime,
        claim.generation - 1,
        Some(&claim.transaction_id),
        |transition| {
            if !exact_committed(&transition, claim) || !live_candidate()? {
                return Ok(false);
            }
            let handoff = app_handoff_path(root);
            reject_reparse(&handoff)?;
            let Some(pending) = bounded_record::<Pending>(&handoff.join("pending.json"))? else {
                return Ok(false);
            };
            if pending.schema != "bez.windows.updater-handoff.v1"
                || pending.claim != *claim
                || pending.acknowledgment.as_ref().is_some_and(|ack| {
                    ack.candidate_pid != auth.candidate.pid
                        || ack.candidate_created != auth.candidate.created
                })
            {
                return Ok(false);
            }
            let directory = secure_updater_launch_directory(root)?;
            let expected =
                launch_proof(&old, claim, &claim.prior_slot, &claim.prior_manifest_sha256)?;
            if bounded_record::<Value>(&receipt_path(&directory, &old))?.as_ref() != Some(&expected)
            {
                return Ok(false);
            }
            let candidate_path = receipt_path(&directory, &auth.candidate);
            let proof = launch_proof(
                &auth.candidate,
                claim,
                &claim.candidate_slot,
                &claim.candidate_manifest_sha256,
            )?;
            match bounded_record::<Value>(&candidate_path)? {
                Some(original) if original != proof => return Ok(false),
                Some(_) => (),
                None => atomic_write(
                    &candidate_path,
                    &serde_json::to_vec(&proof).map_err(|e| e.to_string())?,
                )?,
            }
            replace_current_role(&job, &old, &auth.candidate, live_candidate)
        },
    )?;
    Ok(transaction.unwrap_or(false))
}

// Only for a not-yet-active successor. An admission call cannot start work
// from a prepared sidecar or while the old role record remains authoritative.
fn candidate_admitted(root: &Path, runtime: &Path, claim: &Claim) -> Result<bool> {
    if claim.generation == 0 || !verifies_scope(root, runtime, claim)? {
        return Ok(false);
    }
    let job = job_path(root, LABEL)?;
    let _job_lock = lock_job(&job)?;
    let actor = current_actor()?;
    if actor.pid == claim.old_pid || !record_matches(&job, &actor)? {
        return Ok(false);
    }
    let admitted = with_committed_transition(
        runtime,
        claim.generation - 1,
        Some(&claim.transaction_id),
        |transition| {
            if !exact_committed(&transition, claim) {
                return Ok(false);
            }
            let directory = secure_updater_launch_directory(root)?;
            let expected = launch_proof(
                &actor,
                claim,
                &claim.candidate_slot,
                &claim.candidate_manifest_sha256,
            )?;
            Ok(
                bounded_record::<Value>(&receipt_path(&directory, &actor))?.as_ref()
                    == Some(&expected),
            )
        },
    )?;
    Ok(admitted.unwrap_or(false))
}

const NONCE_ENV: &str = "BEZ_UPDATER_HANDOFF_NONCE";
const TRANSACTION_ENV: &str = "BEZ_UPDATER_HANDOFF_TRANSACTION";
const GENERATION_ENV: &str = "BEZ_UPDATER_HANDOFF_GENERATION";

pub(super) fn candidate_startup_from_environment(root: &Path, runtime: &Path) -> Result<()> {
    use std::{
        env, thread,
        time::{Duration, Instant},
    };

    let attempt = (
        env::var_os(NONCE_ENV),
        env::var_os(TRANSACTION_ENV),
        env::var_os(GENERATION_ENV),
    );
    if attempt == (None, None, None) {
        return Ok(());
    }
    let nonce = env::var(NONCE_ENV).map_err(|_| "missing updater handoff nonce")?;
    let transaction =
        env::var(TRANSACTION_ENV).map_err(|_| "missing updater handoff transaction")?;
    let generation = env::var(GENERATION_ENV)
        .map_err(|_| "missing updater handoff generation")?
        .parse::<u64>()
        .map_err(|_| "invalid updater handoff generation")?;
    let handoff = app_handoff_path(root);
    reject_reparse(&handoff)?;
    let pending = bounded_record::<Pending>(&handoff.join("pending.json"))?
        .ok_or("missing updater startup claim")?;
    let claim = &pending.claim;
    if pending.schema != "bez.windows.updater-handoff.v1"
        || generation == 0
        || claim.generation != generation
        || claim.transaction_id != transaction
        || !verifies_scope(root, runtime, claim)?
    {
        return Err("updater startup claim is stale or outside the current role".into());
    }
    let actor = current_actor()?;
    if claim.old_pid == actor.pid || claim.old_created == actor.created {
        return Err("prior updater cannot claim readiness as the successor".into());
    }
    // Prove the same installed release before submitting readiness. This does
    // not confer role ownership; the old process must publish it under lock.
    launch_proof(
        &actor,
        claim,
        &claim.candidate_slot,
        &claim.candidate_manifest_sha256,
    )?;
    let body = serde_json::to_vec(&json!({
        "nonce": nonce, "transactionId": transaction, "generation": generation,
    }))
    .map_err(|e| e.to_string())?;
    let now = Instant::now();
    let _readiness_writer = super::updater_pipe::write_readiness(
        &transaction,
        generation,
        &nonce,
        &body,
        now + Duration::from_secs(3),
    )?;
    let until = now + Duration::from_secs(8);
    loop {
        if matches!(candidate_admitted(root, runtime, claim), Ok(true)) {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err("updater successor was not admitted; no update work started".into());
        }
        thread::sleep(Duration::from_millis(25));
    }
}

/// The old owner calls this after its actual update child has returned and
/// a committed exact successor claim was recorded. No process is force-stopped.
pub(super) fn start_and_admit_successor(
    root: &Path,
    runtime: &Path,
    generation: u64,
) -> Result<bool> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::fs::OpenOptions;

    if generation == 0 {
        return Ok(false);
    }
    let job = job_path(root, LABEL)?;
    let handoff = app_handoff_path(root);
    reject_reparse(&handoff)?;
    let Some(pending) = bounded_record::<Pending>(&handoff.join("pending.json"))? else {
        return Ok(false);
    };
    let claim = &pending.claim;
    if pending.schema != "bez.windows.updater-handoff.v1"
        || claim.generation != generation
        || !verifies_scope(root, runtime, claim)?
    {
        return Ok(false);
    }
    let executable = artifact_path(&claim.candidate_slot, "bez");
    reject_reparse(&executable)?;
    let mut random = [0u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "updater attempt nonce unavailable")?;
    let nonce = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let pipe =
        super::updater_pipe::OwnedAckPipe::create(&claim.transaction_id, generation, &nonce)?;
    let stdout_path = job.with_extension("stdout.log");
    let stderr_path = job.with_extension("stderr.log");
    for path in [&stdout_path, &stderr_path] {
        if path.exists() {
            reject_reparse(path)?;
        }
    }
    let stdout = OpenOptions::new()
        .create(true)
        .append(true)
        .open(stdout_path)
        .map_err(|e| e.to_string())?;
    let stderr = OpenOptions::new()
        .create(true)
        .append(true)
        .open(stderr_path)
        .map_err(|e| e.to_string())?;
    let environment = [
        (
            "BEZ_DESKTOP_STATE_DIR".into(),
            root.to_string_lossy().into_owned(),
        ),
        (
            "BEZ_RUNTIME_ROOT".into(),
            runtime.to_string_lossy().into_owned(),
        ),
        (
            "BEZ_XRAY_CONFIG".into(),
            root.join("config.json").to_string_lossy().into_owned(),
        ),
        (NONCE_ENV.into(), nonce.clone()),
        (TRANSACTION_ENV.into(), claim.transaction_id.clone()),
        (GENERATION_ENV.into(), generation.to_string()),
    ];
    let candidate = {
        let _job_lock = lock_job(&job)?;
        let actor = current_actor()?;
        if actor.pid != claim.old_pid
            || actor.created != claim.old_created
            || !record_matches(&job, &actor)?
        {
            return Ok(false);
        }
        let spawned = with_committed_transition(
            runtime,
            generation - 1,
            Some(&claim.transaction_id),
            |transition| {
                if !exact_committed(&transition, claim) {
                    return Ok(None);
                }
                let launches = secure_updater_launch_directory(root)?;
                let previous = launch_proof(
                    &actor,
                    claim,
                    &claim.prior_slot,
                    &claim.prior_manifest_sha256,
                )?;
                if bounded_record::<Value>(&receipt_path(&launches, &actor))?.as_ref()
                    != Some(&previous)
                {
                    return Ok(None);
                }
                // Validate and create the image while the installed slot and
                // canonical old owner are fenced. Drop both locks before
                // waiting: the candidate gate must be able to read them.
                reject_reparse(&executable)?;
                let (candidate, _) = super::spawn_managed_process(
                    &executable,
                    &["auto-update".into(), "watch".into()],
                    root,
                    &environment,
                    &stdout,
                    &stderr,
                )?;
                Ok(Some(candidate))
            },
        )?;
        let Some(candidate) = spawned.flatten() else {
            return Ok(false);
        };
        candidate
    };
    receive_and_commit(root, runtime, claim, &nonce, pipe, &candidate)
}

#[test]
fn runtime_update_owned_role_effect_leaves_old_owner_until_atomic_record_write() {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::os::windows::fs::OpenOptionsExt;
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let mut random = [0; 16];
    SystemRandom::new().fill(&mut random).unwrap();
    let nonce = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let scratch = Scratch(std::env::temp_dir().join(format!("bez-updater-role-test-{nonce}")));
    fs::create_dir(&scratch.0).unwrap();
    let job = scratch.0.join("fixture.json");
    let _job_lock = lock_job(&job).unwrap();
    let old = current_actor().unwrap();
    let replacement = ProcessRecord {
        pid: old.pid.wrapping_add(1).max(1),
        created: old.created + 1,
        ..old.clone()
    };
    atomic_write(&job, &serde_json::to_vec(&old).unwrap()).unwrap();
    assert!(!replace_current_role(&job, &old, &replacement, || Ok(false)).unwrap());
    assert!(record_matches(&job, &old).unwrap());
    assert!(!record_matches(&job, &replacement).unwrap());

    // Deny only delete-sharing: old record remains readable, but Win32 cannot
    // replace it, simulating a crash/failure at the exact ownership commit.
    let blocker = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&job)
        .unwrap();
    assert!(replace_current_role(&job, &old, &replacement, || Ok(true)).is_err());
    assert!(record_matches(&job, &old).unwrap());
    assert!(!record_matches(&job, &replacement).unwrap());
    drop(blocker);
    assert!(replace_current_role(&job, &old, &replacement, || Ok(true)).unwrap());
    assert!(!record_matches(&job, &old).unwrap());
    assert!(record_matches(&job, &replacement).unwrap());
    assert!(!replace_current_role(&job, &old, &replacement, || Ok(true)).unwrap());
}
