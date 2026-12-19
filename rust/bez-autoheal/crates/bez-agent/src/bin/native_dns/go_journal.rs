use super::{Phase, Record};
use serde::{Deserialize, Serialize};

const LIMIT: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    commit: String,
    manifest: String,
    profile: String,
    generation: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    binding: Binding,
    record: Record,
}

fn validate(binding: &Binding, record: Record) -> Result<(), String> {
    let hex = |s: &str, len| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !hex(&binding.commit, 40)
        || !hex(&binding.manifest, 64)
        || !hex(&binding.profile, 64)
        || record.schema != 1
        || binding.generation == [0; 32]
        || record.owner != binding.generation
    {
        return Err("invalid Go journal binding".into());
    }
    Ok(())
}

fn encode(binding: &Binding, record: Record) -> Result<Vec<u8>, String> {
    validate(binding, record)?;
    serde_json::to_vec(&Journal {
        binding: binding.clone(),
        record,
    })
    .map_err(|_| "invalid Go journal".into())
}

fn decode(expected: &Binding, bytes: &[u8]) -> Result<Record, String> {
    if bytes.len() > LIMIT {
        return Err("Go journal exceeds read bound".into());
    }
    let decoded: Journal =
        serde_json::from_slice(bytes).map_err(|_| "invalid Go journal format")?;
    if &decoded.binding != expected {
        return Err("Go journal release/profile/generation mismatch".into());
    }
    validate(&decoded.binding, decoded.record)?;
    Ok(decoded.record)
}

fn checkpoint(
    binding: &Binding,
    before: Option<Record>,
    next: Record,
    read: impl FnOnce() -> Result<Option<Vec<u8>>, String>,
    atomic_write: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let current = read()?.map(|bytes| decode(binding, &bytes)).transpose()?;
    if current != before || (current.is_none() && next.phase != Phase::GoStarting) {
        return Err("Go journal checkpoint conflict".into());
    }
    atomic_write(&encode(binding, next)?)
}

// Future activation calls this only after authenticated admission. The
// legacy PendingActivation remains the DNS preimage; this file is sole
// additional phase metadata, not a second restore authority.
#[allow(dead_code)]
fn protected_checkpoint(
    binding: &Binding,
    before: Option<Record>,
    next: Record,
) -> Result<(), String> {
    use super::super::{acquire_lock, read_bounded, save, support, trusted};
    let _guard = acquire_lock(false)?.ok_or("native DNS lock unavailable")?;
    let path = support("smart-dns-go-transaction.json");
    trusted(path.parent().ok_or("invalid Go journal path")?, true)?;
    checkpoint(
        binding,
        before,
        next,
        || match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                trusted(&path, false)?;
                read_bounded(&path, LIMIT).map(Some)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        },
        |bytes| save(&path, bytes, 0o600),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_identity_and_predecessor_are_required() {
        let binding = Binding {
            commit: "a".repeat(40),
            manifest: "b".repeat(64),
            profile: "c".repeat(64),
            generation: [7; 32],
        };
        let record = Record {
            schema: 1,
            owner: [7; 32],
            phase: Phase::GoStarting,
        };
        let bytes = encode(&binding, record).unwrap();
        assert_eq!(decode(&binding, &bytes).unwrap(), record);
        let mut wrong = binding.clone();
        wrong.profile = "d".repeat(64);
        assert!(decode(&wrong, &bytes).is_err());
        wrong = binding.clone();
        wrong.generation = [8; 32];
        assert!(decode(&wrong, &bytes).is_err());
        assert!(decode(&binding, &[b' '; LIMIT + 1]).is_err());
        assert!(decode(&binding, b"{}").is_err());
        assert!(checkpoint(
            &binding,
            None,
            record,
            || Ok(Some(bytes.clone())),
            |_| panic!("foreign checkpoint replaced")
        )
        .is_err());
        let next = Record {
            phase: Phase::TunStarting,
            ..record
        };
        assert!(checkpoint(
            &binding,
            Some(record),
            next,
            || Ok(Some(bytes.clone())),
            |_| Err("write failed".into())
        )
        .is_err());
        assert!(checkpoint(
            &binding,
            Some(record),
            next,
            || Ok(Some(bytes)),
            |new| {
                assert_eq!(decode(&binding, new)?, next);
                Ok(())
            }
        )
        .is_ok());
    }
}

#[cfg(test)]
#[test]
fn preparation_preserves_existing_rollback_and_rejects_stale_binding() {
    let identity = PreparedIdentity {
        commit: "a".repeat(40),
        manifest: "b".repeat(64),
        profile: "c".repeat(64),
    };
    let binding = Binding {
        commit: identity.commit.clone(),
        manifest: identity.manifest.clone(),
        profile: identity.profile.clone(),
        generation: [7; 32],
    };
    let record = Record {
        schema: 1,
        owner: [7; 32],
        phase: Phase::Restoring,
    };
    let old = encode(&binding, record).unwrap();
    assert_eq!(
        inspect(&identity, None, None).unwrap(),
        JournalStatus::Clear
    );
    assert_eq!(
        inspect(&identity, None, Some(&old)).unwrap(),
        JournalStatus::OwnershipUnknown
    );
    assert_eq!(
        inspect(&identity, Some([8; 32]), Some(&old)).unwrap(),
        JournalStatus::Conflict
    );
    assert_eq!(
        inspect(&identity, Some([7; 32]), Some(&old)).unwrap(),
        JournalStatus::RecoveryRequired
    );
    let stale = PreparedIdentity {
        commit: "d".repeat(40),
        ..identity
    };
    assert_eq!(
        inspect(&stale, Some([7; 32]), Some(&old)).unwrap(),
        JournalStatus::Conflict
    );
}

pub(in crate::macos) struct PreparedIdentity {
    pub(in crate::macos) commit: String,
    pub(in crate::macos) manifest: String,
    pub(in crate::macos) profile: String,
}

#[derive(Debug, Eq, PartialEq)]
enum JournalStatus {
    Clear,
    Conflict,
    OwnershipUnknown,
    RecoveryRequired,
}

fn inspect(
    identity: &PreparedIdentity,
    observed_owner: Option<[u8; 32]>,
    bytes: Option<&[u8]>,
) -> Result<JournalStatus, String> {
    let Some(bytes) = bytes else {
        return Ok(JournalStatus::Clear);
    };
    if bytes.len() > LIMIT {
        return Err("Go journal exceeds read bound".into());
    }
    let old: Journal = serde_json::from_slice(bytes).map_err(|_| "invalid Go journal format")?;
    validate(&old.binding, old.record)?;
    if old.binding.commit != identity.commit
        || old.binding.manifest != identity.manifest
        || old.binding.profile != identity.profile
    {
        return Ok(JournalStatus::Conflict);
    }
    Ok(match observed_owner {
        None => JournalStatus::OwnershipUnknown,
        Some(owner) if owner != old.binding.generation => JournalStatus::Conflict,
        Some(_) => JournalStatus::RecoveryRequired,
    })
}

pub(in crate::macos) fn require_clear_locked(
    _lock: &std::fs::File,
    identity: &PreparedIdentity,
) -> Result<(), String> {
    use super::super::{read_bounded, support, trusted};
    let path = support("smart-dns-go-transaction.json");
    trusted(path.parent().ok_or("invalid Go journal path")?, true)?;
    let bytes = match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            trusted(&path, false)?;
            Some(read_bounded(&path, LIMIT)?)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.to_string()),
    };
    // Preparation cannot witness a running generation. Never infer ownership
    // from the record that is being checked or replace a pending rollback.
    match inspect(identity, None, bytes.as_deref())? {
        JournalStatus::Clear => Ok(()),
        JournalStatus::Conflict => {
            Err("Go journal belongs to another release/profile; no effects applied".into())
        }
        _ => Err("Go journal requires independently verified recovery; no effects applied".into()),
    }
}
