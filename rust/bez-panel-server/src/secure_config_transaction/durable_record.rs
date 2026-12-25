//! Pure protected journal framing and legal recovery transitions.
use super::{digest, raw_json, Error, Result, Revision};
const MAGIC: &[u8; 8] = b"BEZSEC01";
const MAX: usize = 1024 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableVersion {
    pub(crate) epoch: [u8; 16],
    pub(crate) operation: u64,
    pub(crate) revision: Revision,
}
impl DurableVersion {
    pub fn revision(&self) -> Revision {
        self.revision
    }
    pub fn operation(&self) -> u64 {
        self.operation
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Identity {
    pub directory: (u64, u64),
    pub epoch: [u8; 16],
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Phase {
    Ready,
    Prepared,
    Committed,
}
pub(super) struct Record {
    pub identity: Identity,
    pub operation: u64,
    pub phase: Phase,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}
impl Record {
    pub(super) fn ready(identity: Identity, raw: Vec<u8>) -> Result<Self> {
        let r = Self {
            identity,
            operation: 0,
            phase: Phase::Ready,
            before: raw,
            after: vec![],
        };
        r.validate()?;
        Ok(r)
    }
    fn validate(&self) -> Result<()> {
        if self.before.len() > MAX || self.after.len() > MAX {
            return Err(Error::Invalid);
        }
        raw_json::validated(&self.before).map_err(|_| Error::Invalid)?;
        match self.phase {
            Phase::Ready if self.operation == 0 && self.after.is_empty() => Ok(()),
            Phase::Prepared | Phase::Committed
                if self.operation > 0 && self.before != self.after =>
            {
                raw_json::validated(&self.after).map_err(|_| Error::Invalid)?;
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }
    pub(super) fn authoritative(&self) -> Option<&[u8]> {
        match self.phase {
            Phase::Ready => Some(&self.before),
            Phase::Committed => Some(&self.after),
            Phase::Prepared => None,
        }
    }
    pub(super) fn version(&self) -> Option<DurableVersion> {
        self.authoritative().map(|raw| DurableVersion {
            epoch: self.identity.epoch,
            operation: self.operation,
            revision: digest(raw),
        })
    }
    pub(super) fn prepare(&self, next: Vec<u8>) -> Result<Self> {
        let before = self
            .authoritative()
            .ok_or(Error::DurabilityUnknown)?
            .to_vec();
        if before == next {
            return Err(Error::Invalid);
        }
        let r = Self {
            identity: self.identity,
            operation: self.operation.checked_add(1).ok_or(Error::Invalid)?,
            phase: Phase::Prepared,
            before,
            after: next,
        };
        r.validate()?;
        Ok(r)
    }
    pub(super) fn committed(&self) -> Result<Self> {
        if self.phase != Phase::Prepared {
            return Err(Error::Invalid);
        }
        Ok(Self {
            identity: self.identity,
            operation: self.operation,
            phase: Phase::Committed,
            before: self.before.clone(),
            after: self.after.clone(),
        })
    }
    /// Only two complete legal pending journal transitions can be adopted.
    /// Exact protected bytes and cursor, not merely an equal digest, must match.
    pub(super) fn legal_next(&self, next: &Self, observed: &[u8]) -> bool {
        if self.identity != next.identity {
            return false;
        }
        match (self.phase, next.phase) {
            (Phase::Ready | Phase::Committed, Phase::Prepared) => {
                self.operation.checked_add(1) == Some(next.operation)
                    && self.authoritative() == Some(next.before.as_slice())
                    && observed == next.before.as_slice()
            }
            (Phase::Prepared, Phase::Committed) => {
                self.operation == next.operation
                    && self.before == next.before
                    && self.after == next.after
                    && observed == next.after.as_slice()
            }
            _ => false,
        }
    }
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(129 + self.before.len() + self.after.len());
        out.extend(MAGIC);
        out.extend(self.identity.directory.0.to_be_bytes());
        out.extend(self.identity.directory.1.to_be_bytes());
        out.extend(self.identity.epoch);
        out.extend(self.operation.to_be_bytes());
        out.push(match self.phase {
            Phase::Ready => 0,
            Phase::Prepared => 1,
            Phase::Committed => 2,
        });
        out.extend((self.before.len() as u32).to_be_bytes());
        out.extend((self.after.len() as u32).to_be_bytes());
        out.extend(digest(&self.before));
        out.extend(digest(&self.after));
        out.extend(&self.before);
        out.extend(&self.after);
        Ok(out)
    }
    pub(super) fn decode(mut bytes: &[u8]) -> Result<Self> {
        fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N]> {
            let chunk = b
                .get(..N)
                .ok_or(Error::Invalid)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
            *b = &b[N..];
            Ok(chunk)
        }
        if take::<8>(&mut bytes)? != *MAGIC {
            return Err(Error::Invalid);
        }
        let dev = u64::from_be_bytes(take(&mut bytes)?);
        let ino = u64::from_be_bytes(take(&mut bytes)?);
        let epoch = take(&mut bytes)?;
        let operation = u64::from_be_bytes(take(&mut bytes)?);
        let phase = match take::<1>(&mut bytes)?[0] {
            0 => Phase::Ready,
            1 => Phase::Prepared,
            2 => Phase::Committed,
            _ => return Err(Error::Invalid),
        };
        let pre_len = u32::from_be_bytes(take(&mut bytes)?) as usize;
        let post_len = u32::from_be_bytes(take(&mut bytes)?) as usize;
        let pre_digest: Revision = take(&mut bytes)?;
        let post_digest: Revision = take(&mut bytes)?;
        if pre_len > MAX || post_len > MAX || pre_len.checked_add(post_len) != Some(bytes.len()) {
            return Err(Error::Invalid);
        }
        let (before, after) = bytes.split_at(pre_len);
        if digest(before) != pre_digest || digest(after) != post_digest {
            return Err(Error::Invalid);
        }
        let record = Self {
            identity: Identity {
                directory: (dev, ino),
                epoch,
            },
            operation,
            phase,
            before: before.to_vec(),
            after: after.to_vec(),
        };
        record.validate()?;
        Ok(record)
    }
}
