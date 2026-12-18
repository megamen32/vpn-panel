//! Program identity of the packaged root executables.
//!
//! The macOS linker stamps every build with a fresh UUID, and the ad-hoc
//! signature hashes the page that holds it. A rebuild of unchanged sources
//! therefore differs from the packaged root executable only in those bytes.
//! Comparing the program without them lets a user-only update keep the
//! installed root components, so it needs no administrator password, while
//! any change to the code itself still requires the signed package.
use bez_platform::runtime_update::hash_bytes;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const HEADER: usize = 32;
const UUID_COMMAND: usize = 24;
const LINKEDIT_DATA_COMMAND: usize = 16;

#[derive(Clone, Copy)]
struct Command {
    kind: u32,
    at: usize,
    size: usize,
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at.checked_add(4)?)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn commands(bytes: &[u8]) -> Option<Vec<Command>> {
    (word(bytes, 0)? == MH_MAGIC_64).then_some(())?;
    let count = word(bytes, 16)? as usize;
    let end = HEADER.checked_add(word(bytes, 20)? as usize)?;
    (end <= bytes.len()).then_some(())?;
    (0..count)
        .try_fold((HEADER, Vec::new()), |(at, mut listed), _| {
            let kind = word(bytes, at)?;
            let size = word(bytes, at.checked_add(4)?)? as usize;
            let next = at.checked_add(size)?;
            (size >= 8 && size % 8 == 0 && next <= end).then_some(())?;
            listed.push(Command { kind, at, size });
            Some((next, listed))
        })
        .and_then(|(at, listed)| (at == end).then_some(listed))
}

fn of_kind(commands: &[Command], kind: u32) -> Vec<Command> {
    commands
        .iter()
        .copied()
        .filter(|c| c.kind == kind)
        .collect()
}

/// Byte ranges of the linker UUIDs.
fn uuid_ranges(bytes: &[u8], commands: &[Command]) -> Option<Vec<std::ops::Range<usize>>> {
    let uuids = of_kind(commands, LC_UUID);
    (uuids.len() <= 1).then_some(())?;
    uuids
        .into_iter()
        .map(|c| {
            let start = c.at + 8;
            (c.size == UUID_COMMAND && start + 16 <= bytes.len()).then_some(start..start + 16)
        })
        .collect()
}

/// Where the program ends: the ad-hoc signature, when present, closes the file.
fn program_end(bytes: &[u8], commands: &[Command]) -> Option<usize> {
    match of_kind(commands, LC_CODE_SIGNATURE).as_slice() {
        [] => Some(bytes.len()),
        [signature] if signature.size == LINKEDIT_DATA_COMMAND => {
            let offset = word(bytes, signature.at + 8)? as usize;
            let size = word(bytes, signature.at + 12)? as usize;
            let command_end = HEADER.checked_add(word(bytes, 20)? as usize)?;
            (offset >= command_end && size > 0 && offset.checked_add(size)? == bytes.len())
                .then_some(offset)
        }
        _ => None,
    }
}

/// SHA-256 of a 64-bit Mach-O executable without its linker UUID and code
/// signature. Anything else, including a universal binary, has no digest.
pub(crate) fn program_digest(bytes: &[u8]) -> Option<String> {
    let listed = commands(bytes)?;
    let uuids = uuid_ranges(bytes, &listed)?;
    let end = program_end(bytes, &listed)?;
    let program: Vec<u8> = bytes[..end]
        .iter()
        .enumerate()
        .map(|(at, byte)| {
            if uuids.iter().any(|range| range.contains(&at)) {
                0
            } else {
                *byte
            }
        })
        .collect();
    Some(hash_bytes(&program))
}

/// True when both files hold the same program.
pub(crate) fn same_program(candidate: &[u8], packaged: &[u8]) -> bool {
    candidate == packaged
        || matches!(
            (program_digest(candidate), program_digest(packaged)),
            (Some(left), Some(right)) if left == right
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(bytes: Vec<u8>, at: usize, value: u32) -> Vec<u8> {
        bytes
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                if (at..at + 4).contains(&i) {
                    value.to_le_bytes()[i - at]
                } else {
                    b
                }
            })
            .collect()
    }

    /// Header, LC_UUID, LC_CODE_SIGNATURE, eight bytes of code, then a
    /// sixteen byte signature.
    fn executable(uuid: u8, code: u8, signature: u8) -> Vec<u8> {
        let commands = UUID_COMMAND + LINKEDIT_DATA_COMMAND;
        let code_at = HEADER + commands;
        let signature_at = code_at + 8;
        let bytes = [
            vec![0u8; HEADER],
            vec![0u8; 8],
            vec![uuid; 16],
            vec![0u8; LINKEDIT_DATA_COMMAND],
            vec![code; 8],
            vec![signature; 16],
        ]
        .concat();
        [
            (0, MH_MAGIC_64),
            (16, 2),
            (20, commands as u32),
            (HEADER, LC_UUID),
            (HEADER + 4, UUID_COMMAND as u32),
            (HEADER + UUID_COMMAND, LC_CODE_SIGNATURE),
            (HEADER + UUID_COMMAND + 4, LINKEDIT_DATA_COMMAND as u32),
            (HEADER + UUID_COMMAND + 8, signature_at as u32),
            (HEADER + UUID_COMMAND + 12, 16),
        ]
        .into_iter()
        .fold(bytes, |bytes, (at, value)| put(bytes, at, value))
    }

    #[test]
    fn a_rebuild_that_differs_only_in_uuid_and_signature_is_the_same_program() {
        let packaged = executable(1, 7, 3);
        let rebuilt = executable(2, 7, 4);
        assert_ne!(packaged, rebuilt);
        assert!(program_digest(&packaged).is_some());
        assert!(same_program(&rebuilt, &packaged));
    }

    #[test]
    fn changed_code_is_a_different_program() {
        assert!(!same_program(&executable(1, 8, 3), &executable(1, 7, 3)));
    }

    #[test]
    fn a_signature_that_does_not_close_the_file_has_no_digest() {
        let padded = [executable(1, 7, 3), vec![0u8; 4]].concat();
        assert_eq!(program_digest(&padded), None);
        assert!(!same_program(&padded, &executable(1, 7, 3)));
    }

    #[test]
    fn ambiguous_load_table_or_signature_extent_has_no_digest() {
        let bytes = executable(1, 7, 3);
        let table_len = (UUID_COMMAND + LINKEDIT_DATA_COMMAND) as u32;
        let signature = HEADER + UUID_COMMAND;
        // A declared command table must be consumed exactly.
        assert_eq!(program_digest(&put(bytes.clone(), 20, table_len + 8)), None);
        // A trailing signature range must never overlap the load commands.
        let overlap = (HEADER + UUID_COMMAND) as u32;
        let overlap_len = bytes.len() as u32 - overlap;
        let overlapping = put(
            put(bytes.clone(), signature + 8, overlap),
            signature + 12,
            overlap_len,
        );
        assert_eq!(program_digest(&overlapping), None);
        // A bookkeeping command describing no signature is not normalized.
        let end = bytes.len() as u32;
        let empty = put(put(bytes, signature + 8, end), signature + 12, 0);
        assert_eq!(program_digest(&empty), None);
    }

    #[test]
    fn other_files_have_no_digest_and_compare_by_bytes() {
        assert_eq!(program_digest(b"#!/bin/sh\n"), None);
        assert!(same_program(b"same", b"same"));
        assert!(!same_program(b"one", b"two"));
    }

    #[test]
    fn load_commands_past_their_table_are_rejected() {
        let broken = put(executable(1, 7, 3), 20, 4096);
        assert_eq!(program_digest(&broken), None);
    }
}
