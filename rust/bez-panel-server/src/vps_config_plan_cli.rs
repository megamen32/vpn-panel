//! Read-only operator preview. Never verifies an owner lease or emits protected data.
use bez_panel_server::vps_config_owner_decision::{preview_vps_change, Change, PreviewMode, Reject};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

const MAX_INPUT_BYTES: usize = 1024 * 1024;
const INVALID: Reject = Reject {
    status: 400,
    message: "Invalid VPS preview input",
};

fn fixed_revision(text: &str) -> Option<[u8; 32]> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    if text.len() != 64 {
        return None;
    }
    let mut revision = [0; 32];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        revision[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(revision)
}

fn preview(input: &[u8]) -> Result<bool, Reject> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(INVALID);
    }
    let envelope: Value = serde_json::from_slice(input).map_err(|_| INVALID)?;
    let fields = envelope.as_object().ok_or(INVALID)?;
    let keys = [
        "schemaVersion",
        "ownerMode",
        "expectedRevision",
        "change",
        "secureConfigJson",
        "request",
    ];
    if fields.len() != keys.len()
        || !keys.iter().all(|key| fields.contains_key(*key))
        || fields["schemaVersion"].as_u64() != Some(1)
    {
        return Err(INVALID);
    }
    let mode = match fields["ownerMode"].as_str() {
        Some("legacy-or-unknown") => PreviewMode::LegacyOrUnknown,
        Some("hypothetical-native-exclusive") => PreviewMode::HypotheticalNativeExclusive,
        _ => return Err(INVALID),
    };
    let change = match fields["change"].as_str() {
        Some("create") => Change::Create,
        Some("update") => Change::Update,
        Some("delete") => Change::Delete,
        Some("migrateLegacy") => Change::MigrateLegacy,
        _ => return Err(INVALID),
    };
    let raw = fields["secureConfigJson"].as_str().ok_or(INVALID)?;
    let expected = fields["expectedRevision"]
        .as_str()
        .and_then(fixed_revision)
        .ok_or(INVALID)?;
    let observed: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
    let config: Value = serde_json::from_str(raw).map_err(|_| INVALID)?;
    let request = &fields["request"];
    if !request.is_object() {
        return Err(INVALID);
    }
    // This is a hypothetical decision, NOT checked owner evidence. No path,
    // permission change, lease, or candidate-for-commit crosses this boundary.
    preview_vps_change(&config, change, request, mode, expected, observed)
}

fn report(result: Result<bool, Reject>) -> Value {
    match result {
        Ok(would_change) => json!({"status":200,"ok":true,"wouldChange":would_change,
            "readOnly":true,"ownershipVerified":false}),
        Err(error) => json!({"status":error.status,"ok":false,"wouldChange":false,
            "readOnly":true,"ownershipVerified":false,"error":error.message}),
    }
}
pub fn run(reader: impl Read, mut writer: impl Write) -> io::Result<()> {
    let mut input = Vec::new();
    reader
        .take((MAX_INPUT_BYTES as u64) + 1)
        .read_to_end(&mut input)
        .map_err(|_| io::Error::other("VPS preview input unavailable"))?;
    let result = preview(&input);
    let ok = result.is_ok();
    serde_json::to_writer(&mut writer, &report(result))
        .map_err(|_| io::Error::other("VPS preview output unavailable"))?;
    writer.write_all(b"\n")?;
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("VPS preview rejected"))
    }
}
