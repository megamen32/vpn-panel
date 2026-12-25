use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LaneCandidate {
    enabled: bool,
    matches_region: bool,
    kind: Transport,
}

#[derive(Deserialize)]
pub enum Transport {
    #[serde(rename = "vless-reality")]
    Reality,
    #[serde(rename = "vless-ws")]
    Ws,
    #[serde(rename = "vless-xhttp")]
    Xhttp,
    #[serde(rename = "vless-httpupgrade")]
    HttpUpgrade,
    #[serde(rename = "vless-grpc")]
    Grpc,
    #[serde(other)]
    Other,
}

/// Ordered positions, not endpoints: credentials and addresses stay with the caller.
pub fn select_lane_candidates(candidates: &[LaneCandidate]) -> Vec<usize> {
    candidates
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            row.enabled && row.matches_region && !matches!(row.kind, Transport::Other)
        })
        .map(|(index, _)| index)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{select_lane_candidates, LaneCandidate};
    use serde_json::json;

    #[test]
    fn stable_selection_keeps_only_enabled_compatible_candidates_in_the_region() {
        let row = |enabled, matches_region, kind| json!({"enabled":enabled,"matchesRegion":matches_region,"kind":kind});
        let input: Vec<LaneCandidate> = serde_json::from_value(json!([
            row(true, true, "vless-ws"),
            row(true, true, "ignored"),
            row(false, true, "vless-reality"),
            row(true, false, "vless-reality"),
            row(true, true, "vless-grpc"),
            row(true, true, "vless-xhttp"),
            row(true, true, "vless-httpupgrade"),
            row(true, true, "vless-reality")
        ]))
        .unwrap();
        assert_eq!(select_lane_candidates(&input), [0, 4, 5, 6, 7]);
        assert!(select_lane_candidates(&input[1..4]).is_empty());
    }
}
