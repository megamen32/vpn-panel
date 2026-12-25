use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UsPoolFacts {
    pub catalog_filtered: bool,
    pub present: [bool; 4],
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum UsLaneSelection {
    NoEnabled,
    MissingOutbound,
    Selected {
        positions: Vec<usize>,
        fallback: usize,
    },
}

const STREAMING: usize = 3;

/// Pin candidates in contract order, preferring the streaming transport for cold start.
pub fn select_us_lane(facts: &UsPoolFacts) -> UsLaneSelection {
    if !facts.catalog_filtered && facts.present.iter().any(|&present| !present) {
        return UsLaneSelection::MissingOutbound;
    }
    let positions: Vec<_> = facts
        .present
        .iter()
        .enumerate()
        .filter_map(|(index, &present)| present.then_some(index))
        .collect();
    let Some(&first) = positions.first() else {
        return UsLaneSelection::NoEnabled;
    };
    UsLaneSelection::Selected {
        fallback: if facts.present[STREAMING] {
            STREAMING
        } else {
            first
        },
        positions,
    }
}

#[cfg(test)]
mod tests {
    use super::{select_us_lane, UsLaneSelection::*, UsPoolFacts};

    #[test]
    fn exact_order_and_failure_modes() {
        let cases = [
            (false, [false; 4], MissingOutbound),
            (
                false,
                [true; 4],
                Selected {
                    positions: vec![0, 1, 2, 3],
                    fallback: 3,
                },
            ),
            (true, [false; 4], NoEnabled),
            (
                true,
                [false, true, true, false],
                Selected {
                    positions: vec![1, 2],
                    fallback: 1,
                },
            ),
            (
                true,
                [true, false, true, true],
                Selected {
                    positions: vec![0, 2, 3],
                    fallback: 3,
                },
            ),
        ];
        for (catalog_filtered, present, expected) in cases {
            assert_eq!(
                select_us_lane(&UsPoolFacts {
                    catalog_filtered,
                    present
                }),
                expected
            );
        }
    }
}
