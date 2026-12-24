//! Pure account endpoint eligibility and health buckets.
//!
//! The caller supplies only already assigned endpoint evidence, normalizes
//! timestamps and supplies the clock. Nothing here joins, sorts or changes
//! assignments and nothing implements the separate public catalog policy.

const FRESH_HEALTH_MS: i64 = 75 * 60_000;
const MIN_OBSERVATIONS: u32 = 20;
const MIN_SCORE: f64 = 50.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccountScope {
    #[default]
    All,
    Working,
}

#[derive(Clone, Copy, Debug)]
pub struct HealthEvidence {
    pub checked_at_ms: Option<i64>,
    pub pass_count: u32,
    pub fail_count: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Grade {
    pub score: Option<f64>,
    pub effective_observations: u32,
}

/// Ordinal parity with the existing account selector, not a row comparator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HealthBucket {
    Degraded = 0,
    Unknown = 1,
    PreviouslyPassed = 2,
    Measured = 3,
    RecentPartial = 4,
    Verified = 5,
}

fn fresh(health: HealthEvidence, now_ms: i64) -> bool {
    health
        .checked_at_ms
        .and_then(|checked| now_ms.checked_sub(checked))
        .is_some_and(|age| (0..=FRESH_HEALTH_MS).contains(&age))
}

fn verified(health: HealthEvidence) -> bool {
    let passes = u64::from(health.pass_count);
    let total = passes + u64::from(health.fail_count);
    total >= 3 && passes >= 2 && 10 * passes >= 7 * total
}

pub fn eligible(
    enabled: bool,
    scope: AccountScope,
    health: Option<HealthEvidence>,
    now_ms: i64,
) -> bool {
    enabled
        && (scope == AccountScope::All
            || health.is_some_and(|row| fresh(row, now_ms) && verified(row)))
}

pub fn health_bucket(
    health: Option<HealthEvidence>,
    grade: Option<Grade>,
    now_ms: i64,
) -> HealthBucket {
    let recent = health.filter(|row| fresh(*row, now_ms));
    let measured_score = grade
        .filter(|row| row.effective_observations >= MIN_OBSERVATIONS)
        .and_then(|row| row.score);
    if recent.is_some_and(verified) {
        HealthBucket::Verified
    } else if recent.is_some_and(|row| row.pass_count > 0 && row.pass_count >= row.fail_count) {
        HealthBucket::RecentPartial
    } else if measured_score.is_some_and(|value| value >= MIN_SCORE) {
        HealthBucket::Measured
    } else if health.is_some_and(|row| row.pass_count > 0) {
        HealthBucket::PreviouslyPassed
    } else if recent.is_some_and(|row| row.fail_count >= 3)
        || measured_score.is_some_and(|value| value < MIN_SCORE)
    {
        HealthBucket::Degraded
    } else {
        HealthBucket::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 5_000_000;

    fn health(age: i64, passes: u32, failures: u32) -> Option<HealthEvidence> {
        Some(HealthEvidence {
            checked_at_ms: Some(NOW - age),
            pass_count: passes,
            fail_count: failures,
        })
    }

    fn grade(score: Option<f64>, effective_observations: u32) -> Option<Grade> {
        Some(Grade {
            score,
            effective_observations,
        })
    }

    #[test]
    fn actual_loader_fixture_maps_to_matching_working_set_and_all_buckets() {
        let cases = [
            (
                "tcp",
                true,
                health(FRESH_HEALTH_MS, 8, 0),
                grade(Some(95.0), 22),
                HealthBucket::Verified,
            ),
            (
                "quic",
                true,
                health(1_000, 8, 0),
                grade(Some(96.0), 22),
                HealthBucket::Verified,
            ),
            (
                "partial-reserve",
                true,
                health(1_000, 1, 1),
                None,
                HealthBucket::RecentPartial,
            ),
            (
                "measured-reserve",
                true,
                None,
                grade(Some(50.0), 20),
                HealthBucket::Measured,
            ),
            (
                "stale",
                true,
                health(FRESH_HEALTH_MS + 1, 6, 0),
                None,
                HealthBucket::PreviouslyPassed,
            ),
            (
                "future",
                true,
                health(-1, 4, 1),
                None,
                HealthBucket::PreviouslyPassed,
            ),
            (
                "unknown",
                true,
                None,
                grade(Some(100.0), 19),
                HealthBucket::Unknown,
            ),
            (
                "failed",
                true,
                health(1_000, 0, 4),
                None,
                HealthBucket::Degraded,
            ),
            (
                "disabled",
                false,
                health(1_000, 10, 0),
                grade(Some(100.0), 22),
                HealthBucket::Verified,
            ),
        ];
        for (id, enabled, evidence, score, bucket) in cases {
            assert_eq!(
                eligible(enabled, AccountScope::All, evidence, NOW),
                enabled,
                "{id}"
            );
            assert_eq!(
                eligible(enabled, AccountScope::Working, evidence, NOW),
                enabled && bucket == HealthBucket::Verified,
                "{id}"
            );
            assert_eq!(health_bucket(evidence, score, NOW), bucket, "{id}");
        }
    }

    #[test]
    fn exact_pass_ratio_and_unavailable_times_remain_distinct() {
        assert_eq!(
            health_bucket(health(0, 7, 3), None, NOW),
            HealthBucket::Verified
        );
        assert_eq!(
            health_bucket(health(0, 2, 1), None, NOW),
            HealthBucket::RecentPartial
        );
        let invalid_time = Some(HealthEvidence {
            checked_at_ms: None,
            pass_count: 7,
            fail_count: 3,
        });
        assert!(!eligible(true, AccountScope::Working, invalid_time, NOW));
        assert_eq!(
            health_bucket(invalid_time, None, NOW),
            HealthBucket::PreviouslyPassed
        );
        assert!(!eligible(
            true,
            AccountScope::Working,
            health(-1, 7, 3),
            NOW
        ));
        let out_of_range = Some(HealthEvidence {
            checked_at_ms: Some(i64::MIN),
            pass_count: 7,
            fail_count: 3,
        });
        assert!(!eligible(
            true,
            AccountScope::Working,
            out_of_range,
            i64::MAX
        ));
    }

    #[test]
    fn equal_buckets_and_missing_grades_never_imply_a_sort_order() {
        assert_eq!(
            health_bucket(None, grade(None, 20), NOW),
            HealthBucket::Unknown
        );
        assert_eq!(
            health_bucket(None, grade(Some(f64::NAN), 20), NOW),
            HealthBucket::Unknown
        );
        assert_eq!(
            health_bucket(None, grade(Some(49.9), 20), NOW),
            HealthBucket::Degraded
        );
        assert_eq!(
            health_bucket(
                health(FRESH_HEALTH_MS + 1, 1, 0),
                grade(Some(49.9), 20),
                NOW
            ),
            HealthBucket::PreviouslyPassed
        );
        assert_eq!(
            health_bucket(health(1, 7, 3), None, NOW),
            health_bucket(health(2, 8, 2), grade(Some(97.0), 20), NOW)
        );
    }
}

/// Assigned endpoint evidence only. The caller retains the original metadata.
#[derive(Clone, Copy, Debug)]
pub struct AccountOrderRow<'a> {
    pub id: &'a str,
    pub enabled: bool,
    pub health: Option<HealthEvidence>,
    pub grade: Option<Grade>,
    pub quic_penalty: bool,
    pub latency_ms: Option<u64>,
    pub sort_order: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderUnresolved {
    MixedPassRates,
    MissingCollation,
}

#[derive(Clone, Copy)]
struct RankedRow<'a> {
    index: usize,
    row: AccountOrderRow<'a>,
    bucket: HealthBucket,
    score: Option<f64>,
    rate: Option<f64>,
}

fn compare_primary(a: &RankedRow<'_>, b: &RankedRow<'_>) -> std::cmp::Ordering {
    (b.bucket as u8)
        .cmp(&(a.bucket as u8))
        .then_with(|| b.score.partial_cmp(&a.score).expect("finite scores"))
}

fn compare_secondary(a: &RankedRow<'_>, b: &RankedRow<'_>, use_rate: bool) -> std::cmp::Ordering {
    use_rate
        .then(|| b.rate.partial_cmp(&a.rate).expect("finite pass rates"))
        .unwrap_or(std::cmp::Ordering::Equal)
        .then_with(|| match (a.row.latency_ms, b.row.latency_ms) {
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (a, b) => a.cmp(&b),
        })
        .then_with(|| a.row.sort_order.cmp(&b.row.sort_order))
}

/// A group never crosses a bucket or adjusted-score boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountOrderGroup {
    Ranked(Vec<usize>),
    /// Original indices in input order for comparison only within this group.
    Legacy {
        indices: Vec<usize>,
        reason: OrderUnresolved,
    },
}

/// Order existing assigned rows by bucket, then rating presence/value.
/// The optional collation adapter must map each ID to the rank from the
/// active locale, including equal ranks for equivalent IDs. No locale is
/// selected here. Without it, a tie of distinct IDs is unresolved.
///
/// Pass-rate comparison with mixed missing evidence can itself be
/// non-transitive; refuse that group if its known rates differ rather than
/// introducing a new missing-evidence preference. Input indices are the
/// stable final key. No network/metadata changes or effectful fallback.
pub fn partition_account_endpoints(
    rows: &[AccountOrderRow<'_>],
    scope: AccountScope,
    now_ms: i64,
    collation_rank: Option<&dyn Fn(&str) -> u32>,
) -> Vec<AccountOrderGroup> {
    let mut ranked: Vec<_> = rows
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, row)| eligible(row.enabled, scope, row.health, now_ms))
        .map(|(index, row)| RankedRow {
            index,
            row,
            bucket: health_bucket(row.health, row.grade, now_ms),
            score: row
                .grade
                .and_then(|grade| grade.score)
                .filter(|score| score.is_finite())
                .map(|score| if row.quic_penalty { score - 2.0 } else { score }),
            rate: row.health.map(|health| {
                let passes = f64::from(health.pass_count);
                passes / (passes + f64::from(health.fail_count)).max(1.0)
            }),
        })
        .collect();
    ranked.sort_by(compare_primary);
    let mut groups = Vec::new();
    let mut rest = ranked.as_slice();
    while let Some(first) = rest.first() {
        let end = rest.partition_point(|row| compare_primary(first, row).is_eq());
        let (group, tail) = rest.split_at(end);
        let all_known = group.iter().all(|row| row.rate.is_some());
        if !all_known {
            let mut rates = group.iter().filter_map(|row| row.rate);
            if let Some(first_rate) = rates.next() {
                if rates.any(|rate| rate != first_rate) {
                    groups.push(AccountOrderGroup::Legacy {
                        indices: group.iter().map(|row| row.index).collect(),
                        reason: OrderUnresolved::MixedPassRates,
                    });
                    rest = tail;
                    continue;
                }
            }
        }
        let mut keys: Vec<_> = group
            .iter()
            .copied()
            .map(|row| (row, collation_rank.map(|rank| rank(row.row.id))))
            .collect();
        keys.sort_by(|(a, a_rank), (b, b_rank)| {
            compare_secondary(a, b, all_known)
                .then_with(|| a_rank.cmp(b_rank))
                .then_with(|| a.index.cmp(&b.index))
        });
        if collation_rank.is_none()
            && keys.windows(2).any(|pair| {
                compare_secondary(&pair[0].0, &pair[1].0, all_known).is_eq()
                    && pair[0].0.row.id != pair[1].0.row.id
            })
        {
            groups.push(AccountOrderGroup::Legacy {
                indices: group.iter().map(|row| row.index).collect(),
                reason: OrderUnresolved::MissingCollation,
            });
        } else {
            groups.push(AccountOrderGroup::Ranked(
                keys.into_iter().map(|(row, _)| row.index).collect(),
            ));
        }
        rest = tail;
    }
    groups
}

/// Strict compatibility API for callers without a scoped legacy comparator.
pub fn order_account_endpoints(
    rows: &[AccountOrderRow<'_>],
    scope: AccountScope,
    now_ms: i64,
    collation_rank: Option<&dyn Fn(&str) -> u32>,
) -> Result<Vec<usize>, OrderUnresolved> {
    let mut indices = Vec::new();
    for group in partition_account_endpoints(rows, scope, now_ms, collation_rank) {
        match group {
            AccountOrderGroup::Ranked(group) => indices.extend(group),
            AccountOrderGroup::Legacy { reason, .. } => return Err(reason),
        }
    }
    Ok(indices)
}

#[cfg(test)]
mod order_tests {
    use super::*;

    const NOW: i64 = 10_000_000;

    fn row(id: &str, score: Option<f64>, passes: Option<u32>) -> AccountOrderRow<'_> {
        AccountOrderRow {
            id,
            enabled: true,
            health: passes.map(|pass_count| HealthEvidence {
                checked_at_ms: Some(NOW - 1_000),
                pass_count,
                fail_count: 10 - pass_count,
            }),
            grade: score.map(|value| Grade {
                score: Some(value),
                effective_observations: 24,
            }),
            quic_penalty: false,
            latency_ms: Some(20),
            sort_order: 0,
        }
    }

    fn ids<'a>(rows: &[AccountOrderRow<'a>], scope: AccountScope) -> Vec<&'a str> {
        order_account_endpoints(rows, scope, NOW, None)
            .unwrap()
            .into_iter()
            .map(|index| rows[index].id)
            .collect()
    }

    #[test]
    fn rated_first_removes_known_cycle_for_all_six_permutations() {
        let a = row("A", Some(90.0), Some(8));
        let b = row("B", Some(80.0), Some(10));
        let c = row("C", None, Some(9));
        for rows in [
            [a, b, c],
            [a, c, b],
            [b, a, c],
            [b, c, a],
            [c, a, b],
            [c, b, a],
        ] {
            assert_eq!(ids(&rows, AccountScope::All), ["A", "B", "C"]);
            assert_eq!(ids(&rows, AccountScope::Working), ["A", "B", "C"]);
        }
    }

    #[test]
    fn bucket_and_membership_precede_rating_and_quic_penalty_stays() {
        let verified = row("verified-unrated", None, Some(9));
        let mut disabled = row("disabled", Some(100.0), Some(10));
        disabled.enabled = false;
        let measured = row("measured-rated", Some(99.0), None);
        let mut quic = row("quic", Some(96.0), Some(10));
        quic.quic_penalty = true;
        let tcp = row("tcp", Some(95.0), Some(7));
        let rows = [measured, disabled, verified, quic, tcp];
        assert_eq!(
            ids(&rows, AccountScope::All),
            ["tcp", "quic", "verified-unrated", "measured-rated"]
        );
        assert_eq!(
            ids(&rows, AccountScope::Working),
            ["tcp", "quic", "verified-unrated"]
        );
    }

    #[test]
    fn equal_scores_and_unrated_use_existing_rate_latency_and_order() {
        let high = row("high-rate", Some(90.0), Some(10));
        let low = row("low-rate", Some(90.0), Some(8));
        let mut fast = row("fast", Some(f64::NAN), Some(9));
        fast.latency_ms = Some(2);
        let mut stable = row("sort-order", None, Some(9));
        stable.grade = Some(Grade {
            score: None,
            effective_observations: 24,
        });
        stable.sort_order = 100;
        let mut first = row("first", Some(f64::INFINITY), Some(9));
        first.sort_order = -1;
        let mut missing = row("missing-latency", None, Some(9));
        missing.latency_ms = None;
        let rows = [first, missing, low, high, stable, fast];
        assert_eq!(
            ids(&rows, AccountScope::Working),
            [
                "high-rate",
                "low-rate",
                "fast",
                "first",
                "sort-order",
                "missing-latency"
            ]
        );
    }

    #[test]
    fn collation_is_explicit_and_equivalent_keys_stay_in_supplied_order() {
        let rows = [
            row("ä", None, Some(9)),
            row("a\u{308}", None, Some(9)),
            row("z", None, Some(9)),
        ];
        assert_eq!(
            order_account_endpoints(&rows, AccountScope::All, NOW, None),
            Err(OrderUnresolved::MissingCollation)
        );
        let results = order_account_endpoints(
            &rows,
            AccountScope::All,
            NOW,
            Some(&|id| if id == "z" { 0 } else { 1 }),
        )
        .unwrap();
        assert_eq!(results, [2, 0, 1]);
        let results = order_account_endpoints(
            &rows,
            AccountScope::All,
            NOW,
            Some(&|id| if id == "z" { 1 } else { 0 }),
        )
        .unwrap();
        assert_eq!(results, [0, 1, 2]);
        let identical = [row("same", None, Some(9)); 2];
        assert_eq!(
            order_account_endpoints(&identical, AccountScope::All, NOW, None).unwrap(),
            [0, 1]
        );
    }

    #[test]
    fn legacy_groups_may_be_sorted_locally_without_crossing_primary_priorities() {
        let rows = [
            row("ä", None, Some(9)),
            row("middle", Some(75.0), Some(9)),
            row("z", None, Some(9)),
            row("first", Some(100.0), Some(9)),
        ];
        let groups = partition_account_endpoints(&rows, AccountScope::Working, NOW, None);
        assert_eq!(
            groups,
            [
                AccountOrderGroup::Ranked(vec![3]),
                AccountOrderGroup::Ranked(vec![1]),
                AccountOrderGroup::Legacy {
                    indices: vec![0, 2],
                    reason: OrderUnresolved::MissingCollation,
                },
            ]
        );
        let local_legacy = |indices: Vec<usize>| {
            assert_eq!(indices, [0, 2]);
            [2, 0]
        };
        let merged: Vec<_> = groups
            .into_iter()
            .flat_map(|group| match group {
                AccountOrderGroup::Ranked(indices) => indices,
                AccountOrderGroup::Legacy { indices, .. } => local_legacy(indices).to_vec(),
            })
            .collect();
        assert_eq!(merged, [3, 1, 2, 0]);
    }

    #[test]
    fn mixed_measured_health_is_not_silently_interpreted_as_zero() {
        let mut a = row("a", Some(75.0), Some(9));
        let mut b = row("b", Some(75.0), Some(8));
        let mut c = row("c", Some(75.0), None);
        for endpoint in [&mut a, &mut b] {
            endpoint.health.as_mut().unwrap().checked_at_ms = Some(NOW - FRESH_HEALTH_MS - 1);
        }
        a.latency_ms = None;
        b.latency_ms = Some(10);
        c.latency_ms = None;
        c.sort_order = -1;
        assert_eq!(
            order_account_endpoints(&[a, b, c], AccountScope::All, NOW, None),
            Err(OrderUnresolved::MixedPassRates)
        );
        assert_eq!(
            partition_account_endpoints(&[a, b, c], AccountScope::All, NOW, None),
            [AccountOrderGroup::Legacy {
                indices: vec![0, 1, 2],
                reason: OrderUnresolved::MixedPassRates,
            }]
        );
        assert_eq!(ids(&[a, b, c], AccountScope::Working), Vec::<&str>::new());
        b.health.as_mut().unwrap().pass_count = 9;
        b.health.as_mut().unwrap().fail_count = 1;
        assert_eq!(ids(&[a, b, c], AccountScope::All), ["b", "c", "a"]);
    }
}
