//! How much better another server must be before a connection moves to it, and
//! the sentence that explains the outcome.
//!
//! One rule serves every group. A group that changes freely moves for a modest
//! gain; a group that keeps its address moves only when the present server has
//! become several times worse. The person may set the gain for either.

use crate::control::Outcome;
use crate::route_choice::{
    balanced_cost, egress_admitted, fresh_egress_ip, quality, sample_country, GroupPolicy, Quality,
    Sample,
};
use bez_domain::auto_route::balanced_improves;
use bez_domain::macos_reducer::Strategy;
use bez_domain::reserve::is_reserve;
use serde::Serialize;

/// Three times better: below that a new address is not worth it.
pub const KEPT_ADDRESS_GAIN: u16 = 200;

/// The gain in percent that this group asks for; `None` is the ordinary rule.
pub fn wanted_gain(policy: &GroupPolicy) -> Option<u16> {
    policy
        .switch_gain_percent
        .or_else(|| policy.sticky.then_some(KEPT_ADDRESS_GAIN))
}

/// The person's own limits say what is too slow. Without a chosen gain they
/// decide alone, and a kept server within them stays.
pub fn kept_within_limits(policy: &GroupPolicy) -> bool {
    policy.sticky
        && policy.switch_gain_percent.is_none()
        && (policy.max_latency_ms.is_some() || policy.min_speed_mbps.is_some())
}

/// Whether `after` breaks no limit that `before` keeps.
pub fn keeps_the_same_limits(before: &Sample, after: &Sample, policy: &GroupPolicy) -> bool {
    let only = |max_latency_ms, min_speed_mbps| GroupPolicy {
        max_latency_ms,
        min_speed_mbps,
        ..policy.clone()
    };
    [
        only(policy.max_latency_ms, None),
        only(None, policy.min_speed_mbps),
    ]
    .iter()
    .all(|limit| quality(after, limit) != Quality::Fail || quality(before, limit) == Quality::Fail)
}

fn latency(sample: &Sample) -> Option<u32> {
    sample.service_latency_ms.or(sample.latency_ms)
}

/// The compared value as a time: a smaller one is better. The second value is
/// the smallest difference that is not noise.
fn times(sample: &Sample, strategy: Strategy) -> Option<(f64, f64)> {
    match strategy {
        Strategy::LeastPing => latency(sample).map(|ms| (f64::from(ms), 50.0)),
        Strategy::Balanced => Some((balanced_cost(sample), 100.0)),
        Strategy::MaxSpeed => None,
    }
    .filter(|(time, _)| time.is_finite() && *time >= 0.0)
}

fn speed(sample: &Sample) -> Option<f64> {
    sample
        .speed_mbps
        .filter(|speed| speed.is_finite() && *speed > 0.0)
}

/// Whether `after` is so much better than `before` that the group should move.
pub fn worth_moving(before: &Sample, after: &Sample, policy: &GroupPolicy) -> bool {
    // An unmeasured speed is only assumed: no address is given up for it.
    if policy.sticky
        && policy.strategy == Strategy::Balanced
        && speed(before).is_some()
        && speed(after).is_none()
    {
        return false;
    }
    let factor = wanted_gain(policy).map(|percent| 1.0 + f64::from(percent) / 100.0);
    match policy.strategy {
        Strategy::MaxSpeed => speed(before)
            .zip(speed(after))
            .is_some_and(|(old, new)| new >= old * factor.unwrap_or(1.20) && new - old >= 1.0),
        strategy => match (times(before, strategy), times(after, strategy), factor) {
            (Some((old, noise)), Some((new, _)), Some(factor)) => {
                old >= new * factor && old - new >= noise
            }
            (Some((old, _)), Some((new, _)), None) if strategy == Strategy::Balanced => {
                balanced_improves(old, new)
            }
            (Some((old, noise)), Some((new, _)), None) => old - new >= (old * 0.20).max(noise),
            _ => false,
        },
    }
}

/// Why a group has the server it has. The code is stable and meant for
/// programs, the text for the person. Neither names an address or a tag.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Why {
    pub code: &'static str,
    pub text: String,
}

impl Why {
    pub fn new(code: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }
}

/// A planned move that did not happen must not be described as one, and the
/// former server is named only when it is certainly the one in use.
pub fn after_switch(plan: Why, outcome: Outcome) -> Why {
    match outcome {
        Outcome::Confirmed => plan,
        Outcome::PreflightFailed | Outcome::RolledBack => Why::new(
            "not-moved",
            "Хотели перейти на другой сервер, но последняя проверка не прошла. Остались на прежнем.",
        ),
        Outcome::Superseded => Why::new(
            "superseded",
            "Хотели перейти на другой сервер, но за это время выбор или сеть изменились.",
        ),
        Outcome::RollbackFailed => Why::new(
            "not-restored",
            "Перейти на другой сервер не удалось, и возврат на прежний не подтверждён.",
        ),
    }
}

fn number(value: f64) -> String {
    let digits = usize::from(value < 10.0);
    format!("{value:.digits$}").replace('.', ",")
}

fn place(sample: &Sample, now: u64) -> String {
    if sample.endpoint == crate::policy::system_route::TAG {
        return "обычный интернет".into();
    }
    if is_reserve(&sample.endpoint) {
        return "запасной путь".into();
    }
    sample_country(sample, now)
        .map(|code| format!("сервер ({})", code.label()))
        .unwrap_or_else(|| "сервер".into())
}

fn numbers(sample: &Sample) -> String {
    let parts = [
        speed(sample).map(|value| format!("{} Мбит/с", number(value))),
        latency(sample).map(|ms| format!("ответ {} мс", ms)),
    ];
    let known = parts.into_iter().flatten().collect::<Vec<_>>();
    if known.is_empty() {
        "без замера".into()
    } else {
        known.join(", ")
    }
}

fn described(sample: &Sample, now: u64) -> String {
    format!("{}: {}", place(sample, now), numbers(sample))
}

/// The explanation for one group: `active` is the server in use, `target` the
/// one it is about to move to.
pub fn explain(
    active: Option<&str>,
    target: Option<&str>,
    samples: &[Sample],
    policy: &GroupPolicy,
    now: u64,
) -> Why {
    let find = |tag: Option<&str>| {
        samples
            .iter()
            .find(|row| Some(row.endpoint.as_str()) == tag)
    };
    let (current, next) = (find(active), find(target));
    let Some(current) = current else {
        return match (active, next) {
            (None, Some(next)) => Why::new(
                "first",
                format!(
                    "Выбран лучший из проверенных. Теперь {}.",
                    described(next, now)
                ),
            ),
            (None, None) if !samples.is_empty() => {
                Why::new("no-server", "Ни один проверенный сервер не подошёл.")
            }
            _ => Why::new("unmeasured", "Серверы этой группы ещё не измерены."),
        };
    };
    let Some(next) = next.filter(|next| next.endpoint != current.endpoint) else {
        return stays(current, samples, policy, now);
    };
    let then = format!("Новый {}.", described(next, now));
    if !current.reachable {
        return Why::new(
            "unreachable",
            format!("Прежний {} перестал отвечать. {then}", place(current, now)),
        );
    }
    if !egress_admitted(current, policy, now) {
        return Why::new(
            "not-admitted",
            format!("Страна или адрес прежнего выхода не разрешены. {then}"),
        );
    }
    if is_reserve(&current.endpoint) {
        return Why::new(
            "recovered",
            format!("Обычный сервер снова отвечает. {then}"),
        );
    }
    let before = format!("Прежний {}.", described(current, now));
    if quality(current, policy) == Quality::Fail {
        return Why::new(
            "too-slow",
            format!("{before} Это хуже заданного предела. {then}"),
        );
    }
    if worth_moving(current, next, policy) {
        let code = if policy.sticky { "too-slow" } else { "faster" };
        return Why::new(code, format!("{before} {then}"));
    }
    if policy.country.is_some() && sample_country(current, now) != sample_country(next, now) {
        return Why::new(
            "country",
            format!("Нашёлся сервер в выбранной стране. {then}"),
        );
    }
    Why::new(
        "direct",
        format!("До того же выхода есть путь без посредника. {then}"),
    )
}

fn stays(current: &Sample, samples: &[Sample], policy: &GroupPolicy, now: u64) -> Why {
    let here = format!("Сейчас {}.", described(current, now));
    if !current.reachable {
        return Why::new(
            "no-server",
            format!("Нынешний {} не отвечает, замены нет.", place(current, now)),
        );
    }
    if !egress_admitted(current, policy, now) {
        return Why::new("not-admitted", "Выход не разрешён, разрешённой замены нет.");
    }
    if quality(current, policy) == Quality::Fail {
        return Why::new(
            "too-slow",
            format!("{here} Это хуже заданного предела, но лучшей замены нет."),
        );
    }
    let address = fresh_egress_ip(current, now);
    let rivals = samples
        .iter()
        .any(|row| row.endpoint != current.endpoint && row.reachable);
    let reason = match (rivals, policy.sticky) {
        (false, _) => "Другие серверы сейчас не отвечают.",
        (true, true) if address.is_some() => {
            "Адрес сохраняется, пока другой сервер не станет намного быстрее."
        }
        (true, true) => "Сервер сохраняется, пока другой не станет намного быстрее.",
        (true, false) => "Другие не настолько быстрее, чтобы переходить.",
    };
    Why::new("held", format!("{here} {reason}"))
}

#[cfg(test)]
#[path = "route_gain_tests.rs"]
mod tests;
