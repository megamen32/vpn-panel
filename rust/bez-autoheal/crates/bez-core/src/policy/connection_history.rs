//! What the connection was like and why its server changed, told from the saved
//! rounds of measurements.

/// Older measurements of a server say nothing about why it was left.
const STILL_TRUE_SECONDS: f64 = 1800.0;
/// A new server is called better only when a person would notice it.
const NOTICEABLE: f64 = 0.85;

/// One measurement of one server.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub at: f64,
    pub server: String,
    pub reachable: bool,
    pub latency_ms: Option<f64>,
    pub speed_mbps: Option<f64>,
}
/// One round of measurements of a group of sites.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Round {
    pub at: f64,
    pub network: String,
    /// The server in use after the round, if the round knows it.
    pub active: Option<String>,
    /// This very round has switched to it.
    pub switched: bool,
    pub seen: Vec<Seen>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub at: f64,
    pub from: String,
    pub to: String,
    pub why: String,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Story {
    /// Measurements of whichever server was in use.
    pub points: Vec<Seen>,
    pub changes: Vec<Change>,
}

fn better(
    what: &str,
    unit: &str,
    old: Option<f64>,
    new: Option<f64>,
    less: bool,
) -> Option<String> {
    let (old, new) = (old?, new?);
    let (low, high) = if less { (new, old) } else { (old, new) };
    (low < high * NOTICEABLE).then(|| format!("{what} {} → {} {unit}", short(old), short(new)))
}
fn short(value: f64) -> String {
    let digits = usize::from(value < 10.0 && value.fract() >= 0.05);
    format!("{value:.digits$}").replace('.', ",")
}
fn why(round: &Round, network: &str, old: Option<&Seen>, new: Option<&Seen>) -> String {
    if !network.is_empty() && !round.network.is_empty() && network != round.network {
        return "другая сеть".into();
    }
    if !round.switched {
        return "выбран вручную или изменились настройки".into();
    }
    let old = old.filter(|old| round.at - old.at <= STILL_TRUE_SECONDS);
    if old.is_some_and(|old| !old.reachable) {
        return "прежний сервер перестал отвечать".into();
    }
    let value = |seen: Option<&Seen>, read: fn(&Seen) -> Option<f64>| seen.and_then(read);
    let gains = [
        better(
            "задержка",
            "мс",
            value(old, |seen| seen.latency_ms),
            value(new, |seen| seen.latency_ms),
            true,
        ),
        better(
            "скорость",
            "Мбит/с",
            value(old, |seen| seen.speed_mbps),
            value(new, |seen| seen.speed_mbps),
            false,
        ),
    ];
    let gains = gains.into_iter().flatten().collect::<Vec<_>>();
    if gains.is_empty() {
        "новый лучше подходит этим сайтам".into()
    } else {
        format!("новый лучше: {}", gains.join(", "))
    }
}

/// `rounds` go from the oldest to the newest.
pub fn story(rounds: &[Round]) -> Story {
    let mut story = Story::default();
    // The last server that was in use, and the network it was used in.
    let mut last_used: Option<(String, String)> = None;
    let mut known: Vec<Seen> = Vec::new();
    for round in rounds {
        for seen in &round.seen {
            known.retain(|old| old.server != seen.server);
            known.push(seen.clone());
        }
        let last = |server: &str| known.iter().find(|seen| seen.server == server);
        let before = last_used.clone();
        if let Some(now) = &round.active {
            if let Some((server, network)) = before.as_ref().filter(|(server, _)| server != now) {
                story.changes.push(Change {
                    at: round.at,
                    from: server.clone(),
                    to: now.clone(),
                    why: why(round, network, last(server), last(now)),
                });
            }
            last_used = Some((now.clone(), round.network.clone()));
        }
        // In another network nobody knows which server is in use until a round
        // says so.
        let here = |known: &Option<(String, String)>| {
            known
                .clone()
                .filter(|(_, network)| *network == round.network)
                .map(|(server, _)| server)
        };
        let (left_server, active) = (here(&before), here(&last_used));
        // The failure of the server that was just left belongs to the story.
        let left = |seen: &Seen| !seen.reachable && left_server.as_ref() == Some(&seen.server);
        let used = |seen: &Seen| active.as_ref() == Some(&seen.server);
        story.points.extend(
            round
                .seen
                .iter()
                .filter(|seen| used(seen) || left(seen))
                .cloned(),
        );
    }
    story.points.sort_by(|a, b| a.at.total_cmp(&b.at));
    story
}

#[cfg(test)]
mod tests {
    // Protects: the charts show the connection the person really had and name
    // the true reason of every change.
    use super::*;

    fn seen(at: f64, server: &str, latency: Option<f64>, speed: Option<f64>) -> Seen {
        Seen {
            at,
            server: server.into(),
            reachable: latency.is_some(),
            latency_ms: latency,
            speed_mbps: speed,
        }
    }
    fn round(at: f64, active: &str, switched: bool, seen: Vec<Seen>) -> Round {
        Round {
            at,
            network: "home".into(),
            active: (!active.is_empty()).then(|| active.into()),
            switched,
            seen,
        }
    }
    fn reasons(rounds: &[Round]) -> Vec<String> {
        story(rounds)
            .changes
            .into_iter()
            .map(|change| change.why)
            .collect()
    }

    #[test]
    fn only_the_server_in_use_is_drawn_and_its_failure_too() {
        let told = story(&[
            round(
                0.0,
                "a",
                false,
                vec![
                    seen(0.0, "a", Some(50.0), None),
                    seen(0.0, "b", Some(70.0), None),
                ],
            ),
            round(
                60.0,
                "b",
                true,
                vec![
                    seen(60.0, "a", None, None),
                    seen(61.0, "b", Some(70.0), None),
                ],
            ),
            // A measurement by hand does not say which server is in use.
            round(
                120.0,
                "",
                false,
                vec![
                    seen(120.0, "a", Some(5.0), Some(1.0)),
                    seen(120.0, "b", Some(71.0), Some(9.0)),
                ],
            ),
        ]);
        let points = told
            .points
            .iter()
            .map(|seen| (seen.at, seen.server.as_str(), seen.reachable))
            .collect::<Vec<_>>();
        assert_eq!(
            points,
            [
                (0.0, "a", true),
                (60.0, "a", false),
                (61.0, "b", true),
                (120.0, "b", true)
            ]
        );
        assert_eq!(
            told.changes,
            [Change {
                at: 60.0,
                from: "a".into(),
                to: "b".into(),
                why: "прежний сервер перестал отвечать".into()
            }]
        );
    }
    #[test]
    fn the_reason_names_what_became_better() {
        let first = |latency, speed| {
            round(
                0.0,
                "a",
                false,
                vec![seen(0.0, "a", Some(latency), Some(speed))],
            )
        };
        let second = |latency, speed| {
            round(
                60.0,
                "b",
                true,
                vec![seen(60.0, "b", Some(latency), Some(speed))],
            )
        };
        assert_eq!(
            reasons(&[first(240.0, 3.2), second(80.0, 40.0)]),
            ["новый лучше: задержка 240 → 80 мс, скорость 3,2 → 40 Мбит/с"]
        );
        assert_eq!(
            reasons(&[first(80.0, 3.0), second(79.0, 40.0)]),
            ["новый лучше: скорость 3 → 40 Мбит/с"]
        );
        assert_eq!(
            reasons(&[first(80.0, 40.0), second(80.0, 40.0)]),
            ["новый лучше подходит этим сайтам"]
        );
    }
    #[test]
    fn a_choice_by_hand_or_another_network_is_not_called_better() {
        let first = round(0.0, "a", false, vec![seen(0.0, "a", None, None)]);
        let mut second = round(60.0, "b", false, vec![]);
        assert_eq!(
            reasons(&[first.clone(), second.clone()]),
            ["выбран вручную или изменились настройки"]
        );
        second.network = "cafe".into();
        second.switched = true;
        assert_eq!(reasons(&[first.clone(), second.clone()]), ["другая сеть"]);
        // Measurements by hand in the new network, before any choice there.
        second.active = None;
        second.seen = vec![seen(60.0, "a", Some(9.0), None)];
        assert_eq!(story(&[first, second]).points.len(), 1);
    }
}
