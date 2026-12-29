//! Following another person: their site rules come here by themselves and stand
//! under the rules of this computer. The panel and the clients of every
//! platform share this file. Only values and decisions, nothing is read or sent.
use super::join_link;
use super::site_rules::{SiteGroup, SitePolicy, MAX_GROUPS, MAX_SITE_RULES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// The letters of an invitation: none of them looks like another one.
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LENGTH: usize = 12;
const NAME_LENGTH: usize = 40;

/// What a person gives to those who should follow them: `K7QM-4TXD-9R2H`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AuthorId(String);

impl AuthorId {
    /// Whatever way a person typed it.
    pub fn read(text: &str) -> Option<Self> {
        let letters = text
            .trim()
            .chars()
            .filter(|letter| !matches!(letter, '-' | ' '))
            .map(|letter| match letter.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            })
            .collect::<String>();
        let known = letters.bytes().all(|byte| LETTERS.contains(&byte));
        (letters.len() == LENGTH && known).then_some(Self(letters))
    }
    /// 60 bits of chance: an ID cannot be guessed.
    pub fn from_random(bytes: [u8; LENGTH]) -> Self {
        Self(
            bytes
                .iter()
                .map(|byte| LETTERS[usize::from(byte % 32)] as char)
                .collect(),
        )
    }
    /// As the panel keeps it and addresses carry it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Display for AuthorId {
    fn fmt(&self, to: &mut fmt::Formatter) -> fmt::Result {
        write!(to, "{}-{}-{}", &self.0[..4], &self.0[4..8], &self.0[8..])
    }
}
impl TryFrom<String> for AuthorId {
    type Error = &'static str;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::read(&text).ok_or("invalid author ID")
    }
}
impl From<AuthorId> for String {
    fn from(id: AuthorId) -> Self {
        id.to_string()
    }
}

/// An author on a panel. `https://PANEL/follow/ID` names both.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Author {
    /// `https://PANEL`, the only place that is asked about the author.
    pub site: String,
    pub id: AuthorId,
}
impl Author {
    /// An ID alone belongs to the panel of this computer.
    pub fn read(text: &str, home: Option<&str>) -> Option<Self> {
        let text = text.trim();
        if let Some(id) = AuthorId::read(text) {
            return Some(Self {
                site: join_link::site(home?)?,
                id,
            });
        }
        let (host, rest) = text.strip_prefix("https://")?.split_once('/')?;
        let rest = rest.strip_prefix("follow/")?;
        let id = rest.split(['?', '#']).next()?.trim_end_matches('/');
        Some(Self {
            site: join_link::site(host)?,
            id: AuthorId::read(id)?,
        })
    }
    /// Where the rules of the author are.
    pub fn address(&self) -> String {
        format!("{}/api/user/shared-policy/{}", self.site, self.id.as_str())
    }
}

/// The name that the author shows to followers, or nothing for an empty one.
pub fn author_name(text: &str) -> Option<String> {
    let name = text
        .chars()
        .filter(|letter| !letter.is_control())
        .collect::<String>();
    let name = name.trim().chars().take(NAME_LENGTH).collect::<String>();
    (!name.is_empty()).then_some(name)
}

/// The panel's answer about one author.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Publication {
    pub id: AuthorId,
    #[serde(default)]
    pub name: Option<String>,
    pub revision: u64,
    /// Nothing while the author does not share.
    #[serde(default)]
    pub policy: Option<SitePolicy>,
}

/// Whom this computer follows and what came from there last.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Following {
    pub author: Author,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub policy: Option<SitePolicy>,
    /// The author shares now. The last rules stay in force without it.
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub received_at_ms: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
    /// The panel offered this author, the person has not chosen anybody.
    #[serde(default)]
    pub by_default: bool,
}

/// What this computer remembers about following. No choice at all means that
/// the author offered by the panel is followed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Choice {
    Following(Following),
    /// The person has unfollowed, and no offer changes that.
    Unfollowed {
        unfollowed: bool,
    },
}

impl Choice {
    pub fn following(self) -> Option<Following> {
        match self {
            Self::Following(now) => Some(now),
            Self::Unfollowed { .. } => None,
        }
    }
}

/// The offer of the panel counts only for a person who has not chosen: it is
/// followed, replaced and dropped together with the setting of the panel.
/// Nobody is offered their own rules.
pub fn with_offer(
    now: Option<Choice>,
    offer: Option<Author>,
    own: Option<&AuthorId>,
) -> Option<Choice> {
    let chosen = match &now {
        None => false,
        Some(Choice::Following(now)) => !now.by_default,
        Some(Choice::Unfollowed { .. }) => true,
    };
    if chosen {
        return now;
    }
    let author = offer.filter(|author| Some(&author.id) != own)?;
    match now {
        Some(Choice::Following(now)) if now.author == author => Some(Choice::Following(now)),
        _ => Some(Choice::Following(Following {
            by_default: true,
            ..Following::new(author)
        })),
    }
}

/// One set of rules above another. The upper one decides for everything it
/// names, the lower one for the rest and only as far as there is room.
pub fn above(upper: &SitePolicy, lower: &SitePolicy) -> SitePolicy {
    let claimed = upper
        .groups
        .iter()
        .flat_map(|group| &group.domains)
        .collect::<BTreeSet<_>>();
    let sites = lower
        .sites
        .iter()
        .filter(|(host, _)| !claimed.contains(host) && !upper.sites.contains_key(host))
        .take(MAX_SITE_RULES.saturating_sub(upper.sites.len()))
        .chain(&upper.sites)
        .map(|(host, route)| (host.clone(), *route))
        .collect();
    let rest = lower
        .groups
        .iter()
        .filter(|group| upper.groups.iter().all(|known| known.id != group.id))
        .map(|group| SiteGroup {
            domains: group
                .domains
                .iter()
                .filter(|host| !claimed.contains(host))
                .cloned()
                .collect(),
            ..group.clone()
        })
        .filter(|group| !group.domains.is_empty())
        .take(MAX_GROUPS.saturating_sub(upper.groups.len()));
    SitePolicy {
        sites,
        groups: upper.groups.iter().cloned().chain(rest).collect(),
    }
}

/// What asking the panel gave.
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Found(Publication),
    /// The panel knows no such author, or no longer.
    Unknown,
    Failed(String),
}

impl Following {
    pub fn new(author: Author) -> Self {
        Self {
            author,
            name: None,
            policy: None,
            active: false,
            received_at_ms: None,
            error: None,
            by_default: false,
        }
    }
    /// A silent panel or an author who stopped takes nothing away: rules leave
    /// only when the person unfollows.
    pub fn after(self, answer: Answer, now_ms: u64) -> Self {
        match answer {
            Answer::Found(found) if found.id != self.author.id => Self {
                error: Some("сайт ответил о другом авторе".into()),
                ..self
            },
            Answer::Found(found) => Self {
                name: found.name.as_deref().and_then(author_name),
                active: found.policy.is_some(),
                policy: found.policy.or(self.policy),
                received_at_ms: Some(now_ms),
                error: None,
                author: self.author,
                by_default: self.by_default,
            },
            Answer::Unknown => Self {
                active: false,
                received_at_ms: Some(now_ms),
                error: None,
                ..self
            },
            Answer::Failed(reason) => Self {
                error: Some(reason),
                ..self
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn id() -> AuthorId {
        AuthorId::read("K7QM-4TXD-9R2H").unwrap()
    }
    fn author() -> Author {
        Author::read("K7QM-4TXD-9R2H", Some("https://vpn.example/")).unwrap()
    }
    fn rules(route: &str) -> Option<SitePolicy> {
        serde_json::from_value(json!({"sites":{"a.example":route},"groups":[]})).unwrap()
    }
    fn found(policy: Option<SitePolicy>) -> Answer {
        Answer::Found(Publication {
            id: id(),
            name: Some(" Аня\n".into()),
            revision: 1,
            policy,
        })
    }

    #[test]
    fn an_id_is_read_as_people_type_it() {
        for text in ["K7QM-4TXD-9R2H", " k7qm 4txd 9r2h ", "k7qm4txd9r2h"] {
            assert_eq!(AuthorId::read(text), Some(id()), "{text}");
        }
        assert_eq!(
            AuthorId::read("OIL0-1111-2222").unwrap().to_string(),
            "0110-1111-2222"
        );
        for bad in ["", "K7QM-4TXD", "K7QM-4TXD-9R2U", "K7QM-4TXD-9R2HH", "ы"] {
            assert_eq!(AuthorId::read(bad), None, "{bad}");
        }
        assert_eq!(AuthorId::from_random([255; 12]).as_str(), "ZZZZZZZZZZZZ");
        assert_eq!(json!(id()), json!("K7QM-4TXD-9R2H"));
        assert!(serde_json::from_value::<AuthorId>(json!("short")).is_err());
    }

    #[test]
    fn a_link_names_its_own_panel_and_an_id_needs_one() {
        assert_eq!(
            author().address(),
            "https://vpn.example/api/user/shared-policy/K7QM4TXD9R2H"
        );
        let link = "https://Other.Example/follow/k7qm-4txd-9r2h/?from=chat";
        let linked = Author::read(link, Some("https://vpn.example")).unwrap();
        assert_eq!(linked.site, "https://other.example");
        assert_eq!(linked.id, id());
        for bad in [
            "http://vpn.example/follow/K7QM-4TXD-9R2H",
            "https://vpn.example/join/K7QM-4TXD-9R2H",
            "https://me@vpn.example/follow/K7QM-4TXD-9R2H",
            "https://vpn.example/follow/",
        ] {
            assert_eq!(Author::read(bad, Some("https://vpn.example")), None);
        }
        assert_eq!(Author::read("K7QM-4TXD-9R2H", None), None);
    }

    #[test]
    fn received_rules_stay_until_the_person_unfollows() {
        let first = Following::new(author()).after(found(rules("direct")), 5);
        assert_eq!(first.name.as_deref(), Some("Аня"));
        assert!(first.active && first.policy == rules("direct"));

        let offline = first.clone().after(Answer::Failed("нет связи".into()), 6);
        assert_eq!(offline.policy, first.policy);
        assert_eq!(offline.received_at_ms, Some(5));
        assert!(offline.error.is_some());

        for answer in [found(None), Answer::Unknown] {
            let stopped = offline.clone().after(answer, 7);
            assert!(!stopped.active && stopped.error.is_none());
            assert_eq!(stopped.policy, first.policy);
        }
        let again = offline.after(found(rules("proxy")), 8);
        assert!(again.active && again.policy == rules("proxy"));
    }

    #[test]
    fn an_offer_of_the_panel_never_replaces_a_choice() {
        let offered = |id: AuthorId| {
            Some(Author {
                site: "https://vpn.example".into(),
                id,
            })
        };
        let other = AuthorId::from_random([1; 12]);
        let first = with_offer(None, offered(id()), None);
        let Some(Choice::Following(now)) = first.clone() else {
            panic!("the offer is followed");
        };
        assert!(now.by_default && now.author.id == id());
        // Rules that came survive the same offer, and the offer is not a choice.
        let kept = Some(Choice::Following(now.after(found(rules("direct")), 5)));
        assert_eq!(with_offer(kept.clone(), offered(id()), None), kept);
        let moved = with_offer(kept.clone(), offered(other.clone()), None).unwrap();
        assert_eq!(moved.following().unwrap().author.id, other);
        assert_eq!(with_offer(kept, None, None), None);
        // The author does not follow themselves.
        assert_eq!(with_offer(None, offered(id()), Some(&id())), None);

        for choice in [
            Choice::Following(Following::new(author())),
            Choice::Unfollowed { unfollowed: true },
        ] {
            let saved = json!(choice);
            assert_eq!(serde_json::from_value::<Choice>(saved).unwrap(), choice);
            for offer in [offered(other.clone()), None] {
                assert_eq!(
                    with_offer(Some(choice.clone()), offer, None),
                    Some(choice.clone())
                );
            }
        }
    }

    #[test]
    fn upper_rules_decide_what_they_name_and_leave_the_rest() {
        let group = |id: &str, domains: Value| json!({"id":id,"name":id,"domains":domains,"country":"auto","strategy":"leastping"});
        let policy = |value: Value| serde_json::from_value::<SitePolicy>(value).unwrap();
        let lower = policy(json!({
            "sites":{"both.example":"direct","below.example":"direct","grouped.example":"direct"},
            "groups":[group("ai", json!(["old.example"])), group("chat", json!(["chat.example","grouped.example"]))]
        }));
        let upper = policy(json!({
            "sites":{"both.example":"proxy"},
            "groups":[group("ai", json!(["new.example"])), group("mine", json!(["grouped.example"]))]
        }));
        let both = serde_json::to_value(above(&upper, &lower)).unwrap();
        assert_eq!(
            both["sites"],
            json!({"both.example":"proxy","below.example":"direct"})
        );
        let domains = both["groups"].as_array().unwrap().iter();
        assert_eq!(
            domains
                .map(|group| group["domains"].clone())
                .collect::<Vec<_>>(),
            [
                json!(["new.example"]),
                json!(["grouped.example"]),
                json!(["chat.example"])
            ]
        );
        let nothing = policy(json!({"sites":{},"groups":[]}));
        assert_eq!(above(&nothing, &lower), lower);
        let many =
            (0..MAX_GROUPS).map(|n| group(&format!("g{n}"), json!([format!("g{n}.example")])));
        let full = policy(json!({"sites":{},"groups":many.collect::<Vec<_>>()}));
        assert_eq!(above(&full, &lower).groups, full.groups);
    }

    #[test]
    fn an_answer_about_somebody_else_changes_no_rules() {
        let other = Answer::Found(Publication {
            id: AuthorId::from_random([1; 12]),
            name: None,
            revision: 9,
            policy: rules("proxy"),
        });
        let after = Following::new(author()).after(other, 5);
        assert!(after.policy.is_none() && after.error.is_some());
    }
}
