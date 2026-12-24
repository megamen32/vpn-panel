//! Pure policy for the panel cookie-session boundary. Authentication stays in the trusted store.
pub const COOKIE_NAME: &str = "vpn_panel_sid";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Admin,
    User,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Allow,
    Reject {
        status: u16,
        location: Option<&'static str>,
        content_type: Option<&'static str>,
        body: &'static [u8],
    },
}

/// Skip the lookup only when the parsed cookie is missing or empty.
pub fn cookie_for_lookup(cookie: Option<&str>) -> Option<&str> {
    cookie.filter(|value| !value.is_empty())
}

/// `eligible_role` must come from the trusted store after strict session expiry
/// and enabled-account checks. No request header or caller-supplied role is trusted.
pub fn require_role(
    eligible_role: Option<Role>,
    required: Role,
    accept: Option<&str>,
) -> Admission {
    if eligible_role == Some(required) {
        return Admission::Allow;
    }
    if accept.is_some_and(|value| value.contains("text/html")) {
        let destination = match required {
            Role::Admin => "/admin",
            Role::User => "/login",
        };
        return Admission::Reject {
            status: 302,
            location: Some(destination),
            content_type: None,
            body: b"",
        };
    }
    Admission::Reject {
        status: 401,
        location: None,
        content_type: Some("application/json; charset=utf-8"),
        body: br#"{"error":"unauthorized"}"#,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_missing_and_empty_cookies_skip_the_lookup() {
        for (input, expected) in [
            (None, None),
            (Some(""), None),
            (Some(" fixture "), Some(" fixture ")),
        ] {
            assert_eq!(cookie_for_lookup(input), expected);
        }
    }

    #[test]
    fn exact_roles_and_legacy_accept_negotiation() {
        for (required, opposite, destination) in [
            (Role::Admin, Role::User, "/admin"),
            (Role::User, Role::Admin, "/login"),
        ] {
            assert_eq!(
                require_role(Some(required), required, Some("text/html")),
                Admission::Allow
            );
            for ineligible in [None, Some(opposite)] {
                for accept in [None, Some("application/json"), Some("Text/HTML")] {
                    assert_eq!(
                        require_role(ineligible, required, accept),
                        Admission::Reject {
                            status: 401,
                            location: None,
                            content_type: Some("application/json; charset=utf-8"),
                            body: br#"{"error":"unauthorized"}"#,
                        }
                    );
                }
                for accept in ["text/html", "application/json,text/html;q=0"] {
                    assert_eq!(
                        require_role(ineligible, required, Some(accept)),
                        Admission::Reject {
                            status: 302,
                            location: Some(destination),
                            content_type: None,
                            body: b"",
                        }
                    );
                }
            }
        }
    }
}

/// Opaque parsed cookie value for parameterized session-store operations.
/// Deliberately does not implement Debug, Display, or serialization.
pub struct SessionId<'a>(&'a str);

impl SessionId<'_> {
    pub fn as_parameter(&self) -> &str {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionPrincipal {
    pub account_id: String,
    pub role: Role,
}

/// The store owns eligibility and its clock: join the exact session to its
/// account, require expires_at > database now() and an enabled account.
/// An absent, expired, disabled or unknown session is None, not an error.
/// An adapter must bind the session ID as a parameter and never log it.
pub trait SessionStore {
    type Error;

    fn find_eligible(
        &self,
        id: SessionId<'_>,
    ) -> impl std::future::Future<Output = Result<Option<SessionPrincipal>, Self::Error>>;

    /// Delete only this ID. An already absent row is a successful revocation.
    fn revoke(
        &self,
        id: SessionId<'_>,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>>;
}

pub async fn read_session<S: SessionStore>(
    store: &S,
    cookie: Option<&str>,
) -> Result<Option<SessionPrincipal>, S::Error> {
    match cookie_for_lookup(cookie) {
        Some(id) => store.find_eligible(SessionId(id)).await,
        None => Ok(None),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Logout {
    ClearCookie {
        name: &'static str,
        path: &'static str,
    },
}

/// Clear on successful delete or on an absent cookie, never upon store error.
pub async fn end_session<S: SessionStore>(
    store: &S,
    cookie: Option<&str>,
) -> Result<Logout, S::Error> {
    if let Some(id) = cookie_for_lookup(cookie) {
        store.revoke(SessionId(id)).await?;
    }
    Ok(Logout::ClearCookie {
        name: COOKIE_NAME,
        path: "/",
    })
}

#[cfg(test)]
mod session_store_tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        events: RefCell<Vec<&'static str>>,
        eligible: bool,
        fails: bool,
    }

    impl SessionStore for Fake {
        type Error = &'static str;

        async fn find_eligible(
            &self,
            id: SessionId<'_>,
        ) -> Result<Option<SessionPrincipal>, Self::Error> {
            assert_eq!(id.as_parameter(), " fixture ");
            self.events.borrow_mut().push("lookup");
            if self.fails {
                return Err("unavailable");
            }
            Ok(self.eligible.then(|| SessionPrincipal {
                account_id: "fixture-account".into(),
                role: Role::User,
            }))
        }

        async fn revoke(&self, id: SessionId<'_>) -> Result<(), Self::Error> {
            assert_eq!(id.as_parameter(), " fixture ");
            self.events.borrow_mut().push("revoke");
            if self.fails {
                return Err("unavailable");
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn lookup_skips_only_empty_or_missing_and_preserves_store_result() {
        for (eligible, fails) in [(false, false), (true, false), (false, true)] {
            let store = Fake {
                events: RefCell::new(vec![]),
                eligible,
                fails,
            };
            for cookie in [None, Some("")] {
                assert_eq!(read_session(&store, cookie).await, Ok(None));
            }
            assert!(store.events.borrow().is_empty());
            let actual = read_session(&store, Some(" fixture ")).await;
            if fails {
                assert_eq!(actual, Err("unavailable"));
            } else {
                assert_eq!(
                    actual.unwrap().map(|value| value.role),
                    eligible.then_some(Role::User)
                );
            }
            assert_eq!(*store.events.borrow(), ["lookup"]);
        }
    }

    #[tokio::test]
    async fn revoke_before_cookie_clear_and_never_clear_on_store_error() {
        let clear = Logout::ClearCookie {
            name: COOKIE_NAME,
            path: "/",
        };
        for fails in [false, true] {
            let store = Fake {
                events: RefCell::new(vec![]),
                eligible: false,
                fails,
            };
            for cookie in [None, Some("")] {
                assert_eq!(end_session(&store, cookie).await, Ok(clear));
            }
            assert!(store.events.borrow().is_empty());
            assert_eq!(
                end_session(&store, Some(" fixture ")).await,
                if fails { Err("unavailable") } else { Ok(clear) }
            );
            assert_eq!(*store.events.borrow(), ["revoke"]);
        }
    }
}

pub const SESSION_TTL_SECONDS: u32 = 30 * 24 * 60 * 60;
pub const SESSION_TOKEN_BYTES: usize = 36;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SameSite {
    Strict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionCookiePolicy {
    pub name: &'static str,
    pub path: &'static str,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: SameSite,
    pub max_age_seconds: u32,
}

pub const SESSION_COOKIE: SessionCookiePolicy = SessionCookiePolicy {
    name: COOKIE_NAME,
    path: "/",
    http_only: true,
    secure: true,
    same_site: SameSite::Strict,
    max_age_seconds: SESSION_TTL_SECONDS,
};

/// An authenticated, enabled principal must come from the trusted verifier.
/// It owns the existing password verification behavior, including the uniform
/// dummy verification path for an absent or disabled account.
pub trait SessionIssuer {
    type Error;

    fn verify_for_role(
        &self,
        login: &str,
        password: &str,
        role: Role,
    ) -> impl std::future::Future<Output = Result<Option<SessionPrincipal>, Self::Error>>;

    /// Existing secure token source; production code must not log the value.
    fn new_session_token(&self, random_bytes: usize) -> Result<String, Self::Error>;

    /// Bind the SID as a parameter. Expiry is calculated from database time.
    fn insert_session(
        &self,
        id: SessionId<'_>,
        account_id: &str,
        ttl_seconds: u32,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>>;
}

/// Deliberately not Debug or serializable: binding cookie bytes is a transport effect.
pub struct IssuedSession(String);

impl IssuedSession {
    pub fn as_cookie_value(&self) -> &str {
        &self.0
    }
}

pub enum SessionIssue {
    Denied,
    Issued {
        session: IssuedSession,
        cookie: SessionCookiePolicy,
        destination: &'static str,
    },
}

/// Return cookie+redirect only after the session is durably accepted by the store.
pub async fn issue_session<S: SessionIssuer>(
    issuer: &S,
    role: Role,
    login: &str,
    password: &str,
) -> Result<SessionIssue, S::Error> {
    let Some(principal) = issuer.verify_for_role(login, password, role).await? else {
        return Ok(SessionIssue::Denied);
    };
    if principal.role != role {
        return Ok(SessionIssue::Denied);
    }
    let token = issuer.new_session_token(SESSION_TOKEN_BYTES)?;
    issuer
        .insert_session(
            SessionId(&token),
            &principal.account_id,
            SESSION_TTL_SECONDS,
        )
        .await?;
    let destination = match role {
        Role::Admin => "/admin",
        Role::User => "/account",
    };
    Ok(SessionIssue::Issued {
        session: IssuedSession(token),
        cookie: SESSION_COOKIE,
        destination,
    })
}

#[cfg(test)]
mod session_issuer_tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        found: Option<Role>,
        fails: bool,
        events: RefCell<Vec<&'static str>>,
    }

    impl SessionIssuer for Fake {
        type Error = &'static str;

        async fn verify_for_role(
            &self,
            _: &str,
            _: &str,
            _: Role,
        ) -> Result<Option<SessionPrincipal>, Self::Error> {
            self.events.borrow_mut().push("verify");
            Ok(self.found.map(|role| SessionPrincipal {
                account_id: "fixture".into(),
                role,
            }))
        }

        fn new_session_token(&self, bytes: usize) -> Result<String, Self::Error> {
            assert_eq!(bytes, 36);
            self.events.borrow_mut().push("generate");
            Ok("fixture-cookie".into())
        }

        async fn insert_session(
            &self,
            id: SessionId<'_>,
            account_id: &str,
            ttl: u32,
        ) -> Result<(), Self::Error> {
            assert_eq!(id.as_parameter(), "fixture-cookie");
            assert_eq!(account_id, "fixture");
            assert_eq!(ttl, 2_592_000);
            self.events.borrow_mut().push("insert");
            if self.fails {
                Err("synthetic unavailable")
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn denied_and_wrong_role_never_generate_or_insert() {
        for found in [None, Some(Role::User)] {
            let fixture = Fake {
                found,
                fails: false,
                events: RefCell::new(vec![]),
            };
            assert!(matches!(
                issue_session(&fixture, Role::Admin, "fixture-login", "fixture-password").await,
                Ok(SessionIssue::Denied)
            ));
            assert_eq!(*fixture.events.borrow(), ["verify"]);
        }
    }

    #[tokio::test]
    async fn issued_only_after_insert_with_strict_cookie_and_exact_redirect() {
        for (role, expected) in [(Role::Admin, "/admin"), (Role::User, "/account")] {
            let fixture = Fake {
                found: Some(role),
                fails: false,
                events: RefCell::new(vec![]),
            };
            let Ok(SessionIssue::Issued {
                session,
                cookie,
                destination,
            }) = issue_session(&fixture, role, "fixture-login", "fixture-password").await
            else {
                panic!("expected successful issuance");
            };
            assert_eq!(*fixture.events.borrow(), ["verify", "generate", "insert"]);
            assert_eq!(destination, expected);
            assert_eq!(session.as_cookie_value(), "fixture-cookie");
            assert_eq!(
                cookie,
                SessionCookiePolicy {
                    name: "vpn_panel_sid",
                    path: "/",
                    http_only: true,
                    secure: true,
                    same_site: SameSite::Strict,
                    max_age_seconds: 2_592_000,
                }
            );
        }
        let fixture = Fake {
            found: Some(Role::User),
            fails: true,
            events: RefCell::new(vec![]),
        };
        assert!(matches!(
            issue_session(&fixture, Role::User, "fixture-login", "fixture-password").await,
            Err("synthetic unavailable")
        ));
        assert_eq!(*fixture.events.borrow(), ["verify", "generate", "insert"]);
    }
}
