//! Detached transaction contract for admin account updates; no live storage adapter.
use crate::account_update::{plan_update, UpdateCommand, UpdateError, UpdateInput, UpdateMode};
use crate::session_admission::{Role, SessionPrincipal};
use std::future::Future;

/// Only constructed after validating a trusted active admin principal.
pub struct AuthenticatedAdmin<'a>(&'a SessionPrincipal);

impl AuthenticatedAdmin<'_> {
    pub fn account_id(&self) -> &str {
        &self.0.account_id
    }
}

pub struct TargetRow {
    pub account_id: String,
    pub role: Role,
}

/// Capability created only after the transaction locks and confirms the user target.
/// A disabled target remains a valid administrative target (it can be enabled).
pub struct UserTarget(String);

impl UserTarget {
    pub fn account_id(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    LockTarget,
    Account,
    Client,
    Profiles,
}

#[derive(Debug, Eq, PartialEq)]
pub enum MutationResult {
    Updated,
    NotFound,
}

#[derive(Debug, Eq, PartialEq)]
pub enum MutationError<E> {
    Invalid(UpdateError),
    Begin(E),
    RolledBack {
        stage: Stage,
        source: E,
    },
    RollbackFailed {
        stage: Stage,
        source: E,
        rollback: E,
    },
    TargetRollbackFailed(E),
    /// Commit reported a failure. The caller must not assume rollback or auto-retry.
    CommitOutcomeUnknown(E),
}

pub trait AccountMutationStore {
    type Error;
    type Transaction: AccountTransaction<Error = Self::Error>;

    fn begin(
        &self,
        admin: AuthenticatedAdmin<'_>,
    ) -> impl Future<Output = Result<Self::Transaction, Self::Error>>;
}

pub trait AccountTransaction: Sized {
    type Error;

    /// Query by bound ID and role=user, with a row lock held until transaction end.
    fn lock_user_target(
        &mut self,
        requested_id: &str,
    ) -> impl Future<Output = Result<Option<TargetRow>, Self::Error>>;

    /// Only account fields; bind the target ID and ensure a user row is affected.
    /// The adapter owns existing password handling and must not log the DTO.
    fn update_account(
        &mut self,
        target: &UserTarget,
        command: &UpdateCommand,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    fn set_client_enabled(
        &mut self,
        target: &UserTarget,
        enabled: bool,
    ) -> impl Future<Output = Result<(), Self::Error>>;

    /// Preserve catalog-owned profiles; apply the validated legacy list inside
    /// the same transaction. An empty list is intentional, not omitted.
    fn replace_profiles(
        &mut self,
        target: &UserTarget,
        endpoint_ids: &[String],
    ) -> impl Future<Output = Result<(), Self::Error>>;

    fn commit(self) -> impl Future<Output = Result<(), Self::Error>>;
    fn rollback(self) -> impl Future<Output = Result<(), Self::Error>>;
}

async fn abort<T: AccountTransaction>(
    tx: T,
    stage: Stage,
    source: T::Error,
) -> MutationError<T::Error> {
    match tx.rollback().await {
        Ok(()) => MutationError::RolledBack { stage, source },
        Err(rollback) => MutationError::RollbackFailed {
            stage,
            source,
            rollback,
        },
    }
}

pub async fn apply_account_update<S: AccountMutationStore>(
    store: &S,
    principal: Option<&SessionPrincipal>,
    requested_id: &str,
    mode: UpdateMode,
    input: UpdateInput,
) -> Result<MutationResult, MutationError<S::Error>> {
    let command = plan_update(principal, mode, input).map_err(MutationError::Invalid)?;
    let admin =
        AuthenticatedAdmin(principal.ok_or(MutationError::Invalid(UpdateError::Unauthorized))?);
    let mut tx = store.begin(admin).await.map_err(MutationError::Begin)?;
    let locked = match tx.lock_user_target(requested_id).await {
        Ok(row) => row,
        Err(source) => return Err(abort(tx, Stage::LockTarget, source).await),
    };
    let Some(row) = locked.filter(|row| row.role == Role::User && row.account_id == requested_id)
    else {
        tx.rollback()
            .await
            .map_err(MutationError::TargetRollbackFailed)?;
        return Ok(MutationResult::NotFound);
    };
    let target = UserTarget(row.account_id);

    if command.login.is_some()
        || command.display_name.is_some()
        || command.password.is_some()
        || command.enabled.is_some()
    {
        if let Err(source) = tx.update_account(&target, &command).await {
            return Err(abort(tx, Stage::Account, source).await);
        }
    }
    if let Some(enabled) = command.enabled {
        if let Err(source) = tx.set_client_enabled(&target, enabled).await {
            return Err(abort(tx, Stage::Client, source).await);
        }
    }
    if let Err(source) = tx.replace_profiles(&target, &command.endpoint_ids).await {
        return Err(abort(tx, Stage::Profiles, source).await);
    }
    tx.commit()
        .await
        .map_err(MutationError::CommitOutcomeUnknown)?;
    Ok(MutationResult::Updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_update::EnabledInput;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone, Copy)]
    enum Row {
        User,
        Missing,
        OtherRole,
        WrongId,
    }

    struct Fake {
        row: Row,
        fail: Option<&'static str>,
        rollback_fails: bool,
        trace: Rc<RefCell<Vec<&'static str>>>,
        committed: Rc<RefCell<Vec<&'static str>>>,
    }

    impl Fake {
        fn new(row: Row, fail: Option<&'static str>, rollback_fails: bool) -> Self {
            Self {
                row,
                fail,
                rollback_fails,
                trace: Rc::new(RefCell::new(Vec::new())),
                committed: Rc::new(RefCell::new(Vec::new())),
            }
        }
        fn trace(&self) -> Vec<&'static str> {
            self.trace.borrow().clone()
        }
    }

    struct Tx {
        row: Row,
        fail: Option<&'static str>,
        rollback_fails: bool,
        trace: Rc<RefCell<Vec<&'static str>>>,
        committed: Rc<RefCell<Vec<&'static str>>>,
        staged: Vec<&'static str>,
    }

    impl Tx {
        fn step(&mut self, stage: &'static str) -> Result<(), &'static str> {
            self.trace.borrow_mut().push(stage);
            if self.fail == Some(stage) {
                Err(stage)
            } else {
                Ok(())
            }
        }
        fn write(&mut self, target: &UserTarget, stage: &'static str) -> Result<(), &'static str> {
            assert_eq!(target.account_id(), "fixture-user");
            self.step(stage)?;
            self.staged.push(stage);
            Ok(())
        }
    }

    impl AccountMutationStore for Fake {
        type Error = &'static str;
        type Transaction = Tx;
        async fn begin(&self, admin: AuthenticatedAdmin<'_>) -> Result<Tx, Self::Error> {
            assert_eq!(admin.account_id(), "fixture-admin");
            self.trace.borrow_mut().push("begin");
            if self.fail == Some("begin") {
                return Err("begin");
            }
            Ok(Tx {
                row: self.row,
                fail: self.fail,
                rollback_fails: self.rollback_fails,
                trace: self.trace.clone(),
                committed: self.committed.clone(),
                staged: Vec::new(),
            })
        }
    }

    impl AccountTransaction for Tx {
        type Error = &'static str;
        async fn lock_user_target(
            &mut self,
            requested: &str,
        ) -> Result<Option<TargetRow>, Self::Error> {
            assert_eq!(requested, "fixture-user");
            self.step("lock")?;
            Ok(match self.row {
                Row::User => Some(TargetRow {
                    account_id: requested.into(),
                    role: Role::User,
                }),
                Row::Missing => None,
                Row::OtherRole => Some(TargetRow {
                    account_id: requested.into(),
                    role: Role::Admin,
                }),
                Row::WrongId => Some(TargetRow {
                    account_id: "fixture-other".into(),
                    role: Role::User,
                }),
            })
        }
        async fn update_account(
            &mut self,
            target: &UserTarget,
            _: &UpdateCommand,
        ) -> Result<(), Self::Error> {
            self.write(target, "account")
        }
        async fn set_client_enabled(
            &mut self,
            target: &UserTarget,
            enabled: bool,
        ) -> Result<(), Self::Error> {
            assert!(!enabled);
            self.write(target, "client")
        }
        async fn replace_profiles(
            &mut self,
            target: &UserTarget,
            ids: &[String],
        ) -> Result<(), Self::Error> {
            assert!(
                ids.is_empty(),
                "omitted legacy profiles normalize to an explicit empty list"
            );
            self.write(target, "profiles")
        }
        async fn commit(mut self) -> Result<(), Self::Error> {
            self.step("commit")?;
            self.committed.replace(self.staged);
            Ok(())
        }
        async fn rollback(self) -> Result<(), Self::Error> {
            self.trace.borrow_mut().push("rollback");
            if self.rollback_fails {
                Err("rollback")
            } else {
                Ok(())
            }
        }
    }

    fn admin() -> SessionPrincipal {
        SessionPrincipal {
            account_id: "fixture-admin".into(),
            role: Role::Admin,
        }
    }

    fn change() -> UpdateInput {
        UpdateInput {
            enabled: Some(EnabledInput::Bool(false)),
            ..UpdateInput::default()
        }
    }

    #[tokio::test]
    async fn unauthorized_and_bad_input_never_begin() {
        let db = Fake::new(Row::User, None, false);
        let non_admin = SessionPrincipal {
            account_id: "fixture-member".into(),
            role: Role::User,
        };
        for principal in [None, Some(&non_admin)] {
            assert_eq!(
                apply_account_update(
                    &db,
                    principal,
                    "fixture-user",
                    UpdateMode::JsonPatch,
                    change()
                )
                .await,
                Err(MutationError::Invalid(UpdateError::Unauthorized))
            );
        }
        assert_eq!(
            apply_account_update(
                &db,
                Some(&admin()),
                "fixture-user",
                UpdateMode::JsonPatch,
                UpdateInput {
                    login: Some("".into()),
                    ..UpdateInput::default()
                }
            )
            .await,
            Err(MutationError::Invalid(UpdateError::InvalidLogin))
        );
        assert!(db.trace().is_empty());
    }

    #[tokio::test]
    async fn absent_non_user_or_mismatched_target_has_zero_writes() {
        for row in [Row::Missing, Row::OtherRole, Row::WrongId] {
            let db = Fake::new(row, None, false);
            assert_eq!(
                apply_account_update(
                    &db,
                    Some(&admin()),
                    "fixture-user",
                    UpdateMode::JsonPatch,
                    change()
                )
                .await,
                Ok(MutationResult::NotFound)
            );
            assert_eq!(db.trace(), ["begin", "lock", "rollback"]);
            assert!(db.committed.borrow().is_empty());
        }
        let db = Fake::new(Row::Missing, None, true);
        assert_eq!(
            apply_account_update(
                &db,
                Some(&admin()),
                "fixture-user",
                UpdateMode::JsonPatch,
                change()
            )
            .await,
            Err(MutationError::TargetRollbackFailed("rollback"))
        );
    }

    #[tokio::test]
    async fn writes_are_in_order_and_commit_once() {
        let db = Fake::new(Row::User, None, false);
        assert_eq!(
            apply_account_update(
                &db,
                Some(&admin()),
                "fixture-user",
                UpdateMode::JsonPatch,
                change()
            )
            .await,
            Ok(MutationResult::Updated)
        );
        assert_eq!(
            db.trace(),
            ["begin", "lock", "account", "client", "profiles", "commit"]
        );
        assert_eq!(*db.committed.borrow(), ["account", "client", "profiles"]);
        let db = Fake::new(Row::User, None, false);
        assert_eq!(
            apply_account_update(
                &db,
                Some(&admin()),
                "fixture-user",
                UpdateMode::JsonPatch,
                UpdateInput::default()
            )
            .await,
            Ok(MutationResult::Updated)
        );
        assert_eq!(db.trace(), ["begin", "lock", "profiles", "commit"]);
    }

    #[tokio::test]
    async fn rolls_back_each_failed_step_and_does_not_assert_commit_failure_rolled_back() {
        let stages = [
            ("lock", Stage::LockTarget),
            ("account", Stage::Account),
            ("client", Stage::Client),
            ("profiles", Stage::Profiles),
        ];
        for (index, (step, stage)) in stages.into_iter().enumerate() {
            for rollback_fails in [false, true] {
                let db = Fake::new(Row::User, Some(step), rollback_fails);
                let error = if rollback_fails {
                    MutationError::RollbackFailed {
                        stage,
                        source: step,
                        rollback: "rollback",
                    }
                } else {
                    MutationError::RolledBack {
                        stage,
                        source: step,
                    }
                };
                assert_eq!(
                    apply_account_update(
                        &db,
                        Some(&admin()),
                        "fixture-user",
                        UpdateMode::JsonPatch,
                        change()
                    )
                    .await,
                    Err(error)
                );
                let mut expected = vec!["begin", "lock", "account", "client", "profiles"];
                expected.truncate(index + 2);
                expected.push("rollback");
                assert_eq!(db.trace(), expected);
                assert!(db.committed.borrow().is_empty());
            }
        }
        for (fail, error, expected) in [
            ("begin", MutationError::Begin("begin"), vec!["begin"]),
            (
                "commit",
                MutationError::CommitOutcomeUnknown("commit"),
                vec!["begin", "lock", "account", "client", "profiles", "commit"],
            ),
        ] {
            let db = Fake::new(Row::User, Some(fail), false);
            assert_eq!(
                apply_account_update(
                    &db,
                    Some(&admin()),
                    "fixture-user",
                    UpdateMode::JsonPatch,
                    change()
                )
                .await,
                Err(error)
            );
            assert_eq!(db.trace(), expected);
        }
    }
}
