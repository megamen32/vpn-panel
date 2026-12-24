//! Account PostgreSQL statement bindings for the detached transaction contract.
//! No pool, connection, credentials, runtime route, or SQLx dependency is introduced.
use crate::account_mutation::{
    AccountMutationStore, AccountTransaction, AuthenticatedAdmin, TargetRow, UserTarget,
};
use crate::account_update::UpdateCommand;
use crate::session_admission::Role;
use std::future::Future;

pub const LOCK_USER: &str =
    "select id::text from accounts where id = $1 and role = 'user' for update";

pub const UPDATE_ACCOUNT: &str = r#"update accounts set
  login = coalesce($2, login),
  display_name = coalesce($3, display_name),
  password_hash = coalesce($4, password_hash),
  enabled = coalesce($5, enabled),
  updated_at = now()
where id = $1 and role = 'user'"#;

pub const UPDATE_CLIENT: &str =
    "update vpn_clients set enabled = $2, updated_at = now() where account_id = $1";

pub const LOCK_CLIENT: &str = "select id::text from vpn_clients where account_id = $1 for update";

pub const DELETE_UNSELECTED_PRIVATE: &str = r#"delete from client_profiles cp
using endpoints e
where cp.client_id = $1
  and cp.endpoint_id = e.id
  and cp.endpoint_id <> all($2::text[])
  and coalesce((e.config ->> 'public_catalog')::boolean, false) = false"#;

pub const INSERT_SELECTED: &str = r#"insert into client_profiles (client_id, endpoint_id)
values ($1, $2) on conflict do nothing"#;

pub const BACKFILL_ENABLED: &str = r#"insert into client_profiles (client_id, endpoint_id)
select $1, e.id from endpoints e where e.enabled = true
on conflict (client_id, endpoint_id) do nothing"#;

/// No Debug/Display: values can include password hashes and account identifiers.
pub enum PgBind<'a> {
    Text(&'a str),
    NullableText(Option<&'a str>),
    Bool(bool),
    NullableBool(Option<bool>),
    TextArray(&'a [String]),
}

pub struct BoundQuery<'a> {
    pub statement: &'static str,
    pub args: &'a [PgBind<'a>],
}

/// Adapt to an owner-provided PgPool and a single leased transaction. Query
/// implementations must bind typed args in order, never interpolate values.
pub trait PgAccountDriver {
    type Error;
    type Transaction: PgAccountTransaction<Error = Self::Error>;

    fn begin(&self) -> impl Future<Output = Result<Self::Transaction, Self::Error>>;
}

pub trait PgAccountTransaction: Sized {
    type Error;

    /// Reject ambiguous rows. Never select one of several client IDs silently.
    fn optional_text(
        &mut self,
        query: BoundQuery<'_>,
    ) -> impl Future<Output = Result<Option<String>, Self::Error>>;

    fn execute(&mut self, query: BoundQuery<'_>) -> impl Future<Output = Result<u64, Self::Error>>;

    fn commit(self) -> impl Future<Output = Result<(), Self::Error>>;
    fn rollback(self) -> impl Future<Output = Result<(), Self::Error>>;
}

/// Existing secure implementation supplied by the account owner. The contract
/// does not choose, implement, log or migrate any password algorithm.
pub trait PasswordHashPort: Clone {
    type Error;

    fn hash(&self, password: &str) -> impl Future<Output = Result<String, Self::Error>>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum PgAccountError<Db, Hash> {
    Db(Db),
    Hash(Hash),
    UnexpectedAccountRowCount(u64),
}

pub struct PgAccountStore<D, H> {
    pub driver: D,
    pub password: H,
}

pub struct PgAccountTx<T, H> {
    tx: T,
    hash: H,
}

impl<D: PgAccountDriver, H: PasswordHashPort> AccountMutationStore for PgAccountStore<D, H> {
    type Error = PgAccountError<D::Error, H::Error>;
    type Transaction = PgAccountTx<D::Transaction, H>;

    async fn begin(
        &self,
        _admin: AuthenticatedAdmin<'_>,
    ) -> Result<Self::Transaction, Self::Error> {
        let tx = self.driver.begin().await.map_err(PgAccountError::Db)?;
        Ok(PgAccountTx {
            tx,
            hash: self.password.clone(),
        })
    }
}

impl<T: PgAccountTransaction, H: PasswordHashPort> AccountTransaction for PgAccountTx<T, H> {
    type Error = PgAccountError<T::Error, H::Error>;

    async fn lock_user_target(
        &mut self,
        requested: &str,
    ) -> Result<Option<TargetRow>, Self::Error> {
        let args = [PgBind::Text(requested)];
        self.tx
            .optional_text(BoundQuery {
                statement: LOCK_USER,
                args: &args,
            })
            .await
            .map_err(PgAccountError::Db)
            .map(|row| {
                row.map(|account_id| TargetRow {
                    account_id,
                    role: Role::User,
                })
            })
    }

    async fn update_account(
        &mut self,
        target: &UserTarget,
        command: &UpdateCommand,
    ) -> Result<(), Self::Error> {
        let hash = match command.password.as_deref() {
            Some(password) => Some(
                self.hash
                    .hash(password)
                    .await
                    .map_err(PgAccountError::Hash)?,
            ),
            None => None,
        };
        let args = [
            PgBind::Text(target.account_id()),
            PgBind::NullableText(command.login.as_deref()),
            PgBind::NullableText(command.display_name.as_deref()),
            PgBind::NullableText(hash.as_deref()),
            PgBind::NullableBool(command.enabled),
        ];
        let count = self
            .tx
            .execute(BoundQuery {
                statement: UPDATE_ACCOUNT,
                args: &args,
            })
            .await
            .map_err(PgAccountError::Db)?;
        if count == 1 {
            Ok(())
        } else {
            Err(PgAccountError::UnexpectedAccountRowCount(count))
        }
    }

    async fn set_client_enabled(
        &mut self,
        target: &UserTarget,
        enabled: bool,
    ) -> Result<(), Self::Error> {
        let args = [PgBind::Text(target.account_id()), PgBind::Bool(enabled)];
        self.tx
            .execute(BoundQuery {
                statement: UPDATE_CLIENT,
                args: &args,
            })
            .await
            .map_err(PgAccountError::Db)?;
        Ok(())
    }

    async fn replace_profiles(
        &mut self,
        target: &UserTarget,
        endpoint_ids: &[String],
    ) -> Result<(), Self::Error> {
        let args = [PgBind::Text(target.account_id())];
        let client = self
            .tx
            .optional_text(BoundQuery {
                statement: LOCK_CLIENT,
                args: &args,
            })
            .await
            .map_err(PgAccountError::Db)?;
        let Some(client) = client else {
            return Ok(());
        };
        let selected = [PgBind::Text(&client), PgBind::TextArray(endpoint_ids)];
        self.tx
            .execute(BoundQuery {
                statement: DELETE_UNSELECTED_PRIVATE,
                args: &selected,
            })
            .await
            .map_err(PgAccountError::Db)?;
        for endpoint_id in endpoint_ids {
            let args = [PgBind::Text(&client), PgBind::Text(endpoint_id)];
            self.tx
                .execute(BoundQuery {
                    statement: INSERT_SELECTED,
                    args: &args,
                })
                .await
                .map_err(PgAccountError::Db)?;
        }
        let args = [PgBind::Text(&client)];
        self.tx
            .execute(BoundQuery {
                statement: BACKFILL_ENABLED,
                args: &args,
            })
            .await
            .map_err(PgAccountError::Db)?;
        Ok(())
    }

    async fn commit(self) -> Result<(), Self::Error> {
        self.tx.commit().await.map_err(PgAccountError::Db)
    }

    async fn rollback(self) -> Result<(), Self::Error> {
        self.tx.rollback().await.map_err(PgAccountError::Db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_mutation::{apply_account_update, MutationError, MutationResult, Stage};
    use crate::account_update::{EnabledInput, EndpointIds, UpdateInput, UpdateMode};
    use crate::session_admission::SessionPrincipal;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Clone)]
    struct Hasher;

    impl PasswordHashPort for Hasher {
        type Error = &'static str;
        async fn hash(&self, _: &str) -> Result<String, Self::Error> {
            Err("password prohibited in fixture")
        }
    }

    struct Driver {
        row_count: u64,
        trace: Rc<RefCell<Vec<&'static str>>>,
    }

    struct Tx {
        row_count: u64,
        trace: Rc<RefCell<Vec<&'static str>>>,
    }

    impl PgAccountDriver for Driver {
        type Error = &'static str;
        type Transaction = Tx;
        async fn begin(&self) -> Result<Tx, Self::Error> {
            self.trace.borrow_mut().push("begin");
            Ok(Tx {
                row_count: self.row_count,
                trace: self.trace.clone(),
            })
        }
    }

    impl PgAccountTransaction for Tx {
        type Error = &'static str;
        async fn optional_text(
            &mut self,
            q: BoundQuery<'_>,
        ) -> Result<Option<String>, Self::Error> {
            self.trace.borrow_mut().push(q.statement);
            assert!(matches!(q.args, [PgBind::Text("fixture-account")]));
            match q.statement {
                LOCK_USER => Ok(Some("fixture-account".into())),
                LOCK_CLIENT => Ok(Some("fixture-client".into())),
                _ => Err("unexpected query"),
            }
        }

        async fn execute(&mut self, q: BoundQuery<'_>) -> Result<u64, Self::Error> {
            self.trace.borrow_mut().push(q.statement);
            match q.statement {
                UPDATE_ACCOUNT => {
                    assert!(matches!(
                        q.args,
                        [
                            PgBind::Text("fixture-account"),
                            PgBind::NullableText(Some("fixture-login")),
                            PgBind::NullableText(None),
                            PgBind::NullableText(None),
                            PgBind::NullableBool(Some(false))
                        ]
                    ));
                    Ok(self.row_count)
                }
                UPDATE_CLIENT => {
                    assert!(matches!(
                        q.args,
                        [PgBind::Text("fixture-account"), PgBind::Bool(false)]
                    ));
                    Ok(1)
                }
                DELETE_UNSELECTED_PRIVATE => {
                    let [PgBind::Text("fixture-client"), PgBind::TextArray(ids)] = q.args else {
                        panic!("invalid delete binds");
                    };
                    assert_eq!(*ids, ["fixture-a", "fixture-b"]);
                    assert!(q.statement.contains("public_catalog"));
                    Ok(1)
                }
                INSERT_SELECTED => {
                    assert!(matches!(
                        q.args,
                        [
                            PgBind::Text("fixture-client"),
                            PgBind::Text("fixture-a" | "fixture-b")
                        ]
                    ));
                    Ok(1)
                }
                BACKFILL_ENABLED => {
                    assert!(matches!(q.args, [PgBind::Text("fixture-client")]));
                    Ok(1)
                }
                _ => Err("unexpected execute"),
            }
        }

        async fn commit(self) -> Result<(), Self::Error> {
            self.trace.borrow_mut().push("commit");
            Ok(())
        }

        async fn rollback(self) -> Result<(), Self::Error> {
            self.trace.borrow_mut().push("rollback");
            Ok(())
        }
    }

    #[tokio::test]
    async fn uses_bound_parameters_on_one_transaction_and_rejects_lost_target() {
        for row_count in [0, 1, 2] {
            let trace = Rc::new(RefCell::new(Vec::new()));
            let store = PgAccountStore {
                driver: Driver {
                    row_count,
                    trace: trace.clone(),
                },
                password: Hasher,
            };
            let admin = SessionPrincipal {
                account_id: "fixture-admin".into(),
                role: Role::Admin,
            };
            let input = UpdateInput {
                login: Some("fixture-login".into()),
                enabled: Some(EnabledInput::Bool(false)),
                endpoint_ids: Some(EndpointIds::Many(vec![
                    "fixture-a".into(),
                    "fixture-b".into(),
                ])),
                ..UpdateInput::default()
            };
            let result = apply_account_update(
                &store,
                Some(&admin),
                "fixture-account",
                UpdateMode::JsonPatch,
                input,
            )
            .await;
            if row_count == 1 {
                assert_eq!(result, Ok(MutationResult::Updated));
                assert_eq!(
                    *trace.borrow(),
                    [
                        "begin",
                        LOCK_USER,
                        UPDATE_ACCOUNT,
                        UPDATE_CLIENT,
                        LOCK_CLIENT,
                        DELETE_UNSELECTED_PRIVATE,
                        INSERT_SELECTED,
                        INSERT_SELECTED,
                        BACKFILL_ENABLED,
                        "commit"
                    ]
                );
            } else {
                assert_eq!(
                    result,
                    Err(MutationError::RolledBack {
                        stage: Stage::Account,
                        source: PgAccountError::UnexpectedAccountRowCount(row_count)
                    })
                );
                assert_eq!(
                    *trace.borrow(),
                    ["begin", LOCK_USER, UPDATE_ACCOUNT, "rollback"]
                );
            }
        }
    }
}
