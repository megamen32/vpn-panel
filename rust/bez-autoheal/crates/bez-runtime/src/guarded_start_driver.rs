//! Small guarded-start effect interpreter. The launcher owns the on-machine
//! watchdog and must make `arm` durable before returning. Do not treat a timer
//! in the calling process, a UI receipt, or a runnable command as armed.
use crate::guarded_start_journal::TrialJournal;
use bez_domain::guarded_start::{
    decide, Candidate, Decision, Event, Failure, Network, Observation,
};
use std::io;

pub trait NativeTrial {
    fn now_ms(&self) -> u64;
    fn shutdown_and_verify(&mut self) -> io::Result<()>;
    fn arm(&mut self, candidate: &Candidate, network: &Network, deadline_ms: u64)
        -> io::Result<()>;
    fn activate(&mut self, candidate: &Candidate, deadline_ms: u64) -> io::Result<()>;
    fn confirm_guard(&mut self, candidate: &Candidate, network: &Network) -> io::Result<()>;
}

fn finish_off(
    journal: &mut TrialJournal,
    driver: &mut impl NativeTrial,
    failure: Option<Event>,
    earliest_off_ms: u64,
) -> io::Result<()> {
    // Cleanup must run even when recording the failure fails. Never advance on
    // either ambiguous physical ownership or an invalid journal transition.
    let recorded = failure.map(|event| journal.append(event)).transpose();
    let off = driver.shutdown_and_verify();
    recorded?;
    off?;
    let readback_ms = driver.now_ms().max(earliest_off_ms);
    let Decision::Record(verified @ Event::OffVerified { .. }) = decide(
        &journal.state()?,
        &[],
        None,
        readback_ms,
        Observation::OffVerified,
    )
    .map_err(io::Error::other)?
    else {
        return Err(io::Error::other(
            "shutdown did not match a pending off transition",
        ));
    };
    journal.append(verified)?;
    Ok(())
}

pub fn step(
    journal: &mut TrialJournal,
    driver: &mut impl NativeTrial,
    ordered: &[Candidate],
    network: Option<&Network>,
    observation: Observation<'_>,
) -> io::Result<Decision> {
    let now = driver.now_ms();
    let planned = journal.state().and_then(|state| {
        decide(&state, ordered, network, now, observation).map_err(io::Error::other)
    });
    let planned = match planned {
        Ok(planned) => planned,
        Err(error) => {
            driver.shutdown_and_verify()?;
            return Err(error);
        }
    };
    match &planned {
        Decision::ShutDown { record } => {
            let at = match record {
                Some(Event::Failed { at_ms, .. }) => *at_ms,
                _ => now,
            };
            finish_off(journal, driver, record.clone(), at)?;
        }
        Decision::Activate {
            record:
                event @ Event::Started {
                    candidate,
                    network,
                    at_ms,
                },
            deadline_ms,
        } => {
            journal.append(event.clone())?;
            let result = match driver.arm(candidate, network, *deadline_ms) {
                Err(error) => Err((Failure::Guard, error)),
                Ok(()) => {
                    let armed_at = driver.now_ms();
                    if armed_at >= *deadline_ms {
                        Ok(armed_at)
                    } else {
                        driver
                            .activate(candidate, *deadline_ms)
                            .map(|()| driver.now_ms())
                            .map_err(|error| (Failure::Activation, error))
                    }
                }
            };
            let ended = match result {
                Ok(ended) => ended,
                Err((reason, error)) => {
                    let ended = driver.now_ms().max(*at_ms);
                    finish_off(
                        journal,
                        driver,
                        Some(Event::Failed {
                            candidate: candidate.clone(),
                            network: network.clone(),
                            at_ms: ended,
                            reason,
                        }),
                        ended,
                    )?;
                    return Err(error);
                }
            };
            if ended >= *deadline_ms {
                let failed = Event::Failed {
                    candidate: candidate.clone(),
                    network: network.clone(),
                    at_ms: ended,
                    reason: Failure::Deadline,
                };
                finish_off(journal, driver, Some(failed.clone()), ended)?;
                return Ok(Decision::ShutDown {
                    record: Some(failed),
                });
            }
        }
        Decision::Record(
            event @ Event::Confirmed {
                candidate,
                network,
                at_ms,
            },
        ) => {
            if let Err(error) = driver.confirm_guard(candidate, network) {
                let ended = driver.now_ms().max(*at_ms);
                finish_off(
                    journal,
                    driver,
                    Some(Event::Failed {
                        candidate: candidate.clone(),
                        network: network.clone(),
                        at_ms: ended,
                        reason: Failure::Guard,
                    }),
                    ended,
                )?;
                return Err(error);
            }
            // The acknowledgement can cross the deadline while the native
            // call is in flight. Re-evaluate the pending trial before recording
            // success; the native watchdog still owns the crash-safe deadline.
            let now = driver.now_ms();
            let recheck = journal.state().and_then(|state| {
                decide(&state, ordered, Some(network), now, Observation::Tick)
                    .map_err(io::Error::other)
            });
            match recheck {
                Ok(Decision::Wait) => {}
                Ok(Decision::ShutDown { record }) => {
                    let at = match &record {
                        Some(Event::Failed { at_ms, .. }) => *at_ms,
                        _ => now,
                    };
                    finish_off(journal, driver, record.clone(), at)?;
                    return Ok(Decision::ShutDown { record });
                }
                Ok(_) => {
                    driver.shutdown_and_verify()?;
                    return Err(io::Error::other("confirmation lost its pending trial"));
                }
                Err(error) => {
                    driver.shutdown_and_verify()?;
                    return Err(error);
                }
            }
            if let Err(error) = journal.append(event.clone()) {
                driver.shutdown_and_verify()?;
                return Err(error);
            }
        }
        Decision::Record(_) => {
            // Callers cannot manufacture an Off transition by supplying an
            // observation: perform the owned shutdown/readback here as well.
            finish_off(journal, driver, None, now)?;
        }
        Decision::Activate { .. } => {
            return Err(io::Error::other("invalid guarded activation event"))
        }
        Decision::Wait | Decision::Exhausted | Decision::Done => {}
    }
    Ok(planned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_domain::guarded_start::{Connection, Routing};
    use bez_domain::NetworkKind;
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[derive(Default)]
    struct Mock {
        now: u64,
        arm_error: bool,
        arm_at: Option<u64>,
        off_error: bool,
        activate_at: Option<u64>,
        confirm_at: Option<u64>,
        calls: Vec<&'static str>,
    }

    impl NativeTrial for Mock {
        fn now_ms(&self) -> u64 {
            self.now
        }
        fn shutdown_and_verify(&mut self) -> io::Result<()> {
            self.calls.push("off");
            if self.off_error {
                return Err(io::Error::other("off unknown"));
            }
            Ok(())
        }
        fn arm(&mut self, _: &Candidate, _: &Network, _: u64) -> io::Result<()> {
            self.calls.push("arm");
            if let Some(at) = self.arm_at {
                self.now = at;
            }
            if self.arm_error {
                return Err(io::Error::other("guard unavailable"));
            }
            Ok(())
        }
        fn activate(&mut self, _: &Candidate, _: u64) -> io::Result<()> {
            self.calls.push("activate");
            if let Some(at) = self.activate_at {
                self.now = at;
            }
            Ok(())
        }
        fn confirm_guard(&mut self, _: &Candidate, _: &Network) -> io::Result<()> {
            self.calls.push("confirm");
            if let Some(at) = self.confirm_at {
                self.now = at;
            }
            Ok(())
        }
    }

    fn fixture(action: impl FnOnce(&std::path::Path, &mut TrialJournal, &Network, [Candidate; 2])) {
        let path = std::env::temp_dir().join(format!(
            "bez-guarded-effects-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let mut journal = TrialJournal::open(&path).unwrap();
        let network = Network {
            kind: NetworkKind::Wifi,
            fingerprint: "a".repeat(64),
        };
        let build = |id: &str| Candidate {
            routing: Routing::Smart,
            connection: Connection::Vpn,
            tunnel: "xray_tun".into(),
            exit_id: id.into(),
        };
        action(
            &path,
            &mut journal,
            &network,
            [build("first"), build("next")],
        );
        drop(journal);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn guard_arm_that_returns_at_or_after_deadline_never_activates() {
        for arm_at in [60_000, 61_000] {
            fixture(|_, j, n, routes| {
                let mut d = Mock {
                    arm_at: Some(arm_at),
                    ..Mock::default()
                };
                step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap();
                assert!(matches!(
                    step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap(),
                    Decision::ShutDown {
                        record: Some(Event::Failed {
                            reason: Failure::Deadline,
                            ..
                        })
                    }
                ));
                assert_eq!(d.calls, ["off", "arm", "off"]);
            });
        }
    }

    #[test]
    fn guard_confirmation_that_returns_at_deadline_shuts_down() {
        fixture(|_, j, n, routes| {
            let mut d = Mock {
                confirm_at: Some(60_000),
                ..Mock::default()
            };
            step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap();
            step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap();
            d.now = 59_999;
            let decision = step(
                j,
                &mut d,
                &routes,
                Some(n),
                Observation::Healthy {
                    network: n,
                    candidate: &routes[0],
                    started_ms: 0,
                    observed_ms: 59_999,
                },
            )
            .unwrap();
            assert!(matches!(
                decision,
                Decision::ShutDown {
                    record: Some(Event::Failed {
                        reason: Failure::Deadline,
                        ..
                    })
                }
            ));
            assert_eq!(d.calls, ["off", "arm", "activate", "confirm", "off"]);
        });
    }

    #[test]
    fn missing_guard_never_activates_and_next_candidate_requires_owned_off() {
        fixture(|_, j, n, routes| {
            let mut d = Mock {
                arm_error: true,
                ..Mock::default()
            };
            step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap();
            assert!(step(j, &mut d, &routes, Some(n), Observation::Tick).is_err());
            assert_eq!(d.calls, ["off", "arm", "off"]);
            d.arm_error = false;
            let Decision::Activate {
                record: Event::Started { candidate, .. },
                ..
            } = step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap()
            else {
                panic!()
            };
            assert_eq!(candidate, routes[1]);
            assert_eq!(d.calls, ["off", "arm", "off", "arm", "activate"]);
        });
    }

    #[test]
    fn exact_deadline_turns_it_off_and_uncertain_readback_blocks_the_next_route() {
        fixture(|_, j, n, routes| {
            let mut d = Mock {
                activate_at: Some(60_000),
                ..Mock::default()
            };
            step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap();
            assert!(matches!(
                step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap(),
                Decision::ShutDown { .. }
            ));
            assert_eq!(d.calls, ["off", "arm", "activate", "off"]);
            d.now = 60_001;
            d.activate_at = None;
            step(j, &mut d, &routes, Some(n), Observation::Tick).unwrap();
            d.now = 120_001;
            d.off_error = true;
            assert!(step(j, &mut d, &routes, Some(n), Observation::Tick).is_err());
            assert!(step(j, &mut d, &routes, Some(n), Observation::Tick).is_err());
            assert_eq!(&d.calls[6..], ["off", "off"]);
        });
    }
    #[test]
    fn failed_append_still_drives_native_off_and_never_activates_a_second_route() {
        use std::io::Write;
        fixture(|dir, journal, network, routes| {
            let mut driver = Mock::default();
            step(
                journal,
                &mut driver,
                &routes,
                Some(network),
                Observation::Tick,
            )
            .unwrap();
            step(
                journal,
                &mut driver,
                &routes,
                Some(network),
                Observation::Tick,
            )
            .unwrap();
            driver.now = 60_000;
            let Decision::ShutDown { record } = decide(
                &journal.state().unwrap(),
                &routes,
                Some(network),
                driver.now,
                Observation::Tick,
            )
            .unwrap() else {
                panic!()
            };
            // Inject a torn tail between planning and appending. The production
            // writer is exclusive; this deliberately bypasses its advisory lock.
            let file = dir.join("attempts.jsonl");
            fs::OpenOptions::new()
                .append(true)
                .open(&file)
                .unwrap()
                .write_all(b"{\"event\":")
                .unwrap();
            let saved = fs::read(&file).unwrap();
            assert!(finish_off(journal, &mut driver, record, 60_000).is_err());
            assert!(journal.state().is_err());
            assert_eq!(fs::read(&file).unwrap(), saved);
            assert_eq!(driver.calls, ["off", "arm", "activate", "off"]);
            assert!(step(
                journal,
                &mut driver,
                &routes,
                Some(network),
                Observation::Tick
            )
            .is_err());
            assert_eq!(driver.calls, ["off", "arm", "activate", "off", "off"]);
        });
    }
}
