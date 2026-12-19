//! Test-only specification. No API consumes this proof or mutates a process.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    UpdaterWatcher,
    Tray,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Instance<'a> {
    owner_sid: &'a str,
    app_id: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Release<'a> {
    slot: &'a str,
    manifest_digest: &'a str,
    image_digest: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Process {
    pid: u32,
    created: u64,
}

#[derive(Clone, Copy)]
struct Launch<'a> {
    instance: Instance<'a>,
    role: Role,
    release: Release<'a>,
    process: Process,
}

#[derive(Clone, Copy)]
struct Fence<'a> {
    instance: Instance<'a>,
    prior: Release<'a>,
    current: Release<'a>,
    transaction_verified: bool,
    job_lock_held: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Refuse,
    ReplaceOwnedPrior,
}

fn plan(fence: Fence<'_>, launch: Option<Launch<'_>>, live: Process) -> Decision {
    if !fence.transaction_verified
        || !fence.job_lock_held
        || fence.prior.slot == fence.current.slot
        || live.pid == 0
        || live.created == 0
    {
        return Decision::Refuse;
    }
    if launch.is_some_and(|receipt| {
        receipt.instance == fence.instance
            && receipt.role == Role::UpdaterWatcher
            && receipt.release == fence.prior
            && receipt.process == live
    }) {
        Decision::ReplaceOwnedPrior
    } else {
        Decision::Refuse
    }
}

fn example() -> (Fence<'static>, Launch<'static>, Process) {
    let instance = Instance {
        owner_sid: "owner SID",
        app_id: "app instance",
    };
    let prior = Release {
        slot: "previous",
        manifest_digest: "old manifest",
        image_digest: "old image",
    };
    let current = Release {
        slot: "current",
        manifest_digest: "new manifest",
        image_digest: "new image",
    };
    let live = Process {
        pid: 41,
        created: 123,
    };
    (
        Fence {
            instance,
            prior,
            current,
            transaction_verified: true,
            job_lock_held: true,
        },
        Launch {
            instance,
            role: Role::UpdaterWatcher,
            release: prior,
            process: live,
        },
        live,
    )
}

#[test]
fn accepts_only_proven_prior_watcher_within_fence() {
    let (f, l, live) = example();
    assert_eq!(plan(f, Some(l), live), Decision::ReplaceOwnedPrior);
    assert_eq!(plan(f, None, live), Decision::Refuse);
    for different in [
        Launch {
            role: Role::Tray,
            ..l
        },
        Launch {
            instance: Instance {
                owner_sid: "other SID",
                ..l.instance
            },
            ..l
        },
        Launch {
            instance: Instance {
                app_id: "other instance",
                ..l.instance
            },
            ..l
        },
        Launch {
            release: Release {
                slot: "foreign slot",
                ..l.release
            },
            ..l
        },
        Launch {
            release: Release {
                manifest_digest: "wrong manifest",
                ..l.release
            },
            ..l
        },
        Launch {
            release: Release {
                image_digest: "wrong image",
                ..l.release
            },
            ..l
        },
        Launch {
            release: f.current,
            ..l
        },
    ] {
        assert_eq!(plan(f, Some(different), live), Decision::Refuse);
    }
    for different in [
        Fence {
            job_lock_held: false,
            ..f
        },
        Fence {
            transaction_verified: false,
            ..f
        },
        Fence {
            current: f.prior,
            ..f
        },
    ] {
        assert_eq!(plan(different, Some(l), live), Decision::Refuse);
    }
    assert_eq!(
        plan(
            f,
            Some(l),
            Process {
                created: 124,
                ..live
            }
        ),
        Decision::Refuse
    );
    assert_eq!(
        plan(f, Some(l), Process { pid: 42, ..live }),
        Decision::Refuse
    );
}

#[derive(Clone, Copy)]
struct Watcher<'a> {
    launch: Launch<'a>,
    generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Claim<'a> {
    instance: Instance<'a>,
    prior: Release<'a>,
    current: Release<'a>,
    outgoing: Process,
    next_generation: u64,
}

fn claim<'a>(fence: Fence<'a>, old: Watcher<'a>, live: Process) -> Option<Claim<'a>> {
    if old.generation == 0 || plan(fence, Some(old.launch), live) != Decision::ReplaceOwnedPrior {
        return None;
    }
    Some(Claim {
        instance: fence.instance,
        prior: fence.prior,
        current: fence.current,
        outgoing: live,
        next_generation: old.generation.checked_add(1)?,
    })
}

// A fresh OS observation proves the old generation has exited and exactly one
// current watcher owns the verified process. Keep/start/request all require
// the same durable claim; an unrelated match on executable name isn't enough.
fn verified_current<'a>(
    fence: Fence<'a>,
    claim: Option<Claim<'a>>,
    successor: Option<Watcher<'a>>,
    live: Process,
    old_exited: bool,
    unique_owner: bool,
) -> Option<Release<'a>> {
    let claim = claim?;
    let successor = successor?;
    (fence.transaction_verified
        && fence.job_lock_held
        && old_exited
        && unique_owner
        && claim.instance == fence.instance
        && claim.prior == fence.prior
        && claim.current == fence.current
        && successor.launch.instance == fence.instance
        && successor.launch.role == Role::UpdaterWatcher
        && successor.launch.release == claim.current
        && successor.generation == claim.next_generation
        && successor.launch.process == live
        && live != claim.outgoing
        && live.pid != 0
        && live.created != 0)
        .then_some(claim.current)
}

#[test]
fn second_start_is_idempotent_only_after_an_exact_current_generation_claim() {
    let (f, l, old) = example();
    let pending = claim(
        f,
        Watcher {
            launch: l,
            generation: 8,
        },
        old,
    )
    .unwrap();
    let live = Process {
        pid: 42,
        created: 124,
    };
    let current = Watcher {
        launch: Launch {
            release: f.current,
            process: live,
            ..l
        },
        generation: 9,
    };
    assert_eq!(
        verified_current(f, Some(pending), Some(current), live, true, true).map(|r| r.slot),
        Some("current")
    );
    // The second start returns the same choice, as does a later update request.
    assert_eq!(
        verified_current(f, Some(pending), Some(current), live, true, true).map(|r| r.image_digest),
        Some("new image")
    );
    assert!(verified_current(f, None, Some(current), live, true, true).is_none());
    assert!(verified_current(f, Some(pending), None, live, true, true).is_none());
    assert!(verified_current(f, Some(pending), Some(current), live, false, true).is_none());
    assert!(verified_current(f, Some(pending), Some(current), live, true, false).is_none());
    assert!(verified_current(
        f,
        Some(pending),
        Some(Watcher {
            generation: 8,
            ..current
        }),
        live,
        true,
        true
    )
    .is_none());
    assert!(verified_current(f, Some(pending), Some(current), old, true, true).is_none());
    assert!(verified_current(f, Some(pending), Some(current), live, true, true).is_some());
}
