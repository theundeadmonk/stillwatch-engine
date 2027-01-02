//! Tests with made-up users. None of them lists or opens a profile. The test that
//! creates a key is ignored by default.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ops::ControlFlow::Continue;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_KEY_DELETED};
use windows_sys::Win32::System::Registry::REG_SZ;

use super::{
    Hint, NextSweep, Raw, User, UserEvent, UserMonitor, Users, check_users, go_on, monitor_users,
    pause,
};
use crate::monitor::Visit;
use crate::sys::fixture::{Fixture, handle_count, random_name};
use crate::sys::{self, Key};
use crate::tests::{COMPLETE, stopped, values};
use crate::{
    Candidate, Discovery, KeyFailure, ListFailure, Outcome, Registration, Scope, Sid, Source, Stop,
    Value, View, open_watched, utf16,
};

const GAPS: Outcome = Outcome {
    end: Ok(()),
    has_gaps: true,
};
const MISSING: Stop = Stop::Profile(KeyFailure::Missing);
const HOUR: Duration = secs(60 * 60);
/// Far more than anything here should take.
const PATIENCE: Duration = secs(30);

const fn ms(number: u64) -> Duration {
    Duration::from_millis(number)
}

const fn secs(number: u64) -> Duration {
    Duration::from_secs(number)
}

fn user(number: u32) -> Sid {
    Sid::parse(&utf16(&format!("S-1-5-21-0-0-0-{number}"))).expect("valid SID")
}

fn hint(token: Result<u64, Stop>) -> Hint {
    Hint {
        source: Source::Both,
        access: Ok(()),
        token,
    }
}

#[test]
fn a_pause_is_ten_times_the_work_within_limits() {
    for (work, longest, expected) in [
        (ms(0), secs(60), secs(1)),
        (ms(100), secs(60), secs(1)),
        (ms(101), secs(60), ms(1010)),
        (secs(7), secs(60), secs(60)),
        (secs(7), secs(900), secs(70)),
        (Duration::MAX, secs(900), secs(900)),
    ] {
        assert_eq!(pause(work, longest), expected, "{work:?}");
    }
}

#[test]
fn a_change_brings_the_next_sweep_forward_but_never_into_the_pause() {
    let end = Instant::now();
    // How long the sweep took, when a user is due, when a change comes and when the
    // next sweep is due without and with it.
    for (work, user_due, changed, without, with) in [
        (ms(0), None, ms(0), secs(60), secs(1)),
        (ms(0), None, ms(900), secs(60), ms(1050)),
        (ms(0), None, secs(30), secs(60), ms(30_150)),
        (ms(0), None, ms(59_900), secs(60), secs(60)),
        (ms(0), Some(secs(20)), secs(5), secs(20), ms(5150)),
        (ms(0), Some(secs(900)), secs(5), secs(60), ms(5150)),
        // A user can become due while others are read.
        (ms(0), Some(ms(0)), ms(0), secs(1), secs(1)),
        (secs(2), Some(ms(0)), secs(5), secs(20), secs(20)),
        (HOUR, None, secs(5), secs(60), secs(60)),
    ] {
        let mut next = NextSweep::new(end, work, user_due.map(|due| end + due));
        assert_eq!(next.due, end + without);
        next.change(end + changed);
        assert_eq!(next.due, end + with);
    }
}

#[test]
fn how_a_pass_ended_sets_when_the_user_is_due() {
    let now = Instant::now();
    let mut user = User::new(now);
    assert_eq!(user.due_with(hint(Ok(1))), now);

    let denied = Stop::Uninstall(KeyFailure::AccessDenied);
    let failed = Stop::Enumeration(ERROR_KEY_DELETED);
    let interruptions = [
        (stopped(Stop::Changed), Ok(1)),
        (stopped(failed), Ok(1)),
        (stopped(Stop::Ancestor(KeyFailure::Deleted)), Err(MISSING)),
        (COMPLETE, Err(Stop::Changed)),
        (GAPS, Err(failed)),
        (stopped(MISSING), Err(Stop::Profile(KeyFailure::Deleted))),
    ];
    for (outcome, token, delay) in [
        (COMPLETE, Ok(1), secs(900)),
        (GAPS, Ok(1), secs(60)),
        (stopped(denied), Ok(1), secs(60)),
        (COMPLETE, Err(MISSING), secs(60)),
        (stopped(MISSING), Err(MISSING), secs(60)),
    ] {
        let retries = [1, 2, 4, 8, 16, 32, 60, 60];
        for (retry, (outcome, token)) in retries.into_iter().zip(interruptions.iter().cycle()) {
            user.finish(now, ms(0), hint(*token), *outcome);
            // Not even another change brings this forward.
            for token in [*token, Ok(2), Err(Stop::Changed)] {
                assert_eq!(user.due_with(hint(token)), now + secs(retry));
            }
        }
        // This also starts the retries over.
        user.finish(now, ms(0), hint(token), outcome);
        assert_eq!(user.due_with(hint(token)), now + delay);
        assert_eq!(user.due_with(hint(Ok(2))), now + secs(1));
        let mut other = hint(token);
        other.access = Err(KeyFailure::AccessDenied);
        assert_eq!(user.due_with(other), now + secs(1));
    }

    // After a slow pass, its pause comes before everything else.
    for (outcome, work, same, changed) in [
        (COMPLETE, secs(30), secs(900), secs(300)),
        (GAPS, secs(30), secs(300), secs(300)),
        (stopped(Stop::Changed), secs(30), secs(300), secs(300)),
        (COMPLETE, HOUR, secs(900), secs(900)),
    ] {
        user.finish(now, work, hint(Ok(1)), outcome);
        assert_eq!(user.due_with(hint(Ok(1))), now + same);
        assert_eq!(user.due_with(hint(Ok(2))), now + changed);
    }
}

/// Made-up users and a clock that only goes on when told to.
struct World {
    now: Cell<Instant>,
    users: Users,
    /// Who is listed, with the answers to each check and pass.
    listed: BTreeMap<Sid, (Result<u64, Stop>, Outcome)>,
    /// How long each pass takes.
    work: Duration,
}

impl World {
    fn new(numbers: &[u32]) -> Self {
        let usual = |&number| (user(number), (Ok(0), COMPLETE));
        Self {
            now: Cell::new(Instant::now()),
            users: Users::new(),
            listed: numbers.iter().map(usual).collect(),
            work: ms(0),
        }
    }

    fn set(&mut self, number: u32, token: Result<u64, Stop>, outcome: Outcome) {
        self.listed.insert(user(number), (token, outcome));
    }

    fn pass_time(&self, time: Duration) {
        self.now.set(self.now.get() + time);
    }

    /// Gives who was read and how long after this sweep the next user is due.
    fn sweep(&mut self) -> (Vec<Sid>, Option<Duration>) {
        let candidates: Vec<_> = self
            .listed
            .keys()
            .map(|sid| Candidate {
                sid: sid.clone(),
                source: Source::Both,
                access: Ok(()),
            })
            .collect();
        let mut read = Vec::new();
        let checked = check_users(
            &mut self.users,
            &candidates,
            || self.now.get(),
            |sid| self.listed[sid].0,
            |sid, _| {
                read.push(sid.clone());
                self.now.set(self.now.get() + self.work);
                Ok(self.listed[sid].1)
            },
            &mut Raw(|_| {}),
        )
        .expect("nothing stops this");
        assert_eq!(checked.reading, self.work * read.len() as u32);
        let now = self.now.get();
        (read, checked.due.map(|due| due - now))
    }

    /// Panics without the SIDs, because they are not `Debug`.
    fn expect(&mut self, numbers: &[u32], due: Option<Duration>) {
        let (read, next) = self.sweep();
        let expected: Vec<_> = numbers.iter().map(|&number| user(number)).collect();
        assert!(read == expected, "{} users were read", read.len());
        assert_eq!(next, due);
    }
}

#[test]
fn only_users_who_seem_to_have_changed_are_read_again() {
    let mut world = World::new(&[1, 2]);
    world.set(2, Err(MISSING), stopped(MISSING));
    // Everyone is read once, whatever the check says.
    world.expect(&[1, 2], Some(secs(60)));
    world.pass_time(secs(10));
    world.expect(&[], Some(secs(50)));

    world.set(1, Ok(1), COMPLETE);
    world.expect(&[1], Some(secs(50)));
    // This user's profile was loaded.
    world.set(2, Ok(1), COMPLETE);
    world.expect(&[2], Some(secs(900)));

    world.pass_time(secs(900));
    world.expect(&[1, 2], Some(secs(900)));
}

#[test]
fn a_change_during_the_pause_waits_and_counts_only_if_it_lasts() {
    let mut world = World::new(&[1]);
    world.expect(&[1], Some(secs(900)));
    world.pass_time(ms(400));
    world.set(1, Ok(1), COMPLETE);
    world.expect(&[], Some(ms(600)));

    // It was undone. The time when it could have been read causes nothing more.
    world.pass_time(ms(600));
    world.set(1, Ok(0), COMPLETE);
    world.expect(&[], Some(secs(899)));

    world.set(1, Ok(1), COMPLETE);
    world.expect(&[1], Some(secs(900)));
    world.set(1, Ok(2), COMPLETE);
    world.expect(&[], Some(secs(1)));
    world.pass_time(secs(1));
    world.expect(&[1], Some(secs(900)));
}

#[test]
fn a_user_who_is_listed_again_is_read_again_after_the_pause() {
    let mut world = World::new(&[1, 2]);
    world.work = secs(2);
    world.expect(&[1, 2], Some(secs(898)));

    // A user who is not listed never causes a sweep.
    let first = world.listed.remove(&user(1)).expect("listed");
    world.expect(&[], Some(secs(900)));
    world.listed.insert(user(1), first);
    // The pause after the first pass is over in 18 seconds.
    world.expect(&[], Some(secs(18)));
    world.pass_time(secs(18));
    world.expect(&[1], Some(secs(880)));

    // Nothing is kept for long.
    world.listed.clear();
    world.expect(&[], None);
    assert_eq!(world.users.len(), 1);
    world.pass_time(secs(20));
    world.expect(&[], None);
    assert!(world.users.is_empty());
}

#[test]
fn a_user_who_changes_all_the_time_keeps_nobody_waiting() {
    for outcome in [COMPLETE, stopped(Stop::Changed)] {
        for busy in [1, 2] {
            let quiet = 3 - busy;
            let mut world = World::new(&[1, 2]);
            world.work = secs(10);
            let start = world.now.get();
            let (mut busy_passes, mut changes) = (0, 0);
            while world.now.get() < start + HOUR {
                changes += 1;
                world.set(busy, Ok(changes), outcome);
                world.set(quiet, Ok(changes / 300), COMPLETE);
                let (read, _) = world.sweep();
                busy_passes += read.iter().filter(|sid| **sid == user(busy)).count();
                // A change of the quiet user is always read at once.
                let is_changed = changes == 1 || changes % 300 == 0;
                assert_eq!(read.contains(&user(quiet)), is_changed, "{changes}");
                world.pass_time(secs(1));
            }
            // Each takes 10 seconds and is followed by a pause of 100.
            assert!((25..=33).contains(&busy_passes), "{busy_passes}");
        }
    }
}

#[test]
fn stopping_or_failing_during_a_check_reads_nobody_else() {
    for stop in [Stop::Cancelled, Stop::Watch(ERROR_ACCESS_DENIED)] {
        let candidates = [1, 2].map(|number| Candidate {
            sid: user(number),
            source: Source::Both,
            access: Ok(()),
        });
        let checks = Cell::new(0);
        let result = check_users(
            &mut Users::new(),
            &candidates,
            Instant::now,
            |_| {
                checks.set(checks.get() + 1);
                Err(stop)
            },
            |_, _| unreachable!(),
            &mut Raw(|_| {}),
        );
        assert_eq!((result.err(), checks.get()), (Some(stop), 1));
    }
}

/// Two users, although one list could not be read.
fn discovery() -> Discovery {
    Discovery {
        candidates: [1, 2]
            .map(|number| Candidate {
                sid: user(number),
                source: Source::UsersOnly,
                access: Ok(()),
            })
            .into(),
        profile_list: Err(ListFailure::Changed),
        users: Ok(()),
    }
}

/// Both users have a registration with the same name.
fn read_one(sid: &Sid, visit: Visit) -> Outcome {
    let registration = Registration {
        scope: Scope::User(sid.clone()),
        key_name: utf16("name"),
        observed_at: SystemTime::now(),
        values: Ok(values(Value::Absent)),
    };
    match visit(registration) {
        Continue(()) => COMPLETE,
        _ => stopped(Stop::Cancelled),
    }
}

#[test]
fn nothing_is_found_or_read_if_stopped_before() {
    let monitor = UserMonitor::new().expect("create monitor");
    let stop = monitor.stop_handle();
    stop.stop().expect("stop");
    assert_eq!(monitor.run(|_| unreachable!()), Ok(()));
    // The handle can outlive the monitor.
    stop.stop().expect("stop after the end");
}

#[test]
fn stopping_from_any_event_starts_no_other_pass() {
    // The event to stop at, counted from 0, and everything that comes.
    for (at, expected) in [
        (0, "d"),
        (1, "d1x"),
        (2, "d1rx"),
        (3, "d1re"),
        (4, "d1re2x"),
        (5, "d1re2rx"),
        (6, "d1re2re"),
    ] {
        let monitor = UserMonitor::new().expect("create monitor");
        let stop = &monitor.stop;
        let events = RefCell::new(String::new());
        let number = |sid: &Sid| if *sid == user(1) { '1' } else { '2' };
        let current = Cell::new('0');
        let result = monitor_users(
            stop,
            // Users are read even if changes cannot be noticed.
            || Err(ERROR_ACCESS_DENIED),
            discovery,
            |_| go_on(stop.is_set()).map(|()| 0),
            read_one,
            &mut Raw(|event| {
                let kind = match event {
                    UserEvent::Discovery(found, watch) => {
                        assert_eq!(watch, Err(ERROR_ACCESS_DENIED));
                        assert_eq!(found.profile_list, Err(ListFailure::Changed));
                        assert_eq!(found.candidates.len(), 2);
                        'd'
                    }
                    UserEvent::Begin(sid) => {
                        current.set(number(&sid));
                        current.get()
                    }
                    UserEvent::Registration(registration) => {
                        let Scope::User(sid) = registration.scope else {
                            panic!("wrong scope");
                        };
                        assert_eq!(number(&sid), current.get());
                        'r'
                    }
                    UserEvent::End(sid, outcome) => {
                        assert_eq!(number(&sid), current.get());
                        if outcome == COMPLETE {
                            'e'
                        } else {
                            assert_eq!(outcome, stopped(Stop::Cancelled));
                            'x'
                        }
                    }
                };
                let mut events = events.borrow_mut();
                if events.len() == at {
                    stop.set().expect("stop");
                }
                events.push(kind);
            }),
        );
        assert_eq!((result, events.into_inner().as_str()), (Ok(()), expected));
    }
}

#[test]
fn another_thread_can_stop_an_idle_monitor() {
    let monitor = UserMonitor::new().expect("create monitor");
    let stop = monitor.stop_handle();
    let (send_end, ends) = channel();
    let (send_result, result) = channel();
    thread::spawn(move || {
        let returned = monitor_users(
            &monitor.stop,
            || sys::connect_users().and_then(Key::watch),
            discovery,
            |_| Ok(0),
            read_one,
            &mut Raw(|event| match event {
                UserEvent::Discovery(_, watch) => assert_eq!(watch, Ok(())),
                UserEvent::End(..) => send_end.send(()).expect("test is running"),
                _ => {}
            }),
        );
        // Fails only if the test is over.
        let _ = send_result.send(returned);
    });
    for _ in 0..2 {
        ends.recv_timeout(PATIENCE).expect("a pass ends");
    }
    stop.stop().expect("stop");
    assert_eq!(result.recv_timeout(PATIENCE), Ok(Ok(())));
}

/// Other tests run at the same time and use some handles, but far fewer than this
/// would leak.
#[test]
fn the_list_of_users_is_watched_with_a_handle_of_its_own() {
    let before = handle_count();
    for round in 0..500 {
        let key = sys::connect_users().expect("open HKEY_USERS");
        let watched = if round % 2 == 0 {
            key.watch()
        } else {
            key.watch_names()
        };
        drop(watched.expect("watch HKEY_USERS"));
    }
    let after = handle_count();
    assert!(after < before + 250, "{before} handles became {after}");
    assert!(sys::users().stamp().is_ok(), "the shared key still works");
}

/// Uses a temporary key in place of `HKEY_USERS`, and finds no users.
#[test]
#[ignore = "needs elevation and creates volatile keys in HKLM\\SOFTWARE"]
fn real_keys_that_change_during_a_discovery_cause_another_one_soon() {
    let name = random_name();
    let child = utf16("child");
    let mut fixture = Fixture::new(&name, View::Bits64);
    fixture.add(&child, None, &[]);

    let stop = sys::Event::new().expect("create event");
    let discoveries = Cell::new(0);
    let start = Instant::now();
    // If the change is missed, the sweep after 60 seconds ends this too.
    let result = monitor_users(
        &stop,
        || Ok(open_watched(&["SOFTWARE"], &name, View::Bits64).expect("watch the key")),
        || {
            discoveries.set(discoveries.get() + 1);
            if discoveries.get() == 1 {
                fixture.set_value(&child, "DisplayName", REG_SZ, b"a\0\0\0");
            } else {
                stop.set().expect("stop");
            }
            Discovery {
                candidates: Vec::new(),
                profile_list: Ok(()),
                users: Ok(()),
            }
        },
        |_| unreachable!(),
        |_, _| unreachable!(),
        &mut Raw(|_| {}),
    );
    let elapsed = start.elapsed();
    assert_eq!((result, discoveries.get()), (Ok(()), 2));
    assert!(elapsed < PATIENCE, "{elapsed:?}");
}
