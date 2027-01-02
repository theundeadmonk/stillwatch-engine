//! Tests with made-up users, products and events, and a clock that only goes on when told
//! to. None of them asks Windows Installer or reads a log.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_CONFIGURATION, ERROR_INVALID_HANDLE, ERROR_MOD_NOT_FOUND,
};

use super::{MsiEvent, MsiMonitor, Raw, Visit, monitor_products, pass};
use crate::msi::{Outcome, Product, Property, Scope, Stop};
use crate::sys::{self, Event};
use crate::{Candidate, Discovery, KeyFailure, ListFailure, Sid, Source, utf16};

/// Far more than anything here should take.
const PATIENCE: Duration = secs(30);
const DENIED: Stop = Stop::Enumeration(ERROR_ACCESS_DENIED);

const fn ms(number: u64) -> Duration {
    Duration::from_millis(number)
}

const fn secs(number: u64) -> Duration {
    Duration::from_secs(number)
}

const fn ended(end: Result<(), Stop>) -> Outcome {
    Outcome {
        end,
        has_gaps: false,
    }
}

fn user(number: u32) -> Sid {
    Sid::parse(&utf16(&format!("S-1-5-21-0-0-0-{number}"))).expect("valid SID")
}

/// A user whose profile is not loaded.
fn candidate(number: u32) -> Candidate {
    Candidate {
        sid: user(number),
        source: Source::ProfileListOnly,
        access: Err(KeyFailure::Missing),
    }
}

/// `m` for the machine, or the number of the user with `a` for the managed and `b` for the
/// unmanaged products.
fn name(scope: &Scope) -> String {
    let (sid, kind) = match scope {
        Scope::Machine => return "m".to_owned(),
        Scope::UserManaged(sid) => (sid, 'a'),
        Scope::UserUnmanaged(sid) => (sid, 'b'),
    };
    let number = sid.as_str().rsplit('-').next().expect("has numbers");
    format!("{number}{kind}")
}

fn product(scope: &Scope) -> Product {
    Product {
        scope: scope.clone(),
        code: "{01234567-89AB-CDEF-0123-456789ABCDEF}".to_owned(),
        observed_at: SystemTime::now(),
        raw_state: Property::Text(utf16("5")),
        version_string: Property::Text(utf16("1.0")),
        version: Property::Text(utf16("1")),
    }
}

/// What Windows would answer, and what happened so far.
struct World {
    stop: Event,
    start: Instant,
    now: Cell<Instant>,
    /// What asking for events gives.
    watch: Cell<Result<(), u32>>,
    /// The event of the current watch, if there is one.
    hint: RefCell<Weak<Event>>,
    /// When something is logged while the monitor waits, counted from `start`.
    logs_at: Cell<Option<Duration>>,
    users: RefCell<Vec<u32>>,
    lists: Cell<[Result<(), ListFailure>; 2]>,
    /// How passes over some scopes end. All others reach the end.
    ends: RefCell<Vec<(&'static str, Stop)>>,
    has_gaps: Cell<bool>,
    /// When each sweep began, counted from `start`.
    sweeps: RefCell<Vec<Duration>>,
    /// `w` for a watch, `d` for a discovery and `D` for its event. A pass is its name, `(`,
    /// one `.` for each product and `)`, or `x` if it ended early.
    trace: RefCell<String>,
}

impl World {
    fn new(users: &[u32]) -> Self {
        let start = Instant::now();
        Self {
            stop: Event::new().expect("create event"),
            start,
            now: Cell::new(start),
            watch: Cell::new(Ok(())),
            hint: RefCell::default(),
            logs_at: Cell::new(None),
            users: RefCell::new(users.to_vec()),
            lists: Cell::new([Ok(()); 2]),
            ends: RefCell::default(),
            has_gaps: Cell::new(false),
            sweeps: RefCell::default(),
            trace: RefCell::default(),
        }
    }

    /// Nothing notices this without a watch.
    fn log(&self) {
        if let Some(hint) = self.hint.borrow().upgrade() {
            hint.set().expect("set the hint");
        }
    }

    fn pass_time(&self, time: Duration) {
        self.now.set(self.now.get() + time);
    }

    fn sweep(&self) -> usize {
        self.sweeps.borrow().len()
    }

    fn discover(&self) -> Discovery {
        let [profile_list, users] = self.lists.get();
        Discovery {
            candidates: self.users.borrow().iter().copied().map(candidate).collect(),
            profile_list,
            users,
        }
    }

    /// Every scope has one product, even if the pass then ends early.
    fn read(&self, scope: &Scope, visit: Visit) -> Outcome {
        if visit(product(scope)).is_break() {
            return ended(Err(Stop::Cancelled));
        }
        let ends = self.ends.borrow();
        let end = ends.iter().find(|(early, _)| *early == name(scope));
        Outcome {
            end: end.map_or(Ok(()), |&(_, stop)| Err(stop)),
            has_gaps: self.has_gaps.get(),
        }
    }

    fn wait(&self, hint: Option<&Event>, left: Duration) {
        assert_eq!(hint.is_some(), self.hint.borrow().strong_count() == 1);
        let end = self.now.get() + left;
        let logs_at = self.logs_at.get().map(|time| self.start + time);
        if let Some(time) = logs_at.filter(|&time| time <= end) {
            self.logs_at.set(None);
            self.now.set(time);
            self.log();
        } else {
            self.now.set(end);
        }
    }

    /// Runs until `step` stops it. That gets each new letter of `trace` except names, while
    /// the monitor is still at it.
    fn run(&self, step: impl Fn(char)) -> Result<(), u32> {
        let add = |letter: char| {
            self.trace.borrow_mut().push(letter);
            step(letter);
        };
        let current = RefCell::new(None);
        monitor_products(
            &self.stop,
            || {
                assert_eq!(self.hint.borrow().strong_count(), 0, "two watches");
                let hint = Rc::new(Event::new()?);
                *self.hint.borrow_mut() = Rc::downgrade(&hint);
                let time = self.now.get() - self.start;
                self.sweeps.borrow_mut().push(time);
                add('w');
                self.watch.get().map(|()| hint)
            },
            || {
                add('d');
                self.discover()
            },
            |scope, visit| self.read(scope, visit),
            || self.now.get(),
            |_, hint, left| {
                self.wait(hint, left);
                Ok(())
            },
            &mut Raw(|event| match event {
                MsiEvent::Discovery(found, watch) => {
                    assert!(current.borrow().is_none(), "inside a pass");
                    assert_eq!(watch, self.watch.get());
                    assert_eq!([found.profile_list, found.users], self.lists.get());
                    assert_eq!(found.candidates.len(), self.users.borrow().len());
                    add('D');
                }
                MsiEvent::Begin(scope) => {
                    self.trace.borrow_mut().push_str(&name(&scope));
                    assert!(current.replace(Some(scope)).is_none(), "passes overlap");
                    add('(');
                }
                MsiEvent::Product(product) => {
                    assert!(current.borrow().as_ref() == Some(&product.scope));
                    add('.');
                }
                MsiEvent::End(scope, outcome) => {
                    assert!(current.take() == Some(scope));
                    add(if outcome.end.is_ok() { ')' } else { 'x' });
                }
            }),
        )
    }

    /// Runs this many sweeps and stops at the beginning of the next. Gives when each of
    /// them began. `step` also gets the number of the sweep, counted from 1.
    fn sweeps(&self, count: usize, step: impl Fn(usize, char)) -> Vec<Duration> {
        let result = self.run(|letter| {
            if self.sweep() > count {
                self.stop.set().expect("stop");
            } else {
                step(self.sweep(), letter);
            }
        });
        assert_eq!(result, Ok(()));
        self.sweeps.take()
    }
}

#[test]
fn every_sweep_asks_for_events_first_and_reads_every_scope() {
    let world = World::new(&[1, 2]);
    // One list is only a part, and one scope fails.
    world.lists.set([
        Err(ListFailure::Open(KeyFailure::AccessDenied)),
        Err(ListFailure::Windows(ERROR_BAD_CONFIGURATION)),
    ]);
    world.ends.borrow_mut().push(("1a", DENIED));
    assert_eq!(world.sweeps(2, |_, _| {}), [secs(0), secs(60), secs(120)]);
    let sweep = "wdDm(.)1a(.x1b(.)2a(.)2b(.)";
    assert_eq!(world.trace.take(), format!("{sweep}{sweep}w"));
}

#[test]
fn users_are_read_exactly_while_they_are_listed() {
    let world = World::new(&[1, 2]);
    world.sweeps(4, |sweep, letter| {
        if letter == 'w' {
            let users: &[u32] = [&[1, 2][..], &[2], &[], &[1]][sweep - 1];
            *world.users.borrow_mut() = users.to_vec();
        }
    });
    let expected = [
        "wdDm(.)1a(.)1b(.)2a(.)2b(.)",
        "wdDm(.)2a(.)2b(.)",
        "wdDm(.)",
        "wdDm(.)1a(.)1b(.)",
        "w",
    ];
    assert_eq!(world.trace.take(), expected.concat());
}

#[test]
fn events_at_any_time_during_a_sweep_cause_exactly_one_more() {
    for at in ['w', 'd', 'D', '(', '.', ')'] {
        let world = World::new(&[1]);
        let times = world.sweeps(2, |sweep, letter| {
            if sweep == 1 && letter == at {
                world.log();
                world.log();
            }
        });
        assert_eq!(times, [secs(0), secs(1), secs(61)], "{at}");
    }
}

#[test]
fn events_bring_the_next_sweep_forward_but_never_into_the_pause() {
    // How long the callback takes, when something is logged and when the next sweep begins.
    for (work, logged, next) in [
        (ms(0), None, secs(60)),
        (ms(0), Some(ms(400)), secs(1)),
        (ms(0), Some(ms(900)), ms(1050)),
        (ms(0), Some(secs(30)), ms(30_150)),
        // Waiting for more events never delays the usual sweep.
        (ms(0), Some(ms(59_900)), secs(60)),
        (secs(2), None, secs(62)),
        (secs(2), Some(secs(3)), secs(22)),
        (secs(7), Some(secs(8)), secs(67)),
        (secs(3600), Some(secs(3601)), secs(3660)),
    ] {
        let world = World::new(&[]);
        world.logs_at.set(logged);
        let times = world.sweeps(1, |_, letter| {
            if letter == '.' {
                world.pass_time(work);
            }
        });
        assert_eq!(times, [secs(0), next], "{work:?} {logged:?}");
    }
}

#[test]
fn without_events_everything_is_still_read_until_they_work_again() {
    let world = World::new(&[1]);
    let times = world.sweeps(3, |sweep, letter| {
        if letter == 'w' {
            world.watch.set(match sweep {
                1 => Err(ERROR_ACCESS_DENIED),
                2 => Err(ERROR_MOD_NOT_FOUND),
                _ => Ok(()),
            });
        }
        world.log();
    });
    assert_eq!(times, [secs(0), secs(60), secs(120), secs(121)]);
    let sweep = "wdDm(.)1a(.)1b(.)";
    assert_eq!(world.trace.take(), format!("{}w", sweep.repeat(3)));
}

#[test]
fn only_problems_that_may_go_away_are_retried_early_and_ever_later() {
    let lists = |profile_list, users| [profile_list, users];
    let changed = Err(ListFailure::Changed);
    let failed = Stop::Enumeration(ERROR_BAD_CONFIGURATION);
    let fine = lists(Ok(()), Ok(()));
    let unstable = [
        (fine, Some(Stop::Repeated)),
        (fine, Some(failed)),
        (lists(changed, Ok(())), None),
        (lists(Ok(()), changed), Some(DENIED)),
    ];
    let denied = Err(ListFailure::Open(KeyFailure::AccessDenied));
    let stable = [
        (fine, None),
        (fine, Some(DENIED)),
        (fine, Some(Stop::Load(ERROR_MOD_NOT_FOUND))),
        (fine, Some(Stop::InvalidProduct)),
        (lists(denied, denied), None),
    ];

    let world = World::new(&[1]);
    world.has_gaps.set(true);
    let delays = [1, 2, 4, 8, 16, 32, 60, 60];
    // Each stable sweep also starts the retries over.
    let mut answers = Vec::new();
    let (mut expected, mut time) = (vec![secs(0)], secs(0));
    for quiet in stable {
        let retries = delays.into_iter().zip(unstable.into_iter().cycle());
        for (delay, answer) in retries.chain([(60, quiet)]) {
            answers.push(answer);
            time += secs(delay);
            expected.push(time);
        }
    }
    let times = world.sweeps(answers.len(), |sweep, letter| {
        if letter == 'w' {
            let (lists, stop) = answers[sweep - 1];
            world.lists.set(lists);
            *world.ends.borrow_mut() = stop.map(|stop| ("1b", stop)).into_iter().collect();
        }
    });
    assert_eq!(times, expected);
}

#[test]
fn events_come_before_a_late_retry() {
    let world = World::new(&[]);
    world.ends.borrow_mut().push(("m", Stop::Repeated));
    // The fourth sweep begins after 7 seconds, and the next would after 15.
    world.logs_at.set(Some(secs(10)));
    let times = world.sweeps(5, |_, _| {});
    let expected = [secs(0), secs(1), secs(3), secs(7), ms(10_150), ms(26_150)];
    assert_eq!(times, expected);
}

#[test]
fn stopping_at_any_step_starts_nothing_else() {
    let complete = "wdDm(.)1a(.)1b(.)";
    // Where a pass ends early if it is stopped there.
    for (index, letter) in complete.char_indices() {
        let end = match letter {
            '(' | '.' => "x",
            'w' | 'd' | 'D' | ')' => "",
            // Part of a name.
            _ => continue,
        };
        let world = World::new(&[1]);
        let result = world.run(|_| {
            if world.trace.borrow().len() == index + 1 {
                world.stop.set().expect("stop");
            }
        });
        assert_eq!(result, Ok(()));
        let expected = format!("{}{end}", &complete[..=index]);
        assert_eq!(world.trace.take(), expected);
    }
}

/// Reads up to two products. `answer` is given from the check at `at` on, counted from 0.
/// Gives how many products were visited, how the pass ended and what was returned.
fn pass_with(
    at: u32,
    answer: Result<bool, u32>,
    count: u32,
    end: Result<(), Stop>,
) -> (u32, Outcome, Result<Result<(), Stop>, u32>) {
    let checks = Cell::new(0);
    let (mut begins, mut visited, mut outcome) = (0, 0, None);
    let returned = pass(
        Scope::Machine,
        || {
            let now = checks.replace(checks.get() + 1);
            if now < at { Ok(false) } else { answer }
        },
        |scope, visit| {
            for _ in 0..count {
                if visit(product(scope)).is_break() {
                    return ended(Err(Stop::Cancelled));
                }
            }
            ended(end)
        },
        &mut Raw(|event| {
            assert!(outcome.is_none(), "nothing comes after the end");
            match event {
                MsiEvent::Begin(_) => begins += 1,
                MsiEvent::Product(_) => visited += 1,
                MsiEvent::End(_, found) => outcome = Some(found),
                MsiEvent::Discovery(..) => unreachable!(),
            }
            assert_eq!(begins, 1);
        }),
    );
    (visited, outcome.expect("every pass ends"), returned)
}

#[test]
fn every_pass_ends_however_it_is_stopped() {
    let cancelled = Err(Stop::Cancelled);
    for answer in [Ok(true), Err(ERROR_INVALID_HANDLE)] {
        let returned = |end| answer.map(|_| end);
        // Right after the beginning, before and after each of two, and at the end.
        for (at, count, visited) in [
            (0, 2, 0),
            (1, 2, 0),
            (2, 2, 1),
            (3, 2, 1),
            (4, 2, 2),
            (5, 2, 2),
            (0, 0, 0),
            (1, 0, 0),
        ] {
            let expected = (visited, ended(cancelled), returned(cancelled));
            assert_eq!(pass_with(at, answer, count, Ok(())), expected, "{at}");
        }
        // What went wrong before stays visible.
        let expected = (0, ended(Err(DENIED)), returned(Err(DENIED)));
        assert_eq!(pass_with(1, answer, 0, Err(DENIED)), expected);
    }
    for end in [Ok(()), Err(Stop::Repeated)] {
        let expected = (2, ended(end), Ok(end));
        assert_eq!(pass_with(u32::MAX, Ok(true), 2, end), expected);
    }
}

#[test]
fn a_failed_wait_ends_the_monitor() {
    let world = World::new(&[]);
    let result = monitor_products(
        &world.stop,
        || Err::<Rc<Event>, _>(ERROR_ACCESS_DENIED),
        || world.discover(),
        |scope, visit| world.read(scope, visit),
        || world.now.get(),
        |_, hint, left| {
            assert!(hint.is_none());
            assert_eq!(left, secs(60));
            Err(ERROR_INVALID_HANDLE)
        },
        &mut Raw(|_| {}),
    );
    assert_eq!(result, Err(ERROR_INVALID_HANDLE));
}

#[test]
fn nothing_is_found_or_read_if_stopped_before() {
    let monitor = MsiMonitor::new().expect("create monitor");
    let stop = monitor.stop_handle();
    stop.stop().expect("stop");
    assert_eq!(monitor.run(|_| unreachable!()), Ok(()));
    // The handle can outlive the monitor.
    stop.stop().expect("stop after the end");
}

/// This is the only test here that really waits, but only until it is stopped.
#[test]
fn another_thread_can_stop_an_idle_monitor() {
    let monitor = MsiMonitor::new().expect("create monitor");
    let stop = monitor.stop_handle();
    let (send_end, ends) = channel();
    let (send_result, result) = channel();
    thread::spawn(move || {
        let returned = monitor_products(
            &monitor.stop,
            || Event::new().map(Arc::new),
            || Discovery {
                candidates: Vec::new(),
                profile_list: Ok(()),
                users: Ok(()),
            },
            |_, _| ended(Ok(())),
            Instant::now,
            |stop, hint, left| sys::wait(stop, hint, left),
            &mut Raw(|event| {
                if let MsiEvent::End(..) = event {
                    send_end.send(()).expect("test is running");
                }
            }),
        );
        // Fails only if the test is over.
        let _ = send_result.send(returned);
    });
    ends.recv_timeout(PATIENCE).expect("a pass ends");
    stop.stop().expect("stop");
    assert_eq!(result.recv_timeout(PATIENCE), Ok(Ok(())));
}
