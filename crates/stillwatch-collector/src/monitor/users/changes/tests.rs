//! Tests of whole sweeps with made-up users, a made-up clock and made-up answers, and of
//! the Windows calls with keys that every system has. None of them opens a profile. The
//! test that creates keys is ignored by default.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE};

use super::{System, Tracker, UserGap, UserUpdate, is_loss, look_up, tracker};
use crate::monitor::changes::{ChangeKind, GapKind, LIST_COST, Presence, ROW_COST};
use crate::monitor::tests::{only_version, version};
use crate::monitor::users::{
    Raw, UserEvent, UserMonitor, UserVisitor, Users, go_on, monitor_users, sweep,
};
use crate::monitor::{StopHandle, Visit};
use crate::sys::fixture::{Fixture, random_name};
use crate::sys::{self, Key};
use crate::tests::{COMPLETE, stopped};
use crate::{
    Candidate, Discovery, KeyFailure, ListFailure, Outcome, Registration, Scope, Sid, Source, Stop,
    VALUE_NAMES, Value, View, utf16,
};

const PLENTY: usize = 1024 * 1024;
const CODE: u32 = ERROR_INVALID_HANDLE;
const DENIED: KeyFailure = KeyFailure::AccessDenied;
const GONE: Stop = Stop::Profile(KeyFailure::Missing);
const NO_LIST: Stop = Stop::Uninstall(KeyFailure::Missing);
const UNLOADED: Stop = Stop::Enumeration(1018);

fn user(number: u32) -> Sid {
    Sid::parse(&utf16(&format!("S-1-5-21-0-0-0-{number}"))).expect("valid SID")
}

fn number(sid: &Sid) -> &str {
    sid.as_str().rsplit('-').next().expect("has a last number")
}

fn text(name: &[u16]) -> String {
    String::from_utf16(name).expect("valid test name")
}

/// What one made-up user gives.
#[derive(Clone)]
struct Profile {
    source: Source,
    access: Result<(), KeyFailure>,
    token: Result<u64, Stop>,
    entries: Vec<(String, String)>,
    /// How each pass ends.
    end: Result<(), Stop>,
}

/// Something that happens to the world.
type Act = fn(&World);

/// Made-up answers. Times are in seconds since the start.
struct World {
    start: Instant,
    now: Cell<u64>,
    /// How long each pass takes.
    work: Cell<u64>,
    profiles: RefCell<BTreeMap<Sid, Profile>>,
    users: Cell<Result<(), ListFailure>>,
    profile_list: Cell<Result<(), ListFailure>>,
    presence: Cell<Presence>,
    /// Whether the last guard is set.
    guard: RefCell<Rc<Cell<Result<bool, u32>>>>,
    arm: Cell<Result<(), u32>>,
    arms: Cell<u32>,
    stop: Cell<Result<bool, u32>>,
    /// Set once this many lines were written.
    stop_after: Cell<Option<(usize, Result<bool, u32>)>>,
    /// Done once this line was written.
    then: RefCell<Option<(&'static str, Act)>>,
    /// Everything that was given or looked up. The names here are never private.
    lines: RefCell<Vec<String>>,
}

impl World {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            now: Cell::new(0),
            work: Cell::new(0),
            profiles: RefCell::default(),
            users: Cell::new(Ok(())),
            profile_list: Cell::new(Ok(())),
            presence: Cell::new(Presence::Missing),
            guard: RefCell::new(Rc::new(Cell::new(Ok(false)))),
            arm: Cell::new(Ok(())),
            arms: Cell::new(0),
            stop: Cell::new(Ok(false)),
            stop_after: Cell::new(None),
            then: RefCell::default(),
            lines: RefCell::default(),
        }
    }

    /// Lists the user with these entries, which the hint shows, and nothing wrong.
    fn set(&self, number: u32, entries: &[(&str, &str)]) {
        let mut profiles = self.profiles.borrow_mut();
        let old = profiles.get(&user(number)).map(|profile| profile.token);
        let profile = Profile {
            source: Source::Both,
            access: Ok(()),
            token: Ok(old.and_then(Result::ok).unwrap_or(0) + 1),
            entries: entries
                .iter()
                .map(|(name, version)| (name.to_string(), version.to_string()))
                .collect(),
            end: Ok(()),
        };
        profiles.insert(user(number), profile);
    }

    fn change(&self, number: u32, change: impl FnOnce(&mut Profile)) {
        let mut profiles = self.profiles.borrow_mut();
        change(profiles.get_mut(&user(number)).expect("is set"));
    }

    /// The list and everything that reaches it fails like this.
    fn fail(&self, number: u32, stop: Stop) {
        self.change(number, |profile| {
            profile.token = Err(stop);
            profile.end = Err(stop);
        });
    }

    /// Another profile is reported.
    fn signal(&self) {
        self.guard.borrow().set(Ok(true));
    }

    fn at(&self) -> Instant {
        self.start + Duration::from_secs(self.now.get())
    }

    fn write(&self, line: String) {
        let then = self.then.borrow().filter(|(at, _)| *at == line);
        self.lines.borrow_mut().push(line);
        if let Some((_, then)) = then {
            self.then.take();
            then(self);
        }
        if let Some((left, answer)) = self.stop_after.get() {
            if left == 1 {
                self.stop.set(answer);
            }
            self.stop_after
                .set(left.checked_sub(1).map(|left| (left, answer)));
        }
    }

    fn discover(&self) -> Discovery {
        let profiles = self.profiles.borrow();
        let candidate = |(sid, profile): (&Sid, &Profile)| Candidate {
            sid: sid.clone(),
            source: profile.source,
            access: profile.access,
        };
        Discovery {
            candidates: profiles.iter().map(candidate).collect(),
            profile_list: self.profile_list.get(),
            users: self.users.get(),
        }
    }

    fn read(&self, sid: &Sid, visit: Visit) -> Outcome {
        self.now.set(self.now.get() + self.work.get());
        let profile = self.profiles.borrow()[sid].clone();
        for (name, text) in profile.entries {
            let values = if text.is_empty() {
                Ok(VALUE_NAMES.map(|_| Value::Absent))
            } else {
                only_version(&version(&text))
            };
            let registration = Registration {
                scope: Scope::User(sid.clone()),
                key_name: utf16(&name),
                observed_at: SystemTime::now(),
                values,
            };
            if visit(registration).is_break() {
                return stopped(Stop::Cancelled);
            }
        }
        Outcome {
            end: profile.end,
            ..COMPLETE
        }
    }

    fn compared(&self, budget: usize) -> Run<'_, impl UserVisitor> {
        let visit = |update| self.write(describe(update));
        self.run(Tracker::new(self, budget, visit))
    }

    fn run<V: UserVisitor>(&self, visitor: V) -> Run<'_, V> {
        Run {
            world: self,
            users: Users::new(),
            visitor,
            due: None,
        }
    }
}

impl System for &World {
    type Guard = Rc<Cell<Result<bool, u32>>>;

    fn now(&self) -> Instant {
        self.at()
    }

    fn is_stopped(&self) -> Result<bool, u32> {
        self.stop.get()
    }

    fn look_up(&self, sid: &Sid, name: &[u16]) -> Presence {
        self.write(format!("look {} {}", number(sid), text(name)));
        self.presence.get()
    }

    fn arm(&self) -> Result<Self::Guard, u32> {
        self.arms.set(self.arms.get() + 1);
        self.arm.get()?;
        let guard = Rc::new(Cell::new(Ok(false)));
        self.guard.replace(Rc::clone(&guard));
        Ok(guard)
    }

    fn is_set(&self, guard: &Self::Guard) -> Result<bool, u32> {
        guard.get()
    }
}

fn describe(update: UserUpdate) -> String {
    match update {
        UserUpdate::Raw(UserEvent::Discovery(..)) => "found".to_owned(),
        UserUpdate::Raw(UserEvent::Begin(sid)) => format!("begin {}", number(&sid)),
        UserUpdate::Raw(UserEvent::Registration(found)) => {
            format!("raw {}", text(&found.key_name))
        }
        UserUpdate::Raw(UserEvent::End(sid, _)) => format!("end {}", number(&sid)),
        UserUpdate::Change(change) => {
            let (sid, name) = (number(&change.sid), text(&change.key_name));
            match change.kind {
                ChangeKind::Added => format!("{sid} +{name}"),
                ChangeKind::Removed => format!("{sid} -{name}"),
                ChangeKind::VersionChanged {
                    previous,
                    current,
                    direction,
                } => {
                    let (previous, current) = (text(&previous), text(&current));
                    format!("{sid} {name}: {previous} to {current}, {direction:?}")
                }
            }
        }
        UserUpdate::Gap(UserGap::List { sid, kind }) => {
            let sid = number(&sid);
            match kind {
                GapKind::Budget { forgotten } => format!("{sid} budget {forgotten}"),
                GapKind::Names => format!("{sid} names"),
                GapKind::Version { key_name } => format!("{sid} version {}", text(&key_name)),
                GapKind::Removal { key_name } => format!("{sid} removal {}", text(&key_name)),
            }
        }
        UserUpdate::Gap(UserGap::CoverageRestarted {
            sid,
            new,
            unmatched,
        }) => {
            format!("{} restarted {new} {unmatched}", number(&sid))
        }
        UserUpdate::Gap(UserGap::Forgotten { sid, unconfirmed }) => {
            format!("{} forgotten {unconfirmed}", number(&sid))
        }
        UserUpdate::Gap(UserGap::Unguarded { code }) => format!("unguarded {code}"),
    }
}

/// The real sweeps and schedule in a made-up world.
struct Run<'a, V> {
    world: &'a World,
    users: Users,
    visitor: V,
    /// When the first user is due after the last sweep.
    due: Option<u64>,
}

impl<V: UserVisitor> Run<'_, V> {
    fn sweep(&mut self, seconds: u64) -> Result<Vec<String>, Stop> {
        let world = self.world;
        world.now.set(seconds);
        let checked = sweep(
            &mut self.users,
            || (world.discover(), Ok(())),
            || world.stop.get(),
            || world.at(),
            |sid| go_on(world.stop.get()).and(world.profiles.borrow()[sid].token),
            |sid, visit| world.read(sid, visit),
            &mut self.visitor,
        )?;
        self.due = checked.due.map(|due| (due - world.start).as_secs());
        Ok(world.lines.take())
    }

    /// Sweeps once at this time. Gives who was read, then what was found out.
    fn at(&mut self, seconds: u64) -> String {
        let lines = self.sweep(seconds).expect("nothing stops this");
        assert_eq!(lines[0], "found");
        let is_shown = |line: &&String| {
            !["found", "begin", "raw"]
                .iter()
                .any(|kind| line.starts_with(kind))
        };
        let shown: Vec<_> = lines.iter().filter(is_shown).cloned().collect();
        shown.join("; ")
    }
}

#[test]
fn users_with_the_same_entry_have_nothing_in_common() {
    let world = World::new();
    world.set(1, &[("a", "1")]);
    world.set(2, &[("a", "1"), ("b", "")]);
    let mut run = world.compared(PLENTY);
    assert_eq!(run.at(0), "end 1; end 2");
    assert_eq!(run.at(5), "");

    world.set(1, &[("A", "2"), ("new", "")]);
    assert_eq!(run.at(10), "end 1; 1 A: 1 to 2, Higher; 1 +new");
    world.set(2, &[("b", "")]);
    assert_eq!(run.at(20), "end 2");
    assert_eq!(run.due, Some(80));
    world.set(1, &[("A", "1"), ("new", "")]);
    assert_eq!(run.at(30), "end 1; 1 A: 2 to 1, Lower");
    // Only the user with the missing entry is read for it.
    assert_eq!(run.at(80), "end 2; look 2 a; 2 -a");
    assert_eq!(run.due, Some(930));
}

#[test]
fn a_removal_needs_two_passes_30_seconds_apart_and_a_burst_delays_nothing() {
    // The pass that first misses it ends at 32, and only the beginning of the next counts.
    for (began, is_confirmed) in [(61, false), (62, true), (500, true)] {
        let world = World::new();
        let mut run = world.compared(PLENTY);
        world.set(1, &[("a", "1")]);
        run.at(0);
        world.work.set(2);
        world.set(1, &[]);
        run.at(30);
        assert_eq!(run.due, Some(92));
        world.set(1, &[("b", "")]);
        if is_confirmed {
            assert_eq!(run.at(began), "end 1; look 1 a; 1 -a; 1 +b");
        } else {
            assert_eq!(run.at(began), "end 1; 1 +b");
            assert_eq!(run.due, Some(92));
        }
    }

    let world = World::new();
    let mut run = world.compared(PLENTY);
    world.set(1, &[("a", "1")]);
    run.at(0);
    for seconds in 10..40 {
        world.set(1, &[]);
        assert_eq!(run.at(seconds), "end 1");
        assert_eq!(run.due, Some(70));
    }
    assert_eq!(run.at(70), "end 1; look 1 a; 1 -a");

    // The pause after a slow pass comes first.
    world.set(1, &[("a", "")]);
    run.at(80);
    world.work.set(10);
    world.set(1, &[]);
    run.at(90);
    assert_eq!(run.due, Some(200));
}

#[test]
fn profiles_that_are_loaded_all_the_time_only_cost_a_part_of_it() {
    let world = World::new();
    world.set(1, &[("a", ""), ("b", "")]);
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.work.set(2);
    world.set(1, &[("b", "")]);
    let mut lines = Vec::new();
    while world.now.get() < 3600 {
        world.signal();
        let seen = run.at(world.now.get() + 1);
        lines.extend((!seen.is_empty()).then_some(seen));
    }
    // Each pass takes 2 seconds and is followed by a pause of 20.
    assert!((150..=165).contains(&lines.len()), "{}", lines.len());
    // What is gone is only counted.
    assert_eq!(lines.remove(0), "end 1; 1 restarted 0 1");
    assert!(lines.iter().all(|line| line == "end 1"));
}

#[test]
fn an_entry_that_is_soon_back_was_never_removed() {
    let world = World::new();
    world.set(1, &[("a", "1")]);
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.set(1, &[]);
    run.at(10);
    world.set(1, &[("a", "2")]);
    assert_eq!(run.at(15), "end 1; 1 a: 1 to 2, Higher");
    // The time starts again.
    world.set(1, &[]);
    assert_eq!(run.at(50), "end 1");
    assert_eq!(run.due, Some(110));
    // This time only the look at the key finds it.
    world.presence.set(Presence::Present);
    assert_eq!(run.at(110), "end 1; look 1 a");
    world.set(1, &[("a", "2")]);
    assert_eq!(run.at(120), "end 1");
}

/// A profile that was away, in every way in which that can show.
fn losses() -> [(&'static str, Act); 8] {
    [
        ("no access", |world| {
            world.change(1, |profile| profile.access = Err(DENIED));
        }),
        ("only in the profile list", |world| {
            world.change(1, |profile| profile.source = Source::ProfileListOnly);
        }),
        ("not listed", |world| {
            world.profile_list.set(Err(ListFailure::Changed));
            world.profiles.borrow_mut().clear();
        }),
        ("no profile", |world| world.fail(1, GONE)),
        ("no parent", |world| {
            world.fail(1, Stop::Ancestor(KeyFailure::Missing));
        }),
        ("no access to the list", |world| {
            world.fail(1, Stop::Uninstall(DENIED));
        }),
        ("deleted list", |world| {
            world.fail(1, Stop::Uninstall(KeyFailure::Deleted));
        }),
        ("unloaded", |world| world.fail(1, UNLOADED)),
    ]
}

#[test]
fn a_loss_during_the_pause_is_remembered_even_if_all_looks_as_before() {
    for (what, lose) in losses() {
        for (entries, expected) in [
            (&[("a", "1"), ("b", "1")][..], "end 1"),
            (&[("b", "1"), ("c", "")], "end 1; 1 restarted 1 1"),
            // The gap comes before the versions.
            (
                &[("a", "2"), ("c", "")],
                "end 1; 1 restarted 1 1; 1 a: 1 to 2, Higher",
            ),
            (&[("a", "1"), ("b", "0")], "end 1; 1 b: 1 to 0, Lower"),
        ] {
            let world = World::new();
            world.set(1, &[("a", "1"), ("b", "1")]);
            let mut run = world.compared(PLENTY);
            world.work.set(2);
            run.at(0);
            let usual = world.profiles.borrow().clone();

            lose(&world);
            // The pause ends at 22.
            assert_eq!(run.at(5), "", "{what}");
            world.profile_list.set(Ok(()));
            world.profiles.replace(usual);
            world.change(1, |profile| {
                profile.entries = entries
                    .iter()
                    .map(|(name, version)| (name.to_string(), version.to_string()))
                    .collect();
            });
            assert_eq!(run.at(10), "", "{what}");
            assert_eq!(run.due, Some(22), "{what}");
            assert_eq!(run.at(22), expected, "{what}");
            // That was all, and from now on it is as usual.
            assert_eq!(run.at(50), "", "{what}");
            world.set(1, &[("a", "1"), ("b", "1"), ("c", ""), ("d", "")]);
            assert!(run.at(60).contains("1 +d"), "{what}");
        }
    }
}

#[test]
fn a_profile_that_stays_away_is_not_read_more_often() {
    for stop in [GONE, Stop::Uninstall(DENIED)] {
        let world = World::new();
        world.set(1, &[("a", "1")]);
        world.set(2, &[]);
        world.fail(2, GONE);
        let mut run = world.compared(PLENTY);
        assert_eq!(run.at(0), "end 1; end 2");
        world.fail(1, stop);
        assert_eq!(run.at(10), "end 1");
        for seconds in [12, 20, 40, 59] {
            assert_eq!(run.at(seconds), "");
        }
        assert_eq!(run.at(60), "end 2");
        assert_eq!(run.at(70), "end 1");
        world.set(1, &[]);
        assert_eq!(run.at(80), "end 1; 1 restarted 0 1");
    }
}

#[test]
fn a_loss_during_a_pass_causes_one_more_even_if_all_looks_as_before() {
    let world = World::new();
    world.set(1, &[("a", "1")]);
    let mut run = world.compared(PLENTY);
    run.at(0);
    // The look before the pass notices nothing.
    world.set(1, &[("b", "1")]);
    world.change(1, |profile| profile.end = Err(GONE));
    assert_eq!(run.at(10), "end 1");
    assert_eq!(run.due, Some(11));
    world.change(1, |profile| profile.end = Ok(()));
    assert_eq!(run.at(11), "end 1; 1 restarted 1 1");
    assert_eq!(run.due, Some(911));

    // If it goes on, only the first one is special.
    world.set(1, &[("b", "1")]);
    world.change(1, |profile| profile.end = Err(GONE));
    assert_eq!(run.at(20), "end 1");
    assert_eq!(run.at(21), "end 1");
    assert_eq!(run.due, Some(81));
    assert_eq!(run.at(30), "");
}

#[test]
fn nothing_between_two_passes_may_be_in_doubt() {
    // What happens at 20, and what the pass at 70 then shows. Losing the profile starts
    // the list over, and anything else only the time.
    let restarted = "end 1; 1 restarted 0 1";
    for (stop, expected) in [
        (GONE, restarted),
        (UNLOADED, restarted),
        (Stop::Uninstall(DENIED), restarted),
        (Stop::Changed, "end 1"),
        (Stop::Enumeration(ERROR_ACCESS_DENIED), "end 1"),
        (NO_LIST, "end 1"),
    ] {
        for is_only_a_look in [false, true] {
            let world = World::new();
            world.set(1, &[("a", ""), ("b", "")]);
            let mut run = world.compared(PLENTY);
            run.at(0);
            world.set(1, &[("b", "")]);
            assert_eq!(run.at(10), "end 1");
            assert_eq!(run.due, Some(70));

            world.fail(1, stop);
            if is_only_a_look {
                // During a pass over the same list.
                world.change(1, |profile| profile.end = Ok(()));
                let seen = run.at(70);
                assert_eq!(seen, expected, "{stop:?}");
            } else {
                assert_eq!(run.at(20), "end 1", "{stop:?}");
                world.set(1, &[("b", "")]);
                assert_eq!(run.at(70), expected, "{stop:?}");
            }
            if expected == "end 1" {
                world.set(1, &[("b", "")]);
                assert_eq!(run.at(130), "end 1; look 1 a; 1 -a", "{stop:?}");
            }
        }
    }
}

#[test]
fn what_the_exact_look_finds_decides_about_the_others() {
    for (presence, expected, due, next) in [
        (Presence::Missing, "look 1 a; 1 -a; look 1 b; 1 -b", 970, ""),
        // This tells nothing about the other one.
        (
            Presence::Unknown,
            "look 1 a; 1 removal a; look 1 b; 1 removal b",
            970,
            "",
        ),
        // The time starts again for both, but only the other one hurries.
        (Presence::NoList, "look 1 a; 1 removal a", 970, ""),
        // The profile is gone, so it is read once more.
        (Presence::Lost, "look 1 a", 71, "1 restarted 0 2"),
    ] {
        let world = World::new();
        world.set(1, &[("a", ""), ("b", ""), ("c", "")]);
        let mut run = world.compared(PLENTY);
        run.at(0);
        world.set(1, &[("c", "")]);
        run.at(10);
        world.presence.set(presence);
        // Even then, what is there counts.
        world.set(1, &[("c", "1"), ("d", "")]);
        let seen = run.at(70);
        assert_eq!(seen, format!("end 1; {expected}; 1 +d"), "{presence:?}");
        assert_eq!(run.due, Some(due), "{presence:?}");
        world.presence.set(Presence::Missing);
        if presence == Presence::Lost {
            assert_eq!(run.at(71), format!("end 1; {next}"));
            assert_eq!(run.due, Some(971));
        } else if presence == Presence::NoList {
            world.set(1, &[("c", "1"), ("d", "1")]);
            assert_eq!(run.at(80), "end 1");
            assert_eq!(run.due, Some(140));
            assert_eq!(run.at(140), "end 1; look 1 a; 1 -a; look 1 b; 1 -b");
        } else {
            assert_eq!(run.at(80), "");
        }
    }
}

#[test]
fn a_removal_that_cannot_be_confirmed_hurries_once() {
    let world = World::new();
    world.set(1, &[("a", "")]);
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.set(1, &[]);
    world.presence.set(Presence::Unknown);
    run.at(10);
    assert_eq!(run.at(70), "end 1; look 1 a; 1 removal a");
    // It is checked again, but only in passes that come anyway. It is no news then.
    assert_eq!(run.due, Some(970));
    assert_eq!(run.at(970), "end 1");
    assert_eq!(run.due, Some(1870));
    assert_eq!(run.at(1870), "end 1; look 1 a");
    world.presence.set(Presence::Missing);
    assert_eq!(run.at(2770), "end 1");
    assert_eq!(run.at(3670), "end 1; look 1 a; 1 -a");
}

#[test]
fn a_name_that_cannot_be_looked_up_is_never_removed() {
    let world = World::new();
    world.set(1, &[("a\0b", ""), (r"a\b", "")]);
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.set(1, &[]);
    run.at(10);
    let seen = run.at(70);
    assert_eq!(seen, "end 1; 1 removal a\0b; 1 removal a\\b");
}

#[test]
fn a_missing_list_is_empty_only_if_nothing_was_ever_there() {
    // How the first pass ends, and what the first entry is after that.
    for (stop, expected) in [
        (NO_LIST, "end 1; 1 +a"),
        (GONE, "end 1"),
        (Stop::Ancestor(KeyFailure::Missing), "end 1"),
        (Stop::Uninstall(DENIED), "end 1"),
    ] {
        for (budget, expected) in [(PLENTY, expected), (0, "end 1; 1 budget 0")] {
            let world = World::new();
            world.set(1, &[]);
            world.fail(1, stop);
            let mut run = world.compared(budget);
            assert_eq!(run.at(0), "end 1");
            world.set(1, &[("a", "")]);
            assert_eq!(run.at(10), expected, "{stop:?}");
        }
    }

    // An entry was seen, although the list was not read to its end.
    let world = World::new();
    world.set(1, &[("a", "")]);
    world.change(1, |profile| profile.end = Err(Stop::Changed));
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.set(1, &[]);
    world.fail(1, NO_LIST);
    assert_eq!(run.at(10), "end 1");
    world.set(1, &[("a", "")]);
    assert_eq!(run.at(20), "end 1");

    // An empty list is still empty after the profile was away.
    let world = World::new();
    world.set(1, &[]);
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.fail(1, GONE);
    run.at(10);
    world.fail(1, NO_LIST);
    assert_eq!(run.at(20), "end 1");
    world.set(1, &[("a", "")]);
    assert_eq!(run.at(30), "end 1; 1 +a");
}

#[test]
fn a_missing_list_keeps_what_is_known_and_what_is_in_doubt() {
    // Whether the profile may have been replaced before, during or after that.
    for swapped in [None, Some(10), Some(20), Some(30)] {
        let world = World::new();
        world.set(1, &[("a", "")]);
        let mut run = world.compared(PLENTY);
        run.at(0);
        let swap = |seconds| {
            if swapped == Some(seconds) {
                world.signal();
            }
        };
        swap(10);
        world.fail(1, NO_LIST);
        assert_eq!(run.at(10), "end 1");
        swap(20);
        run.at(20);
        swap(30);
        world.set(1, &[("b", "")]);
        if swapped.is_some() {
            assert_eq!(run.at(30), "end 1; 1 restarted 1 1", "{swapped:?}");
            assert_eq!(run.due, Some(930));
        } else {
            assert_eq!(run.at(30), "end 1; 1 +b");
            assert_eq!(run.due, Some(90));
            assert_eq!(run.at(90), "end 1; look 1 a; 1 -a");
        }
    }
}

#[test]
fn a_first_list_waits_until_all_users_could_be_listed() {
    let world = World::new();
    world.set(1, &[("a", "")]);
    world.set(2, &[]);
    world.fail(2, NO_LIST);
    world.users.set(Err(ListFailure::Changed));
    let mut run = world.compared(PLENTY);
    assert_eq!(run.at(0), "end 1; end 2");
    // It does not help to read them again before.
    for seconds in [5, 10, 20] {
        assert_eq!(run.at(seconds), "");
    }
    world.users.set(Ok(()));
    assert_eq!(run.at(30), "end 1; end 2");
    assert_eq!(run.at(35), "");
    world.set(1, &[("a", ""), ("b", "")]);
    world.set(2, &[("c", "")]);
    assert_eq!(run.at(40), "end 1; 1 +b; end 2; 2 +c");

    // A missing list was not taken for an empty one either.
    let world = World::new();
    world.set(1, &[]);
    world.fail(1, NO_LIST);
    world.users.set(Err(ListFailure::Changed));
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.users.set(Ok(()));
    world.set(1, &[("a", "")]);
    assert_eq!(run.at(10), "end 1");
}

#[test]
fn while_users_cannot_be_listed_only_what_is_there_counts() {
    let world = World::new();
    world.set(1, &[("a", "1"), ("b", ""), ("c", "")]);
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.set(1, &[("a", "1"), ("c", "")]);
    run.at(10);
    assert_eq!(run.due, Some(70));

    // This is late enough to confirm that `b` is missing.
    world.users.set(Err(ListFailure::Windows(CODE)));
    world.set(1, &[("a", "2"), ("d", "")]);
    assert_eq!(run.at(70), "end 1; 1 a: 1 to 2, Higher; 1 +d");
    assert_eq!(run.due, Some(970));
    assert_eq!(run.at(80), "");
    // It is read once more, and the time starts again.
    world.users.set(Ok(()));
    assert_eq!(run.at(90), "end 1");
    assert_eq!(run.due, Some(150));
    assert_eq!(run.at(100), "");
    // A failure without a pass does the same.
    world.users.set(Err(ListFailure::Changed));
    assert_eq!(run.at(110), "");
    world.users.set(Ok(()));
    assert_eq!(run.at(150), "end 1");
    assert_eq!(run.due, Some(210));
    assert_eq!(run.at(210), "end 1; look 1 b; 1 -b; look 1 c; 1 -c");

    // Not being listed is no loss then, but starting over has to wait.
    let usual = world.profiles.borrow().clone();
    world.users.set(Err(ListFailure::Changed));
    world.profiles.borrow_mut().clear();
    assert_eq!(run.at(220), "");
    world.profiles.replace(usual);
    world.users.set(Ok(()));
    world.set(1, &[("a", "2"), ("d", ""), ("e", "")]);
    assert_eq!(run.at(230), "end 1; 1 +e");
    world.fail(1, GONE);
    run.at(240);
    world.users.set(Err(ListFailure::Changed));
    world.set(1, &[("f", "")]);
    assert_eq!(run.at(250), "end 1");
    world.users.set(Ok(()));
    assert_eq!(run.at(260), "end 1; 1 restarted 1 3");
}

#[test]
fn a_failed_profile_list_changes_nothing_for_who_is_listed() {
    let world = World::new();
    world.profile_list.set(Err(ListFailure::Open(DENIED)));
    world.set(1, &[("a", "")]);
    world.change(1, |profile| profile.source = Source::UsersOnly);
    let mut run = world.compared(PLENTY);
    run.at(0);
    world.change(1, |profile| {
        profile.token = Ok(2);
        profile.entries.clear();
    });
    assert_eq!(run.at(10), "end 1");
    assert_eq!(run.at(70), "end 1; look 1 a; 1 -a");
}

#[test]
fn a_user_is_only_forgotten_if_both_lists_say_so() {
    let failed = Err(ListFailure::Changed);
    for (profile_list, users) in [(failed, Ok(())), (Ok(()), failed), (failed, failed)] {
        let world = World::new();
        world.set(1, &[("a", ""), ("b", "")]);
        world.set(2, &[("a", "")]);
        world.set(3, &[]);
        world.fail(3, GONE);
        let mut run = world.compared(PLENTY);
        run.at(0);
        let all = world.profiles.borrow().clone();
        world.profiles.borrow_mut().remove(&user(1));
        world.profiles.borrow_mut().remove(&user(3));
        world.profile_list.set(profile_list);
        world.users.set(users);
        assert_eq!(run.at(10), "");
        world.profile_list.set(Ok(()));
        world.users.set(Ok(()));
        // Nothing was known about the last one.
        assert_eq!(run.at(20), "1 forgotten 2");
        assert_eq!(run.at(30), "");

        // Whoever comes back is new.
        world.profiles.replace(all);
        world.set(1, &[("c", "")]);
        assert_eq!(run.at(40), "end 1; end 3");
        world.set(1, &[("c", ""), ("a", "")]);
        assert_eq!(run.at(50), "end 1; 1 +a");
    }
}

#[test]
fn only_users_with_something_to_keep_take_memory() {
    let world = World::new();
    world.set(1, &[("a", "")]);
    for (number, stop) in [(2, GONE), (3, Stop::Uninstall(DENIED)), (4, Stop::Changed)] {
        world.set(number, &[]);
        world.fail(number, stop);
    }
    let visit = |update| world.write(describe(update));
    let mut run = world.run(Tracker::new(&world, PLENTY, visit));
    run.at(0);
    run.at(100);
    assert!(run.visitor.tracked.keys().eq([&user(1)]));
    assert!(run.visitor.pass.is_none());
    world.profiles.borrow_mut().clear();
    assert_eq!(run.at(200), "1 forgotten 1");
    assert!(run.visitor.tracked.is_empty());
}

#[test]
fn a_list_that_does_not_fit_only_affects_its_user() {
    let world = World::new();
    world.set(1, &[("a", "1")]);
    world.set(2, &[("a", "1")]);
    // One entry with a name and a version of one unit, and a name of one more.
    let mut run = world.compared(LIST_COST + 2 * ROW_COST + 6);
    run.at(0);
    let three = [("a", "1"), ("b", ""), ("c", "")];
    world.set(1, &three);
    world.set(2, &three[..2]);
    assert_eq!(run.at(10), "end 1; 1 budget 1; end 2; 2 +b");
    world.set(1, &three);
    assert_eq!(run.at(20), "end 1");
    // Not even a missing list is a new start.
    world.fail(1, NO_LIST);
    assert_eq!(run.at(30), "end 1");
    world.set(1, &[("b", "")]);
    assert_eq!(run.at(40), "end 1");
    world.set(1, &[("b", ""), ("c", "")]);
    assert_eq!(run.at(50), "end 1; 1 +c");

    // Starting over has to fit together with what was known, too.
    world.signal();
    world.set(1, &[("d", "")]);
    assert_eq!(run.at(60), "end 1; 1 budget 2; end 2");
    world.set(1, &[("d", "1")]);
    assert_eq!(run.at(70), "end 1");
    world.set(1, &[("d", "2")]);
    assert_eq!(run.at(80), "end 1; 1 d: 1 to 2, Higher");

    // Names that are there twice change nothing that is known or in doubt.
    world.signal();
    world.set(1, &[("d", ""), ("D", "")]);
    assert_eq!(run.at(90), "end 1; 1 names; end 2");
    world.set(1, &[("e", "")]);
    assert_eq!(run.at(100), "end 1; 1 restarted 1 1");
}

#[test]
fn another_profile_between_sweeps_starts_everyone_over_once() {
    let world = World::new();
    world.set(1, &[("a", "1")]);
    world.set(2, &[("a", "1")]);
    world.set(3, &[]);
    world.fail(3, GONE);
    let mut run = world.compared(PLENTY);
    run.at(0);
    assert_eq!(world.arms.get(), 1);
    assert_eq!(run.at(5), "");
    // Still waiting, so it is not asked for again.
    assert_eq!(world.arms.get(), 1);

    // The hint is the same for both.
    world.change(1, |profile| {
        profile.entries = vec![("b".to_owned(), "1".to_owned())];
    });
    world.signal();
    assert_eq!(run.at(10), "end 1; 1 restarted 1 1; end 2; end 3");
    assert_eq!(world.arms.get(), 2);
    for seconds in [12, 20, 30] {
        assert_eq!(run.at(seconds), "");
    }
    assert_eq!(world.arms.get(), 2);

    // During a pause, it waits for the end of that.
    world.work.set(2);
    world.signal();
    assert_eq!(run.at(40), "end 1; end 2; end 3");
    world.signal();
    assert_eq!(run.at(50), "");
    assert_eq!(run.due, Some(62));
    assert_eq!(run.at(66), "end 1; end 2; end 3");
    assert_eq!(run.at(100), "");
}

#[test]
fn a_pass_with_another_profile_is_discarded_and_repeated_once() {
    // Before any callback, in the first of two passes and after its end.
    for at in ["found", "begin 1", "raw b", "end 1"] {
        for is_known in [false, true] {
            let world = World::new();
            world.set(1, &[("a", "")]);
            world.set(2, &[("a", "")]);
            let mut run = world.compared(PLENTY);
            if is_known {
                run.at(0);
            }
            world.set(1, &[("b", "")]);
            world.set(2, &[("b", "")]);
            world.then.replace(Some((at, World::signal)));
            assert_eq!(run.at(10), "end 1; end 2", "{at}");
            let expected = if is_known {
                "end 1; 1 restarted 1 1; end 2; 2 restarted 1 1"
            } else {
                "end 1; end 2"
            };
            assert_eq!(run.at(11), expected, "{at}");
            assert_eq!(run.at(13), "", "{at}");
            world.set(1, &[("b", ""), ("c", "")]);
            assert_eq!(run.at(20), "end 1; 1 +c", "{at}");
        }
    }
}

#[test]
fn another_profile_while_telling_changes_stops_all_removals() {
    for (at, expected) in [
        ("look 1 a", "end 1; look 1 a; 1 +d; 1 +e"),
        ("1 -a", "end 1; look 1 a; 1 -a; look 1 b; 1 +d; 1 +e"),
        ("1 +d", "end 1; look 1 a; 1 -a; look 1 b; 1 -b; 1 +d; 1 +e"),
    ] {
        for answer in [Ok(true), Err(CODE)] {
            let world = World::new();
            world.set(1, &[("a", ""), ("b", "")]);
            world.set(2, &[("a", "")]);
            let mut run = world.compared(PLENTY);
            run.at(0);
            world.set(1, &[]);
            run.at(10);
            world.set(1, &[("d", ""), ("e", "")]);
            world.set(2, &[("b", "")]);
            let then: Act = match answer {
                Ok(_) => World::signal,
                Err(_) => |world| world.guard.borrow().set(Err(CODE)),
            };
            world.then.replace(Some((at, then)));
            // The pass of the other user comes later and is not used.
            assert_eq!(run.at(70), format!("{expected}; end 2"), "{at}");

            let missing = 2 - expected.matches(" -").count();
            let mut next = match missing {
                0 => "end 1".to_owned(),
                _ => format!("end 1; 1 restarted 0 {missing}"),
            };
            next += "; end 2; 2 restarted 1 1";
            if answer.is_err() {
                next = format!("unguarded {CODE}; {next}");
            }
            assert_eq!(run.at(71), next, "{at}");
            assert_eq!(run.at(73), "", "{at}");
        }
    }
}

#[test]
fn without_a_guard_nothing_is_compared_and_that_is_one_gap() {
    let world = World::new();
    world.set(1, &[("a", "")]);
    world.arm.set(Err(ERROR_ACCESS_DENIED));
    let mut run = world.compared(PLENTY);
    assert_eq!(run.at(0), "unguarded 5; end 1");
    // Another reason is no news, and nobody is read more often.
    world.arm.set(Err(CODE));
    assert_eq!(run.at(10), "");
    world.set(1, &[("b", "")]);
    assert_eq!(run.at(20), "end 1");
    world.arm.set(Ok(()));
    assert_eq!(run.at(30), "end 1");
    world.set(1, &[("b", ""), ("c", "")]);
    assert_eq!(run.at(40), "end 1; 1 +c");

    // It fails again after it was used, with an entry missing and a user gone.
    world.set(2, &[("a", "")]);
    world.set(1, &[("c", "")]);
    assert_eq!(run.at(50), "end 1; end 2");
    assert_eq!(run.due, Some(110));
    world.signal();
    world.arm.set(Err(CODE));
    world.profiles.borrow_mut().remove(&user(2));
    assert_eq!(run.at(60), format!("unguarded {CODE}"));
    let arms = world.arms.get();
    assert_eq!(run.at(110), "end 1");
    world.set(1, &[("d", "")]);
    assert_eq!(run.at(120), "end 1");
    world.fail(1, GONE);
    assert_eq!(run.at(130), "end 1");
    assert_eq!(run.at(140), "");
    // Once for each sweep.
    assert_eq!(world.arms.get(), arms + 4);
    world.set(1, &[("d", "")]);
    world.arm.set(Ok(()));
    assert_eq!(run.at(150), "2 forgotten 1; end 1; 1 restarted 1 2");
    assert_eq!(run.at(160), "");

    // A guard that cannot be asked is one that failed, even if the next one works.
    world.guard.borrow().set(Err(CODE));
    assert_eq!(run.at(170), format!("unguarded {CODE}; end 1"));
    assert_eq!(run.at(180), "");
}

#[test]
fn a_guard_from_before_the_first_sweep_is_used_while_it_is_unset() {
    // How asking for it went, what it then says, how often it was asked for by the end of
    // the sweep and what that gives.
    for (arm, answer, arms, expected) in [
        (Ok(()), Ok(false), 1, "end 1".to_owned()),
        (Ok(()), Ok(true), 2, "end 1".to_owned()),
        (Ok(()), Err(CODE), 2, format!("unguarded {CODE}; end 1")),
        (Err(CODE), Ok(false), 2, format!("unguarded {CODE}; end 1")),
    ] {
        let world = World::new();
        world.set(1, &[("a", "")]);
        world.arm.set(arm);
        let mut run = world.compared(PLENTY);
        assert_eq!(run.visitor.start(), arm.is_ok());
        world.guard.borrow().set(answer);
        world.arm.set(Ok(()));
        assert_eq!(run.at(0), expected);
        assert_eq!(world.arms.get(), arms);
        // Whatever happened before, the first list counts.
        world.set(1, &[("a", ""), ("b", "")]);
        assert_eq!(run.at(10), "end 1; 1 +b");
    }
}

/// Everything that one sweep can give, and how to get there.
fn prepare(world: &World, run: &mut Run<impl UserVisitor>, is_guarded: bool) -> Vec<&'static str> {
    world.set(1, &[("a", ""), ("b", ""), ("v", "1")]);
    world.set(2, &[("a", "")]);
    run.at(0);
    world.set(1, &[("v", "1")]);
    run.at(10);
    world.profiles.borrow_mut().remove(&user(2));
    world.set(1, &[("v", "2"), ("x", "")]);
    if is_guarded {
        return vec![
            "found",
            "2 forgotten 1",
            "begin 1",
            "raw v",
            "raw x",
            "end 1",
            "look 1 a",
            "1 -a",
            "look 1 b",
            "1 -b",
            "1 v: 1 to 2, Higher",
            "1 +x",
        ];
    }
    world.guard.borrow().set(Err(CODE));
    vec![
        "found",
        "unguarded 6",
        "2 forgotten 1",
        "begin 1",
        "raw v",
        "raw x",
        "end 1",
        "1 restarted 1 2",
        "1 v: 1 to 2, Higher",
    ]
}

#[test]
fn nothing_but_an_owed_end_comes_once_stopped() {
    for is_guarded in [true, false] {
        let world = World::new();
        let mut run = world.compared(PLENTY);
        let all = prepare(&world, &mut run, is_guarded);
        assert_eq!(run.sweep(70).expect("nothing stops this"), all);

        for (answer, stop) in [(Ok(true), Stop::Cancelled), (Err(CODE), Stop::Watch(CODE))] {
            for count in 1..=all.len() {
                let world = World::new();
                let mut run = world.compared(PLENTY);
                prepare(&world, &mut run, is_guarded);
                world.stop_after.set(Some((count, answer)));
                let result = run.sweep(70);
                let mut expected = all[..count].to_vec();
                if expected
                    .last()
                    .is_some_and(|line| ["begin", "raw"].iter().any(|kind| line.starts_with(kind)))
                {
                    expected.push("end 1");
                }
                // After the last one, only the loop itself asks.
                if count < all.len() {
                    assert_eq!(result, Err(stop), "{count}");
                    assert_eq!(world.lines.take(), expected, "{count}");
                } else {
                    assert_eq!(result, Ok(all.iter().map(ToString::to_string).collect()));
                }
            }
        }
    }
}

#[test]
fn comparing_leaves_the_events_as_they_are_and_costs_nothing_without_it() {
    // Gives all raw events. Without anything in doubt, both have the same.
    fn play(world: &World, mut run: Run<impl UserVisitor>) -> Vec<String> {
        let mut lines = Vec::new();
        world.set(1, &[("b", "1"), ("a", "1")]);
        world.set(2, &[("a", "1")]);
        lines.extend(run.sweep(0).expect("nothing stops this"));
        world.set(1, &[("c", ""), ("a", "2")]);
        world.set(3, &[]);
        world.fail(3, GONE);
        for seconds in [10, 11, 50, 71, 1000] {
            lines.extend(run.sweep(seconds).expect("nothing stops this"));
        }
        lines.retain(|line| {
            ["found", "begin", "raw", "end"]
                .iter()
                .any(|kind| line.starts_with(kind))
        });
        lines
    }
    let world = World::new();
    let raw = play(
        &world,
        world.run(Raw(|event| world.write(describe(UserUpdate::Raw(event))))),
    );
    assert_eq!(world.arms.get(), 0);
    assert_eq!(raw.iter().filter(|line| *line == "end 1").count(), 3);

    // The only other pass is the one that confirms that `b` is gone.
    let world = World::new();
    let mut compared = play(&world, world.compared(PLENTY));
    assert_eq!(world.arms.get(), 1);
    let confirming = ["begin 1", "raw c", "raw a", "end 1"];
    let at = (0..compared.len())
        .filter(|&at| compared[at..].starts_with(&confirming.map(str::to_owned)))
        .nth(1)
        .expect("is read again");
    compared.drain(at..at + confirming.len());
    assert_eq!(compared, raw);
}

#[test]
fn only_a_list_missing_below_its_parents_is_no_loss() {
    for failure in [
        KeyFailure::Missing,
        KeyFailure::Deleted,
        DENIED,
        KeyFailure::Link,
        KeyFailure::Windows(CODE),
    ] {
        assert!(is_loss(Stop::Profile(failure)));
        assert!(is_loss(Stop::Ancestor(failure)));
        let is_missing = failure == KeyFailure::Missing;
        assert_eq!(is_loss(Stop::Uninstall(failure)), !is_missing);
    }
    assert!(is_loss(UNLOADED));
    assert!(!is_loss(Stop::Enumeration(ERROR_ACCESS_DENIED)));
    assert!(!is_loss(Stop::Changed));

    // Keys of the whole machine stand for those of a user.
    let hardware = Key::open(None, &utf16("HARDWARE"), View::Bits64, sys::READ_VALUES);
    let hardware = hardware.expect("open key");
    let missing = random_name();
    let missing = missing.as_str();
    let processors = "CentralProcessor";
    for (profile, ancestors, leaf, name, expected) in [
        ("DESCRIPTION", "System", processors, "0", Presence::Present),
        (
            "DESCRIPTION",
            "System",
            processors,
            missing,
            Presence::Missing,
        ),
        ("DESCRIPTION", "System", missing, "0", Presence::NoList),
        ("DESCRIPTION", missing, processors, "0", Presence::Lost),
        (missing, "System", processors, "0", Presence::Lost),
    ] {
        let found = look_up(&hardware, profile, &[ancestors], leaf, &utf16(name));
        assert_eq!(found, expected, "{profile} {ancestors} {leaf} {name}");
    }
}

/// Uses the real guard and events. Whether another profile is loaded meanwhile does not
/// matter.
#[test]
fn stopping_from_the_callback_ends_a_real_monitor() {
    let monitor = UserMonitor::new().expect("create monitor");
    let stop: StopHandle = monitor.stop_handle();
    let world = World::new();
    world.set(1, &[("a", "")]);
    let mut lines = Vec::new();
    let result = monitor_users(
        &monitor.stop,
        || sys::connect_users().and_then(Key::watch),
        || world.discover(),
        |_| Ok(0),
        |sid, visit| world.read(sid, visit),
        &mut tracker(&monitor.stop, PLENTY, |update| {
            lines.push(describe(update));
            if lines.last().is_some_and(|line| line == "end 1") {
                stop.stop().expect("stop");
            }
        }),
    );
    assert_eq!(result, Ok(()));
    assert_eq!(lines, ["found", "begin 1", "raw a", "end 1"]);

    let monitor = UserMonitor::new().expect("create monitor");
    monitor.stop_handle().stop().expect("stop");
    assert_eq!(monitor.run_with_changes(PLENTY, |_| unreachable!()), Ok(()));
}

#[test]
#[ignore = "needs elevation and creates volatile keys in HKLM\\SOFTWARE"]
fn only_direct_names_set_the_guard() {
    let name = random_name();
    let mut fixture = Fixture::new(&name, View::Bits64);
    let [first, second] = ["first", "second"].map(utf16);
    fixture.add(&first, None, &[]);
    let software = Key::open(None, &utf16("SOFTWARE"), View::Bits64, sys::READ_VALUES);
    let software = software.expect("open key");
    let guard = Key::open(
        Some(&software),
        &utf16(&name),
        View::Bits64,
        sys::LIST_AND_WATCH,
    )
    .expect("open key")
    .watch_names()
    .expect("watch names");
    fixture.set_value(&first, "DisplayVersion", 1, &version("1"));
    assert_eq!(guard.has_changed(), Ok(false));
    fixture.add(&second, None, &[]);
    let end = Instant::now() + Duration::from_secs(30);
    while guard.has_changed() == Ok(false) {
        assert!(Instant::now() < end, "a new name is reported");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(guard.has_changed(), Ok(true));
}
