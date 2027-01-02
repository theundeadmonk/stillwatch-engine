//! Tests of the comparison with a made-up clock and made-up answers, and of its Windows
//! calls with keys that every system has. The test that creates keys is ignored by
//! default.

use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE};
use windows_sys::Win32::System::Registry::{REG_BINARY, REG_SZ};

use super::{
    ChangeKind, Direction, GapKind, LIST_COST, Listed, MachineChange, MachineUpdate, Presence,
    ROW_COST, System, Tracker, Version, direction, look_up, monitor_changes, presence, sort,
};
use crate::monitor::tests::{EMPTY, GAPS, PATIENCE, only_version, version};
use crate::monitor::{MachineEvent, MachineMonitor, Slot, StopHandle, Visitor, monitor_subkeys};
use crate::sys::compare_names;
use crate::sys::fixture::{Fixture, NO_READING, random_name};
use crate::tests::{COMPLETE, stopped};
use crate::{KeyFailure, Outcome, Registration, Scope, Stop, VALUE_NAMES, Value, View, utf16};

use View::{Bits32, Bits64};

const PLENTY: usize = 1024 * 1024;
const CHANGED: Outcome = Outcome {
    end: Err(Stop::Changed),
    has_gaps: false,
};
const NO_LIST: Outcome = Outcome {
    end: Err(Stop::Uninstall(KeyFailure::Missing)),
    has_gaps: false,
};
const REFUSED: Outcome = Outcome {
    end: Err(Stop::Uninstall(KeyFailure::AccessDenied)),
    has_gaps: false,
};

type Comparison = fn(&[u16], &[u16]) -> Option<Ordering>;

/// Made-up answers. Times are in seconds since the start.
struct Fake {
    start: Instant,
    now: Cell<u64>,
    stop: Cell<Result<bool, u32>>,
    /// Set once this many updates were given or keys were looked up.
    stop_after: Cell<Option<(usize, Result<bool, u32>)>>,
    /// The next comparison stops it, like another thread could.
    stops_in_compare: Cell<bool>,
    compare: Cell<Comparison>,
    presence: Cell<Presence>,
    looked_up: RefCell<Vec<String>>,
    /// Everything that was given, as text. The names here are never private.
    given: RefCell<Vec<String>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            now: Cell::new(0),
            stop: Cell::new(Ok(false)),
            stop_after: Cell::new(None),
            stops_in_compare: Cell::new(false),
            compare: Cell::new(compare_names),
            presence: Cell::new(Presence::Missing),
            looked_up: RefCell::default(),
            given: RefCell::default(),
        }
    }

    fn at(&self, seconds: u64) -> Instant {
        self.start + Duration::from_secs(seconds)
    }

    fn step(&self) {
        if let Some((left, answer)) = self.stop_after.get() {
            if left == 1 {
                self.stop.set(answer);
            }
            self.stop_after
                .set(left.checked_sub(1).map(|left| (left, answer)));
        }
    }

    fn tracker(&self, budget: usize) -> Tracker<&Self, impl FnMut(MachineUpdate)> {
        Tracker::new(self, budget, |update| {
            self.given.borrow_mut().push(describe(update));
            self.step();
        })
    }

    fn looked_up(&self) -> Vec<String> {
        self.looked_up.take()
    }
}

impl System for &Fake {
    fn now(&self) -> Instant {
        self.at(self.now.get())
    }

    fn is_stopped(&self) -> Result<bool, u32> {
        self.stop.get()
    }

    fn compare(&self, first: &[u16], second: &[u16]) -> Option<Ordering> {
        if self.stops_in_compare.get() {
            self.stop.set(Ok(true));
        }
        (self.compare.get())(first, second)
    }

    fn look_up(&self, view: View, name: &[u16]) -> Presence {
        let name = format!("{} {}", bits(view), text(name));
        self.looked_up.borrow_mut().push(name);
        self.step();
        self.presence.get()
    }
}

fn bits(view: View) -> u32 {
    match view {
        Bits64 => 64,
        Bits32 => 32,
    }
}

fn text(name: &[u16]) -> String {
    String::from_utf16(name).expect("valid test name")
}

fn describe(update: MachineUpdate) -> String {
    match update {
        MachineUpdate::Raw(MachineEvent::Begin(view)) => format!("begin {}", bits(view)),
        MachineUpdate::Raw(MachineEvent::Registration(found)) => {
            format!("raw {}", text(&found.key_name))
        }
        MachineUpdate::Raw(MachineEvent::End(view, _)) => format!("end {}", bits(view)),
        MachineUpdate::Change(change) => {
            let (view, name) = (bits(change.view), text(&change.key_name));
            match change.kind {
                ChangeKind::Added => format!("{view} +{name}"),
                ChangeKind::Removed => format!("{view} -{name}"),
                ChangeKind::VersionChanged {
                    previous,
                    current,
                    direction,
                } => {
                    let (previous, current) = (text(&previous), text(&current));
                    format!("{view} {name}: {previous} to {current}, {direction:?}")
                }
            }
        }
        MachineUpdate::Gap(gap) => {
            let view = bits(gap.view);
            match gap.kind {
                GapKind::Budget { forgotten } => format!("{view} budget {forgotten}"),
                GapKind::Names => format!("{view} names"),
                GapKind::Version { key_name } => format!("{view} version {}", text(&key_name)),
                GapKind::Removal { key_name } => format!("{view} removal {}", text(&key_name)),
            }
        }
    }
}

/// An entry with this version, or without one if that is empty.
fn entry(view: View, name: &str, text: &str) -> Registration {
    let values = if text.is_empty() {
        Ok(VALUE_NAMES.map(|_| Value::Absent))
    } else {
        only_version(&version(text))
    };
    Registration {
        scope: Scope::Machine(view),
        key_name: utf16(name),
        observed_at: SystemTime::now(),
        values,
    }
}

type Times = (u64, u64);

/// Gives one pass from and until these times. Returns the changes and gaps, and when to
/// read again at the latest.
fn pass_of(
    fake: &Fake,
    tracker: &mut impl Visitor,
    view: View,
    (began, ended): Times,
    outcome: Outcome,
    entries: Vec<Registration>,
) -> (Vec<String>, Option<u64>) {
    fake.now.set(began);
    tracker.event(MachineEvent::Begin(view));
    for entry in entries {
        tracker.event(MachineEvent::Registration(entry));
    }
    fake.now.set(ended);
    tracker.event(MachineEvent::End(view, outcome));
    // Nothing is given before the end.
    let raw = fake.given.take();
    assert!(raw.iter().all(|line| {
        ["begin", "raw", "end"]
            .iter()
            .any(|kind| line.starts_with(kind))
    }));
    let latest = tracker.finish(view, outcome).expect("no failure");
    let latest = latest.map(|latest| (latest - fake.start).as_secs());
    (fake.given.take(), latest)
}

/// The same for the 64-bit view, with names and versions.
fn pass(
    fake: &Fake,
    tracker: &mut impl Visitor,
    times: Times,
    outcome: Outcome,
    entries: &[(&str, &str)],
) -> (Vec<String>, Option<u64>) {
    let entries = entries
        .iter()
        .map(|(name, version)| entry(Bits64, name, version))
        .collect();
    pass_of(fake, tracker, Bits64, times, outcome, entries)
}

/// What [`pass`] gives if nothing is missing.
fn only(lines: &[&str]) -> (Vec<String>, Option<u64>) {
    (lines.iter().map(ToString::to_string).collect(), None)
}

fn until(latest: u64, lines: &[&str]) -> (Vec<String>, Option<u64>) {
    (only(lines).0, Some(latest))
}

#[test]
fn only_differences_after_the_first_list_are_changes() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    // Neither of these is a list.
    for outcome in [REFUSED, CHANGED] {
        let seen = pass(&fake, &mut tracker, (0, 0), outcome, &[("b", "1")]);
        assert_eq!(seen, only(&[]));
    }
    // An entry was seen before, so this is not an empty list either.
    let seen = pass(&fake, &mut tracker, (1, 1), NO_LIST, &[]);
    assert_eq!(seen, only(&[]));
    let first = [("b", "1"), ("É", ""), ("a", "1.9")];
    let seen = pass(&fake, &mut tracker, (2, 2), GAPS, &first);
    assert_eq!(seen, only(&[]));
    // The order and the case of names do not matter. A first version is no change.
    let same = [("A", "1.9"), ("B", "1"), ("é", "3")];
    let seen = pass(&fake, &mut tracker, (3, 3), COMPLETE, &same);
    assert_eq!(seen, only(&[]));

    let next = [("new", ""), ("é", "2"), ("a", "1.10"), ("B", "")];
    let seen = pass(&fake, &mut tracker, (4, 4), COMPLETE, &next);
    let expected = [
        "64 a: 1.9 to 1.10, Higher",
        "64 +new",
        "64 é: 3 to 2, Lower",
    ];
    assert_eq!(seen, only(&expected));
    // The last usable version is still known.
    let next = [("new", "5"), ("é", "2"), ("a", "1.10"), ("B", "1b")];
    let seen = pass(&fake, &mut tracker, (5, 5), COMPLETE, &next);
    assert_eq!(seen, only(&["64 B: 1 to 1b, Unknown"]));
    let seen = pass(&fake, &mut tracker, (6, 6), COMPLETE, &next);
    assert_eq!(seen, only(&[]));
}

#[test]
fn a_missing_list_is_empty_only_at_first() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    // A missing parent tells nothing.
    let no_parent = stopped(Stop::Ancestor(KeyFailure::Missing));
    for view in [Bits64, Bits32] {
        for outcome in [no_parent, REFUSED] {
            let seen = pass_of(&fake, &mut tracker, view, (0, 0), outcome, vec![]);
            assert_eq!(seen, only(&[]));
        }
    }
    let seen = pass(&fake, &mut tracker, (1, 1), NO_LIST, &[]);
    assert_eq!(seen, only(&[]));
    let seen = pass(&fake, &mut tracker, (2, 2), COMPLETE, &[("a", "1")]);
    assert_eq!(seen, only(&["64 +a"]));
    // The other view had no list yet.
    let entries = vec![entry(Bits32, "a", "1")];
    let seen = pass_of(&fake, &mut tracker, Bits32, (2, 2), COMPLETE, entries);
    assert_eq!(seen, only(&[]));

    // It never removes anything later, however long it takes.
    for seconds in [100, 200, 300] {
        let seen = pass(&fake, &mut tracker, (seconds, seconds), NO_LIST, &[]);
        assert_eq!(seen, only(&[]));
    }
    let seen = pass(&fake, &mut tracker, (400, 400), COMPLETE, &[("a", "2")]);
    assert_eq!(seen, only(&["64 a: 1 to 2, Higher"]));
    assert_eq!(fake.looked_up(), [""; 0]);
}

#[test]
fn an_unread_entry_is_present_and_hides_no_others() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    let list = [("a", "1"), ("b", "1")];
    pass(&fake, &mut tracker, (0, 0), COMPLETE, &list);
    let unread = |name: &str, values| Registration {
        values,
        ..entry(Bits64, name, "")
    };
    let failed = Ok(VALUE_NAMES.map(|_| Value::Failed(ERROR_ACCESS_DENIED)));
    let entries = vec![
        unread("a", Err(KeyFailure::AccessDenied)),
        entry(Bits64, "b", "2"),
        unread("c", failed),
    ];
    let seen = pass_of(&fake, &mut tracker, Bits64, (1, 1), GAPS, entries);
    assert_eq!(seen, only(&["64 b: 1 to 2, Higher", "64 +c"]));
    // Reading it again does not install it again.
    let list = [("a", "1"), ("b", "2"), ("c", "1")];
    let seen = pass(&fake, &mut tracker, (2, 2), COMPLETE, &list);
    assert_eq!(seen, only(&[]));
}

#[test]
fn versions_are_only_compared_as_numbers_of_the_same_form() {
    use Direction::{Higher, Lower, Unknown};
    for (previous, current, expected) in [
        ("1", "2", Higher),
        ("1.9", "1.10", Higher),
        ("2.0.0", "1.9.9", Lower),
        ("24.08", "24.09", Higher),
        ("24.09", "24.10", Higher),
        ("0", "1", Higher),
        ("1.0", "1.10", Higher),
        ("10.0", "9.5", Lower),
        ("4294967294", "4294967295", Higher),
        // Zeros in front only compare with the same width.
        ("1.05", "1.1", Unknown),
        ("1.0", "1.00", Unknown),
        ("2.05", "1.1", Unknown),
        ("01", "1", Unknown),
        ("1.0", "1.0.1", Unknown),
        ("1", "4294967296", Unknown),
        // A later part that is not a number counts too.
        ("1.0", "2.0b", Unknown),
        ("1.", "2.", Unknown),
        (".1", ".2", Unknown),
        ("+1", "+2", Unknown),
        ("-1", "1", Unknown),
        ("1.0 ", "1.1", Unknown),
        ("1,0", "1,1", Unknown),
        ("v1", "v2", Unknown),
        ("١", "٢", Unknown),
        ("1.0", "1.0", Unknown),
    ] {
        let found = direction(&utf16(previous), &utf16(current));
        assert_eq!(found, expected, "{previous} to {current}");
    }
}

#[test]
fn only_exact_usable_text_is_a_version() {
    let units =
        |units: &[u16]| -> Vec<u8> { units.iter().copied().flat_map(u16::to_le_bytes).collect() };
    let read = |kind, bytes: &[u8]| {
        let mut values = VALUE_NAMES.map(|_| Value::Absent);
        let index = VALUE_NAMES
            .iter()
            .position(|name| *name == "DisplayVersion");
        values[index.expect("is read")] = Value::Data {
            kind,
            bytes: bytes.to_vec(),
        };
        match Version::new(&Ok(values)) {
            Version::Usable(text) => Ok(text.into_vec()),
            Version::TooLong => Err("too long"),
            Version::Unusable => Err("unusable"),
            Version::Unread => Err("unread"),
        }
    };
    let longest = vec![u16::from(b'1'); 512];
    let terminated = [&longest[..], &[0]].concat();
    for good in [utf16("1.0"), utf16(" 1 \u{1F600}"), longest.clone()] {
        assert_eq!(read(REG_SZ, &units(&good)), Ok(good.clone()));
        let bytes = units(&[&good[..], &[0]].concat());
        assert_eq!(read(REG_SZ, &bytes), Ok(good));
    }
    for (bad, expected) in [
        (vec![], "unusable"),
        (vec![0], "unusable"),
        (utf16(" \t\u{3000}"), "unusable"),
        (utf16("1\0\0"), "unusable"),
        (utf16("1\x002"), "unusable"),
        (vec![0xD800, 0x31], "unusable"),
        (vec![0x31, 0xDC00, 0], "unusable"),
        ([&longest[..], &[0x31]].concat(), "too long"),
        ([&terminated[..], &[0]].concat(), "too long"),
    ] {
        assert_eq!(read(REG_SZ, &units(&bad)), Err(expected), "{bad:x?}");
    }
    assert_eq!(read(REG_SZ, b"1\x002"), Err("unusable"));
    assert_eq!(read(REG_BINARY, &units(&utf16("1.0"))), Err("unusable"));
}

#[test]
fn a_version_that_is_too_long_is_one_gap_until_it_is_gone() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    let long = "1".repeat(513);
    let mut next = |version: &str| pass(&fake, &mut tracker, (0, 0), COMPLETE, &[("a", version)]);
    assert_eq!(next(&long), only(&["64 version a"]));
    assert_eq!(next(&long), only(&[]));
    assert_eq!(next("1"), only(&[]));
    assert_eq!(next(&long), only(&["64 version a"]));
    assert_eq!(next(&format!("{long}2")), only(&[]));
    // The last good one was kept.
    assert_eq!(next("2"), only(&["64 a: 1 to 2, Higher"]));
}

#[test]
fn a_removal_needs_two_lists_30_seconds_apart_and_an_exact_look() {
    for (began, is_confirmed) in [(39, false), (40, true), (1000, true)] {
        let fake = Fake::new();
        let mut tracker = fake.tracker(PLENTY);
        pass(
            &fake,
            &mut tracker,
            (0, 0),
            COMPLETE,
            &[("A", "1"), ("b", "")],
        );
        let seen = pass(&fake, &mut tracker, (5, 10), COMPLETE, &[("b", "")]);
        assert_eq!(seen, until(70, &[]));
        // A burst confirms nothing early and delays nothing.
        for seconds in 11..30 {
            let times = (seconds, seconds + 1);
            let seen = pass(&fake, &mut tracker, times, COMPLETE, &[("b", "")]);
            assert_eq!(seen, until(70, &[]));
        }
        assert_eq!(fake.looked_up(), [""; 0]);
        // Only the beginning of the pass counts.
        let times = (began, began + 50);
        let seen = pass(&fake, &mut tracker, times, COMPLETE, &[("b", "")]);
        if is_confirmed {
            assert_eq!(seen, only(&["64 -A"]));
            assert_eq!(fake.looked_up(), ["64 A"]);
            // It is forgotten, and another one is new.
            let list = [("a", "1"), ("b", "")];
            let seen = pass(&fake, &mut tracker, (1100, 1100), COMPLETE, &list);
            assert_eq!(seen, only(&["64 +a"]));
        } else {
            assert_eq!(seen, until(70, &[]));
            assert_eq!(fake.looked_up(), [""; 0]);
        }
    }
}

#[test]
fn an_entry_that_returns_in_time_was_never_removed() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    pass(&fake, &mut tracker, (0, 0), COMPLETE, &[("a", "1")]);
    assert_eq!(
        pass(&fake, &mut tracker, (10, 10), COMPLETE, &[]),
        until(70, &[])
    );
    let seen = pass(&fake, &mut tracker, (70, 70), COMPLETE, &[("A", "2")]);
    assert_eq!(seen, only(&["64 A: 1 to 2, Higher"]));
    // The time starts again.
    assert_eq!(
        pass(&fake, &mut tracker, (80, 80), COMPLETE, &[]),
        until(140, &[])
    );
    assert_eq!(
        pass(&fake, &mut tracker, (90, 90), COMPLETE, &[]),
        until(140, &[])
    );

    // It is back, and only the exact look noticed.
    fake.presence.set(Presence::Present);
    assert_eq!(
        pass(&fake, &mut tracker, (140, 140), COMPLETE, &[]),
        only(&[])
    );
    assert_eq!(fake.looked_up(), ["64 A"]);
    let seen = pass(&fake, &mut tracker, (141, 141), COMPLETE, &[("A", "2")]);
    assert_eq!(seen, only(&[]));
}

#[test]
fn interrupted_and_failed_passes_confirm_nothing() {
    // What the pass that was due at 70 gives, and whether the time starts again.
    let duplicate = [("b", ""), ("B", "")];
    for (outcome, list, starts_again) in [
        (CHANGED, &[][..], false),
        (CHANGED, &[("b", "")], false),
        // It was there before the change, or may have been.
        (CHANGED, &[("b", ""), ("A", "")], true),
        (CHANGED, &[("", "")], true),
        (NO_LIST, &[], true),
        (REFUSED, &[], true),
        (stopped(Stop::Watch(ERROR_INVALID_HANDLE)), &[], true),
        (
            stopped(Stop::Enumeration(ERROR_ACCESS_DENIED)),
            &[("b", "")],
            true,
        ),
        (stopped(Stop::Ancestor(KeyFailure::Missing)), &[], true),
        (COMPLETE, &duplicate, true),
    ] {
        let fake = Fake::new();
        let mut tracker = fake.tracker(PLENTY);
        pass(
            &fake,
            &mut tracker,
            (0, 0),
            COMPLETE,
            &[("a", ""), ("b", "")],
        );
        pass(&fake, &mut tracker, (10, 10), COMPLETE, &[("b", "")]);
        let (_, latest) = pass(&fake, &mut tracker, (70, 70), outcome, list);
        // The usual retries stay as they are.
        assert_eq!(latest, None, "{outcome:?}");
        assert_eq!(fake.looked_up(), [""; 0]);
        let seen = pass(&fake, &mut tracker, (71, 71), COMPLETE, &[("b", "")]);
        if starts_again {
            assert_eq!(seen, until(131, &[]), "{outcome:?}");
        } else {
            assert_eq!(seen, only(&["64 -a"]), "{outcome:?}");
        }
    }
}

#[test]
fn a_removal_that_cannot_be_confirmed_hurries_once() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    let mut schedule = Slot::new(Bits64, fake.start).schedule;
    fake.presence.set(Presence::Unknown);
    // Passes only come when they are due. Gives when each begins and what it shows.
    let mut run = |from: u64, count: usize, entries: &[(&str, &str)]| {
        let mut now = from;
        let mut seen = Vec::new();
        for _ in 0..count {
            let (lines, latest) = pass(&fake, &mut tracker, (now, now), COMPLETE, entries);
            seen.push((now, lines.join("; ")));
            schedule.finish(fake.at(now), COMPLETE);
            if let Some(latest) = latest {
                schedule.bring_forward(fake.at(latest));
            }
            now = (schedule.due - fake.start).as_secs();
        }
        seen
    };
    let line = |seconds: u64, text: &str| (seconds, text.to_owned());
    let both = [("a", ""), ("b", "")];
    run(0, 1, &both);
    let expected = [
        line(10, ""),
        line(70, "64 removal a"),
        line(970, ""),
        // This was the next try. It fails again, which is not new.
        line(1870, ""),
        line(2770, ""),
    ];
    assert_eq!(run(10, 5, &both[1..]), expected);
    assert_eq!(fake.looked_up(), ["64 a", "64 a"]);

    // Another one can still hurry.
    let expected = [line(3000, ""), line(3060, "64 removal b")];
    assert_eq!(run(3000, 2, &[]), expected);
    fake.looked_up();
    // Once it was seen, all of this starts over.
    run(4000, 1, &both);
    let expected = [line(4010, ""), line(4070, "64 removal a"), line(4970, "")];
    assert_eq!(run(4010, 3, &both[1..]), expected);
    // It is never given up.
    fake.presence.set(Presence::Missing);
    assert_eq!(run(5870, 1, &both[1..]), [line(5870, "64 -a")]);
}

#[test]
fn a_missing_entry_only_brings_the_next_pass_forward() {
    let start = Instant::now();
    let secs = Duration::from_secs;
    // When the pass ended, when to read at the latest, and when that is.
    for (ended, outcome, latest, due) in [
        (10, COMPLETE, 70, 70),
        (40, COMPLETE, 70, 70),
        (10, GAPS, 70, 70),
        (5, GAPS, 70, 65),
        // There is always a pause.
        (70, COMPLETE, 70, 71),
        (100, COMPLETE, 70, 101),
    ] {
        let mut schedule = Slot::new(Bits64, start).schedule;
        schedule.finish(start + secs(ended), outcome);
        schedule.bring_forward(start + secs(latest));
        assert_eq!(schedule.due, start + secs(due), "{ended}");
        // A change still counts.
        schedule.change(start + secs(ended));
        assert_eq!(schedule.due, start + secs(ended + 1), "{ended}");
    }
}

#[test]
fn the_views_have_nothing_in_common() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    let mut next = |view, seconds, names: &[&str]| {
        let entries = names.iter().map(|name| entry(view, name, "")).collect();
        let times = (seconds, seconds);
        pass_of(&fake, &mut tracker, view, times, COMPLETE, entries)
    };
    next(Bits64, 0, &["a", "b"]);
    // What the other one knows is no difference.
    assert_eq!(next(Bits32, 0, &["a"]), only(&[]));
    assert_eq!(next(Bits64, 10, &["b"]), until(70, &[]));
    assert_eq!(next(Bits32, 50, &["a", "a"]), only(&["32 names"]));
    assert_eq!(next(Bits32, 51, &[]), until(111, &[]));
    assert_eq!(next(Bits64, 70, &["b"]), only(&["64 -a"]));
    assert_eq!(next(Bits32, 111, &[]), only(&["32 -a"]));
    assert_eq!(fake.looked_up(), ["64 a", "32 a"]);
}

#[test]
fn a_list_that_does_not_fit_starts_over_without_changes() {
    let cost = |entries: usize, units: usize| LIST_COST + entries * ROW_COST + units * 2;
    let fake = Fake::new();
    // Two entries with names and versions of one unit fit exactly.
    let mut tracker = fake.tracker(cost(2, 4));
    let mut next = |seconds, outcome, entries: &[(&str, &str)]| {
        pass(&fake, &mut tracker, (seconds, seconds), outcome, entries)
    };
    let two = [("a", "1"), ("b", "1")];
    let long = [("a", "1"), ("b", "10")];
    let three = [("a", ""), ("b", ""), ("c", "")];
    next(0, COMPLETE, &two);
    // A pass that did not reach the end shows nothing.
    assert_eq!(next(1, CHANGED, &three), only(&[]));
    assert_eq!(next(2, COMPLETE, &two), only(&[]));
    // Nothing is given for the part that fits, and the gap comes once.
    assert_eq!(next(3, COMPLETE, &long), only(&["64 budget 2"]));
    assert_eq!(next(4, COMPLETE, &three), only(&[]));
    // Not even a missing list is a new start.
    assert_eq!(next(5, NO_LIST, &[]), only(&[]));
    assert_eq!(next(6, COMPLETE, &[("x", "1")]), only(&[]));
    assert_eq!(
        next(7, COMPLETE, &[("x", "2")]),
        only(&["64 x: 1 to 2, Higher"])
    );

    // Both lists fit alone, but not what has to be known. Nothing was removed.
    assert_eq!(next(8, COMPLETE, &two), only(&["64 budget 1"]));
    assert_eq!(next(9, COMPLETE, &two), only(&[]));
    // So does a version that is no longer there.
    let other = [("a", ""), ("b", ""), ("cc", "")];
    assert_eq!(
        next(10, COMPLETE, &[("a", ""), ("bb", "")]),
        only(&["64 budget 2"])
    );
    assert_eq!(next(11, COMPLETE, &other), only(&[]));
    assert_eq!(next(12, COMPLETE, &[]), only(&[]));
    assert_eq!(next(13, COMPLETE, &[("a", "1")]), only(&["64 +a"]));
    assert_eq!(fake.looked_up(), [""; 0]);

    // Not even an empty list fits here.
    let mut tracker = fake.tracker(LIST_COST - 1);
    let seen = pass(&fake, &mut tracker, (0, 0), NO_LIST, &[]);
    assert_eq!(seen, only(&[]));
    let seen = pass(&fake, &mut tracker, (1, 1), COMPLETE, &[]);
    assert_eq!(seen, only(&["64 budget 0"]));
    let seen = pass(&fake, &mut tracker, (2, 2), COMPLETE, &two);
    assert_eq!(seen, only(&[]));
}

#[test]
fn what_is_kept_is_compact() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    let names: Vec<_> = (0..1000).map(|number| number.to_string()).collect();
    let many: Vec<_> = names.iter().map(|name| (name.as_str(), "1")).collect();
    pass(&fake, &mut tracker, (0, 0), COMPLETE, &many);
    pass(&fake, &mut tracker, (10, 10), COMPLETE, &many[..1]);
    let (removed, _) = pass(&fake, &mut tracker, (70, 70), COMPLETE, &many[..1]);
    assert_eq!(removed.len(), 999);
    let rows = tracker.known[0].rows.as_ref().expect("a list");
    assert_eq!(rows.len(), 1);
    assert!(rows.capacity() <= 4, "{}", rows.capacity());
    assert!(tracker.pass.is_none());
}

#[test]
fn names_that_cannot_be_told_apart_are_one_gap() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    let mut next = |seconds, entries: &[(&str, &str)]| {
        pass(&fake, &mut tracker, (seconds, seconds), COMPLETE, entries)
    };
    let twice = [("é", "1"), ("b", "2"), ("É", "1")];
    assert_eq!(next(0, &twice), only(&["64 names"]));
    assert_eq!(next(1, &[("a", "1"), ("b", "1")]), only(&[]));
    assert_eq!(next(2, &twice), only(&["64 names"]));
    assert_eq!(next(3, &[("b", "2"), ("", "")]), only(&[]));
    fake.compare.set(|_, _| None);
    assert_eq!(next(4, &[("a", "2"), ("b", "2")]), only(&[]));
    // Sorting one needs no comparison, but matching it does.
    assert_eq!(next(5, &[("b", "2")]), only(&[]));
    fake.compare.set(compare_names);
    // What was known is still known.
    let seen = next(6, &[("a", "1"), ("b", "2")]);
    assert_eq!(seen, only(&["64 b: 1 to 2, Higher"]));
    assert_eq!(next(7, &twice), only(&["64 names"]));
}

#[test]
fn a_name_that_cannot_be_looked_up_is_compared_but_never_removed() {
    let fake = Fake::new();
    let mut tracker = fake.tracker(PLENTY);
    let mut next = |seconds, entries: &[(&str, &str)]| {
        pass(&fake, &mut tracker, (seconds, seconds), COMPLETE, entries)
    };
    next(0, &[("a", "1"), ("a\0b", "1"), ("c", "1")]);
    let list = [("A\0B", "2"), (r"a\b", "1"), ("a", "1"), ("c", "1")];
    let seen = next(1, &list);
    assert_eq!(seen, only(&["64 A\0B: 1 to 2, Higher", r"64 +a\b"]));
    // The others are not affected.
    assert_eq!(
        next(10, &[("a", "2")]),
        until(70, &["64 a: 1 to 2, Higher"])
    );
    let seen = next(70, &[("a", "2")]);
    assert_eq!(seen, only(&["64 removal A\0B", r"64 removal a\b", "64 -c"]));
    assert_eq!(fake.looked_up(), ["64 c"]);
    for seconds in [970, 1870, 2770] {
        assert_eq!(next(seconds, &[("a", "2")]), only(&[]));
    }
    assert_eq!(fake.looked_up(), [""; 0]);
}

#[test]
fn nothing_is_given_or_looked_up_once_stopped() {
    let code = ERROR_INVALID_HANDLE;
    let all = [
        "begin 64",
        "raw d",
        "raw a",
        "end 64",
        "64 a: 1 to 2, Higher",
        "look up b",
        "64 -b",
        "look up c",
        "64 -c",
        "64 +d",
    ];
    for (answer, returned) in [(Ok(true), Ok(None)), (Err(code), Err(code))] {
        for count in 4..all.len() {
            let fake = Fake::new();
            let mut tracker = fake.tracker(PLENTY);
            let list = [("a", "1"), ("b", ""), ("c", "")];
            pass(&fake, &mut tracker, (0, 0), COMPLETE, &list);
            pass(&fake, &mut tracker, (10, 10), COMPLETE, &[("a", "1")]);

            fake.stop_after.set(Some((count, answer)));
            fake.now.set(70);
            tracker.event(MachineEvent::Begin(Bits64));
            tracker.event(MachineEvent::Registration(entry(Bits64, "d", "")));
            tracker.event(MachineEvent::Registration(entry(Bits64, "a", "2")));
            tracker.event(MachineEvent::End(Bits64, COMPLETE));
            assert_eq!(tracker.finish(Bits64, COMPLETE), returned, "{count}");
            let (looks, given): (Vec<&str>, Vec<&str>) = all[..count]
                .iter()
                .partition(|line| line.starts_with("look up"));
            assert_eq!(fake.given.take(), given, "{count}");
            assert_eq!(fake.looked_up().len(), looks.len(), "{count}");
        }
    }
}

#[test]
fn a_stop_while_sorting_or_matching_is_noticed_before_anything_is_given() {
    let long = "1".repeat(513);
    // What would come first is a change, two kinds of gaps and a look at a key. Sorting a
    // single entry needs no comparison, so only matching it can stop.
    for list in [
        &[("a", "2")][..],
        &[("a", long.as_str())],
        &[("a", "1"), ("A", "1")],
        &[("a", "1")],
    ] {
        let fake = Fake::new();
        let mut tracker = fake.tracker(PLENTY);
        let known = [("a", "1"), ("b", "")];
        pass(&fake, &mut tracker, (0, 0), COMPLETE, &known);
        pass(&fake, &mut tracker, (10, 10), COMPLETE, &known[..1]);

        fake.stops_in_compare.set(true);
        let seen = pass(&fake, &mut tracker, (70, 70), COMPLETE, list);
        assert_eq!(seen, only(&[]), "{list:?}");
        assert_eq!(fake.looked_up(), [""; 0], "{list:?}");
        assert_eq!(fake.stop.get(), Ok(true), "{list:?}");
    }
}

#[test]
fn sorting_never_panics_and_notices_bad_answers() {
    let listed = |names: &[u32]| -> Vec<Listed> {
        let listed = |name: &u32| Listed {
            name: utf16(&format!("{name:05}")).into(),
            version: Version::Unusable,
        };
        names.iter().map(listed).collect()
    };
    let names =
        |listed: &[Listed]| -> Vec<_> { listed.iter().map(|one| text(&one.name)).collect() };
    for count in [0, 1, 2, 3, 10, 1000] {
        // A fixed order without a pattern, as 7919 is a prime.
        let mixed: Vec<_> = (0..count)
            .map(|index| index * 7919 % count.max(1))
            .collect();
        let mut sorted = listed(&mixed);
        assert_eq!(sort(&mut sorted, &compare_names), Some(()));
        let expected: Vec<_> = (0..count).collect();
        assert_eq!(names(&sorted), names(&listed(&expected)));

        if count > 1 {
            let mut twice = listed(&[&mixed[..], &[0]].concat());
            assert_eq!(sort(&mut twice, &compare_names), None);
            for answer in [Ordering::Greater, Ordering::Equal] {
                let bad = |_: &[u16], _: &[u16]| Some(answer);
                assert_eq!(sort(&mut listed(&mixed), &bad), None);
            }
            let calls = Cell::new(0_u32);
            let odd = |_: &[u16], _: &[u16]| {
                calls.set(calls.get() + 1);
                Some([Ordering::Less, Ordering::Greater][calls.get() as usize * 7 % 5 % 2])
            };
            let _ = sort(&mut listed(&mixed), &odd);
            assert_eq!(
                sort(&mut listed(&mixed), &|_: &[u16], _: &[u16]| None),
                None
            );
        }
    }
}

#[test]
fn only_a_missing_key_below_its_parent_is_missing() {
    for (opened, expected) in [
        (Ok(()), Presence::Present),
        (Err(KeyFailure::Missing), Presence::Missing),
        (Err(KeyFailure::Deleted), Presence::Unknown),
        (Err(KeyFailure::AccessDenied), Presence::Unknown),
        (Err(KeyFailure::Link), Presence::Unknown),
        (Err(KeyFailure::InvalidName), Presence::Unknown),
        (Err(KeyFailure::Windows(5000)), Presence::Unknown),
    ] {
        assert_eq!(presence(opened), expected, "{opened:?}");
    }

    let missing = random_name();
    let missing = missing.as_str();
    // The list of processors and a link are fixed examples.
    let system: &[&str] = &["HARDWARE", "DESCRIPTION", "System"];
    for view in [Bits64, Bits32] {
        for (ancestors, leaf, name, expected) in [
            (system, "CentralProcessor", "0", Presence::Present),
            (system, "CentralProcessor", missing, Presence::Missing),
            (system, missing, "0", Presence::Unknown),
            (&["HARDWARE", missing], "System", "0", Presence::Unknown),
            (&[], "SYSTEM", "CurrentControlSet", Presence::Unknown),
            (&["SYSTEM"], "CurrentControlSet", missing, Presence::Unknown),
            (
                &["SYSTEM", "CurrentControlSet"],
                "Control",
                missing,
                Presence::Unknown,
            ),
        ] {
            let found = look_up(ancestors, leaf, view, &utf16(name));
            assert_eq!(found, expected, "{leaf} {name}");
        }
    }
}

/// The list of processors is a fixed example of a key with subkeys.
#[test]
fn comparing_leaves_the_events_as_they_are() {
    let processors: (&[&str], _) = (&["HARDWARE", "DESCRIPTION", "System"], "CentralProcessor");
    for (ancestors, leaf) in [EMPTY, processors] {
        // Stops after one pass over each view.
        let run = |is_compared: bool| {
            let monitor = MachineMonitor::new().expect("create monitor");
            let stop = monitor.stop_handle();
            let mut given = Vec::new();
            let mut visit = |update| {
                given.push(describe(update));
                if given.last().is_some_and(|line| line == "end 32") {
                    stop.stop().expect("stop");
                }
            };
            let result = if is_compared {
                monitor_changes(&monitor.stop, ancestors, leaf, PLENTY, visit)
            } else {
                let raw = |event| visit(MachineUpdate::Raw(event));
                monitor_subkeys(&monitor.stop, ancestors, leaf, raw)
            };
            assert_eq!(result, Ok(()));
            given
        };
        let given = run(true);
        assert!(given.len() >= 4);
        assert_eq!(given, run(false));
    }

    let monitor = MachineMonitor::new().expect("create monitor");
    monitor.stop_handle().stop().expect("stop");
    assert_eq!(monitor.run_with_changes(PLENTY, |_| unreachable!()), Ok(()));
}

enum Seen {
    End(View, Outcome),
    Change(MachineChange),
    Gap,
}

/// Compares passes over a key on another thread. Stops on drop, so a failed test ends
/// too.
struct Running {
    stop: StopHandle,
    seen: Receiver<Seen>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.stop.stop();
    }
}

impl Running {
    fn start(name: &str) -> Self {
        let monitor = MachineMonitor::new().expect("create monitor");
        let stop = monitor.stop_handle();
        let name = name.to_owned();
        let (send, seen) = channel();
        thread::spawn(move || {
            let result = monitor_changes(&monitor.stop, &["SOFTWARE"], &name, PLENTY, |update| {
                // Fails only if the test is over.
                let _ = match update {
                    MachineUpdate::Raw(MachineEvent::End(view, outcome)) => {
                        send.send(Seen::End(view, outcome))
                    }
                    MachineUpdate::Raw(_) => Ok(()),
                    MachineUpdate::Change(change) => send.send(Seen::Change(change)),
                    MachineUpdate::Gap(_) => send.send(Seen::Gap),
                };
            });
            assert_eq!(result, Ok(()));
        });
        Self { stop, seen }
    }

    fn next(&self, end: Instant) -> Seen {
        let left = end.saturating_duration_since(Instant::now());
        self.seen.recv_timeout(left).expect("something in time")
    }

    /// Waits for passes over both views that end like this, without any change.
    fn wait_for_ends(&self, mut expected: Vec<(View, Outcome)>) {
        let end = Instant::now() + 3 * PATIENCE;
        while !expected.is_empty() {
            match self.next(end) {
                Seen::End(view, outcome) => expected.retain(|one| *one != (view, outcome)),
                Seen::Change(_) => panic!("unexpected change"),
                Seen::Gap => panic!("unexpected gap"),
            }
        }
    }

    /// Waits for exactly these changes, in any order.
    fn wait_for(&self, what: &str, mut expected: Vec<MachineChange>) {
        let end = Instant::now() + 4 * PATIENCE;
        while !expected.is_empty() {
            match self.next(end) {
                Seen::End(..) => {}
                Seen::Change(change) => {
                    let index = expected.iter().position(|one| *one == change);
                    expected.swap_remove(index.unwrap_or_else(|| panic!("{what}: another change")));
                }
                Seen::Gap => panic!("{what}: unexpected gap"),
            }
        }
    }
}

#[test]
#[ignore = "needs elevation and creates volatile keys in HKLM\\SOFTWARE"]
fn tells_changes_of_real_keys_in_both_views() {
    let name = random_name();
    let [kept, upper, lower, denied] = ["kept", "ÉA", "éa", "denied"].map(utf16);
    let surrogate = vec![0xD800, u16::from(b'x')];
    let add = |fixture: &mut Fixture, name: &[u16], text: &str| {
        fixture.add(name, None, &[("DisplayVersion", REG_SZ, &version(text))]);
    };
    let change = |view, name: &[u16], kind| MachineChange {
        view,
        key_name: name.to_vec(),
        kind,
    };
    let moved = |previous, current, direction| ChangeKind::VersionChanged {
        previous: utf16(previous),
        current: utf16(current),
        direction,
    };

    // What is there at the start is no change. The other view has no list yet.
    let mut native = Fixture::new(&name, Bits64);
    add(&mut native, &kept, "1.0");
    let monitor = Running::start(&name);
    monitor.wait_for_ends(vec![(Bits64, COMPLETE), (Bits32, NO_LIST)]);

    let mut other = Fixture::new(&name, Bits32);
    add(&mut native, &upper, "1.0");
    add(&mut native, &surrogate, "1");
    add(&mut other, &upper, "1.0");
    let added = vec![
        change(Bits64, &upper, ChangeKind::Added),
        change(Bits64, &surrogate, ChangeKind::Added),
        change(Bits32, &upper, ChangeKind::Added),
    ];
    monitor.wait_for("added", added);
    // Another value is no change. The pass that it causes has surely read the versions,
    // which were written only after the keys were added.
    native.set_value(&upper, "Publisher", REG_SZ, &version("other"));
    other.set_value(&upper, "Publisher", REG_SZ, &version("other"));
    monitor.wait_for_ends(vec![(Bits64, COMPLETE), (Bits32, COMPLETE)]);

    native.set_value(&upper, "DisplayVersion", REG_SZ, &version("1.1"));
    other.set_value(&upper, "DisplayVersion", REG_SZ, &version("0.9"));
    let changed = vec![
        change(Bits64, &upper, moved("1.0", "1.1", Direction::Higher)),
        change(Bits32, &upper, moved("1.0", "0.9", Direction::Lower)),
    ];
    monitor.wait_for("versions", changed);

    // Removed and added again with another case, like an update.
    native.remove(&upper);
    add(&mut native, &lower, "1.2");
    let changed = vec![change(
        Bits64,
        &lower,
        moved("1.1", "1.2", Direction::Higher),
    )];
    monitor.wait_for("added again", changed);

    other.add(&denied, Some(NO_READING), &[]);
    monitor.wait_for("denied", vec![change(Bits32, &denied, ChangeKind::Added)]);

    let start = Instant::now();
    native.remove(&lower);
    native.remove(&surrogate);
    other.remove(&denied);
    let removed = vec![
        change(Bits64, &lower, ChangeKind::Removed),
        change(Bits64, &surrogate, ChangeKind::Removed),
        change(Bits32, &denied, ChangeKind::Removed),
    ];
    monitor.wait_for("removed", removed);
    assert!(start.elapsed() >= Duration::from_secs(30));

    // Losing a whole list removes nothing.
    drop((native, other));
    monitor.wait_for_ends(vec![(Bits64, NO_LIST), (Bits32, NO_LIST)]);
}
