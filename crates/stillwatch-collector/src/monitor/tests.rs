//! Tests of the timing and of each pass with made-up answers, and of stopping with
//! keys that every system has. The test that creates keys is ignored by default.

use std::cell::Cell;
use std::ops::ControlFlow::Continue;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;
use windows_sys::Win32::System::Registry::REG_SZ;

use super::{
    MachineEvent, MachineMonitor, Raw, Slot, StopHandle, ahead, first_due, monitor_subkeys,
    monitor_views, pass,
};
use crate::sys::fixture::{Fixture, NO_READING, handle_count, random_name};
use crate::sys::milliseconds;
use crate::tests::{COMPLETE, data, stopped, values};
use crate::{
    KeyFailure, Outcome, Registration, Scope, Stop, VALUE_NAMES, Value, Values, View, open_watched,
    utf16,
};

const VIEWS: [View; 2] = [View::Bits64, View::Bits32];
pub const GAPS: Outcome = Outcome {
    end: Ok(()),
    has_gaps: true,
};
/// A key without subkeys that every Windows system has and never changes.
pub const EMPTY: (&[&str], &str) = (&["SYSTEM"], "Select");
/// Far more than anything here should take.
pub const PATIENCE: Duration = Duration::from_secs(30);

fn ms(number: u64) -> Duration {
    Duration::from_millis(number)
}

fn secs(number: u64) -> Duration {
    Duration::from_secs(number)
}

#[test]
fn the_result_of_a_pass_sets_when_the_next_is_due() {
    let now = Instant::now();
    let mut schedule = Slot::new(View::Bits64, now).schedule;
    assert_eq!(schedule.due, now);

    let failures = [
        Stop::Changed,
        Stop::Uninstall(KeyFailure::Missing),
        Stop::Ancestor(KeyFailure::Link),
        Stop::Watch(ERROR_INVALID_HANDLE),
    ];
    for (outcome, delay) in [(COMPLETE, secs(15 * 60)), (GAPS, secs(60))] {
        let retries = [1, 2, 4, 8, 16, 32, 60, 60, 60];
        for (retry, stop) in retries.into_iter().zip(failures.into_iter().cycle()) {
            schedule.finish(now, stopped(stop));
            assert_eq!(schedule.due, now + secs(retry));
        }
        // This also starts the retries over.
        schedule.finish(now, outcome);
        assert_eq!(schedule.due, now + delay);
    }

    schedule.failures = u32::MAX;
    schedule.finish(now, stopped(Stop::Changed));
    assert_eq!(schedule.due, now + secs(60));
}

#[test]
fn a_change_brings_the_next_pass_forward_but_never_delays_it() {
    let end = Instant::now();
    for (outcome, delay) in [(COMPLETE, secs(15 * 60)), (GAPS, secs(60))] {
        for (changed, due) in [
            (ms(0), secs(1)),
            (ms(850), secs(1)),
            (ms(900), ms(1050)),
            (secs(30), ms(30_150)),
            (delay - ms(100), delay),
            (delay + secs(1), delay),
        ] {
            let mut schedule = Slot::new(View::Bits64, end).schedule;
            schedule.finish(end, outcome);
            schedule.change(end + changed);
            assert_eq!(schedule.due, end + due, "{changed:?}");
        }
    }
}

#[test]
fn neither_view_keeps_the_other_waiting() {
    let start = Instant::now();
    // How each pass over the other view ends, and how many there are at least.
    for (outcome, least) in [(COMPLETE, 4), (GAPS, 45), (stopped(Stop::Changed), 45)] {
        // The view that changes all the time can be either.
        for hot in VIEWS {
            let mut slots = VIEWS.map(|view| Slot::new(view, start));
            let mut now = start;
            let mut passes = [0, 0];
            while now < start + secs(60 * 60) {
                let slot = first_due(&mut slots);
                now = now.max(slot.schedule.due);
                // Only the other view can have been read since this was due.
                assert!(now - slot.schedule.due <= secs(10));
                // Each pass takes far longer than the shortest pause.
                now += secs(10);
                if slot.view == hot {
                    passes[0] += 1;
                    slot.schedule.finish(now, COMPLETE);
                    slot.schedule.change(now);
                } else {
                    passes[1] += 1;
                    slot.schedule.finish(now, outcome);
                }
            }
            assert!(passes[0] > 250, "{passes:?}");
            assert!(passes[1] >= least, "{passes:?}");
        }
    }
}

#[test]
fn waits_are_rounded_up_and_never_infinite() {
    for (time, expected) in [
        (Duration::ZERO, 0),
        (Duration::from_nanos(1), 1),
        (ms(150), 150),
        (ms(150) + Duration::from_nanos(1), 151),
        (ms(u64::from(u32::MAX)), u32::MAX - 1),
        (Duration::MAX, u32::MAX - 1),
    ] {
        assert_eq!(milliseconds(time), expected, "{time:?}");
    }
}

fn registration() -> Registration {
    Registration {
        scope: Scope::Machine(View::Bits32),
        key_name: utf16("name"),
        observed_at: SystemTime::now(),
        values: Ok(values(Value::Absent)),
    }
}

/// Reads up to two registrations. `answer` is given from the check at `at` on,
/// counted from 0. Gives how many registrations were visited, how the pass ended and
/// what was returned.
fn pass_with(
    at: u32,
    answer: Result<bool, u32>,
    count: u32,
    result: Outcome,
) -> (u32, Outcome, Result<Outcome, u32>) {
    let checks = Cell::new(0);
    let (mut begins, mut visited, mut end) = (0, 0, None);
    let returned = pass(
        MachineEvent::Begin(View::Bits32),
        MachineEvent::Registration,
        |outcome| MachineEvent::End(View::Bits32, outcome),
        || {
            let now = checks.replace(checks.get() + 1);
            if now < at { Ok(false) } else { answer }
        },
        |visit| {
            for _ in 0..count {
                if visit(registration()).is_break() {
                    return Outcome {
                        end: Err(Stop::Cancelled),
                        ..result
                    };
                }
            }
            result
        },
        &mut |event| {
            assert!(end.is_none(), "nothing comes after the end");
            match event {
                MachineEvent::Begin(View::Bits32) => begins += 1,
                MachineEvent::Registration(_) => visited += 1,
                MachineEvent::End(View::Bits32, outcome) => end = Some(outcome),
                _ => panic!("wrong view"),
            }
            assert_eq!(begins, 1);
        },
    );
    (visited, end.expect("every pass ends"), returned)
}

#[test]
fn every_pass_ends_however_it_is_stopped() {
    let code = ERROR_INVALID_HANDLE;
    for (answer, stop) in [(Ok(true), Stop::Cancelled), (Err(code), Stop::Watch(code))] {
        let returned = |outcome| answer.map(|_| outcome);
        // Right after the beginning, before and after each of two, and at the end.
        for (at, visited) in [(0, 0), (1, 0), (2, 1), (3, 1), (4, 2), (5, 2)] {
            let end = stopped(stop);
            let expected = (visited, end, returned(end));
            assert_eq!(pass_with(at, answer, 2, COMPLETE), expected, "{at}");
        }
        // An empty source is no exception.
        for at in [0, 1] {
            let end = stopped(stop);
            let expected = (0, end, returned(end));
            assert_eq!(pass_with(at, answer, 0, COMPLETE), expected, "{at}");
        }
        // Gaps and what went wrong before stay visible.
        let end = Outcome {
            end: Err(stop),
            has_gaps: true,
        };
        assert_eq!(pass_with(3, answer, 1, GAPS), (1, end, returned(end)));
        let end = stopped(Stop::Uninstall(KeyFailure::AccessDenied));
        assert_eq!(pass_with(1, answer, 0, end), (0, end, returned(end)));
    }

    for end in [COMPLETE, GAPS, stopped(Stop::Changed)] {
        assert_eq!(pass_with(u32::MAX, Ok(true), 2, end), (2, end, Ok(end)));
    }
}

/// A complete pass, whose events came in the right order.
struct Pass {
    view: View,
    seen: Vec<(Vec<u16>, Result<Values, KeyFailure>)>,
    outcome: Outcome,
}

/// Monitors a key on another thread. Stops it on drop, so a failed test ends too.
struct Running {
    stop: StopHandle,
    passes: Receiver<Pass>,
    result: Receiver<Result<(), u32>>,
    /// The last pass over each view.
    last: [Option<Pass>; 2],
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.stop.stop();
    }
}

impl Running {
    fn start(ancestors: &'static [&'static str], leaf: &str) -> Self {
        let monitor = MachineMonitor::new().expect("create monitor");
        let stop = monitor.stop_handle();
        let leaf = leaf.to_owned();
        let (send_pass, passes) = channel();
        let (send_result, result) = channel();
        thread::spawn(move || {
            let mut pass = None;
            let result = monitor_subkeys(&monitor.stop, ancestors, &leaf, |event| match event {
                MachineEvent::Begin(view) => {
                    let new = Pass {
                        view,
                        seen: Vec::new(),
                        outcome: COMPLETE,
                    };
                    assert!(pass.replace(new).is_none(), "passes overlap");
                }
                MachineEvent::Registration(registration) => {
                    let pass = pass.as_mut().expect("inside a pass");
                    assert!(registration.scope == Scope::Machine(pass.view));
                    pass.seen.push((registration.key_name, registration.values));
                }
                MachineEvent::End(view, outcome) => {
                    let mut pass = pass.take().expect("inside a pass");
                    assert_eq!(pass.view, view);
                    pass.outcome = outcome;
                    pass.seen.sort_by(|(a, _), (b, _)| a.cmp(b));
                    // Fails only if the test is over.
                    let _ = send_pass.send(pass);
                }
            });
            let _ = send_result.send(result);
        });
        Self {
            stop,
            passes,
            result,
            last: [None, None],
        }
    }

    /// Waits until the last pass over this view is as expected.
    fn wait_for(&mut self, view: View, what: &str, is_expected: impl Fn(&Pass) -> bool) {
        let end = Instant::now() + PATIENCE;
        let index = usize::from(view == View::Bits32);
        while !self.last[index].as_ref().is_some_and(&is_expected) {
            let left = end.saturating_duration_since(Instant::now());
            let Ok(pass) = self.passes.recv_timeout(left) else {
                panic!("{view:?} never gave: {what}");
            };
            let index = usize::from(pass.view == View::Bits32);
            self.last[index] = Some(pass);
        }
    }

    fn wait_for_end(&mut self, view: View, outcome: Outcome) {
        let what = format!("{outcome:?}");
        self.wait_for(view, &what, |pass| pass.outcome == outcome);
    }

    fn finish(self) {
        self.stop.stop().expect("stop");
        let result = self.result.recv_timeout(PATIENCE);
        assert_eq!(result, Ok(Ok(())), "the monitor returns");
    }
}

#[test]
fn nothing_is_read_if_stopped_before() {
    let monitor = MachineMonitor::new().expect("create monitor");
    let stop = monitor.stop_handle();
    drop(stop.clone());
    assert_eq!(monitor.stop.is_set(), Ok(false), "a drop does not stop it");
    stop.stop().expect("stop");
    stop.stop().expect("stop again");
    assert_eq!(monitor.run(|_| unreachable!()), Ok(()));
    // The handle can outlive the monitor.
    stop.stop().expect("stop after the end");
}

#[test]
fn stopping_ends_an_idle_monitor_and_one_that_retries() {
    let mut idle = Running::start(EMPTY.0, EMPTY.1);
    let mut retrying = Running::start(&["SOFTWARE"], &random_name());
    for view in VIEWS {
        idle.wait_for_end(view, COMPLETE);
        retrying.wait_for_end(view, stopped(Stop::Uninstall(KeyFailure::Missing)));
    }
    idle.finish();
    retrying.finish();
}

/// The list of processors is a fixed example of a key with subkeys.
#[test]
fn stopping_from_any_event_starts_no_other_pass() {
    let processors: (&[&str], _) = (&["HARDWARE", "DESCRIPTION", "System"], "CentralProcessor");
    // The event to stop at, what comes until the end and how that is.
    for ((ancestors, leaf), stop_at, expected, end) in [
        (EMPTY, 'b', "be", stopped(Stop::Cancelled)),
        (EMPTY, 'e', "be", COMPLETE),
        (processors, 'r', "bre", stopped(Stop::Cancelled)),
    ] {
        let monitor = MachineMonitor::new().expect("create monitor");
        let stop = monitor.stop_handle();
        let mut events = String::new();
        let result = monitor_subkeys(&monitor.stop, ancestors, leaf, |event| {
            let kind = match event {
                MachineEvent::Begin(View::Bits64) => 'b',
                MachineEvent::Registration(_) => 'r',
                MachineEvent::End(View::Bits64, outcome) => {
                    assert_eq!(outcome, end);
                    'e'
                }
                _ => panic!("the other view was started"),
            };
            events.push(kind);
            if kind == stop_at {
                stop.stop().expect("stop");
            }
        });
        assert_eq!((result, events.as_str()), (Ok(()), expected));
    }
}

#[test]
fn what_was_asked_ahead_is_used_once() {
    let asked = Cell::new(0);
    let mut next = ahead(|| {
        asked.set(asked.get() + 1);
        // The first one fails, which is no reason to ask again.
        if asked.get() == 1 {
            Err(1)
        } else {
            Ok(asked.get())
        }
    });
    assert_eq!(asked.get(), 1);
    assert_eq!([next(), next(), next()], [Err(1), Ok(2), Ok(3)]);
    assert_eq!(asked.get(), 3);
}

/// What was asked before the first pass over a view can have failed or noticed a change by
/// then. Neither gives an empty list.
#[test]
fn a_first_pass_never_hides_what_came_before_it() {
    let denied = Stop::Uninstall(KeyFailure::AccessDenied);
    let monitor = MachineMonitor::new().expect("create monitor");
    let mut ends = Vec::new();
    let result = monitor_views(
        &monitor.stop,
        |view| match view {
            View::Bits64 => Err(denied),
            View::Bits32 => {
                let watched = open_watched(EMPTY.0, EMPTY.1, view)?;
                watched.as_ref().set().expect("act as if it changed");
                Ok(watched)
            }
        },
        &mut Raw(|event| {
            if let MachineEvent::End(view, outcome) = event {
                ends.push((view, outcome));
                if ends.len() == 2 {
                    monitor.stop.set().expect("stop");
                }
            }
        }),
    );
    assert_eq!(result, Ok(()));
    let expected = [
        (View::Bits64, stopped(denied)),
        (View::Bits32, stopped(Stop::Changed)),
    ];
    assert_eq!(ends, expected);
}

/// Other tests run at the same time and use some handles, but far fewer than this
/// would leak.
#[test]
fn stopped_monitors_leave_no_handles_open() {
    let before = handle_count();
    for _ in 0..500 {
        let monitor = MachineMonitor::new().expect("create monitor");
        let stop = Arc::clone(&monitor.stop);
        let mut ends = 0;
        let result = monitor_subkeys(&monitor.stop, EMPTY.0, EMPTY.1, |event| {
            if let MachineEvent::End(_, outcome) = event {
                assert_eq!(outcome, COMPLETE);
                ends += 1;
                if ends == 2 {
                    stop.set().expect("stop");
                }
            }
        });
        assert_eq!((result, ends), (Ok(()), 2));
    }
    let after = handle_count();
    assert!(after < before + 250, "{before} handles became {after}");
}

pub fn version(text: &str) -> Vec<u8> {
    let text = format!("{text}\0");
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// What an entry with only this version gives.
pub fn only_version(bytes: &[u8]) -> Result<Values, KeyFailure> {
    Ok(VALUE_NAMES.map(|name| match name {
        "DisplayVersion" => data(REG_SZ, bytes),
        _ => Value::Absent,
    }))
}

#[test]
#[ignore = "needs elevation and creates volatile keys in HKLM\\SOFTWARE"]
fn monitors_real_keys_in_both_views() {
    let name = random_name();
    let [a, b, denied] = ["a", "b", "denied"].map(utf16);
    let set = |fixture: &Fixture, child: &[u16], text: &str| {
        fixture.set_value(child, "DisplayVersion", REG_SZ, &version(text));
    };
    let missing = stopped(Stop::Uninstall(KeyFailure::Missing));
    let mut monitor = Running::start(&["SOFTWARE"], &name);
    // Waits for exactly these entries with these versions, and no gaps.
    let wait_for = |monitor: &mut Running, view, entries: &[(&[u16], &str)]| {
        let expected: Vec<_> = entries
            .iter()
            .map(|(name, text)| (name.to_vec(), only_version(&version(text))))
            .collect();
        monitor.wait_for(view, &format!("{} entries", expected.len()), |pass| {
            pass.outcome == COMPLETE && pass.seen == expected
        });
    };

    // A missing key is never an empty list, and is found once it exists.
    for view in VIEWS {
        monitor.wait_for_end(view, missing);
    }
    let mut native = Fixture::new(&name, View::Bits64);
    let mut other = Fixture::new(&name, View::Bits32);
    native.add(&a, None, &[("DisplayVersion", REG_SZ, &version("64"))]);
    other.add(&a, None, &[("DisplayVersion", REG_SZ, &version("32"))]);
    wait_for(&mut monitor, View::Bits64, &[(&a, "64")]);
    wait_for(&mut monitor, View::Bits32, &[(&a, "32")]);

    // Changes in both views at once, in bursts that end with a lower version.
    for text in ["2.0", "3.0", "1.0"] {
        set(&native, &a, text);
        set(&other, &a, &format!("{text}-32"));
    }
    wait_for(&mut monitor, View::Bits64, &[(&a, "1.0")]);
    wait_for(&mut monitor, View::Bits32, &[(&a, "1.0-32")]);

    native.add(&b, None, &[("DisplayVersion", REG_SZ, &version("1"))]);
    wait_for(&mut monitor, View::Bits64, &[(&a, "1.0"), (&b, "1")]);

    // A gap stays visible, and a change is still noticed long before the retry.
    other.add(&denied, Some(NO_READING), &[]);
    monitor.wait_for_end(View::Bits32, GAPS);
    set(&other, &a, "4.0");
    let expected = [
        (a.clone(), only_version(&version("4.0"))),
        (denied.clone(), Err(KeyFailure::AccessDenied)),
    ];
    monitor.wait_for(View::Bits32, "the change next to a gap", |pass| {
        pass.outcome == GAPS && pass.seen == expected
    });
    other.remove(&denied);
    wait_for(&mut monitor, View::Bits32, &[(&a, "4.0")]);

    native.remove(&a);
    wait_for(&mut monitor, View::Bits64, &[(&b, "1")]);

    // One view loses its key and gets a new one. The other is still monitored.
    drop(native);
    monitor.wait_for_end(View::Bits64, missing);
    set(&other, &a, "5.0");
    wait_for(&mut monitor, View::Bits32, &[(&a, "5.0")]);
    let mut native = Fixture::new(&name, View::Bits64);
    native.add(&a, None, &[("DisplayVersion", REG_SZ, &version("6.0"))]);
    native.add(&b, None, &[("DisplayVersion", REG_SZ, &version("7.0"))]);
    wait_for(&mut monitor, View::Bits64, &[(&a, "6.0"), (&b, "7.0")]);

    monitor.finish();

    // Stopping during a pass gives nothing more than its end.
    let monitor = MachineMonitor::new().expect("create monitor");
    let stop = monitor.stop_handle();
    let (mut visited, mut ends) = (0, Vec::new());
    let result = monitor_subkeys(&monitor.stop, &["SOFTWARE"], &name, |event| match event {
        MachineEvent::Begin(_) => {}
        MachineEvent::Registration(_) => {
            visited += 1;
            stop.stop().expect("stop");
        }
        MachineEvent::End(view, outcome) => ends.push((view, outcome)),
    });
    assert_eq!((result, visited), (Ok(()), 1));
    assert_eq!(ends, [(View::Bits64, stopped(Stop::Cancelled))]);

    // Reading and monitoring left nothing behind that blocks a new key.
    drop((native, other));
    for view in VIEWS {
        let fixture = Fixture::new(&name, view);
        assert_eq!(fixture.read(|_| Continue(())), COMPLETE);
    }
}
