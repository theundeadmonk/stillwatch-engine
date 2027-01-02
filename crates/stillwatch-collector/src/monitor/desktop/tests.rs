//! Tests of how the three threads start and end, with made-up work. None of them reads
//! registrations, looks for users or asks Windows Installer.

use std::array;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Barrier, Condvar, Mutex};
use std::thread::{self, Builder};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_CANT_OPEN_ANONYMOUS};
use windows_sys::Win32::Security::{SecurityAnonymous, SecurityImpersonation};

use super::{
    DesktopError, DesktopMonitor, DesktopSource, Group, Startup, Worker, changes, products,
    supervise, users,
};
use crate::monitor::tests::{EMPTY, PATIENCE};
use crate::monitor::{MachineEvent, MachineUpdate};
use crate::sys::fixture::{handle_count, impersonate};
use crate::sys::{self, Event, is_impersonating};
use crate::tests::{COMPLETE, stopped};
use crate::{Stop, View};

const SOURCES: [DesktopSource; 3] = [
    DesktopSource::Machine,
    DesktopSource::User,
    DesktopSource::Msi,
];
const PLENTY: usize = 1024 * 1024;

/// Runs a test that hangs if something is wrong. Then this fails and leaves its threads
/// behind, which the end of the process ends.
fn bounded(test: impl FnOnce() + Send + 'static) {
    let (send, done) = channel();
    let runner = thread::spawn(move || {
        test();
        let _ = send.send(());
    });
    // A panic also ends this, by dropping the sender.
    let result = done.recv_timeout(PATIENCE);
    assert_ne!(result, Err(RecvTimeoutError::Timeout), "it hangs");
    if let Err(payload) = runner.join() {
        resume_unwind(payload);
    }
}

fn event() -> Event {
    Event::new().expect("create event")
}

/// `make` gives the work of the source at this index.
fn workers<'a, W>(make: impl Fn(usize) -> W) -> [Worker<'a>; 3]
where
    W: FnOnce(&Group) -> Result<(), u32> + Send + 'a,
{
    array::from_fn(|index| Worker::new(SOURCES[index], "test", make(index)))
}

/// Returns once the two others wait in the startup.
fn until_others_wait(group: &Group) {
    while group.startup().missing > 1 {
        thread::yield_now();
    }
}

/// Like an idle monitor. Only the end of another worker ends this.
fn until_stopped(group: &Group) {
    sys::wait(group.stop, None, 2 * PATIENCE).expect("wait");
    assert_eq!(group.stop.is_set(), Ok(true));
}

/// Counts when a worker is over, however it ends.
struct Ended<'a>(&'a AtomicUsize);

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn nobody_begins_before_all_have_asked() {
    bounded(|| {
        // One is much slower than the others, and its request fails.
        for slow in 0..3 {
            let stop = event();
            let log = Mutex::new(Vec::new());
            let add = |what| log.lock().expect("no panic").push(what);
            let all_began = Barrier::new(3);
            let (add, all_began) = (&add, &all_began);
            let result = supervise(
                &stop,
                workers(|index| {
                    move |group: &Group| {
                        group.run(|| {
                            let mut watch = Ok(());
                            if index == slow {
                                until_others_wait(group);
                                watch = Err(ERROR_ACCESS_DENIED);
                            }
                            add("asked");
                            move || {
                                assert_eq!(watch.is_err(), index == slow, "its own result");
                                add("began");
                                all_began.wait();
                                Ok(())
                            }
                        })
                    }
                }),
            );
            assert!(result.is_ok(), "{result:?}");
            let expected = ["asked", "asked", "asked", "began", "began", "began"];
            assert_eq!(log.into_inner().expect("no panic"), expected);
        }
    });
}

#[test]
fn a_stop_before_or_during_the_startup_begins_nothing() {
    bounded(|| {
        for at in [None, Some(0), Some(1), Some(2)] {
            let stop = event();
            if at.is_none() {
                stop.set().expect("stop");
            }
            let (asked, began) = (&AtomicUsize::new(0), &AtomicUsize::new(0));
            let result = supervise(
                &stop,
                workers(|index| {
                    move |group: &Group| {
                        group.run(|| {
                            asked.fetch_add(1, Ordering::SeqCst);
                            if at == Some(index) {
                                // So all three are ready after this.
                                until_others_wait(group);
                                group.stop.set().expect("stop");
                            }
                            || {
                                began.fetch_add(1, Ordering::SeqCst);
                                Ok(())
                            }
                        })
                    }
                }),
            );
            assert!(result.is_ok(), "{result:?}");
            let expected = if at.is_none() { 0 } else { 3 };
            assert_eq!(asked.load(Ordering::SeqCst), expected);
            assert_eq!(began.load(Ordering::SeqCst), 0);
        }

        // Another one can end just after the last has arrived.
        let group = Group {
            stop: &event(),
            startup: Mutex::new(Startup {
                missing: 1,
                is_aborted: true,
            }),
            changed: Condvar::new(),
        };
        assert!(!group.arrive());
    });
}

/// Without the message of a real panic.
fn panic_with(index: usize) -> ! {
    resume_unwind(Box::new(index))
}

/// Gives the payload of [`panic_with`] as the error.
fn caught(run: impl FnOnce() -> Result<(), DesktopError>) -> Result<Option<DesktopError>, usize> {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(result) => Ok(result.err()),
        Err(payload) => Err(*payload.downcast().expect("a made-up panic")),
    }
}

#[test]
fn one_that_ends_early_ends_all() {
    bounded(|| {
        for (bad, expected) in SOURCES.into_iter().enumerate() {
            for (is_ready, panics) in [(false, false), (false, true), (true, false), (true, true)] {
                let stop = event();
                let (began, ended) = (&AtomicUsize::new(0), &AtomicUsize::new(0));
                let all_began = &Barrier::new(3);
                let fail = move || if panics { panic_with(bad) } else { Err(7) };
                let work = |index| {
                    move |group: &Group| {
                        let _ended = Ended(ended);
                        if index == bad && !is_ready {
                            until_others_wait(group);
                            return fail();
                        }
                        group.run(|| {
                            move || {
                                began.fetch_add(1, Ordering::SeqCst);
                                all_began.wait();
                                if index == bad {
                                    return fail();
                                }
                                until_stopped(group);
                                Ok(())
                            }
                        })
                    }
                };
                let result = caught(|| supervise(&stop, workers(work)));
                if panics {
                    assert_eq!(result.expect_err("panics"), bad);
                } else {
                    let error = result.expect("no panic");
                    assert!(
                        matches!(error, Some(DesktopError::Monitor { source, code: 7 })
                            if source == expected),
                        "{error:?}"
                    );
                }
                assert_eq!(ended.load(Ordering::SeqCst), 3);
                let expected = if is_ready { 3 } else { 0 };
                assert_eq!(began.load(Ordering::SeqCst), expected);
            }
        }
    });
}

#[test]
fn a_panic_comes_before_errors_and_then_the_order_of_sources_counts() {
    bounded(|| {
        // How each of them ends, where `None` is a panic. The second one is always the first.
        for (ends, expected) in [
            ([Some(1), Some(2), Some(3)], Ok(0)),
            ([Some(0), Some(2), Some(3)], Ok(1)),
            ([Some(1), Some(2), None], Err(2)),
            ([None, Some(2), None], Err(0)),
        ] {
            let stop = event();
            let all_began = &Barrier::new(3);
            let work = |index: usize| {
                move |group: &Group| {
                    group.run(|| {
                        move || {
                            all_began.wait();
                            if index != 1 {
                                until_stopped(group);
                            }
                            match ends[index] {
                                Some(0) => Ok(()),
                                Some(code) => Err(code),
                                None => panic_with(index),
                            }
                        }
                    })
                }
            };
            let result = caught(|| supervise(&stop, workers(work))).map(|error| match error {
                Some(DesktopError::Monitor { source, code }) => {
                    let index = SOURCES.iter().position(|one| *one == source);
                    let index = index.expect("is a source");
                    assert_eq!(Some(code), ends[index]);
                    index
                }
                other => panic!("{other:?}"),
            });
            assert_eq!(result, expected);
        }
    });
}

#[test]
fn a_thread_that_cannot_start_ends_those_before_it() {
    bounded(|| {
        for bad in 0..3 {
            let stop = event();
            let (began, ended) = (&AtomicUsize::new(0), &AtomicUsize::new(0));
            let mut workers = workers(|_| {
                move |group: &Group| {
                    let _ended = Ended(ended);
                    group.run(|| {
                        || {
                            began.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        }
                    })
                }
            });
            // No address space has room for this.
            workers[bad].thread = Builder::new().stack_size(usize::MAX / 2);
            let result = supervise(&stop, workers);
            assert!(
                matches!(result, Err(DesktopError::Thread { source, .. }) if source == SOURCES[bad]),
                "{result:?}"
            );
            assert_eq!(ended.load(Ordering::SeqCst), bad);
            assert_eq!(began.load(Ordering::SeqCst), 0);
        }
    });
}

/// Uses the real monitor of the machine three times, for a key that every system has.
#[test]
fn a_slow_callback_delays_no_other_source() {
    bounded(|| {
        let stop = &event();
        let (send, others) = channel();
        let others = Mutex::new(others);
        let seen = [const { Mutex::new(Vec::new()) }; 3];
        let (seen, others) = (&seen, &others);
        let result = supervise(
            stop,
            workers(|index| {
                let send = send.clone();
                let visit = move |update| {
                    let MachineUpdate::Raw(event) = update else {
                        panic!("nothing changes");
                    };
                    let (view, outcome) = match event {
                        MachineEvent::Begin(view) => (view, None),
                        MachineEvent::End(view, outcome) => (view, Some(outcome)),
                        MachineEvent::Registration(_) => panic!("there is none"),
                    };
                    let mut seen = seen[index].lock().expect("no panic");
                    seen.push((view, outcome));
                    if index > 0 && seen.len() == 4 {
                        send.send(()).expect("test is running");
                    } else if index == 0 && seen.len() == 1 {
                        let others = others.lock().expect("no panic");
                        for _ in 0..2 {
                            others.recv_timeout(PATIENCE).expect("the others go on");
                        }
                        stop.set().expect("stop");
                    }
                };
                move |group: &Group| {
                    group.run(|| changes::prepare(stop, EMPTY.0, EMPTY.1, PLENTY, visit))
                }
            }),
        );
        assert!(result.is_ok(), "{result:?}");

        let seen = seen.each_ref().map(|seen| seen.lock().expect("no panic"));
        let cancelled = stopped(Stop::Cancelled);
        assert_eq!(
            *seen[0],
            [(View::Bits64, None), (View::Bits64, Some(cancelled))]
        );
        for seen in &seen[1..] {
            let both = [View::Bits64, View::Bits32]
                .map(|view| [(view, None), (view, Some(COMPLETE))])
                .concat();
            assert_eq!(**seen, both);
        }
    });
}

/// This asks Windows for real reports about `HKEY_USERS` and the log, but reads neither.
#[test]
fn asking_for_reports_gives_and_reads_nothing() {
    bounded(|| {
        let stop = event();
        let machine = changes::prepare(&stop, EMPTY.0, EMPTY.1, PLENTY, |_| unreachable!());
        let user = users::prepare(&stop, PLENTY, |_| unreachable!());
        let msi = products::prepare(&stop, PLENTY, |_| unreachable!());
        stop.set().expect("stop");
        assert_eq!([machine(), user(), msi()], [Ok(()); 3]);
    });
}

#[test]
fn nothing_starts_if_stopped_before() {
    let monitor = DesktopMonitor::new().expect("create monitor");
    let stop = monitor.stop_handle();
    stop.stop().expect("stop");
    // Callbacks can borrow.
    let mut given = [0; 3];
    let [machine, user, msi] = &mut given;
    let result = monitor.run_with_changes(PLENTY, |_| *machine += 1, |_| *user += 1, |_| *msi += 1);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(given, [0; 3]);
    // The handle can outlive the monitor.
    stop.stop().expect("stop after the end");
}

#[test]
fn a_caller_who_impersonates_is_refused() {
    let refused = |level| {
        let monitor = DesktopMonitor::new().expect("create monitor");
        impersonate(level, || {
            monitor.run_with_changes(
                PLENTY,
                |_| unreachable!(),
                |_| unreachable!(),
                |_| unreachable!(),
            )
        })
    };
    bounded(move || {
        assert_eq!(is_impersonating(), Ok(false));
        let result = refused(SecurityImpersonation);
        assert!(
            matches!(result, Err(DesktopError::Impersonating)),
            "{result:?}"
        );
        let result = refused(SecurityAnonymous);
        assert!(
            matches!(
                result,
                Err(DesktopError::Identity(ERROR_CANT_OPEN_ANONYMOUS))
            ),
            "{result:?}"
        );
        assert_eq!(is_impersonating(), Ok(false));

        // Other tests run at the same time and use some handles, but far fewer than this
        // would leak.
        let before = handle_count();
        impersonate(SecurityImpersonation, || {
            for _ in 0..500 {
                assert_eq!(is_impersonating(), Ok(true));
            }
        });
        let after = handle_count();
        assert!(after < before + 250, "{before} handles became {after}");
    });
}
