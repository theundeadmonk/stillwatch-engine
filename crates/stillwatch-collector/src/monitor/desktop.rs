//! Runs the three monitors at the same time. See [`DesktopMonitor`].

use std::io;
use std::mem::forget;
use std::panic::resume_unwind;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, Builder};

use super::{MachineUpdate, MsiUpdate, StopHandle, UserUpdate, changes, products, users};
use crate::sys::{self, Event};
use crate::{ANCESTORS, UNINSTALL};

#[cfg(test)]
mod tests;

/// One of the three monitors that [`DesktopMonitor`] runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopSource {
    /// As [`MachineMonitor`](super::MachineMonitor).
    Machine,
    /// As [`UserMonitor`](super::UserMonitor).
    User,
    /// As [`MsiMonitor`](super::MsiMonitor).
    Msi,
}

/// Why [`DesktopMonitor::run_with_changes`] failed.
#[derive(Debug)]
pub enum DesktopError {
    /// It could not be checked whether to stop, so nothing was started. Windows gave this
    /// error code.
    Stop(u32),
    /// The calling thread impersonates someone. Nothing was started.
    Impersonating,
    /// It is not certain that the calling thread impersonates nobody, so nothing was started.
    /// Windows gave this error code.
    Identity(u32),
    /// The thread for this source could not be started. Nothing was read.
    Thread {
        source: DesktopSource,
        error: io::Error,
    },
    /// This monitor could not go on. Windows gave this error code when waiting or checking an
    /// event.
    Monitor { source: DesktopSource, code: u32 },
}

/// Monitors the registrations of the whole machine, those of users and the products of
/// Windows Installer at the same time, until it is stopped.
///
/// ```no_run
/// use stillwatch_collector::DesktopMonitor;
///
/// # fn main() -> Result<(), u32> {
/// let monitor = DesktopMonitor::new()?;
/// let stop = monitor.stop_handle();
/// let worker = std::thread::spawn(move || {
///     monitor.run_with_changes(
///         1024 * 1024,
///         |_machine| { /* hand it over quickly */ },
///         |_user| { /* hand it over quickly */ },
///         |_msi| { /* hand it over quickly */ },
///     )
/// });
/// stop.stop()?;
/// if let Err(error) = worker.join().expect("no panic") {
///     eprintln!("{error:?}");
/// }
/// # Ok(())
/// # }
/// ```
///
/// # What it gives
///
/// Each source gives exactly what its own monitor gives, with all the limits of
/// [`MachineMonitor::run_with_changes`](super::MachineMonitor::run_with_changes),
/// [`UserMonitor::run_with_changes`](super::UserMonitor::run_with_changes) and
/// [`MsiMonitor::run_with_changes`](super::MsiMonitor::run_with_changes). Nothing is merged
/// or compared between them:
///
/// - The same software can be given by more than one source. These are separate
///   observations, and they can disagree.
/// - The order is only kept within one source. Passes of different sources can overlap.
/// - Users are looked for twice, for registrations and for products, with separate results.
///
/// # How it starts
///
/// Every source first asks Windows to report changes. Nothing is read or given before all of
/// them have tried. So a change during the first passes can lead to another one, and a slow
/// callback cannot delay when the other sources begin to notice changes.
///
/// - This is no snapshot, and sources are not read at the same moment. A change before the
///   first list that can be compared is only part of that list, and never given as a change.
/// - A request that failed keeps nobody waiting, and is given as in the separate monitors. If
///   the one for other profiles failed and then works for the first sweep,
///   [`UserGap::Unguarded`](super::UserGap::Unguarded) is still given once.
/// - Both views of the machine are watched before either is read. If Windows reports a change
///   to one before its first pass is over, even before anything of it was read, that pass ends
///   with [`Stop::Changed`](crate::Stop::Changed) and is tried again after 1 second. This is
///   likelier for the 32-bit view, because it is read after the 64-bit one.
///
/// # Limits
///
/// - It takes three threads while it runs, in addition to the calling one.
/// - It never starts a source again on its own. If one cannot go on, all of them end.
/// - The process and the callbacks must be trusted. This protects nothing from them.
pub struct DesktopMonitor {
    stop: Arc<Event>,
}

impl DesktopMonitor {
    /// Reads nothing and starts no thread yet.
    ///
    /// # Errors
    ///
    /// Windows gave this error code.
    pub fn new() -> Result<Self, u32> {
        let stop = Arc::new(Event::new()?);
        Ok(Self { stop })
    }

    /// Stops all sources together.
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            stop: Arc::clone(&self.stop),
        }
    }

    /// Blocks the calling thread until a [`StopHandle`] stops it. Returns at once if it was
    /// stopped before. All threads it started are over when it returns or panics.
    ///
    /// `budget` is the most bytes to keep for each view of the machine, for each user and for
    /// each scope of Windows Installer, as in the separate monitors. It is no limit for all of
    /// them together.
    ///
    /// # Callbacks
    ///
    /// Each callback is called on the thread of its own source, never twice at the same time,
    /// but at the same time as the others. All three must return promptly. A slow one delays
    /// only its own source, but also the end of all of them. None of them may
    ///
    /// - wait for another callback or for this function to return,
    /// - ask Windows Installer for products or change any. This is not only for `msi`, because
    ///   it can disturb a pass on the other thread, and only `msi` has a check that refuses
    ///   [`read_products`](crate::msi::read_products),
    /// - run a monitor or read registrations,
    /// - leave its thread impersonating someone.
    ///
    /// # Identity
    ///
    /// Everything is read as the process. New threads do not take over whom the calling thread
    /// impersonates, so this refuses to start if it impersonates anyone. It uses no privilege
    /// and never changes who a thread acts as.
    ///
    /// # Stopping
    ///
    /// Each source ends as described for its own monitor. Callbacks can therefore still be
    /// called after the request and until this returns, such as for the `End` of a pass.
    /// Neither a call to Windows nor a callback is interrupted, and one that never returns
    /// keeps this from returning.
    ///
    /// # Errors
    ///
    /// If one source cannot go on, the others are stopped, and the error is given once all of
    /// them have ended. If several failed, it is the first in the order of
    /// [`DesktopSource`]. Problems with reading or with the requests to report changes are
    /// never errors here. They are in what the callbacks get.
    ///
    /// Stopping the others needs Windows to set an event. If it refuses, which is not expected,
    /// they go on and this does not return before a [`StopHandle`] succeeds.
    ///
    /// # Panics
    ///
    /// If a callback panics, the others are stopped in the same way. The panic then goes on in
    /// the calling thread, even if a source also failed.
    pub fn run_with_changes(
        self,
        budget: usize,
        machine: impl FnMut(MachineUpdate) + Send,
        user: impl FnMut(UserUpdate) + Send,
        msi: impl FnMut(MsiUpdate) + Send,
    ) -> Result<(), DesktopError> {
        let stop = &*self.stop;
        if stop.is_set().map_err(DesktopError::Stop)? {
            return Ok(());
        }
        if sys::is_impersonating().map_err(DesktopError::Identity)? {
            return Err(DesktopError::Impersonating);
        }
        let machine = move |group: &Group| {
            group.run(|| changes::prepare(stop, &ANCESTORS, UNINSTALL, budget, machine))
        };
        let user = move |group: &Group| group.run(|| users::prepare(stop, budget, user));
        let msi = move |group: &Group| group.run(|| products::prepare(stop, budget, msi));
        supervise(
            stop,
            [
                Worker::new(DesktopSource::Machine, "stillwatch-machine", machine),
                Worker::new(DesktopSource::User, "stillwatch-user", user),
                Worker::new(DesktopSource::Msi, "stillwatch-msi", msi),
            ],
        )
    }
}

type Work<'a> = Box<dyn FnOnce(&Group) -> Result<(), u32> + Send + 'a>;

/// What one thread does.
struct Worker<'a> {
    source: DesktopSource,
    thread: Builder,
    work: Work<'a>,
}

impl<'a> Worker<'a> {
    fn new(
        source: DesktopSource,
        name: &str,
        work: impl FnOnce(&Group) -> Result<(), u32> + Send + 'a,
    ) -> Self {
        Self {
            source,
            thread: Builder::new().name(name.to_owned()),
            work: Box::new(work),
        }
    }
}

/// Runs all workers until each has ended. As soon as one does, for whatever reason, the
/// others are stopped.
fn supervise(stop: &Event, workers: [Worker; 3]) -> Result<(), DesktopError> {
    let group = &Group {
        stop,
        startup: Mutex::new(Startup {
            missing: workers.len(),
            is_aborted: false,
        }),
        changed: Condvar::new(),
    };
    let (ended, unstarted) = thread::scope(|scope| {
        // The scope waits for every thread, even if this fails or panics before all started.
        let end = EndAll(group);
        let mut threads = Vec::with_capacity(workers.len());
        let mut unstarted = None;
        for Worker {
            source,
            thread,
            work,
        } in workers
        {
            let started = thread.spawn_scoped(scope, move || {
                let _end = EndAll(group);
                work(group)
            });
            match started {
                Ok(thread) => threads.push((source, thread)),
                Err(error) => {
                    unstarted = Some(DesktopError::Thread { source, error });
                    break;
                }
            }
        }
        if unstarted.is_none() {
            forget(end);
        } else {
            drop(end);
        }
        let ended: Vec<_> = threads
            .into_iter()
            .map(|(source, thread)| (source, thread.join()))
            .collect();
        (ended, unstarted)
    });

    let (mut failure, mut panic) = (None, None);
    for (source, result) in ended {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(code)) => {
                failure.get_or_insert(DesktopError::Monitor { source, code });
            }
            Err(payload) => {
                panic.get_or_insert(payload);
            }
        }
    }
    if let Some(payload) = panic {
        resume_unwind(payload);
    }
    // Whatever was started comes before what was not.
    failure.or(unstarted).map_or(Ok(()), Err)
}

/// What the workers share. None of them reads before all have asked for reports.
struct Group<'a> {
    stop: &'a Event,
    startup: Mutex<Startup>,
    /// Every change of `startup` that can end a wait.
    changed: Condvar,
}

struct Startup {
    /// How many have not asked yet.
    missing: usize,
    /// One has ended, so the others must not begin. This stays so, and counts even if nobody
    /// is missing.
    is_aborted: bool,
}

impl Group<'_> {
    /// `prepare` asks for all reports of one source and gives what then monitors it, which
    /// only runs once all have asked. Everything stays on the calling thread.
    fn run<R>(&self, prepare: impl FnOnce() -> R) -> Result<(), u32>
    where
        R: FnOnce() -> Result<(), u32>,
    {
        if self.stop.is_set()? {
            return Ok(());
        }
        let monitor = prepare();
        if !self.arrive() || self.stop.is_set()? {
            return Ok(());
        }
        monitor()
    }

    /// Waits until all have arrived. Gives whether to go on. Call this once for each worker.
    fn arrive(&self) -> bool {
        let mut startup = self.startup();
        startup.missing -= 1;
        if startup.missing == 0 {
            self.changed.notify_all();
        }
        let startup = self
            .changed
            .wait_while(startup, |startup| {
                startup.missing > 0 && !startup.is_aborted
            })
            .unwrap_or_else(PoisonError::into_inner);
        !startup.is_aborted
    }

    /// Nothing can panic halfway through a change of it, so it is always usable.
    fn startup(&self) -> MutexGuard<'_, Startup> {
        self.startup.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Stops all workers on drop, even in a panic, and lets none of them wait for the others.
struct EndAll<'a>(&'a Group<'a>);

impl Drop for EndAll<'_> {
    fn drop(&mut self) {
        // There is no other way to wake them. See the errors of `run_with_changes`.
        let _ = self.0.stop.set();
        self.0.startup().is_aborted = true;
        self.0.changed.notify_all();
    }
}
