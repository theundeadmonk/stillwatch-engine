//! Reads registrations again whenever they change. See [`MachineMonitor`] for those of
//! the whole machine and [`UserMonitor`] for those of users. [`MsiMonitor`] does the same
//! for the products of Windows Installer, and [`DesktopMonitor`] runs all three together.

use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::sys::{self, Event, Watched};
use crate::{ANCESTORS, Outcome, Registration, Stop, UNINSTALL, View, open_watched, visit_watched};

pub use changes::{ChangeKind, Direction, GapKind, MachineChange, MachineGap, MachineUpdate};
pub use desktop::{DesktopError, DesktopMonitor, DesktopSource};
pub use products::{
    MsiChange, MsiChangeKind, MsiDeferral, MsiEvent, MsiGap, MsiMonitor, MsiUpdate,
};
pub use users::{UserChange, UserEvent, UserGap, UserMonitor, UserUpdate};

mod changes;
mod desktop;
mod products;
#[cfg(test)]
mod tests;
mod users;

/// From the first change to the next pass, so that one pass covers a short burst.
const SETTLE: Duration = Duration::from_millis(150);
/// The least time from the end of a pass to one that a change caused.
const MIN_PAUSE: Duration = Duration::from_secs(1);
/// From a pass with gaps to the next, without any change.
const GAP_RETRY: Duration = Duration::from_secs(60);
/// From a complete pass to the next, without any change.
const REFRESH: Duration = Duration::from_secs(15 * 60);
/// The longest time from a pass that ended early to the next.
const MAX_RETRY: Duration = Duration::from_secs(60);
/// The longest time from one sweep to the next. A sweep looks for users and then checks
/// or reads each of them once.
const SWEEP: Duration = Duration::from_secs(60);

/// What [`MachineMonitor::run`] gives, one at a time. Not `Debug`, because it can be
/// private.
///
/// Passes never overlap. Each is one `Begin`, any number of `Registration` and one
/// `End`, all for the same view.
#[expect(
    clippy::large_enum_variant,
    reason = "there is only ever one, and it is never stored here"
)]
pub enum MachineEvent {
    /// A new pass over this view starts from nothing.
    Begin(View),
    /// Provisional, like everything from a pass. Its scope has the view.
    Registration(Registration),
    /// How the pass over this view ended. This comes even if the source could not be
    /// opened, the monitor was stopped or [`MachineMonitor::run`] is about to fail.
    /// Only a panic prevents it.
    ///
    /// If stopping withheld a registration that was just read, `has_gaps` covers
    /// that one too.
    End(View, Outcome),
}

/// Reads the machine-wide registrations in both views at the start, and each view
/// again after it changes, until it is stopped.
///
/// ```no_run
/// use stillwatch_collector::{MachineEvent, MachineMonitor};
///
/// # fn main() -> Result<(), u32> {
/// let monitor = MachineMonitor::new()?;
/// let stop = monitor.stop_handle();
/// let worker = std::thread::spawn(move || {
///     monitor.run(|event| match event {
///         MachineEvent::Begin(_view) => { /* start a new list */ }
///         MachineEvent::Registration(_registration) => { /* add it */ }
///         MachineEvent::End(_view, _outcome) => { /* use or discard the list */ }
///     })
/// });
/// stop.stop()?;
/// worker.join().expect("no panic")
/// # }
/// ```
///
/// # Using the passes
///
/// Each pass is a complete new reading of one view, like
/// [`read_machine_registrations`](crate::read_machine_registrations).
/// [`run`](Self::run) never keeps or compares passes.
/// [`run_with_changes`](Self::run_with_changes) also tells what changed between them.
///
/// To compare them yourself, use only passes over the same view for which
/// [`Outcome::is_complete`] is true. Otherwise, never conclude from an entry that was
/// not seen that it is gone. Keep what was last known and treat it as not covered for
/// now. Even a complete pass has the [limits of this crate](crate#limits).
///
/// # When a view is read again
///
/// - After a pass that reached the end, about 150 ms after the first change that
///   Windows reports, but at least 1 second after that pass. Changes until then are
///   read together.
/// - Without any change, 15 minutes after a complete pass, in case one went
///   unnoticed, and 60 seconds after one with gaps.
/// - After a pass that ended early, such as because of a change or a missing key,
///   1 second later. Each further one in a row doubles this, up to 60 seconds.
///   Changes are not noticed during this time, so even a key that is back or a list
///   that is stable again can take that long to be read.
///
/// The views are independent, and the one that is due first is read first. These
/// times are best effort. They get longer while the other view is read, while the
/// callback runs, and when the computer sleeps, because Windows does not count that
/// time in a wait.
///
/// # Limits
///
/// - Steps between two passes are not seen. If a list never stays unchanged for as
///   long as a pass takes, no pass reaches the end, and there is only a part of it at
///   most about once a minute.
/// - Some changes are never reported, such as when a key above `Uninstall` is
///   renamed. The pass after 15 minutes is for those.
/// - An idle monitor keeps `Uninstall` open in each view that it could read.
pub struct MachineMonitor {
    stop: Arc<Event>,
}

/// Asks one [`MachineMonitor`], [`UserMonitor`], [`MsiMonitor`] or [`DesktopMonitor`] to
/// stop. This can be cloned and used from any thread, and from the callback.
#[derive(Clone)]
pub struct StopHandle {
    stop: Arc<Event>,
}

impl StopHandle {
    /// Asks the monitor to stop, for good, and does not wait for it. This also works
    /// before it runs, and has no effect if it is done. Dropping handles never stops
    /// it.
    ///
    /// # Errors
    ///
    /// Windows gave this error code, and the monitor may go on.
    pub fn stop(&self) -> Result<(), u32> {
        self.stop.set()
    }
}

impl MachineMonitor {
    /// Reads nothing yet.
    ///
    /// # Errors
    ///
    /// Windows gave this error code.
    pub fn new() -> Result<Self, u32> {
        let stop = Arc::new(Event::new()?);
        Ok(Self { stop })
    }

    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            stop: Arc::clone(&self.stop),
        }
    }

    /// Blocks the calling thread until a [`StopHandle`] stops it, and gives
    /// everything to `visit` on that thread. Returns at once if it was stopped
    /// before.
    ///
    /// `visit` must return promptly. Until then nothing else is read, no change is
    /// acted on and stopping has no effect. Only one registration is kept at a time.
    /// Memory for what `visit` keeps is up to the caller.
    ///
    /// Once stopped, no new pass starts. A pass in progress gives at most one more
    /// registration and then its `End`, with [`Stop::Cancelled`] unless it already
    /// ended early for another reason. Calls to Windows are not interrupted.
    ///
    /// # Errors
    ///
    /// Windows gave this error code when waiting or checking an event, so the
    /// monitor cannot go on. A pass in progress still gets its `End` before, with
    /// [`Stop::Watch`] unless it already ended early for another reason. Problems with
    /// only one view are never errors here. They are in its `End`.
    pub fn run(self, visit: impl FnMut(MachineEvent)) -> Result<(), u32> {
        monitor_subkeys(&self.stop, &ANCESTORS, UNINSTALL, visit)
    }

    /// Does the same as [`run`](Self::run), and also compares the passes over each view
    /// and tells what changed. Everything is given to `visit` on the same thread. What a
    /// pass showed comes right after its `End`.
    ///
    /// # What a change means
    ///
    /// A [`MachineChange`] is a difference that was seen between registrations of one
    /// view. It does not prove that software was installed or removed. One installer can
    /// change several entries, and one that uses a new key name gives an addition and a
    /// removal. The views are never compared with each other.
    ///
    /// - Only passes whose `end` is `Ok` are compared. Gaps in some entries do not
    ///   prevent that, and an entry that was listed is present even if it was not read.
    /// - The first of them is only remembered and gives no change. So is a missing
    ///   `Uninstall` key, as an empty list, if its parents could be opened and no entry
    ///   was ever seen in that view. Nothing is kept after this returns.
    /// - Names are compared without case, like Windows does.
    /// - Only `DisplayVersion` is compared, and only as text of at most 512 UTF-16 units.
    ///   One that is missing or unusable is no change, and the last usable one is kept.
    /// - An entry counts as removed once two passes did not list it and a separate look at
    ///   exactly this key finds it missing. The second must start at least 30 seconds
    ///   after the first ended. A missing list never removes anything.
    ///
    /// An entry that is removed and added again within that time gives at most a new
    /// version. Steps between passes are not seen.
    ///
    /// # Gaps
    ///
    /// A [`MachineGap`] tells what could not be compared. It comes once, and again only
    /// after the problem was gone or became another.
    ///
    /// # When a view is read again
    ///
    /// This is as for [`run`](Self::run), except that a missing entry brings the next pass
    /// forward to about 60 seconds after it was first missed. If its removal cannot be
    /// confirmed then, it does not do so again until it was seen.
    ///
    /// # Memory
    ///
    /// `budget` is the most bytes to keep for one view. Only names and versions are kept,
    /// and each entry also counts as about 220 bytes of its own. Both views and the pass
    /// in progress together take at most three times the budget. This leaves out the
    /// registration that is being read and what the allocator adds.
    ///
    /// What is known and what a pass adds must fit together. Otherwise everything known
    /// about that view is forgotten, which gives [`GapKind::Budget`], and the next list
    /// that fits starts over. All registrations are still given.
    ///
    /// # Stopping
    ///
    /// This is as for [`run`](Self::run), and whether it was stopped is also checked right
    /// before each change, each gap and each separate look at a key. After `visit` itself
    /// stops it, no change or gap is given anymore. A stop from another thread can come
    /// between that check and the call of `visit`, so one more can still be given. Sorting
    /// and matching a list is not interrupted.
    ///
    /// # Errors
    ///
    /// The same as for [`run`](Self::run).
    pub fn run_with_changes(
        self,
        budget: usize,
        visit: impl FnMut(MachineUpdate),
    ) -> Result<(), u32> {
        changes::monitor_changes(&self.stop, &ANCESTORS, UNINSTALL, budget, visit)
    }
}

/// Gets everything from [`monitor_views`].
trait Visitor {
    fn event(&mut self, event: MachineEvent);

    /// Called after each `End`, unless the monitor is about to fail. Can give a time by
    /// which to read the view again, but only if the pass reached the end. Fails only if
    /// the monitor cannot go on.
    fn finish(&mut self, view: View, outcome: Outcome) -> Result<Option<Instant>, u32>;
}

/// Only passes the events on.
struct Raw<F>(F);

impl<F: FnMut(MachineEvent)> Visitor for Raw<F> {
    fn event(&mut self, event: MachineEvent) {
        (self.0)(event);
    }

    fn finish(&mut self, _: View, _: Outcome) -> Result<Option<Instant>, u32> {
        Ok(None)
    }
}

/// Does the same for any key, so that tests never need the real one.
fn monitor_subkeys(
    stop: &Event,
    ancestors: &[&str],
    leaf: &str,
    visit: impl FnMut(MachineEvent),
) -> Result<(), u32> {
    let open = |view| open_watched(ancestors, leaf, view);
    monitor_views(stop, open, &mut Raw(visit))
}

/// Calls `watch` now and gives the result to the first call of what this returns, even if
/// it failed. Every later call calls `watch` again.
fn ahead<T>(watch: impl Fn() -> T) -> impl FnMut() -> T {
    let mut first = Some(watch());
    move || first.take().unwrap_or_else(&watch)
}

/// `open` is called once for each pass, right after its `Begin`.
fn monitor_views(
    stop: &Event,
    mut open: impl FnMut(View) -> Result<Watched, Stop>,
    visitor: &mut impl Visitor,
) -> Result<(), u32> {
    let start = Instant::now();
    let mut slots = [View::Bits64, View::Bits32].map(|view| Slot::new(view, start));
    while !stop.is_set()? {
        for slot in &mut slots {
            if let Some(watched) = &slot.watched
                && watched.has_changed()?
            {
                // It notices nothing more.
                slot.watched = None;
                slot.schedule.change(Instant::now());
            }
        }
        let slot = first_due(&mut slots);
        let left = slot.schedule.due.saturating_duration_since(Instant::now());
        if !left.is_zero() {
            let watched = slots.iter().filter_map(|slot| slot.watched.as_ref());
            sys::wait(stop, watched.map(AsRef::as_ref), left)?;
            continue;
        }

        slot.watched = None;
        let view = slot.view;
        let read = |visit: Visit| match open(view) {
            Ok(watched) => {
                let outcome = visit_watched(&watched, view, visit);
                if outcome.end.is_ok() {
                    slot.watched = Some(watched);
                }
                outcome
            }
            Err(stop) => Outcome {
                end: Err(stop),
                has_gaps: false,
            },
        };
        let outcome = pass(
            MachineEvent::Begin(view),
            MachineEvent::Registration,
            |outcome| MachineEvent::End(view, outcome),
            || stop.is_set(),
            read,
            &mut |event| visitor.event(event),
        )?;
        let latest = visitor.finish(view, outcome)?;
        slot.schedule.finish(Instant::now(), outcome);
        if let Some(latest) = latest {
            slot.schedule.bring_forward(latest);
        }
    }
    Ok(())
}

type Visit<'a> = &'a mut dyn FnMut(Registration) -> ControlFlow<()>;

/// Gives one pass from `begin` to `end`. Fails only if `is_stopped` does, and then
/// after `end`.
fn pass<E>(
    begin: E,
    registration: impl Fn(Registration) -> E,
    end: impl FnOnce(Outcome) -> E,
    is_stopped: impl Fn() -> Result<bool, u32>,
    read: impl FnOnce(Visit) -> Outcome,
    visit: &mut impl FnMut(E),
) -> Result<Outcome, u32> {
    visit(begin);
    let mut outcome = Outcome {
        end: Ok(()),
        has_gaps: false,
    };
    // The last answer. Nothing more is asked or read after any other than this.
    let go_on = Ok(false);
    let mut stopped = is_stopped();
    if stopped == go_on {
        outcome = read(&mut |found| {
            stopped = is_stopped();
            if stopped == go_on {
                visit(registration(found));
                stopped = is_stopped();
            }
            if stopped == go_on {
                Continue(())
            } else {
                Break(())
            }
        });
    }
    // Without registrations, nothing was asked since the beginning.
    if stopped == go_on {
        stopped = is_stopped();
    }
    if let Ok(()) | Err(Stop::Cancelled) = outcome.end {
        outcome.end = match stopped {
            Ok(false) => Ok(()),
            Ok(true) => Err(Stop::Cancelled),
            Err(code) => Err(Stop::Watch(code)),
        };
    }
    visit(end(outcome));
    stopped.map(|_| outcome)
}

/// One view and when to read it.
struct Slot {
    view: View,
    /// The key from the last pass, if that reached the end and nothing changed since.
    watched: Option<Watched>,
    schedule: Schedule,
}

impl Slot {
    fn new(view: View, start: Instant) -> Self {
        Self {
            view,
            watched: None,
            schedule: Schedule {
                due: start,
                finished: start,
                failures: 0,
            },
        }
    }
}

/// A view that was just read is due only after the present, so it can never keep
/// the other one waiting forever.
fn first_due([first, second]: &mut [Slot; 2]) -> &mut Slot {
    if second.schedule.due < first.schedule.due {
        second
    } else {
        first
    }
}

/// How long to wait after this many failures in a row, before counting one more.
fn back_off(failures: &mut u32) -> Duration {
    // 64 seconds are already more than the longest.
    let delay = Duration::from_secs(1 << (*failures).min(6));
    *failures = failures.saturating_add(1);
    delay.min(MAX_RETRY)
}

/// The pause after some work, so that it takes only a small part of the time.
fn pause(work: Duration, longest: Duration) -> Duration {
    work.saturating_mul(10).clamp(MIN_PAUSE, longest)
}

/// When to sweep again.
struct NextSweep {
    /// The end of the pause after the last sweep.
    earliest: Instant,
    due: Instant,
}

impl NextSweep {
    /// `work` is how long the sweep took, without anything that has a pause of its own.
    /// `early` is when something is due, which only counts before the usual time.
    fn new(now: Instant, work: Duration, early: Option<Instant>) -> Self {
        let earliest = now + pause(work, SWEEP);
        let latest = now + SWEEP;
        let due = early.map_or(latest, |due| due.min(latest));
        Self {
            earliest,
            due: due.max(earliest),
        }
    }

    /// Call this only for the first change since the sweep began.
    fn change(&mut self, now: Instant) {
        self.due = self.due.min(self.earliest.max(now + SETTLE));
    }
}

/// Returns when the next sweep is due or `stop` is set. The event of `watched` is set
/// by the first change since the last sweep began. `now` and `wait` stand for the clock
/// and [`sys::wait`], so that tests never wait.
fn wait_for_sweep(
    stop: &Event,
    mut watched: Option<impl AsRef<Event>>,
    mut next: NextSweep,
    now: impl Fn() -> Instant,
    wait: impl Fn(&Event, Option<&Event>, Duration) -> Result<(), u32>,
) -> Result<(), u32> {
    while !stop.is_set()? {
        let now = now();
        if let Some(watch) = &watched
            && watch.as_ref().is_set()?
        {
            // It notices nothing more.
            watched = None;
            next.change(now);
        }
        let left = next.due.saturating_duration_since(now);
        if left.is_zero() {
            break;
        }
        wait(stop, watched.as_ref().map(AsRef::as_ref), left)?;
    }
    Ok(())
}

struct Schedule {
    /// When the next pass should start.
    due: Instant,
    /// When the last pass ended.
    finished: Instant,
    /// How many passes in a row ended early.
    failures: u32,
}

impl Schedule {
    fn finish(&mut self, now: Instant, outcome: Outcome) {
        let delay = if outcome.end.is_err() {
            back_off(&mut self.failures)
        } else {
            self.failures = 0;
            if outcome.has_gaps { GAP_RETRY } else { REFRESH }
        };
        self.finished = now;
        self.due = now + delay;
    }

    /// Call this only after a pass that reached the end, so that retries stay as they are.
    fn bring_forward(&mut self, latest: Instant) {
        self.due = self.due.min(latest.max(self.finished + MIN_PAUSE));
    }

    /// Call this only for the first change after a pass that reached the end.
    fn change(&mut self, now: Instant) {
        let settled = (now + SETTLE).max(self.finished + MIN_PAUSE);
        self.due = self.due.min(settled);
    }
}
