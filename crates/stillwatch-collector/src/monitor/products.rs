//! Reads the products of Windows Installer again and again. See [`MsiMonitor`].

use std::iter;
use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

use super::{NextSweep, StopHandle, back_off, wait_for_sweep};
use crate::msi::{Outcome, Product, Scope, Stop, read_products};
use crate::sys::subscription::Subscription;
use crate::sys::{self, Event};
use crate::{Discovery, ListFailure, discover_profiles};

#[cfg(test)]
mod tests;

/// What [`MsiMonitor::run`] gives, one at a time. Not `Debug`, because it can be
/// private.
///
/// Every sweep is one `Discovery` and then one pass over each scope. Passes never
/// overlap. Each is one `Begin`, any number of `Product` and one `End`, all for the same
/// scope.
pub enum MsiEvent {
    /// Which users were found just now, and how well. This replaces the one before, and
    /// passes over the machine and over both scopes of every user listed follow.
    ///
    /// A user who is no longer listed is not covered for now. Never treat them or
    /// their products as removed, even if both listings succeeded.
    ///
    /// The second value tells whether Windows accepted the request to report events of
    /// Windows Installer. With an error code, such as when this account may not read the
    /// log, no event can bring the next sweep forward. It then comes after about a minute,
    /// or sooner after one of the few problems that are
    /// [retried early](MsiMonitor#when-everything-is-read-again). `Ok` does not prove that
    /// any event will be noticed.
    Discovery(Discovery, Result<(), u32>),
    /// A new pass over this scope starts from nothing.
    Begin(Scope),
    /// Provisional, like everything from a pass. It can be only advertised.
    Product(Product),
    /// How the pass over this scope ended. This comes even if nothing could be read, the
    /// monitor was stopped or [`MsiMonitor::run`] is about to fail. Only a panic prevents
    /// it.
    ///
    /// If stopping withheld a product that was just read, `has_gaps` covers that one too.
    End(Scope, Outcome),
}

/// Finds users and reads the products that Windows Installer knows for the machine and
/// for each of them, again and again until it is stopped.
///
/// ```no_run
/// use stillwatch_collector::{MsiEvent, MsiMonitor};
///
/// # fn main() -> Result<(), u32> {
/// let monitor = MsiMonitor::new()?;
/// let stop = monitor.stop_handle();
/// let worker = std::thread::spawn(move || {
///     monitor.run(|event| match event {
///         MsiEvent::Discovery(_discovery, _watch) => { /* mark who is not covered */ }
///         MsiEvent::Begin(_scope) => { /* start a new list */ }
///         MsiEvent::Product(_product) => { /* add it */ }
///         MsiEvent::End(_scope, _outcome) => { /* compare the list with care */ }
///     })
/// });
/// stop.stop()?;
/// worker.join().expect("no panic")
/// # }
/// ```
///
/// # Using the passes
///
/// Each pass is a complete new reading of one scope with [`read_products`], and has all
/// the [limits of that](crate::msi#limits). Nothing here keeps or compares products, or
/// tells what was installed, updated, repaired or removed.
///
/// No pass proves that its list is complete, not even one that ended with `Ok`. So never
/// conclude only from a product that was not seen that it was removed. Keep what was last
/// known and treat it as not seen for now.
///
/// # When everything is read again
///
/// Every sweep reads all scopes, whatever the discovery says about a user. Windows
/// Installer can know products of users whose profile is not loaded.
///
/// - About 60 seconds after the last sweep. This is the only way to notice what Windows
///   Installer does not log, such as some products that an administrator assigns.
/// - About 150 ms after the first event that Windows Installer writes to the local
///   Application log since the last sweep began, including during it. Events until the
///   next sweep are covered by that one.
/// - 1 second after a sweep with [`ListFailure::Changed`], [`Stop::Repeated`], or
///   [`Stop::Enumeration`] with any code but `ERROR_ACCESS_DENIED`. Each further such
///   sweep in a row doubles this, up to 60 seconds. This works without events, but they
///   can still come first. No other problem is retried early.
///
/// To limit the load, there is always a pause of ten times as long as the sweep took, of
/// at least 1 second and at most 60 seconds. The time that the callback takes counts too.
///
/// These times are best effort. They get longer when Windows or the callback is slow, and
/// when the computer sleeps, because Windows does not count that time in a wait.
///
/// # Limits
///
/// - An event is only a hint to read everything again. It is never read, and proves
///   nothing. Failed installations are logged too, and any program can write such an
///   event, which causes a new sweep after the pause at most.
/// - Steps between two passes are not seen.
/// - Access to the log depends on the account and its settings. Without it, changes are
///   only found about once a minute, or by an early retry as described above.
/// - The first sweep that asks for events loads `wevtapi.dll` from the system directory.
///   It stays loaded until the process ends, once for all monitors.
pub struct MsiMonitor {
    stop: Arc<Event>,
}

impl MsiMonitor {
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
    /// `visit` must return promptly. Until then nothing else is read, no event is acted
    /// on and stopping has no effect. Only one product is kept at a time, and 16 bytes for
    /// each code seen in a pass. Memory for what `visit` keeps is up to the caller.
    ///
    /// `visit` must not list products of Windows Installer in any other way or change any,
    /// because both can disturb a pass. During [`MsiEvent::Product`], [`read_products`]
    /// refuses to run and gives [`Stop::Nested`]. So does every pass here if this is called
    /// while that function runs on the same thread.
    ///
    /// Once stopped, no new pass starts. A pass in progress gives at most one more product
    /// and then its `End`, with [`Stop::Cancelled`] unless it already ended early for
    /// another reason. Calls to Windows are not interrupted, and neither is a discovery.
    /// Asking Windows for events is such a call too, and comes before everything else.
    ///
    /// # Errors
    ///
    /// Windows gave this error code when waiting or checking an event, so the monitor
    /// cannot go on. A pass in progress still gets its `End` before, with
    /// [`Stop::Cancelled`] unless it already ended early for another reason. Problems with
    /// finding users, reading products or asking for events are never errors here. They
    /// are in the events.
    pub fn run(self, visit: impl FnMut(MsiEvent)) -> Result<(), u32> {
        monitor_products(
            &self.stop,
            Subscription::open,
            discover_profiles,
            |scope, visit| read_products(scope, visit),
            Instant::now,
            |stop, hint, left| sys::wait(stop, hint, left),
            visit,
        )
    }
}

type Visit<'a> = &'a mut dyn FnMut(Product) -> ControlFlow<()>;

/// The closures stand for Windows and the clock, so that tests need neither real products
/// nor time. `watch` gives something whose event is set by a hint.
fn monitor_products<W: AsRef<Event>>(
    stop: &Event,
    watch: impl Fn() -> Result<W, u32>,
    discover: impl Fn() -> Discovery,
    read: impl Fn(&Scope, Visit) -> Outcome,
    now: impl Fn() -> Instant,
    wait: impl Fn(&Event, Option<&Event>, Duration) -> Result<(), u32>,
    mut visit: impl FnMut(MsiEvent),
) -> Result<(), u32> {
    let mut failures = 0;
    while !stop.is_set()? {
        let start = now();
        // This comes first, so that events during the sweep lead to another one.
        let watched = watch();
        if stop.is_set()? {
            break;
        }
        let discovery = discover();
        if stop.is_set()? {
            break;
        }
        let sids: Vec<_> = discovery
            .candidates
            .iter()
            .map(|candidate| candidate.sid.clone())
            .collect();
        let mut is_unstable =
            [discovery.profile_list, discovery.users].contains(&Err(ListFailure::Changed));
        let status = watched.as_ref().map(|_| ()).map_err(|&code| code);
        visit(MsiEvent::Discovery(discovery, status));

        let users = sids
            .into_iter()
            .flat_map(|sid| [Scope::UserManaged(sid.clone()), Scope::UserUnmanaged(sid)]);
        for scope in iter::once(Scope::Machine).chain(users) {
            if stop.is_set()? {
                return Ok(());
            }
            let end = pass(scope, || stop.is_set(), &read, &mut visit)?;
            is_unstable |= end.is_err_and(is_worth_retrying);
        }

        let end = now();
        let retry = if is_unstable {
            Some(end + back_off(&mut failures))
        } else {
            failures = 0;
            None
        };
        let next = NextSweep::new(end, end - start, retry);
        wait_for_sweep(stop, watched.ok(), next, &now, &wait)?;
    }
    Ok(())
}

/// Whether another try soon may go better. Everything else has to wait for the next usual
/// sweep, or it would cause more of them for as long as it lasts.
fn is_worth_retrying(stop: Stop) -> bool {
    match stop {
        Stop::Repeated => true,
        Stop::Enumeration(code) => code != ERROR_ACCESS_DENIED,
        _ => false,
    }
}

/// Gives one pass from its `Begin` to its `End`, and how it ended. Fails only if
/// `is_stopped` does, and then after the `End`.
fn pass(
    scope: Scope,
    is_stopped: impl Fn() -> Result<bool, u32>,
    read: impl FnOnce(&Scope, Visit) -> Outcome,
    visit: &mut impl FnMut(MsiEvent),
) -> Result<Result<(), Stop>, u32> {
    visit(MsiEvent::Begin(scope.clone()));
    let mut outcome = Outcome {
        end: Ok(()),
        has_gaps: false,
    };
    // The last answer. Nothing more is asked or read after any other than this.
    let go_on = Ok(false);
    let mut stopped = is_stopped();
    if stopped == go_on {
        outcome = read(&scope, &mut |product| {
            stopped = is_stopped();
            if stopped == go_on {
                visit(MsiEvent::Product(product));
                stopped = is_stopped();
            }
            if stopped == go_on {
                Continue(())
            } else {
                Break(())
            }
        });
    }
    // Without products, nothing was asked since the beginning.
    if stopped == go_on {
        stopped = is_stopped();
    }
    if stopped != go_on && outcome.end.is_ok() {
        outcome.end = Err(Stop::Cancelled);
    }
    let end = outcome.end;
    visit(MsiEvent::End(scope, outcome));
    stopped.map(|_| end)
}
