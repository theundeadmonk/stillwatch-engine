//! Reads the registrations of users again when they seem to have changed. See
//! [`UserMonitor`].

use std::collections::BTreeMap;
use std::hash::RandomState;
use std::mem;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{GAP_RETRY, MIN_PAUSE, REFRESH, SETTLE, StopHandle, Visit, back_off, pass};
use crate::sys::{self, Event, Key, Watched};
use crate::users::fingerprint;
use crate::{
    Candidate, Discovery, KeyFailure, Outcome, Registration, Sid, Source, Stop, discover_profiles,
    read_user_registrations,
};

#[cfg(test)]
mod tests;

/// The longest time from one sweep to the next. A sweep looks for users and checks
/// each of them once.
const SWEEP: Duration = Duration::from_secs(60);

/// What [`UserMonitor::run`] gives, one at a time. Not `Debug`, because it can be
/// private.
///
/// Passes never overlap. Each is one `Begin`, any number of `Registration` and one
/// `End`, all for the same user. A `Discovery` only comes between passes.
#[expect(
    clippy::large_enum_variant,
    reason = "there is only ever one, and it is never stored here"
)]
pub enum UserEvent {
    /// Which users were found just now, and how well. This replaces the one before.
    ///
    /// A user who is no longer listed is not covered for now. Never treat them or
    /// their software as removed, even if both listings succeeded. Most users listed
    /// here are not read again, because nothing seems to have changed.
    ///
    /// The second value tells whether Windows accepted the request to report changes.
    /// With an error code, they are only looked for about once a minute until a later
    /// `Discovery` has `Ok`. That does not prove that every change is noticed.
    Discovery(Discovery, Result<(), u32>),
    /// A new pass over this user starts from nothing.
    Begin(Sid),
    /// Provisional, like everything from a pass. Its scope has the user.
    Registration(Registration),
    /// How the pass over this user ended. This comes even if the profile could not be
    /// opened, the monitor was stopped or [`UserMonitor::run`] is about to fail. Only
    /// a panic prevents it.
    ///
    /// If stopping withheld a registration that was just read, `has_gaps` covers
    /// that one too.
    End(Sid, Outcome),
}

/// Finds users and reads the registrations of each at the start, and those of one
/// user again when they seem to have changed, until it is stopped.
///
/// ```no_run
/// use stillwatch_collector::{UserEvent, UserMonitor};
///
/// # fn main() -> Result<(), u32> {
/// let monitor = UserMonitor::new()?;
/// let stop = monitor.stop_handle();
/// let worker = std::thread::spawn(move || {
///     monitor.run(|event| match event {
///         UserEvent::Discovery(_discovery, _watch) => { /* mark who is not covered */ }
///         UserEvent::Begin(_sid) => { /* start a new list */ }
///         UserEvent::Registration(_registration) => { /* add it */ }
///         UserEvent::End(_sid, _outcome) => { /* use or discard the list */ }
///     })
/// });
/// stop.stop()?;
/// worker.join().expect("no panic")
/// # }
/// ```
///
/// # Using the passes
///
/// Each pass is a complete new reading of one user with
/// [`read_user_registrations`], and has all its limits. Nothing here keeps
/// registrations or tells what was installed, updated or removed.
///
/// Only compare passes over the same user for which [`Outcome::is_complete`] is true.
/// Otherwise, such as when a profile is unloaded, never conclude from an entry that was
/// not seen that it is gone. Keep what was last known and treat it as not covered for
/// now.
///
/// # When a user is read again
///
/// Windows reports that something in `HKEY_USERS` changed, but not where. About 150 ms
/// after the first report this therefore calls [`discover_profiles`] and compares the
/// names and times of last write of each user's entries, without opening the entries.
/// Without a report, it does so at the latest after 60 seconds. Only then are some users
/// read, each at most once:
///
/// - Users who were not listed the last time.
/// - Users for whom the result of this comparison, or what the discovery says about
///   them, is not as it was before their last pass.
/// - Everyone else 15 minutes after a complete pass. After any other, such as when the
///   profile is not loaded or there are gaps, it is 60 seconds.
/// - After a change during a pass or the comparison before it, 1 second later. Each
///   further one in a row doubles this, up to 60 seconds, and nothing shortens it.
///
/// To limit the load, there is a pause of ten times as long as the work took, and at
/// least 1 second. After looking for changes it is at most 60 seconds. It is counted for
/// each user on their own after a pass, and is then at most 15 minutes. The time that the
/// callback takes counts as work. A change during a pause is looked for after it.
///
/// These times are best effort. They get longer while other users are read, and when
/// the computer sleeps, because Windows does not count that time in a wait.
///
/// # Limits
///
/// - The comparison is only a hint. Changes that leave the names and times as they
///   were, such as two in quick succession, can go unnoticed until the pass after 15
///   minutes. Steps between two passes are not seen.
/// - Any program that writes anywhere in `HKEY_USERS` causes a new discovery, up to
///   about once a second. So does a callback that writes there.
/// - No key of a profile is open while this waits or calls the callback, and it is open
///   only for a part of the entries at a time. It can still delay the unloading of a
///   profile for a moment. Only `HKEY_USERS` itself stays open.
/// - Profiles are never loaded, and those that this process cannot access are only
///   reported.
pub struct UserMonitor {
    stop: Arc<Event>,
}

impl UserMonitor {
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
    /// acted on and stopping has no effect. Only one registration is kept at a time,
    /// and a few numbers for each user. Memory for what `visit` keeps is up to the
    /// caller.
    ///
    /// Once stopped, no new pass starts. A pass in progress gives at most one more
    /// registration and then its `End`, with [`Stop::Cancelled`] unless it already
    /// ended early for another reason. Calls to Windows are not interrupted, and
    /// neither is a discovery.
    ///
    /// # Errors
    ///
    /// Windows gave this error code when waiting or checking an event, so the
    /// monitor cannot go on. A pass in progress still gets its `End` before, with
    /// [`Stop::Watch`] unless it already ended early for another reason. Problems with
    /// finding or reading users, or with the request to report changes, are never
    /// errors here. They are in the events.
    pub fn run(self, visit: impl FnMut(UserEvent)) -> Result<(), u32> {
        let random = RandomState::new();
        monitor_users(
            &self.stop,
            || sys::connect_users().and_then(Key::watch),
            discover_profiles,
            |sid| fingerprint(sid, &random, || go_on(&self.stop)),
            |sid, visit| read_user_registrations(sid, visit),
            visit,
        )
    }
}

fn go_on(stop: &Event) -> Result<(), Stop> {
    match stop.is_set() {
        Ok(false) => Ok(()),
        Ok(true) => Err(Stop::Cancelled),
        Err(code) => Err(Stop::Watch(code)),
    }
}

/// The closures stand for what reads the registry, so that tests never need real
/// users. See [`check_users`] for `token`.
fn monitor_users(
    stop: &Event,
    watch: impl Fn() -> Result<Watched, u32>,
    discover: impl Fn() -> Discovery,
    token: impl Fn(&Sid) -> Result<u64, Stop>,
    read: impl Fn(&Sid, Visit) -> Outcome,
    mut visit: impl FnMut(UserEvent),
) -> Result<(), u32> {
    let mut users = Users::new();
    while !stop.is_set()? {
        let start = Instant::now();
        // This comes first, so that changes during the sweep lead to another one.
        let watched = watch();
        let discovery = discover();
        if stop.is_set()? {
            break;
        }
        let candidates = discovery.candidates.clone();
        let status = watched.as_ref().map(|_| ()).map_err(|&code| code);
        visit(UserEvent::Discovery(discovery, status));

        let checked = check_users(&mut users, &candidates, Instant::now, &token, |sid| {
            go_on(stop)?;
            pass(
                UserEvent::Begin(sid.clone()),
                UserEvent::Registration,
                |outcome| UserEvent::End(sid.clone(), outcome),
                || stop.is_set(),
                |visit| read(sid, visit),
                &mut visit,
            )
            .map_err(Stop::Watch)
        });
        let checked = match checked {
            Ok(checked) => checked,
            Err(Stop::Watch(code)) => return Err(code),
            // It was stopped.
            Err(_) => break,
        };
        let now = Instant::now();
        let work = (now - start).saturating_sub(checked.reading);
        wait_for_sweep(stop, watched.ok(), NextSweep::new(now, work, checked.due))?;
    }
    Ok(())
}

/// Returns when the next sweep is due or `stop` is set.
fn wait_for_sweep(
    stop: &Event,
    mut watched: Option<Watched>,
    mut next: NextSweep,
) -> Result<(), u32> {
    while !stop.is_set()? {
        let now = Instant::now();
        if let Some(key) = &watched
            && key.has_changed()?
        {
            // It notices nothing more.
            watched = None;
            next.change(now);
        }
        let left = next.due.saturating_duration_since(now);
        if left.is_zero() {
            break;
        }
        sys::wait(stop, watched.iter(), left)?;
    }
    Ok(())
}

/// The pause after some work, so that it takes only a small part of the time.
fn pause(work: Duration, longest: Duration) -> Duration {
    work.saturating_mul(10).clamp(MIN_PAUSE, longest)
}

struct NextSweep {
    /// The end of the pause after the last sweep.
    earliest: Instant,
    due: Instant,
}

impl NextSweep {
    /// `work` is how long the sweep took without the passes. `user_due` is when the
    /// first user is due.
    fn new(now: Instant, work: Duration, user_due: Option<Instant>) -> Self {
        let earliest = now + pause(work, SWEEP);
        let latest = now + SWEEP;
        let due = user_due.map_or(latest, |due| due.min(latest));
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

/// What is known about a user without reading the registrations. If it differs, they
/// may have changed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Hint {
    source: Source,
    access: Result<(), KeyFailure>,
    token: Result<u64, Stop>,
}

/// When to read one user. Nothing that was read is kept.
struct User {
    /// From just before the last pass. `None` makes any hint count as a change.
    hint: Option<Hint>,
    /// The end of the pause after the last pass. Nothing brings a pass before this.
    earliest: Instant,
    /// When to read again even if the hint is the same. Never before `earliest`.
    due: Instant,
    /// How many passes in a row were interrupted by a change.
    interruptions: u32,
}

type Users = BTreeMap<Sid, User>;

impl User {
    fn new(now: Instant) -> Self {
        Self {
            hint: None,
            earliest: now,
            due: now,
            interruptions: 0,
        }
    }

    fn due_with(&self, hint: Hint) -> Instant {
        if self.hint == Some(hint) {
            self.due
        } else {
            self.earliest
        }
    }

    /// `hint` is from before the pass, which took as long as `work`.
    fn finish(&mut self, now: Instant, work: Duration, hint: Hint, outcome: Outcome) {
        self.hint = Some(hint);
        self.earliest = now + pause(work, REFRESH);
        if [outcome.end.err(), hint.token.err()]
            .into_iter()
            .flatten()
            .any(is_interruption)
        {
            let retry = now + back_off(&mut self.interruptions);
            self.earliest = self.earliest.max(retry);
            self.due = self.earliest;
        } else {
            self.interruptions = 0;
            let delay = if outcome.is_complete() && hint.token.is_ok() {
                REFRESH
            } else {
                GAP_RETRY
            };
            self.due = self.earliest.max(now + delay);
        }
    }
}

/// Whether the list did not stay as it was, so that it is worth trying again soon.
fn is_interruption(stop: Stop) -> bool {
    matches!(
        stop,
        Stop::Changed
            | Stop::Enumeration(_)
            | Stop::Profile(KeyFailure::Deleted)
            | Stop::Ancestor(KeyFailure::Deleted)
            | Stop::Uninstall(KeyFailure::Deleted)
    )
}

/// What [`check_users`] gives.
struct Checked {
    /// How long all passes took together.
    reading: Duration,
    /// When the first of the listed users is due.
    due: Option<Instant>,
}

/// Checks every candidate once and reads those that are due. `token` is
/// [`fingerprint`], and `read` gives one pass. Fails only if one of them gives
/// [`Stop::Cancelled`] or [`Stop::Watch`] as its error, which end the monitor.
fn check_users(
    users: &mut Users,
    candidates: &[Candidate],
    now: impl Fn() -> Instant,
    token: impl Fn(&Sid) -> Result<u64, Stop>,
    mut read: impl FnMut(&Sid) -> Result<Outcome, Stop>,
) -> Result<Checked, Stop> {
    let mut checked = Checked {
        reading: Duration::ZERO,
        due: None,
    };
    let mut unlisted = mem::take(users);
    for candidate in candidates {
        let sid = &candidate.sid;
        let token = match token(sid) {
            Err(stop @ (Stop::Cancelled | Stop::Watch(_))) => return Err(stop),
            token => token,
        };
        let hint = Hint {
            source: candidate.source,
            access: candidate.access,
            token,
        };
        let start = now();
        let mut user = unlisted.remove(sid).unwrap_or_else(|| User::new(start));
        if user.due_with(hint) <= start {
            let outcome = read(sid)?;
            let end = now();
            let work = end - start;
            checked.reading += work;
            user.finish(end, work, hint, outcome);
        }
        // A change that has to wait is not stored. Only what is there then counts.
        let due = user.due_with(hint);
        checked.due = Some(checked.due.map_or(due, |first| first.min(due)));
        users.insert(sid.clone(), user);
    }
    // Whoever is listed again is read again, but not before the end of their pause.
    let end = now();
    unlisted.retain(|_, user| {
        user.hint = None;
        user.earliest > end
    });
    users.append(&mut unlisted);
    Ok(checked)
}
