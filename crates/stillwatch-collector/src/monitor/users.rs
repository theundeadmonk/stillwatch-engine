//! Reads the registrations of users again when they seem to have changed. See
//! [`UserMonitor`].

use std::collections::BTreeMap;
use std::hash::RandomState;
use std::mem;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    GAP_RETRY, NextSweep, REFRESH, Raw, StopHandle, Visit, ahead, back_off, pass, pause,
    wait_for_sweep,
};
use crate::sys::{self, Event, Key, Watched};
use crate::users::fingerprint;
use crate::{
    Candidate, Discovery, KeyFailure, Outcome, Registration, Sid, Source, Stop, discover_profiles,
    read_user_registrations,
};

pub use changes::{UserChange, UserGap, UserUpdate};

mod changes;
#[cfg(test)]
mod tests;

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
/// [`read_user_registrations`], and has all its limits. [`run`](Self::run) never keeps
/// or compares registrations. [`run_with_changes`](Self::run_with_changes) also tells
/// what changed between the passes over one user.
///
/// To compare them yourself, only use passes over the same user for which
/// [`Outcome::is_complete`] is true. Otherwise, such as when a profile is unloaded, never
/// conclude from an entry that was not seen that it is gone. Keep what was last known and
/// treat it as not covered for now.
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
///   profile for a moment. Only `HKEY_USERS` itself stays open, and once more for
///   [`run_with_changes`](Self::run_with_changes).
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
        monitor(&self.stop, watch_users, &mut Raw(visit))
    }

    /// Does the same as [`run`](Self::run), and also compares the passes over each user
    /// and tells what changed. Everything is given to `visit` on the same thread. What a
    /// pass showed comes right after its `End`, and what a discovery showed right after
    /// its [`Discovery`](UserEvent::Discovery).
    ///
    /// # What a change means
    ///
    /// A [`UserChange`] is a difference that was seen between registrations of one SID.
    /// It does not prove that software was installed or removed. Users are never compared
    /// with each other, and nothing is kept after this returns.
    ///
    /// Names and versions are compared as for
    /// [`MachineMonitor::run_with_changes`](super::MachineMonitor::run_with_changes).
    /// Removals need the same two passes and a separate look at the exact key. What
    /// differs is that a profile can be unloaded, or another one loaded under the same SID:
    ///
    /// - Only passes whose `end` is `Ok` are compared, and only while the user is listed in
    ///   `HKEY_USERS` and accessible. The first of them is only remembered.
    /// - If only `Uninstall` is missing at first, and no entry was ever seen, this counts as
    ///   an empty list. Later, a missing `Uninstall` removes nothing. It only means that
    ///   missing entries have to be confirmed from the beginning.
    /// - Once the profile could not be reached, or may have been replaced, the next list
    ///   starts over. Only entries that are in both lists are compared. The others are
    ///   only counted, in [`UserGap::CoverageRestarted`].
    /// - If `HKEY_USERS` could not be listed to the end, nothing is removed, no first list is
    ///   remembered and no list starts over. As an exception to the above, an accessible user
    ///   whose list is known and does not have to start over still gets additions and new
    ///   versions, even if not seen in `HKEY_USERS`. The user is read once more after that
    ///   works again.
    ///
    /// # Noticing other profiles
    ///
    /// This asks Windows to also report names that are added or removed directly below
    /// `HKEY_USERS`. Such a report is only a hint. It does not say whose profile it was, so
    /// every user starts over and is read once more, as soon as their pauses allow. A pass
    /// during which it came is not compared.
    ///
    /// - Windows was seen to report profiles that are loaded, but not reliably those that
    ///   are unloaded. A very quick replacement, or one just after the last check, can go
    ///   unnoticed. Then, differences between two profiles can be given as changes.
    /// - If the profile or a key above `Uninstall` disappears partway through a list, the only
    ///   sign may be [`Stop::Changed`], as for any other change to the list. Missing entries
    ///   then have to be confirmed from the beginning. This alone does not show that the
    ///   profile was away, so the next list does not start over. If Windows did not report a
    ///   quick replacement either, that list is compared with the one of the old profile.
    /// - The profile of anyone else counts too. If profiles are loaded often, such as for
    ///   scheduled tasks, this reads everyone more often. Additions and removals can
    ///   then become mere counts, and removals may never be confirmed.
    /// - Even after starting over, both versions of a change can be from different profiles
    ///   under the same SID.
    /// - Without this request, nothing is compared. This is [`UserGap::Unguarded`].
    ///
    /// # Gaps
    ///
    /// A [`UserGap`] tells what could not be compared. It comes once, and again only after
    /// the problem was gone or became another.
    ///
    /// # When a user is read again
    ///
    /// This is as for [`run`](Self::run), with these additions. None of them shortens a
    /// pause.
    ///
    /// - A user is read once more after a loss or a report as described above.
    /// - A missing entry brings the next pass forward to about 60 seconds after it was first
    ///   missed. If its removal cannot be confirmed then, it does not do so again until it
    ///   was seen.
    ///
    /// # Memory
    ///
    /// `per_user_budget` is the most bytes to keep for one user, counted as for
    /// [`MachineMonitor::run_with_changes`](super::MachineMonitor::run_with_changes). The
    /// pass in progress takes at most as much again. There is no limit for all users
    /// together. This leaves out the registration that is being read, a few small
    /// numbers for each user and what the allocator adds.
    ///
    /// If what is known about a user and what a pass adds do not fit together, only this
    /// user is forgotten, and the next list that fits starts over. Otherwise, a user is kept
    /// until neither `ProfileList` nor `HKEY_USERS` lists them, which gives
    /// [`UserGap::Forgotten`]. While either cannot be listed to the end, or nothing is
    /// compared, nobody is forgotten. However long that lasts, users who are gone keep
    /// taking memory.
    ///
    /// # Stopping
    ///
    /// This is as for [`run`](Self::run), and whether it was stopped is also checked right
    /// before each change, each gap and each separate look at a key. After `visit` itself
    /// stops it, no change or gap is given anymore. A stop from another thread can come
    /// between that check and the call of `visit`, so one more can still be given.
    ///
    /// # Errors
    ///
    /// The same as for [`run`](Self::run).
    pub fn run_with_changes(
        self,
        per_user_budget: usize,
        visit: impl FnMut(UserUpdate),
    ) -> Result<(), u32> {
        let mut tracker = changes::tracker(&self.stop, per_user_budget, visit);
        monitor(&self.stop, watch_users, &mut tracker)
    }
}

/// Asks Windows for both kinds of reports about `HKEY_USERS` now. What this returns does the
/// same as [`UserMonitor::run_with_changes`], but begins with these requests.
pub(super) fn prepare(
    stop: &Event,
    per_user_budget: usize,
    visit: impl FnMut(UserUpdate),
) -> impl FnOnce() -> Result<(), u32> {
    let watch = ahead(watch_users);
    let mut tracker = changes::tracker(stop, per_user_budget, visit);
    // There is nobody to read again yet. The first sweep calls this too. It then keeps what
    // is still unset, and otherwise asks again and gives what went wrong here.
    tracker.start();
    move || monitor(stop, watch, &mut tracker)
}

fn watch_users() -> Result<Watched, u32> {
    sys::connect_users().and_then(Key::watch)
}

fn monitor(
    stop: &Event,
    watch: impl FnMut() -> Result<Watched, u32>,
    visitor: &mut impl UserVisitor,
) -> Result<(), u32> {
    let random = RandomState::new();
    monitor_users(
        stop,
        watch,
        discover_profiles,
        |sid| fingerprint(sid, &random, || go_on(stop.is_set())),
        |sid, visit| read_user_registrations(sid, visit),
        visitor,
    )
}

/// Gets everything from [`monitor_users`]. Those that can fail do so only with
/// [`Stop::Cancelled`] or [`Stop::Watch`], which end the monitor.
trait UserVisitor {
    fn event(&mut self, event: UserEvent);

    /// Called before each discovery. Gives whether everyone has to be read again.
    fn start(&mut self) -> bool;

    /// Called after each [`UserEvent::Discovery`].
    fn discovered(&mut self, discovery: &Discovery) -> Result<(), Stop>;

    /// Called for each user who is listed, even if they are not read now. Gives whether
    /// they have to be read again even if the hint is the same.
    fn check(&mut self, sid: &Sid, hint: Hint) -> bool;

    /// Called after each `End`, unless the monitor is about to fail.
    fn finish(&mut self, sid: &Sid, outcome: Outcome) -> Result<Next, Stop>;
}

/// What a pass changes about when to read the user again. Nothing is ever earlier than
/// the pause after it allows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Next {
    /// As soon as possible, even if the hint is the same.
    is_soon: bool,
    /// At the latest.
    latest: Option<Instant>,
}

/// Only passes the events on.
impl<F: FnMut(UserEvent)> UserVisitor for Raw<F> {
    fn event(&mut self, event: UserEvent) {
        (self.0)(event);
    }

    fn start(&mut self) -> bool {
        false
    }

    fn discovered(&mut self, _: &Discovery) -> Result<(), Stop> {
        Ok(())
    }

    fn check(&mut self, _: &Sid, _: Hint) -> bool {
        false
    }

    fn finish(&mut self, _: &Sid, _: Outcome) -> Result<Next, Stop> {
        Ok(Next::default())
    }
}

fn go_on(is_stopped: Result<bool, u32>) -> Result<(), Stop> {
    match is_stopped {
        Ok(false) => Ok(()),
        Ok(true) => Err(Stop::Cancelled),
        Err(code) => Err(Stop::Watch(code)),
    }
}

/// The closures stand for what reads the registry, so that tests never need real
/// users. See [`check_users`] for `token`.
fn monitor_users(
    stop: &Event,
    mut watch: impl FnMut() -> Result<Watched, u32>,
    discover: impl Fn() -> Discovery,
    token: impl Fn(&Sid) -> Result<u64, Stop>,
    read: impl Fn(&Sid, Visit) -> Outcome,
    visitor: &mut impl UserVisitor,
) -> Result<(), u32> {
    let mut users = Users::new();
    while !stop.is_set()? {
        let start = Instant::now();
        // This comes first, so that changes during the sweep lead to another one.
        let watched = watch();
        let status = watched.as_ref().map(|_| ()).map_err(|&code| code);
        let checked = sweep(
            &mut users,
            || (discover(), status),
            || stop.is_set(),
            Instant::now,
            &token,
            &read,
            visitor,
        );
        let checked = match checked {
            Ok(checked) => checked,
            Err(Stop::Watch(code)) => return Err(code),
            // It was stopped.
            Err(_) => break,
        };
        let now = Instant::now();
        let work = (now - start).saturating_sub(checked.reading);
        wait_for_sweep(
            stop,
            watched.ok(),
            NextSweep::new(now, work, checked.due),
            Instant::now,
            |stop, change, left| sys::wait(stop, change, left),
        )?;
    }
    Ok(())
}

/// Looks for users once, then checks each and reads those that are due. Fails only if it
/// was stopped or cannot go on, like [`check_users`].
fn sweep(
    users: &mut Users,
    discover: impl FnOnce() -> (Discovery, Result<(), u32>),
    is_stopped: impl Fn() -> Result<bool, u32>,
    now: impl Fn() -> Instant,
    token: impl Fn(&Sid) -> Result<u64, Stop>,
    read: impl Fn(&Sid, Visit) -> Outcome,
    visitor: &mut impl UserVisitor,
) -> Result<Checked, Stop> {
    if visitor.start() {
        for user in users.values_mut() {
            user.hint = None;
        }
    }
    let (discovery, status) = discover();
    go_on(is_stopped())?;
    let found = Discovery {
        candidates: discovery.candidates.clone(),
        ..discovery
    };
    visitor.event(UserEvent::Discovery(discovery, status));
    visitor.discovered(&found)?;

    let read = |sid: &Sid, visitor: &mut _| {
        go_on(is_stopped())?;
        pass(
            UserEvent::Begin(sid.clone()),
            UserEvent::Registration,
            |outcome| UserEvent::End(sid.clone(), outcome),
            &is_stopped,
            |visit| read(sid, visit),
            &mut |event| UserVisitor::event(visitor, event),
        )
        .map_err(Stop::Watch)
    };
    check_users(users, &found.candidates, now, token, read, visitor)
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

    /// Call this only after [`finish`](Self::finish).
    fn hurry(&mut self, next: Next) {
        if next.is_soon {
            self.hint = None;
        }
        if let Some(latest) = next.latest {
            self.due = self.due.min(latest.max(self.earliest));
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
/// [`fingerprint`], and `read` gives one pass. Fails only if one of them or `visitor`
/// gives [`Stop::Cancelled`] or [`Stop::Watch`] as its error, which end the monitor.
fn check_users<V: UserVisitor>(
    users: &mut Users,
    candidates: &[Candidate],
    now: impl Fn() -> Instant,
    token: impl Fn(&Sid) -> Result<u64, Stop>,
    mut read: impl FnMut(&Sid, &mut V) -> Result<Outcome, Stop>,
    visitor: &mut V,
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
        if visitor.check(sid, hint) {
            user.hint = None;
        }
        if user.due_with(hint) <= start {
            let outcome = read(sid, visitor)?;
            let next = visitor.finish(sid, outcome)?;
            let end = now();
            let work = end - start;
            checked.reading += work;
            user.finish(end, work, hint, outcome);
            user.hurry(next);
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
