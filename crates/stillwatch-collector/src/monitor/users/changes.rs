//! Compares the passes of [`UserMonitor`](super::UserMonitor) over the same user. Two
//! lists are only compared like those of the machine if nothing suggests that the profile
//! was away or another one came between them.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::time::Instant;

use windows_sys::Win32::Foundation::ERROR_KEY_DELETED;

use super::{Hint, Next, UserEvent, UserVisitor};
use crate::monitor::changes::{
    Absence, ChangeKind, GapKind, Halt, Host, Known, Pass, Presence, presence,
};
use crate::sys::{self, Event, Key, Watched};
use crate::users::{VIEW, open_list};
use crate::{ANCESTORS, Discovery, KeyFailure, Outcome, Sid, Source, Stop, UNINSTALL};

#[cfg(test)]
mod tests;

/// What [`UserMonitor::run_with_changes`](super::UserMonitor::run_with_changes) gives,
/// one at a time. Not `Debug`, because it can be private.
#[expect(
    clippy::large_enum_variant,
    reason = "there is only ever one, and it is never stored here"
)]
pub enum UserUpdate {
    /// Exactly what [`UserMonitor::run`](super::UserMonitor::run) gives.
    Raw(UserEvent),
    /// Something differs from what was known. Comes after the `End` of the pass that
    /// showed it and before any other raw event.
    Change(UserChange),
    /// Comes after the `End` of a pass or after a `Discovery`, before any other raw event.
    Gap(UserGap),
}

/// A difference between registrations of one user. Not `Debug`, because it can be
/// private.
#[derive(Clone, PartialEq, Eq)]
pub struct UserChange {
    pub sid: Sid,
    /// The exact name as last listed. Another one that differs only in case is the same
    /// entry.
    pub key_name: Vec<u16>,
    pub kind: ChangeKind,
}

/// Something that could not be compared. None of these means that anything was installed
/// or removed. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq)]
pub enum UserGap {
    /// Something in the list of this user.
    List { sid: Sid, kind: GapKind },
    /// The profile was away or may have been replaced, so the list of this user started
    /// over. Comes before the new versions from the same pass, and only if one of the
    /// numbers is not 0.
    CoverageRestarted {
        sid: Sid,
        /// How many entries were not known. They are now.
        new: usize,
        /// How many known entries were not listed. They are now forgotten.
        unmatched: usize,
    },
    /// Neither `ProfileList` nor `HKEY_USERS` lists this user anymore, so what was known is
    /// forgotten.
    Forgotten {
        sid: Sid,
        /// How many entries were known. What became of them is not.
        unconfirmed: usize,
    },
    /// Windows could not report other profiles and gave this error code. Until it can,
    /// nothing is compared. After that, every list starts over.
    Unguarded { code: u32 },
}

/// Everything that is asked while comparing, so that tests can give made-up answers.
trait System {
    /// Set by the first name that is added or removed directly below `HKEY_USERS`.
    type Guard;

    fn now(&self) -> Instant;
    fn is_stopped(&self) -> Result<bool, u32>;
    /// Only for names that [`sys::can_open`].
    fn look_up(&self, sid: &Sid, name: &[u16]) -> Presence;
    fn arm(&self) -> Result<Self::Guard, u32>;
    fn is_set(&self, guard: &Self::Guard) -> Result<bool, u32>;
}

struct Live<'a> {
    stop: &'a Event,
}

impl System for Live<'_> {
    type Guard = Watched;

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn is_stopped(&self) -> Result<bool, u32> {
        self.stop.is_set()
    }

    fn look_up(&self, sid: &Sid, name: &[u16]) -> Presence {
        look_up(&sys::users(), sid.as_str(), &ANCESTORS, UNINSTALL, name)
    }

    fn arm(&self) -> Result<Watched, u32> {
        sys::connect_users().and_then(Key::watch_names)
    }

    fn is_set(&self, guard: &Watched) -> Result<bool, u32> {
        guard.has_changed()
    }
}

/// Opens every key on the way again and keeps none of them.
fn look_up(root: &Key, profile: &str, ancestors: &[&str], leaf: &str, name: &[u16]) -> Presence {
    let list = match open_list(root, profile, ancestors, leaf) {
        Ok(list) => list,
        Err(stop) if is_loss(stop) => return Presence::Lost,
        Err(_) => return Presence::NoList,
    };
    match Key::open(Some(&list), name, VIEW, sys::READ_VALUES) {
        // The list itself is gone.
        Err(KeyFailure::Deleted) => Presence::Lost,
        opened => presence(opened.map(drop)),
    }
}

/// Whether this shows that the list could not be reached, so that another one may take
/// its place. If only `Uninstall` is missing, the profile is still there.
fn is_loss(stop: Stop) -> bool {
    match stop {
        Stop::Profile(_) | Stop::Ancestor(_) => true,
        Stop::Uninstall(failure) => failure != KeyFailure::Missing,
        Stop::Enumeration(code) => code == ERROR_KEY_DELETED,
        Stop::Watch(_) | Stop::Changed | Stop::Cancelled => false,
    }
}

/// What is known about one user.
#[derive(Default)]
struct Tracked {
    known: Known,
    /// The next list may belong to another profile than the known one.
    is_lost: bool,
    /// `HKEY_USERS` could not be listed, so the last list was not or only partly used.
    is_owed: bool,
}

impl Tracked {
    /// Gives whether this is new, and there is anything that it matters for.
    fn lose(&mut self) -> bool {
        !mem::replace(&mut self.is_lost, true) && self.known.rows.is_some()
    }

    /// Most users never have anything worth keeping, such as without access.
    fn is_needed(&self) -> bool {
        self.known.rows.is_some() || self.known.had_entries || self.is_owed
    }
}

/// How well the last discovery covers the user who is checked now.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Coverage {
    /// Listed in `HKEY_USERS` and accessible.
    Full,
    /// Accessible, but `HKEY_USERS` could not be listed to the end.
    Partial,
    None,
}

pub(super) fn tracker(
    stop: &Event,
    budget: usize,
    visit: impl FnMut(UserUpdate),
) -> impl UserVisitor {
    Tracker::new(Live { stop }, budget, visit)
}

/// Passes all events on and compares the passes.
struct Tracker<S: System, V> {
    system: S,
    budget: usize,
    visit: V,
    /// Only those with something to keep.
    tracked: BTreeMap<Sid, Tracked>,
    pass: Option<Pass>,
    coverage: Coverage,
    /// Whether the last discovery listed `HKEY_USERS` to the end.
    has_users: bool,
    /// Once set, it stays so until the next sweep. Without one, nothing is compared, and
    /// everything is lost by the time there is one again.
    guard: Option<S::Guard>,
    /// There is no guard, and that is no news.
    is_unguarded: bool,
    /// Why the guard failed, until that is given.
    failure: Option<u32>,
}

impl<S: System, V: FnMut(UserUpdate)> UserVisitor for Tracker<S, V> {
    fn event(&mut self, event: UserEvent) {
        match &event {
            UserEvent::Discovery(..) => {}
            UserEvent::Begin(_) => {
                self.pass = Some(Pass::new(self.system.now(), self.budget));
            }
            UserEvent::Registration(registration) => {
                if let Some(pass) = &mut self.pass {
                    pass.add(registration, self.budget);
                }
            }
            UserEvent::End(..) => {
                if let Some(pass) = &mut self.pass {
                    pass.ended = self.system.now();
                }
            }
        }
        (self.visit)(UserUpdate::Raw(event));
    }

    /// This also counts for users without a list yet, because their first one may have
    /// been discarded.
    fn start(&mut self) -> bool {
        if self.is_guarded() {
            return false;
        }
        // It notices nothing more.
        self.guard = None;
        match self.system.arm() {
            Ok(guard) => {
                self.guard = Some(guard);
                self.is_unguarded = false;
                for tracked in self.tracked.values_mut() {
                    tracked.is_lost = true;
                }
                true
            }
            Err(code) => {
                self.lose_guard(code);
                false
            }
        }
    }

    fn discovered(&mut self, discovery: &Discovery) -> Result<(), Stop> {
        Ok(self.use_discovery(discovery)?)
    }

    fn check(&mut self, sid: &Sid, hint: Hint) -> bool {
        self.coverage = match (hint.access, hint.source) {
            (Err(_), _) => Coverage::None,
            (Ok(()), _) if !self.has_users => Coverage::Partial,
            (Ok(()), Source::ProfileListOnly) => Coverage::None,
            (Ok(()), Source::UsersOnly | Source::Both) => Coverage::Full,
        };
        let Some(tracked) = self.tracked.get_mut(sid) else {
            return false;
        };
        if self.guard.is_none() {
            return false;
        }
        let mut is_soon = self.has_users && mem::take(&mut tracked.is_owed);
        if self.coverage == Coverage::None || hint.token.is_err_and(is_loss) {
            is_soon |= tracked.lose();
        } else if hint.token.is_err() {
            tracked.known.cancel_missing();
        }
        is_soon
    }

    fn finish(&mut self, sid: &Sid, outcome: Outcome) -> Result<Next, Stop> {
        match self.pass.take() {
            Some(pass) => Ok(self.use_pass(sid, pass, outcome.end)?),
            None => Ok(Next::default()),
        }
    }
}

impl From<Halt> for Stop {
    fn from(halt: Halt) -> Self {
        match halt {
            Halt::Stopped => Self::Cancelled,
            Halt::Failed(code) => Self::Watch(code),
        }
    }
}

impl<S: System, V: FnMut(UserUpdate)> Tracker<S, V> {
    fn new(system: S, budget: usize, visit: V) -> Self {
        Self {
            system,
            budget,
            visit,
            tracked: BTreeMap::new(),
            pass: None,
            coverage: Coverage::None,
            has_users: false,
            guard: None,
            is_unguarded: false,
            failure: None,
        }
    }

    /// Whether no other profile was reported since the guard was armed.
    fn is_guarded(&mut self) -> bool {
        match self.guard.as_ref().map(|guard| self.system.is_set(guard)) {
            Some(Ok(is_set)) => !is_set,
            Some(Err(code)) => {
                self.lose_guard(code);
                false
            }
            None => false,
        }
    }

    fn lose_guard(&mut self, code: u32) {
        self.guard = None;
        if !mem::replace(&mut self.is_unguarded, true) {
            self.failure = Some(code);
        }
    }

    fn use_discovery(&mut self, discovery: &Discovery) -> Result<(), Halt> {
        self.go_on()?;
        self.has_users = discovery.users.is_ok();
        if let Some(code) = self.failure.take() {
            self.give_gap(UserGap::Unguarded { code })?;
        }
        if self.guard.is_none() {
            return Ok(());
        }
        let listed: BTreeSet<_> = discovery.candidates.iter().map(|one| &one.sid).collect();
        for (sid, mut tracked) in mem::take(&mut self.tracked) {
            if !self.has_users {
                // Who is not listed may still be there.
                tracked.known.cancel_missing();
            } else if !listed.contains(&sid) {
                if discovery.profile_list.is_ok() {
                    if let Some(rows) = tracked.known.rows {
                        let unconfirmed = rows.len();
                        drop(rows);
                        self.give_gap(UserGap::Forgotten { sid, unconfirmed })?;
                    }
                    continue;
                }
                // Once they are listed again, they are read again anyway.
                tracked.lose();
            }
            self.tracked.insert(sid, tracked);
        }
        Ok(())
    }

    fn use_pass(&mut self, sid: &Sid, pass: Pass, end: Result<(), Stop>) -> Result<Next, Halt> {
        // The last callback may have stopped it. Then nothing needs to be sorted.
        self.go_on()?;
        let mut tracked = self.tracked.remove(sid).unwrap_or_default();
        tracked.known.note(&pass);
        let next = if self.is_guarded() {
            self.compare(sid, &mut tracked, pass, end)?
        } else {
            // Everyone is read again once there is a new guard.
            Next::default()
        };
        if tracked.is_needed() {
            self.tracked.insert(sid.clone(), tracked);
        }
        Ok(next)
    }

    fn compare(
        &mut self,
        sid: &Sid,
        tracked: &mut Tracked,
        pass: Pass,
        end: Result<(), Stop>,
    ) -> Result<Next, Halt> {
        let Tracked { known, .. } = tracked;
        match end {
            Ok(()) | Err(Stop::Uninstall(KeyFailure::Missing)) => {
                tracked.is_owed = self.coverage == Coverage::Partial;
            }
            Err(stop) if is_loss(stop) => {
                return Ok(Next {
                    is_soon: tracked.lose(),
                    latest: None,
                });
            }
            Err(_) => {}
        }
        if end.is_err() {
            known.cancel_missing();
            if end == Err(Stop::Uninstall(KeyFailure::Missing)) && self.coverage == Coverage::Full {
                known.start_empty();
                // Nothing is known that could belong to another profile.
                tracked.is_lost &= !known.rows.as_ref().is_some_and(Vec::is_empty);
            }
            return Ok(Next::default());
        }

        let absence = match self.coverage {
            Coverage::Full if tracked.is_lost => Absence::Forgotten,
            Coverage::Full => Absence::Counts,
            Coverage::Partial if known.rows.is_some() && !tracked.is_lost => Absence::Ignored,
            Coverage::Partial | Coverage::None => return Ok(Next::default()),
        };
        let budget = self.budget;
        let mut host = OfUser { tracker: self, sid };
        let is_first = known.rows.is_none();
        let Some(planned) = known.prepare(pass, budget, &mut host)? else {
            return Ok(Next::default());
        };
        if absence == Absence::Forgotten && !is_first {
            let (new, unmatched) = planned.differences();
            if (new, unmatched) != (0, 0) {
                let sid = sid.clone();
                host.tracker.give_gap(UserGap::CoverageRestarted {
                    sid,
                    new,
                    unmatched,
                })?;
            }
        }
        let merged = known.merge(planned, absence, &mut host)?;
        tracked.is_lost = merged.is_lost;
        Ok(Next {
            is_soon: merged.is_lost,
            latest: merged.recheck_at,
        })
    }

    fn go_on(&self) -> Result<(), Halt> {
        Halt::check(self.system.is_stopped())
    }

    fn give_gap(&mut self, gap: UserGap) -> Result<(), Halt> {
        self.go_on()?;
        (self.visit)(UserUpdate::Gap(gap));
        Ok(())
    }
}

/// One user.
struct OfUser<'a, S: System, V> {
    tracker: &'a mut Tracker<S, V>,
    sid: &'a Sid,
}

impl<S: System, V: FnMut(UserUpdate)> Host for OfUser<'_, S, V> {
    fn is_stopped(&self) -> Result<bool, u32> {
        self.tracker.system.is_stopped()
    }

    fn compare(&self, first: &[u16], second: &[u16]) -> Option<Ordering> {
        sys::compare_names(first, second)
    }

    /// What was found only counts if no other profile was reported until now.
    fn look_up(&mut self, name: &[u16]) -> Presence {
        let presence = self.tracker.system.look_up(self.sid, name);
        if self.tracker.is_guarded() {
            presence
        } else {
            Presence::Lost
        }
    }

    fn change(&mut self, key_name: Vec<u16>, kind: ChangeKind) {
        (self.tracker.visit)(UserUpdate::Change(UserChange {
            sid: self.sid.clone(),
            key_name,
            kind,
        }));
    }

    fn gap(&mut self, kind: GapKind) {
        let sid = self.sid.clone();
        (self.tracker.visit)(UserUpdate::Gap(UserGap::List { sid, kind }));
    }
}
