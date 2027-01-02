//! Compares the passes of [`MsiMonitor`](super::MsiMonitor) over the same scope. Only
//! product codes and versions are kept, and only in memory.
//!
//! Windows Installer shows what a running installation did so far, and can still undo it.
//! So a pass only counts if its service was quiet before and after, and every change is
//! asked for again on its own before it is given.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::mem;
use std::time::Instant;

use windows_sys::Win32::Foundation::ERROR_UNKNOWN_PRODUCT;
use windows_sys::Win32::System::Services::{
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_RUNNING, SERVICE_STOPPED,
};

use super::{MsiEvent, Visitor};
use crate::monitor::changes::{Direction, HOLD, Halt, MAX_VERSION, Version, direction, parse};
use crate::msi::{Product, Property, Scope, State, Stop, exact_products};
use crate::profiles::probe;
use crate::sys::Event;
use crate::sys::service::{Status, installer_status};
use crate::{Discovery, Sid, Source};

#[cfg(test)]
mod tests;

/// What each product costs besides its text. While arrays grow or are merged, a product has
/// up to three places. The rest is for the allocations of its text.
const ROW_COST: usize = 4 * size_of::<Row>();
/// What a list costs even without products. The smallest array has four places.
const LIST_COST: usize = 4 * size_of::<Row>();
const _: () = assert!(size_of::<Listed>() <= size_of::<Row>());

/// What [`MsiMonitor::run_with_changes`](super::MsiMonitor::run_with_changes) gives, one
/// at a time. Not `Debug`, because it can be private.
pub enum MsiUpdate {
    /// Exactly what [`MsiMonitor::run`](super::MsiMonitor::run) gives.
    Raw(MsiEvent),
    /// Something differs from what was known. Comes after the `End` of the pass that
    /// showed it and before any other raw event.
    Change(MsiChange),
    /// Comes after the `End` of a pass or after a `Discovery`, before any other raw event.
    Gap(MsiGap),
}

/// A difference between what Windows Installer said about one product in one scope. It does
/// not prove that a setup succeeded or that files exist. Not `Debug`, because it can be
/// private.
#[derive(Clone, PartialEq, Eq)]
pub struct MsiChange {
    pub scope: Scope,
    /// The product code exactly as last listed. Another one that differs only in case is the
    /// same product.
    pub code: String,
    pub kind: MsiChangeKind,
}

/// What changed. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq)]
pub enum MsiChangeKind {
    /// Windows now says that it is installed in this scope, and did not before. Even a setup
    /// that failed can leave such a registration.
    Installed,
    /// Windows no longer says that it is installed in this scope. It can still be advertised
    /// here, or installed in another scope.
    NoLongerInstalled,
    /// Both are valid UTF-16 and differ.
    VersionChanged {
        previous: Vec<u16>,
        current: Vec<u16>,
        /// Unknown unless both are exactly three numbers that Windows Installer accepts.
        direction: Direction,
    },
}

/// Something that could not be compared. None of these means that anything was installed or
/// removed. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq)]
pub enum MsiGap {
    /// At least one pass was not compared, because Windows Installer may be changing
    /// something. This is about all scopes together, and comes again only for another reason
    /// or after a whole sweep without one.
    Deferred(MsiDeferral),
    /// The products of this scope do not fit the budget. This many were known before, with
    /// those whose state was unknown, and are now forgotten.
    Budget { scope: Scope, forgotten: usize },
    /// At least one product looked newly installed or had another version, but a separate
    /// question did not confirm it. Later passes try again.
    Unconfirmed { scope: Scope },
    /// This product no longer looked installed, but a separate question did not confirm it.
    /// It is kept.
    Removal { scope: Scope, code: String },
    /// The `VersionString` of this product is too long to compare.
    Version { scope: Scope, code: String },
    /// Neither `ProfileList` nor `HKEY_USERS` lists this user anymore, so what was known about
    /// this scope is forgotten.
    Forgotten {
        scope: Scope,
        /// How many products were known, with those whose state was unknown. What became of
        /// them is not known.
        unconfirmed: usize,
    },
}

/// Why nothing could be compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiDeferral {
    /// The service of Windows Installer does not accept being stopped, as during an
    /// installation.
    Busy,
    /// The service has another status than those known to be quiet or busy, such as while it
    /// starts or stops. These are `dwCurrentState` and `dwControlsAccepted` from Windows.
    Unexpected { state: u32, controls: u32 },
    /// The status could not be read. Windows gave this error code.
    Failed(u32),
}

/// Tells whether the service was seen to be quiet. An error is never taken for that.
fn require_quiet(status: Result<Status, u32>) -> Result<(), MsiDeferral> {
    const IDLE: u32 = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    let Status { state, controls } = status.map_err(MsiDeferral::Failed)?;
    match (state, controls) {
        (SERVICE_STOPPED, _) | (SERVICE_RUNNING, IDLE) => Ok(()),
        (SERVICE_RUNNING, SERVICE_ACCEPT_SHUTDOWN) => Err(MsiDeferral::Busy),
        _ => Err(MsiDeferral::Unexpected { state, controls }),
    }
}

/// Everything that is asked while comparing, so that tests can give made-up answers.
trait System {
    fn now(&self) -> Instant;
    fn is_stopped(&self) -> Result<bool, u32>;
    fn status(&self) -> Result<Status, u32>;
    /// Whether the key of this user in `HKEY_USERS` can be opened now.
    fn can_open(&self, sid: &Sid) -> bool;
    /// Gives something to ask for one property of one product, or `None` if that is not
    /// possible. Use it only for a few questions in a row.
    fn exact(&self) -> Option<impl Fn(&Scope, &str, &str) -> Property>;
}

struct Live<'a> {
    stop: &'a Event,
}

impl System for Live<'_> {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn is_stopped(&self) -> Result<bool, u32> {
        self.stop.is_set()
    }

    fn status(&self) -> Result<Status, u32> {
        installer_status()
    }

    fn can_open(&self, sid: &Sid) -> bool {
        probe(sid).is_ok()
    }

    fn exact(&self) -> Option<impl Fn(&Scope, &str, &str) -> Property> {
        // With the NUL.
        exact_products(MAX_VERSION as u32 + 1).ok()
    }
}

/// What is known about one product.
struct Row {
    /// As last listed.
    code: Box<str>,
    /// If not, its state was unknown in the first list and ever since.
    is_installed: bool,
    /// The last usable one.
    version: Option<Box<[u16]>>,
    /// Why it may not be installed anymore, and the end of the first pass that showed that.
    /// All later ones showed the same.
    missed: Option<(Missed, Instant)>,
    /// Only while one pass is compared: whether the answer to a separate question confirms
    /// that it is no longer installed. `None` if it was not time to ask.
    is_gone: Option<bool>,
    /// That could not be confirmed since it was last seen installed.
    is_unconfirmed: bool,
    /// The version was too long when it was last read.
    is_too_long: bool,
}

/// How an installed product was missed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Missed {
    Unlisted,
    Advertised,
}

impl Row {
    fn new(code: Box<str>, is_installed: bool) -> Self {
        Self {
            code,
            is_installed,
            version: None,
            missed: None,
            is_gone: None,
            is_unconfirmed: false,
            is_too_long: false,
        }
    }

    /// Whether the current pass shows that it may not be installed anymore. `listed` must be
    /// sorted by code.
    fn missed(&self, listed: &[Listed]) -> Option<Missed> {
        match find_listed(listed, &self.code).map(|index| listed[index].state) {
            _ if !self.is_installed => None,
            None => Some(Missed::Unlisted),
            Some(State::Advertised) => Some(Missed::Advertised),
            Some(State::Installed | State::Unknown) => None,
        }
    }
}

/// What a pass gave for one product.
struct Listed {
    code: Box<str>,
    state: State,
    /// Only if it is installed.
    version: Version,
    /// Whether the answers to separate questions confirm the change that this shows. `None`
    /// if it shows none.
    is_confirmed: Option<bool>,
    /// It was matched with what is known.
    is_known: bool,
}

/// Product codes are ASCII, and letters can have either case.
fn compare(first: &str, second: &str) -> Ordering {
    let upper = |byte: u8| byte.to_ascii_uppercase();
    first.bytes().map(upper).cmp(second.bytes().map(upper))
}

/// The list must be sorted by code.
fn find_listed(sorted: &[Listed], code: &str) -> Option<usize> {
    sorted
        .binary_search_by(|listed| compare(&listed.code, code))
        .ok()
}

/// The list must be sorted by code.
fn find_row<'a>(sorted: &'a [Row], code: &str) -> Option<&'a Row> {
    let index = sorted.binary_search_by(|row| compare(&row.code, code));
    index.ok().map(|index| &sorted[index])
}

/// Adds a product to the cost of a list. Gives `None` if that overflows.
fn add_cost(total: usize, code: &str, version: usize) -> Option<usize> {
    total
        .checked_add(ROW_COST)?
        .checked_add(code.len())?
        .checked_add(version)
}

fn version_size(version: Option<&[u16]>) -> usize {
    version.map_or(0, size_of_val)
}

/// The pass in progress.
struct Pass {
    scope: Scope,
    began: Instant,
    ended: Instant,
    /// Whether Windows Installer was quiet just before. Without that, nothing is kept.
    before: Result<Result<(), MsiDeferral>, Halt>,
    cost: usize,
    /// `None` once it does not fit the budget.
    listed: Option<Vec<Listed>>,
}

impl Pass {
    fn add(&mut self, product: &Product, budget: usize) {
        let (Ok(Ok(())), Some(listed)) = (&self.before, &mut self.listed) else {
            return;
        };
        let state = product.state();
        let version = match (state, &product.version_string) {
            (State::Installed, Property::Text(text)) => Version::from_units(text.iter().copied()),
            (State::Installed, Property::Oversized { .. }) => Version::TooLong,
            _ => Version::Unread,
        };
        match add_cost(self.cost, &product.code, version_size(version.usable())) {
            Some(cost) if cost <= budget => {
                self.cost = cost;
                listed.push(Listed {
                    code: product.code.as_str().into(),
                    state,
                    version,
                    is_confirmed: None,
                    is_known: false,
                });
            }
            _ => self.listed = None,
        }
    }
}

/// What is known about one scope.
#[derive(Default)]
struct Known {
    /// Sorted by code. `None` until a list could be used, and after the budget was exceeded.
    rows: Option<Vec<Row>>,
    /// The last list that could be used did not fit the budget.
    is_over_budget: bool,
    /// Something in the last list that was compared could not be confirmed.
    is_unconfirmed: bool,
}

impl Known {
    /// Starts over with every product that may be gone.
    fn cancel_missed(&mut self) {
        for row in self.rows.iter_mut().flatten() {
            row.missed = None;
            row.is_gone = None;
        }
    }

    fn is_needed(&self) -> bool {
        self.rows.is_some() || self.is_over_budget
    }

    /// Whether everything that may have to be kept fits the budget, whatever is confirmed.
    /// `listed` must be sorted. A first list always fits, because all of it was counted.
    fn fits(&self, listed: &[Listed], budget: usize) -> bool {
        let rows = self.rows.as_deref().unwrap_or_default();
        let known = rows.iter().map(|row| {
            let new =
                find_listed(listed, &row.code).and_then(|index| listed[index].version.usable());
            let version = version_size(row.version.as_deref()).max(version_size(new));
            (&row.code, version)
        });
        let added = listed
            .iter()
            .filter(|listed| {
                listed.state == State::Installed && find_row(rows, &listed.code).is_none()
            })
            .map(|listed| (&listed.code, version_size(listed.version.usable())));
        known
            .chain(added)
            .try_fold(LIST_COST, |cost, (code, version)| {
                add_cost(cost, code, version)
            })
            .is_some_and(|cost| cost <= budget)
    }
}

pub(super) fn tracker(stop: &Event, budget: usize, visit: impl FnMut(MsiUpdate)) -> impl Visitor {
    Tracker::new(Live { stop }, budget, visit)
}

/// Passes all events on and compares the passes.
struct Tracker<S, V> {
    system: S,
    budget: usize,
    visit: V,
    /// Only those with something to keep.
    known: BTreeMap<Scope, Known>,
    pass: Option<Pass>,
    /// Everyone who was found last, and whether a product of theirs can count as gone. That
    /// needs both lists to have them and their key to be accessible. `None` if a list failed.
    users: Option<BTreeMap<Sid, bool>>,
    /// Why something was last deferred, until a whole sweep without that.
    deferral: Option<MsiDeferral>,
    /// Something was deferred in this sweep.
    has_deferred: bool,
}

impl<S: System, V: FnMut(MsiUpdate)> Visitor for Tracker<S, V> {
    fn event(&mut self, event: MsiEvent) {
        match &event {
            MsiEvent::Discovery(discovery, _) => self.start_sweep(discovery),
            MsiEvent::Begin(scope) => {
                let now = self.system.now();
                self.pass = Some(Pass {
                    scope: scope.clone(),
                    began: now,
                    ended: now,
                    before: Ok(Ok(())),
                    cost: LIST_COST,
                    listed: (LIST_COST <= self.budget).then(Vec::new),
                });
            }
            MsiEvent::Product(product) => {
                if let Some(pass) = &mut self.pass {
                    pass.add(product, self.budget);
                }
            }
            MsiEvent::End(..) => {
                if let Some(pass) = &mut self.pass {
                    pass.ended = self.system.now();
                }
            }
        }
        let is_begin = matches!(event, MsiEvent::Begin(_));
        (self.visit)(MsiUpdate::Raw(event));
        // This comes last, so that nothing but the products is read after it.
        if is_begin {
            let before = self.status();
            if let Some(pass) = &mut self.pass {
                pass.before = before;
            }
        }
    }

    fn discovered(&mut self) -> Result<(), u32> {
        unless_stopped(self.use_discovery())
    }

    fn finish(&mut self, end: Result<(), Stop>) -> Result<bool, u32> {
        let Some(pass) = self.pass.take() else {
            return Ok(false);
        };
        let scope = pass.scope.clone();
        let mut known = self.known.remove(&scope).unwrap_or_default();
        let result = self.use_pass(&mut known, pass, end);
        if known.is_needed() {
            self.known.insert(scope, known);
        }
        unless_stopped(result)
    }
}

/// The monitor notices on its own that it was stopped.
fn unless_stopped<T: Default>(result: Result<T, Halt>) -> Result<T, u32> {
    match result {
        Ok(value) => Ok(value),
        Err(Halt::Stopped) => Ok(T::default()),
        Err(Halt::Failed(code)) => Err(code),
    }
}

impl<S: System, V: FnMut(MsiUpdate)> Tracker<S, V> {
    fn new(system: S, budget: usize, visit: V) -> Self {
        Self {
            system,
            budget,
            visit,
            known: BTreeMap::new(),
            pass: None,
            users: None,
            deferral: None,
            has_deferred: false,
        }
    }

    fn start_sweep(&mut self, discovery: &Discovery) {
        if !mem::take(&mut self.has_deferred) {
            self.deferral = None;
        }
        let is_sound = discovery.profile_list.is_ok() && discovery.users.is_ok();
        self.users = is_sound.then(|| {
            let users = discovery.candidates.iter();
            users
                .map(|user| {
                    let is_covered = user.source == Source::Both && user.access.is_ok();
                    (user.sid.clone(), is_covered)
                })
                .collect()
        });
    }

    /// Forgets users who are gone. If this halts, everything is lost, which is fine because
    /// the monitor ends.
    fn use_discovery(&mut self) -> Result<(), Halt> {
        for (scope, mut known) in mem::take(&mut self.known) {
            if let Some(sid) = scope.user() {
                let is_listed = self
                    .users
                    .as_ref()
                    .is_none_or(|users| users.contains_key(sid));
                if !is_listed {
                    let unconfirmed = known.rows.map_or(0, |rows| rows.len());
                    if unconfirmed > 0 {
                        self.give_gap(MsiGap::Forgotten { scope, unconfirmed })?;
                    }
                    continue;
                }
                if !self.is_covered(sid) {
                    known.cancel_missed();
                }
            }
            self.known.insert(scope, known);
        }
        Ok(())
    }

    fn is_covered(&self, sid: &Sid) -> bool {
        let users = self.users.as_ref();
        users.is_some_and(|users| users.get(sid) == Some(&true))
    }

    /// Gives whether another sweep soon may go better. If this halts, what is known can be
    /// incomplete, which is fine because the monitor ends.
    fn use_pass(
        &mut self,
        known: &mut Known,
        pass: Pass,
        end: Result<(), Stop>,
    ) -> Result<bool, Halt> {
        // The last callback may have stopped it.
        self.go_on()?;
        if let Err(reason) = pass.before? {
            return self.defer(known, reason);
        }
        if end.is_err() {
            known.cancel_missed();
            return Ok(false);
        }
        if let Err(reason) = self.status()? {
            return self.defer(known, reason);
        }

        let scope = &pass.scope;
        let fitting = pass.listed.and_then(|mut listed| {
            listed.sort_unstable_by(|first, second| compare(&first.code, &second.code));
            known.fits(&listed, self.budget).then_some(listed)
        });
        let Some(mut listed) = fitting else {
            let forgotten = known.rows.take().map_or(0, |rows| rows.len());
            known.is_unconfirmed = false;
            if !mem::replace(&mut known.is_over_budget, true) {
                let scope = scope.clone();
                self.give_gap(MsiGap::Budget { scope, forgotten })?;
            }
            return Ok(false);
        };
        known.is_over_budget = false;

        let Some(rows) = &mut known.rows else {
            let mut rows = Vec::with_capacity(listed.len());
            for listed in listed {
                if listed.state != State::Advertised {
                    let row = Row::new(listed.code, listed.state == State::Installed);
                    rows.push(self.see(scope, row, listed.version)?);
                }
            }
            rows.shrink_to_fit();
            known.rows = Some(rows);
            return Ok(false);
        };

        let is_missed = |row: &Row| row.missed(&listed).is_some();
        // Nobody has to be accessible for products that are still installed.
        let mut has_access = rows.iter().any(is_missed) && self.has_access(scope)?;
        if mark_changes(rows, &mut listed, has_access, pass.began) {
            self.confirm(scope, rows, &mut listed)?;
            if has_access {
                has_access = self.has_access(scope)?;
            }
            // This comes last, so that it covers all the answers.
            if let Err(reason) = self.status()? {
                return self.defer(known, reason);
            }
        }

        let old = mem::take(rows);
        let (rows, is_unconfirmed) = self.merge(scope, old, listed, has_access, pass.ended)?;
        known.rows = Some(rows);
        if is_unconfirmed && !known.is_unconfirmed {
            let scope = scope.clone();
            self.give_gap(MsiGap::Unconfirmed { scope })?;
        }
        known.is_unconfirmed = is_unconfirmed;
        Ok(false)
    }

    /// Keeps what is known, because a pass cannot be used now.
    fn defer(&mut self, known: &mut Known, reason: MsiDeferral) -> Result<bool, Halt> {
        known.cancel_missed();
        self.has_deferred = true;
        if self.deferral.replace(reason) != Some(reason) {
            self.give_gap(MsiGap::Deferred(reason))?;
        }
        Ok(reason == MsiDeferral::Busy)
    }

    /// Asks about each product that [`mark_changes`] marked.
    fn confirm(&self, scope: &Scope, rows: &mut [Row], listed: &mut [Listed]) -> Result<(), Halt> {
        self.go_on()?;
        let exact = self.system.exact();
        self.go_on()?;
        let Some(exact) = exact else {
            return Ok(());
        };
        let ask = |code: &str, name| {
            self.go_on()?;
            let answer = exact(scope, code, name);
            self.go_on()?;
            Ok(answer)
        };
        for new in listed.iter_mut().filter(|new| new.is_confirmed.is_some()) {
            let mut is_confirmed = State::new(&ask(&new.code, "State")?) == State::Installed;
            // For a new product, the version from the pass is enough.
            if is_confirmed && find_row(rows, &new.code).is_some() {
                is_confirmed = match ask(&new.code, "VersionString")? {
                    Property::Text(text) => new.version.usable() == Some(&text),
                    _ => false,
                };
            }
            new.is_confirmed = Some(is_confirmed);
        }
        for row in rows.iter_mut().filter(|row| row.is_gone.is_some()) {
            let state = ask(&row.code, "State")?;
            row.is_gone = Some(match row.missed {
                Some((Missed::Unlisted, _)) => state == Property::Failed(ERROR_UNKNOWN_PRODUCT),
                Some((Missed::Advertised, _)) => State::new(&state) == State::Advertised,
                None => false,
            });
        }
        Ok(())
    }

    /// Gives the changes, what is known now and whether something that looked installed or
    /// changed was not confirmed.
    fn merge(
        &mut self,
        scope: &Scope,
        old: Vec<Row>,
        mut listed: Vec<Listed>,
        has_access: bool,
        ended: Instant,
    ) -> Result<(Vec<Row>, bool), Halt> {
        let mut is_unconfirmed = false;
        let mut rows = Vec::with_capacity(old.len() + listed.len());
        for mut row in old {
            let missed = row.missed(&listed);
            let is_gone = row.is_gone.take();
            let mut new = find_listed(&listed, &row.code).map(|index| &mut listed[index]);
            if let Some(new) = &mut new {
                new.is_known = true;
                // Both are the same code, so the list stays sorted.
                mem::swap(&mut row.code, &mut new.code);
            }
            if let Some(missed) = missed {
                rows.extend(self.miss(scope, row, missed, is_gone, has_access, ended)?);
                continue;
            }
            let Some(new) = new else {
                // Its state was never known.
                rows.push(row);
                continue;
            };
            match new.state {
                State::Installed => {
                    row.is_installed = true;
                    row.missed = None;
                    row.is_unconfirmed = false;
                    if new.is_confirmed == Some(false) {
                        is_unconfirmed = true;
                        rows.push(row);
                    } else {
                        let version = mem::replace(&mut new.version, Version::Unread);
                        rows.push(self.see(scope, row, version)?);
                    }
                }
                State::Unknown => {
                    row.missed = None;
                    rows.push(row);
                }
                // Its state was unknown until now.
                State::Advertised => {}
            }
        }
        for new in listed {
            if new.is_known {
                continue;
            }
            match new.is_confirmed {
                Some(true) => {
                    self.give_change(scope, &new.code, MsiChangeKind::Installed)?;
                    rows.push(self.see(scope, Row::new(new.code, true), new.version)?);
                }
                Some(false) => is_unconfirmed = true,
                // It is not installed.
                None => {}
            }
        }
        rows.sort_unstable_by(|first, second| compare(&first.code, &second.code));
        rows.shrink_to_fit();
        Ok((rows, is_unconfirmed))
    }

    /// Updates the version of an installed product. A difference must be confirmed before.
    fn see(&mut self, scope: &Scope, mut row: Row, version: Version) -> Result<Row, Halt> {
        match version {
            Version::Usable(current) => {
                row.is_too_long = false;
                let previous = row.version.replace(current);
                if let (Some(previous), Some(current)) = (previous, &row.version)
                    && previous != *current
                {
                    let kind = MsiChangeKind::VersionChanged {
                        direction: msi_direction(&previous, current),
                        previous: previous.into_vec(),
                        current: current.to_vec(),
                    };
                    self.give_change(scope, &row.code, kind)?;
                }
            }
            Version::TooLong => {
                if !mem::replace(&mut row.is_too_long, true) {
                    let (scope, code) = (scope.clone(), row.code.to_string());
                    self.give_gap(MsiGap::Version { scope, code })?;
                }
            }
            Version::Unusable => row.is_too_long = false,
            Version::Unread => {}
        }
        Ok(row)
    }

    /// Updates an installed product that no longer looks installed. Gives `None` once it is
    /// gone.
    fn miss(
        &mut self,
        scope: &Scope,
        mut row: Row,
        missed: Missed,
        is_gone: Option<bool>,
        has_access: bool,
        ended: Instant,
    ) -> Result<Option<Row>, Halt> {
        match is_gone {
            _ if !has_access => row.missed = None,
            Some(true) => {
                self.give_change(scope, &row.code, MsiChangeKind::NoLongerInstalled)?;
                return Ok(None);
            }
            Some(false) => {
                row.missed = None;
                if !mem::replace(&mut row.is_unconfirmed, true) {
                    let (scope, code) = (scope.clone(), row.code.to_string());
                    self.give_gap(MsiGap::Removal { scope, code })?;
                }
            }
            None => {
                if row.missed.is_none_or(|(before, _)| before != missed) {
                    row.missed = Some((missed, ended));
                }
            }
        }
        Ok(Some(row))
    }

    /// Whether a product in this scope can count as gone now.
    fn has_access(&self, scope: &Scope) -> Result<bool, Halt> {
        let Some(sid) = scope.user() else {
            return Ok(true);
        };
        if !self.is_covered(sid) {
            return Ok(false);
        }
        self.go_on()?;
        let can_open = self.system.can_open(sid);
        self.go_on()?;
        Ok(can_open)
    }

    fn status(&self) -> Result<Result<(), MsiDeferral>, Halt> {
        self.go_on()?;
        let status = self.system.status();
        self.go_on()?;
        Ok(require_quiet(status))
    }

    fn go_on(&self) -> Result<(), Halt> {
        Halt::check(self.system.is_stopped())
    }

    fn give_change(&mut self, scope: &Scope, code: &str, kind: MsiChangeKind) -> Result<(), Halt> {
        self.go_on()?;
        (self.visit)(MsiUpdate::Change(MsiChange {
            scope: scope.clone(),
            code: code.to_owned(),
            kind,
        }));
        Ok(())
    }

    fn give_gap(&mut self, gap: MsiGap) -> Result<(), Halt> {
        self.go_on()?;
        (self.visit)(MsiUpdate::Gap(gap));
        Ok(())
    }
}

/// Marks each change that has to be confirmed as not confirmed yet. Gives whether there is
/// any. `began` is when the pass did.
fn mark_changes(rows: &mut [Row], listed: &mut [Listed], has_access: bool, began: Instant) -> bool {
    let mut has_changes = false;
    if has_access {
        for row in rows.iter_mut() {
            let missed = row.missed(listed);
            if let (Some(missed), Some((before, since))) = (missed, row.missed)
                && missed == before
                && began >= since + HOLD
            {
                row.is_gone = Some(false);
                has_changes = true;
            }
        }
    }
    for new in listed {
        let is_change = new.state == State::Installed
            && match find_row(rows, &new.code) {
                None => true,
                Some(row) => match (&row.version, new.version.usable()) {
                    (Some(previous), Some(current)) => **previous != *current,
                    _ => false,
                },
            };
        if is_change {
            new.is_confirmed = Some(false);
            has_changes = true;
        }
    }
    has_changes
}

/// Windows Installer compares only three numbers and ignores a fourth, so nothing is known
/// about any other form.
fn msi_direction(previous: &[u16], current: &[u16]) -> Direction {
    let is_comparable = |version: &[u16]| {
        let limits = [255, 255, 65_535];
        let parts = version.split(|unit| *unit == u16::from(b'.'));
        parts.clone().count() == limits.len()
            && parts
                .zip(limits)
                .all(|(part, limit)| parse(part).is_some_and(|number| number <= limit))
    };
    if is_comparable(previous) && is_comparable(current) {
        direction(previous, current)
    } else {
        Direction::Unknown
    }
}
