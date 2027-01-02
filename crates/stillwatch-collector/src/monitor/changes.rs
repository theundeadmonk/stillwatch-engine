//! Compares the passes of [`MachineMonitor`](super::MachineMonitor) over the same view.
//! Only names and versions are kept, and only in memory.

use std::cmp::Ordering;
use std::mem;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Registry::REG_SZ;

use super::{MachineEvent, Visitor, monitor_views};
use crate::sys::{self, Event, Key};
use crate::{KeyFailure, Outcome, Registration, Stop, Value, Values, View, open_ancestors, utf16};

#[cfg(test)]
mod tests;

/// The least time from the end of the pass that first missed an entry to the start of
/// one that can confirm it.
const HOLD: Duration = Duration::from_secs(30);
/// From the end of that first pass to the next, without any change.
const RECHECK: Duration = Duration::from_secs(60);
/// The longest version that is compared, in UTF-16 units.
const MAX_VERSION: usize = 512;
/// What each entry costs besides its text. While arrays grow or are merged, an entry has
/// up to three places. The rest is for the merge step and the allocations of its text.
const ROW_COST: usize = 4 * size_of::<Row>();
/// What a list costs even without entries. The smallest array has four places.
const LIST_COST: usize = 4 * size_of::<Row>();

/// What [`MachineMonitor::run_with_changes`](super::MachineMonitor::run_with_changes)
/// gives, one at a time. Not `Debug`, because it can be private.
#[expect(
    clippy::large_enum_variant,
    reason = "there is only ever one, and it is never stored here"
)]
pub enum MachineUpdate {
    /// Exactly what [`MachineMonitor::run`](super::MachineMonitor::run) gives.
    Raw(MachineEvent),
    /// Something differs from what was known. Comes after the `End` of the pass that
    /// showed it and before the next `Begin`, like [`Gap`](Self::Gap).
    Change(MachineChange),
    Gap(MachineGap),
}

/// A difference between registrations of one view. Not `Debug`, because it can be
/// private.
#[derive(Clone, PartialEq, Eq)]
pub struct MachineChange {
    pub view: View,
    /// The exact name as last listed. Another one that differs only in case is the same
    /// entry.
    pub key_name: Vec<u16>,
    pub kind: ChangeKind,
}

/// What changed. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq)]
pub enum ChangeKind {
    /// The entry was not there before. It may have no usable version.
    Added,
    /// Both are valid UTF-16 without a terminator, and differ.
    VersionChanged {
        previous: Vec<u16>,
        current: Vec<u16>,
        direction: Direction,
    },
    /// The entry is gone.
    Removed,
}

/// How the numbers in the text of a version moved. This never tells which one is newer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Higher,
    Lower,
    /// At least one is not just numbers with dots, or they do not have the same form.
    Unknown,
}

/// Something that could not be compared. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq)]
pub struct MachineGap {
    pub view: View,
    pub kind: GapKind,
}

/// What could not be compared. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq)]
pub enum GapKind {
    /// The entries of this view do not fit the budget. This many were known before and
    /// are now forgotten, which does not mean that they were removed.
    Budget { forgotten: usize },
    /// The pass had an empty name or one name twice, or Windows could not compare the
    /// names. None of it was compared, and what was known before is kept.
    Names,
    /// The `DisplayVersion` of this entry is too long to compare.
    Version { key_name: Vec<u16> },
    /// This entry is no longer listed, but it could not be confirmed that its key is
    /// missing. It is kept.
    Removal { key_name: Vec<u16> },
}

/// Does the same as [`monitor_subkeys`](super::monitor_subkeys), and compares the passes.
pub fn monitor_changes(
    stop: &Event,
    ancestors: &[&str],
    leaf: &str,
    budget: usize,
    visit: impl FnMut(MachineUpdate),
) -> Result<(), u32> {
    let system = Live {
        stop,
        ancestors,
        leaf,
    };
    monitor_views(
        stop,
        ancestors,
        leaf,
        &mut Tracker::new(system, budget, visit),
    )
}

/// Everything that is asked while comparing, so that tests can give made-up answers.
trait System {
    fn now(&self) -> Instant;
    fn is_stopped(&self) -> Result<bool, u32>;
    fn compare(&self, first: &[u16], second: &[u16]) -> Option<Ordering>;
    /// Only for names that [`sys::can_open`].
    fn look_up(&self, view: View, name: &[u16]) -> Presence;
}

struct Live<'a> {
    stop: &'a Event,
    ancestors: &'a [&'a str],
    leaf: &'a str,
}

impl System for Live<'_> {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn is_stopped(&self) -> Result<bool, u32> {
        self.stop.is_set()
    }

    fn compare(&self, first: &[u16], second: &[u16]) -> Option<Ordering> {
        sys::compare_names(first, second)
    }

    fn look_up(&self, view: View, name: &[u16]) -> Presence {
        look_up(self.ancestors, self.leaf, view, name)
    }
}

/// Whether one exact key is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    Present,
    Missing,
    Unknown,
}

/// Opens every key on the way again and keeps none of them.
fn look_up(ancestors: &[&str], leaf: &str, view: View, name: &[u16]) -> Presence {
    let parent = open_ancestors(ancestors, view)
        .and_then(|parent| Key::open(parent.as_ref(), &utf16(leaf), view, sys::READ_VALUES));
    match parent {
        Ok(parent) => presence(Key::open(Some(&parent), name, view, sys::READ_VALUES).map(|_| ())),
        // This tells nothing about the key, even if the parent is missing.
        Err(_) => Presence::Unknown,
    }
}

/// `opened` is for the key itself, below a parent that was opened.
fn presence(opened: Result<(), KeyFailure>) -> Presence {
    match opened {
        Ok(()) => Presence::Present,
        Err(KeyFailure::Missing) => Presence::Missing,
        Err(_) => Presence::Unknown,
    }
}

/// What is known about one entry.
struct Row {
    name: Box<[u16]>,
    /// The last usable one.
    version: Option<Box<[u16]>>,
    /// The end of the first pass that did not list it, if none did since.
    missed_at: Option<Instant>,
    /// A removal could not be confirmed since it was last seen.
    is_unconfirmed: bool,
    /// The version was too long when it was last read.
    is_too_long: bool,
}

impl Row {
    fn see(&mut self) {
        self.missed_at = None;
        self.is_unconfirmed = false;
    }
}

/// What a pass gave for one entry.
struct Listed {
    name: Box<[u16]>,
    version: Version,
}

enum Version {
    Usable(Box<[u16]>),
    TooLong,
    /// It is missing or not valid text.
    Unusable,
    /// It may be any of the above.
    Unread,
}

impl Version {
    fn new(values: &Result<Values, KeyFailure>) -> Self {
        // The order is that of `VALUE_NAMES`.
        let Ok([_, _, version, ..]) = values else {
            return Self::Unread;
        };
        match version {
            Value::Data {
                kind: REG_SZ,
                bytes,
            } => Self::from_bytes(bytes),
            Value::Oversized { kind: REG_SZ, .. } => Self::TooLong,
            Value::Absent | Value::Data { .. } | Value::Oversized { .. } => Self::Unusable,
            Value::Changed | Value::Failed(_) => Self::Unread,
        }
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        let (units, []) = bytes.as_chunks() else {
            return Self::Unusable;
        };
        let units = match units {
            [units @ .., [0, 0]] => units,
            units => units,
        };
        if units.len() > MAX_VERSION {
            return Self::TooLong;
        }
        let text: Box<[u16]> = units.iter().copied().map(u16::from_le_bytes).collect();
        let mut is_blank = true;
        for char in char::decode_utf16(text.iter().copied()) {
            match char {
                Ok('\0') | Err(_) => return Self::Unusable,
                Ok(char) => is_blank &= char.is_whitespace(),
            }
        }
        if is_blank {
            Self::Unusable
        } else {
            Self::Usable(text)
        }
    }

    fn usable(&self) -> Option<&[u16]> {
        match self {
            Self::Usable(text) => Some(text),
            _ => None,
        }
    }
}

/// Why a whole pass cannot be compared.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Obstacle {
    Budget,
    Names,
}

/// The pass in progress.
struct Pass {
    began: Instant,
    ended: Instant,
    cost: usize,
    /// Nothing more is kept after the first obstacle.
    listed: Result<Vec<Listed>, Obstacle>,
}

impl Pass {
    fn new(now: Instant, budget: usize) -> Self {
        Self {
            began: now,
            ended: now,
            cost: LIST_COST,
            listed: if LIST_COST <= budget {
                Ok(Vec::new())
            } else {
                Err(Obstacle::Budget)
            },
        }
    }

    fn add(&mut self, registration: &Registration, budget: usize) {
        let Ok(listed) = &mut self.listed else {
            return;
        };
        let name = &registration.key_name;
        if name.is_empty() {
            self.listed = Err(Obstacle::Names);
            return;
        }
        let version = Version::new(&registration.values);
        match add_cost(self.cost, name, version.usable()) {
            Some(cost) if cost <= budget => {
                self.cost = cost;
                listed.push(Listed {
                    name: name.as_slice().into(),
                    version,
                });
            }
            _ => self.listed = Err(Obstacle::Budget),
        }
    }
}

/// Adds an entry to the cost of a list. Gives `None` if that overflows.
fn add_cost(total: usize, name: &[u16], version: Option<&[u16]>) -> Option<usize> {
    let text = size_of_val(name).checked_add(version.map_or(0, size_of_val))?;
    total.checked_add(ROW_COST)?.checked_add(text)
}

/// What is known about one view.
#[derive(Default)]
struct Known {
    /// Sorted by name. `None` until a list could be used, and after the budget was
    /// exceeded.
    rows: Option<Vec<Row>>,
    /// Any entry was ever given, even by a pass that could not be used.
    had_entries: bool,
    /// What kept the last pass that reached the end from being compared.
    obstacle: Option<Obstacle>,
}

impl Known {
    /// Starts over with every entry that is missing.
    fn cancel_missing(&mut self) {
        for row in self.rows.iter_mut().flatten() {
            row.missed_at = None;
        }
    }

    /// Uses a pass that a change interrupted. What it listed is there, but it tells
    /// nothing about the rest.
    fn see_part(&mut self, pass: &Pass, compare: impl Compare) {
        let rows = self.rows.as_deref_mut().unwrap_or_default();
        if !rows
            .iter()
            .any(|row| row.missed_at.is_some() || row.is_unconfirmed)
        {
            return;
        }
        let mut see_all = || {
            for listed in pass.listed.as_ref().ok()? {
                if let Some(index) = find(rows, &listed.name, &compare)? {
                    rows[index].see();
                }
            }
            Some(())
        };
        if see_all().is_none() {
            // Any of them can be there.
            self.cancel_missing();
        }
    }

    /// Sorts `listed` and matches it with what is known. `Less` stands for the next known
    /// entry, which is missing, `Greater` for the next listed one, which is new, and
    /// `Equal` for both. Changes nothing that is known.
    fn plan(
        &self,
        listed: &mut [Listed],
        budget: usize,
        compare: impl Compare,
    ) -> Result<Vec<Ordering>, Obstacle> {
        sort(listed, &compare).ok_or(Obstacle::Names)?;
        let mut known = self.rows.as_deref().unwrap_or_default();
        let mut listed = &*listed;
        let mut steps = Vec::with_capacity(known.len() + listed.len());
        let mut cost = Some(LIST_COST);
        loop {
            let step = match (known, listed) {
                ([], []) => break,
                ([_, ..], []) => Ordering::Less,
                ([], [_, ..]) => Ordering::Greater,
                ([row, ..], [new, ..]) => compare(&row.name, &new.name).ok_or(Obstacle::Names)?,
            };
            let (mut name, mut version) = (None, None);
            if step.is_le()
                && let [row, rest @ ..] = known
            {
                (name, version) = (Some(&row.name), row.version.as_deref());
                known = rest;
            }
            if step.is_ge()
                && let [new, rest @ ..] = listed
            {
                (name, version) = (Some(&new.name), new.version.usable().or(version));
                listed = rest;
            }
            cost = cost.and_then(|cost| add_cost(cost, name?, version));
            steps.push(step);
        }
        match cost {
            Some(cost) if cost <= budget => Ok(steps),
            _ => Err(Obstacle::Budget),
        }
    }
}

/// Compares two names, or gives `None` if that fails.
trait Compare: Fn(&[u16], &[u16]) -> Option<Ordering> {}

impl<F: Fn(&[u16], &[u16]) -> Option<Ordering>> Compare for F {}

/// `rows` must be sorted.
fn find(rows: &[Row], name: &[u16], compare: &impl Compare) -> Option<Option<usize>> {
    let (mut start, mut end) = (0, rows.len());
    while start < end {
        let middle = start + (end - start) / 2;
        match compare(&rows[middle].name, name)? {
            Ordering::Less => start = middle + 1,
            Ordering::Equal => return Some(Some(middle)),
            Ordering::Greater => end = middle,
        }
    }
    Some(None)
}

/// Sorts by name. Gives `None` if a comparison fails or the result is not strictly
/// ascending, because a name is there twice or the answers contradict each other. The
/// standard library can panic in that case and cannot stop early. This is a heapsort,
/// which needs no more memory.
fn sort(listed: &mut [Listed], compare: &impl Compare) -> Option<()> {
    // Windows often lists them in this order.
    if is_ascending(listed, compare)? {
        return Some(());
    }
    for root in (0..listed.len() / 2).rev() {
        sift_down(listed, root, compare)?;
    }
    for end in (1..listed.len()).rev() {
        listed.swap(0, end);
        sift_down(&mut listed[..end], 0, compare)?;
    }
    is_ascending(listed, compare)?.then_some(())
}

fn sift_down(heap: &mut [Listed], mut root: usize, compare: &impl Compare) -> Option<()> {
    loop {
        let mut largest = root;
        for child in [2 * root + 1, 2 * root + 2] {
            if child < heap.len() && compare(&heap[largest].name, &heap[child].name)?.is_lt() {
                largest = child;
            }
        }
        if largest == root {
            return Some(());
        }
        heap.swap(root, largest);
        root = largest;
    }
}

fn is_ascending(listed: &[Listed], compare: &impl Compare) -> Option<bool> {
    for pair in listed.windows(2) {
        if !compare(&pair[0].name, &pair[1].name)?.is_lt() {
            return Some(false);
        }
    }
    Some(true)
}

/// Why nothing more is compared or given.
enum Halt {
    Stopped,
    Failed(u32),
}

/// Passes all events on and compares the passes.
struct Tracker<S, V> {
    system: S,
    budget: usize,
    visit: V,
    /// For the 64-bit and the 32-bit view.
    known: [Known; 2],
    pass: Option<Pass>,
}

impl<S: System, V: FnMut(MachineUpdate)> Visitor for Tracker<S, V> {
    fn event(&mut self, event: MachineEvent) {
        match &event {
            MachineEvent::Begin(_) => {
                self.pass = Some(Pass::new(self.system.now(), self.budget));
            }
            MachineEvent::Registration(registration) => {
                if let Some(pass) = &mut self.pass {
                    pass.add(registration, self.budget);
                }
            }
            MachineEvent::End(..) => {
                if let Some(pass) = &mut self.pass {
                    pass.ended = self.system.now();
                }
            }
        }
        (self.visit)(MachineUpdate::Raw(event));
    }

    fn finish(&mut self, view: View, outcome: Outcome) -> Result<Option<Instant>, u32> {
        let Some(pass) = self.pass.take() else {
            return Ok(None);
        };
        match self.use_pass(view, pass, outcome.end) {
            Ok(latest) => Ok(latest),
            Err(Halt::Stopped) => Ok(None),
            Err(Halt::Failed(code)) => Err(code),
        }
    }
}

impl<S: System, V: FnMut(MachineUpdate)> Tracker<S, V> {
    fn new(system: S, budget: usize, visit: V) -> Self {
        Self {
            system,
            budget,
            visit,
            known: Default::default(),
            pass: None,
        }
    }

    /// Gives when to read the view again at the latest, if an entry is missing. If this
    /// halts, what is known about the view is lost, which is fine because the monitor
    /// ends.
    fn use_pass(
        &mut self,
        view: View,
        mut pass: Pass,
        end: Result<(), Stop>,
    ) -> Result<Option<Instant>, Halt> {
        // The last callback may have stopped it. Then nothing needs to be sorted.
        self.go_on()?;
        let system = &self.system;
        let compare = |first: &[u16], second: &[u16]| system.compare(first, second);
        let index = usize::from(view == View::Bits32);
        let known = &mut self.known[index];
        // An empty name or a full budget also comes from an entry.
        known.had_entries |= pass
            .listed
            .as_ref()
            .map_or(true, |listed| !listed.is_empty());
        match end {
            Ok(()) => {}
            Err(Stop::Changed) => {
                known.see_part(&pass, compare);
                return Ok(None);
            }
            Err(stop) => {
                known.cancel_missing();
                if stop == Stop::Uninstall(KeyFailure::Missing)
                    && known.rows.is_none()
                    && !known.had_entries
                {
                    known.rows = Some(Vec::new());
                }
                return Ok(None);
            }
        }

        let planned = match &mut pass.listed {
            Ok(listed) => known.plan(listed, self.budget, compare),
            Err(obstacle) => Err(*obstacle),
        };
        let (steps, listed) = match (planned, pass.listed) {
            (Ok(steps), Ok(listed)) => (steps, listed),
            (Err(obstacle), _) | (_, Err(obstacle)) => {
                known.cancel_missing();
                let is_new = known.obstacle.replace(obstacle) != Some(obstacle);
                let kind = match obstacle {
                    Obstacle::Budget => GapKind::Budget {
                        forgotten: known.rows.take().map_or(0, |rows| rows.len()),
                    },
                    Obstacle::Names => GapKind::Names,
                };
                if is_new {
                    self.give_gap(view, kind)?;
                }
                return Ok(None);
            }
        };

        known.obstacle = None;
        let is_first = known.rows.is_none();
        let mut old = known.rows.take().unwrap_or_default().into_iter();
        let mut new = listed.into_iter();
        let mut rows = Vec::with_capacity(steps.len());
        for step in steps {
            let row = if step.is_le() { old.next() } else { None };
            let listed = if step.is_ge() { new.next() } else { None };
            match (row, listed) {
                (Some(row), None) => {
                    rows.extend(self.miss(view, row, pass.began, pass.ended)?);
                }
                (row, Some(listed)) => {
                    if row.is_none() && !is_first {
                        self.give_change(view, listed.name.to_vec(), ChangeKind::Added)?;
                    }
                    rows.push(self.see(view, row, listed)?);
                }
                // Each step stands for at least one.
                (None, None) => {}
            }
        }
        rows.shrink_to_fit();
        // One that could not be confirmed waits for a pass that comes anyway.
        let first_missed = rows
            .iter()
            .filter(|row| !row.is_unconfirmed)
            .filter_map(|row| row.missed_at)
            .min();
        self.known[index].rows = Some(rows);
        Ok(first_missed.map(|missed_at| missed_at + RECHECK))
    }

    /// Updates an entry that was listed, or makes a new one.
    fn see(&mut self, view: View, row: Option<Row>, listed: Listed) -> Result<Row, Halt> {
        let Listed { name, version } = listed;
        let (previous, was_too_long) =
            row.map_or((None, false), |row| (row.version, row.is_too_long));
        let (version, is_too_long) = match version {
            Version::Usable(current) => {
                if let Some(previous) = previous
                    && previous != current
                {
                    let kind = ChangeKind::VersionChanged {
                        direction: direction(&previous, &current),
                        previous: previous.into_vec(),
                        current: current.to_vec(),
                    };
                    self.give_change(view, name.to_vec(), kind)?;
                }
                (Some(current), false)
            }
            Version::TooLong => {
                if !was_too_long {
                    let key_name = name.to_vec();
                    self.give_gap(view, GapKind::Version { key_name })?;
                }
                (previous, true)
            }
            Version::Unusable => (previous, false),
            Version::Unread => (previous, was_too_long),
        };
        Ok(Row {
            name,
            version,
            missed_at: None,
            is_unconfirmed: false,
            is_too_long,
        })
    }

    /// Updates an entry that was not listed. Gives `None` once it is gone.
    fn miss(
        &mut self,
        view: View,
        mut row: Row,
        began: Instant,
        ended: Instant,
    ) -> Result<Option<Row>, Halt> {
        let missed_at = *row.missed_at.get_or_insert(ended);
        if began < missed_at + HOLD {
            return Ok(Some(row));
        }
        let presence = if sys::can_open(&row.name) {
            self.go_on()?;
            self.system.look_up(view, &row.name)
        } else {
            Presence::Unknown
        };
        match presence {
            Presence::Missing => {
                self.give_change(view, row.name.into_vec(), ChangeKind::Removed)?;
                return Ok(None);
            }
            Presence::Present => row.see(),
            Presence::Unknown => {
                row.missed_at = None;
                if !mem::replace(&mut row.is_unconfirmed, true) {
                    let key_name = row.name.to_vec();
                    self.give_gap(view, GapKind::Removal { key_name })?;
                }
            }
        }
        Ok(Some(row))
    }

    fn give_change(
        &mut self,
        view: View,
        key_name: Vec<u16>,
        kind: ChangeKind,
    ) -> Result<(), Halt> {
        self.go_on()?;
        (self.visit)(MachineUpdate::Change(MachineChange {
            view,
            key_name,
            kind,
        }));
        Ok(())
    }

    fn give_gap(&mut self, view: View, kind: GapKind) -> Result<(), Halt> {
        self.go_on()?;
        (self.visit)(MachineUpdate::Gap(MachineGap { view, kind }));
        Ok(())
    }

    /// Asked right before each change, gap and look at a key. This also covers a stop
    /// during the one before, or while sorting and matching. After the last of them, the
    /// monitor asks before it goes on.
    fn go_on(&self) -> Result<(), Halt> {
        match self.system.is_stopped() {
            Ok(false) => Ok(()),
            Ok(true) => Err(Halt::Stopped),
            Err(code) => Err(Halt::Failed(code)),
        }
    }
}

fn direction(previous: &[u16], current: &[u16]) -> Direction {
    match compare_numbers(previous, current) {
        Some(Ordering::Less) => Direction::Higher,
        Some(Ordering::Greater) => Direction::Lower,
        Some(Ordering::Equal) | None => Direction::Unknown,
    }
}

/// Gives `None` unless all parts between dots are numbers that can be compared.
fn compare_numbers(first: &[u16], second: &[u16]) -> Option<Ordering> {
    let split = |text: &'_ [u16]| -> Option<Vec<(usize, bool, u32)>> {
        text.split(|unit| *unit == u16::from(b'.'))
            .map(|part| {
                let has_zeros = part.len() > 1 && part[0] == u16::from(b'0');
                Some((part.len(), has_zeros, parse(part)?))
            })
            .collect()
    };
    let (first, second) = (split(first)?, split(second)?);
    if first.len() != second.len() {
        return None;
    }
    let mut order = Ordering::Equal;
    for ((length, zeros, number), (other_length, other_zeros, other)) in
        first.into_iter().zip(second)
    {
        // `1.05` can be before or after `1.1`.
        if (zeros || other_zeros) && length != other_length {
            return None;
        }
        order = order.then(number.cmp(&other));
    }
    Some(order)
}

/// Takes only ASCII digits, unlike the standard library, which allows a sign.
fn parse(digits: &[u16]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u32, |number, unit| {
        let digit = char::from_u32(u32::from(*unit))?.to_digit(10)?;
        number.checked_mul(10)?.checked_add(digit)
    })
}
