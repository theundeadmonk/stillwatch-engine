//! Tests of whole sweeps with made-up users, products, answers and times. None of them
//! asks Windows Installer, its service or the registry about anything.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_CONFIGURATION, ERROR_INVALID_HANDLE, ERROR_UNKNOWN_PROPERTY,
};

use super::*;
use crate::monitor::products::{Raw, Visit, monitor_products};
use crate::msi::Outcome;
use crate::{Candidate, KeyFailure, ListFailure, utf16};

const PLENTY: usize = 1024 * 1024;
const IDLE: Result<Status, u32> = status(4, 5);
const BUSY: Result<Status, u32> = status(4, 4);
const DENIED: Result<Status, u32> = Err(ERROR_ACCESS_DENIED);
/// Ends the real monitor after one sweep.
const SWEPT: u32 = u32::MAX;

const fn status(state: u32, controls: u32) -> Result<Status, u32> {
    Ok(Status { state, controls })
}

fn user(number: u32) -> Sid {
    Sid::parse(&utf16(&format!("S-1-5-21-0-0-0-{number}"))).expect("valid SID")
}

fn sid_number(sid: &Sid) -> &str {
    sid.as_str().rsplit('-').next().expect("has numbers")
}

/// `m` for the machine, or the number of the user with `a` for the managed and `b` for the
/// unmanaged products.
fn scope_name(scope: &Scope) -> String {
    match scope {
        Scope::Machine => "m".to_owned(),
        Scope::UserManaged(sid) => format!("{}a", sid_number(sid)),
        Scope::UserUnmanaged(sid) => format!("{}b", sid_number(sid)),
    }
}

/// A hexadecimal digit stands for a product code. All letters have the case of this one.
fn code(name: char) -> String {
    let code = format!("{{ABCDEF01-0000-0000-0000-00000000000{name}}}");
    if name.is_ascii_lowercase() {
        code.to_ascii_lowercase()
    } else {
        code
    }
}

fn code_name(code: &str) -> char {
    char::from(code.as_bytes()[36])
}

fn text(text: &str) -> Property {
    Property::Text(utf16(text))
}

fn string(units: &[u16]) -> String {
    String::from_utf16(units).expect("valid test text")
}

fn copy(property: &Property) -> Property {
    match property {
        Property::Text(text) => Property::Text(text.clone()),
        Property::Oversized { units } => Property::Oversized { units: *units },
        Property::Changed => Property::Changed,
        Property::Invalid => Property::Invalid,
        Property::Failed(code) => Property::Failed(*code),
    }
}

struct Made {
    name: char,
    state: Property,
    version: Property,
}

/// Each word is the digit of a product, `=` and its version, which makes it installed. `-`
/// instead of a version means that it is only advertised, `?` that its state cannot be read
/// and nothing that only its version is missing.
fn products(words: &str) -> Vec<Made> {
    let missing = || Property::Failed(ERROR_UNKNOWN_PROPERTY);
    let make = |word: &str| {
        let (name, version) = word.split_once('=').expect("has a version");
        let (state, version) = match version {
            "-" => (text("1"), missing()),
            "?" => (missing(), missing()),
            "" => (text("5"), missing()),
            version => (text("5"), text(version)),
        };
        Made {
            name: name.parse().expect("one digit"),
            state,
            version,
        }
    };
    words.split_whitespace().map(make).collect()
}

/// Where a user is listed, and whether their key was accessible then.
type Found = (Source, Result<(), KeyFailure>);

/// Something that happens to the world.
type Act = fn(&World);

/// Made-up answers, and everything that was given or asked. Times are in seconds.
struct World {
    start: Instant,
    now: Cell<u64>,
    /// How long it takes to read each scope.
    work: Cell<u64>,
    /// How many scopes were read.
    reads: Cell<u32>,
    stop: Event,
    /// What the next check whether to stop gives instead. Only that one fails.
    stop_failure: Cell<Option<u32>>,
    users: RefCell<BTreeMap<u32, Found>>,
    lists: Cell<[Result<(), ListFailure>; 2]>,
    products: RefCell<BTreeMap<&'static str, Vec<Made>>>,
    /// How passes end. All others reach the end.
    ends: RefCell<BTreeMap<&'static str, Stop>>,
    status: Cell<Result<Status, u32>>,
    /// Given before `status`, one for each question.
    next_status: RefCell<VecDeque<Result<Status, u32>>>,
    can_open: Cell<bool>,
    can_load: Cell<bool>,
    /// Answers to separate questions. Without one, they fit `products`.
    exact: RefCell<BTreeMap<&'static str, Property>>,
    /// Done once this line was written.
    then: RefCell<Option<(&'static str, Act)>>,
    lines: RefCell<Vec<String>>,
    /// Stops the monitor once there are this many lines.
    stop_after: Cell<usize>,
    /// How long the monitor wanted to wait after the last sweep.
    left: Cell<Duration>,
}

impl World {
    fn new(users: &[u32]) -> Self {
        let loaded = (Source::Both, Ok(()));
        Self {
            start: Instant::now(),
            now: Cell::new(0),
            work: Cell::new(0),
            reads: Cell::new(0),
            stop: Event::new().expect("create event"),
            stop_failure: Cell::new(None),
            users: RefCell::new(users.iter().map(|&user| (user, loaded)).collect()),
            lists: Cell::new([Ok(()); 2]),
            products: RefCell::default(),
            ends: RefCell::default(),
            status: Cell::new(IDLE),
            next_status: RefCell::default(),
            can_open: Cell::new(true),
            can_load: Cell::new(true),
            exact: RefCell::default(),
            then: RefCell::default(),
            lines: RefCell::default(),
            stop_after: Cell::new(usize::MAX),
            left: Cell::new(Duration::ZERO),
        }
    }

    fn set(&self, scope: &'static str, words: &str) {
        self.products.borrow_mut().insert(scope, products(words));
    }

    fn set_user(&self, source: Source, access: Result<(), KeyFailure>) {
        self.users.borrow_mut().insert(1, (source, access));
    }

    /// The first user is listed and accessible again.
    fn cover(&self) {
        self.set_user(Source::Both, Ok(()));
        self.lists.set([Ok(()); 2]);
        self.can_open.set(true);
    }

    /// Gives the first product in this scope another version.
    fn set_version(&self, scope: &'static str, version: Property) {
        let mut products = self.products.borrow_mut();
        products.get_mut(scope).expect("is set")[0].version = version;
    }

    fn end(&self, scope: &'static str, end: Option<Stop>) {
        let mut ends = self.ends.borrow_mut();
        match end {
            Some(stop) => ends.insert(scope, stop),
            None => ends.remove(scope),
        };
    }

    /// `question` is a scope, the digit of a product and the name of a property.
    fn answer(&self, question: &'static str, answer: Property) {
        self.exact.borrow_mut().insert(question, answer);
    }

    fn write(&self, line: String) {
        let then = self.then.borrow_mut().take_if(|(at, _)| *at == line);
        self.lines.borrow_mut().push(line);
        if let Some((_, act)) = then {
            act(self);
        }
        if self.lines.borrow().len() == self.stop_after.get() {
            self.stop.set().expect("stop");
        }
    }

    fn at(&self) -> Instant {
        self.start + Duration::from_secs(self.now.get())
    }

    fn discover(&self) -> Discovery {
        let [profile_list, users] = self.lists.get();
        let candidate = |(&number, &(source, access)): (&u32, &_)| Candidate {
            sid: user(number),
            source,
            access,
        };
        Discovery {
            candidates: self.users.borrow().iter().map(candidate).collect(),
            profile_list,
            users,
        }
    }

    fn read(&self, scope: &Scope, visit: Visit) -> Outcome {
        self.reads.set(self.reads.get() + 1);
        self.now.set(self.now.get() + self.work.get());
        let name = scope_name(scope);
        let mut end = self.ends.borrow().get(&*name).copied().map_or(Ok(()), Err);
        for made in self.products.borrow().get(&*name).into_iter().flatten() {
            let product = Product {
                scope: scope.clone(),
                code: code(made.name),
                observed_at: SystemTime::now(),
                raw_state: copy(&made.state),
                version_string: copy(&made.version),
                version: text("1"),
            };
            if visit(product).is_break() {
                end = Err(Stop::Cancelled);
                break;
            }
        }
        Outcome {
            end,
            has_gaps: false,
        }
    }

    /// Runs the real monitor for one sweep at this time.
    fn sweep(&self, visitor: &mut impl Visitor, seconds: u64) -> Result<Vec<String>, u32> {
        self.now.set(seconds);
        let result = monitor_products(
            &self.stop,
            || Event::new().map(Rc::new),
            || self.discover(),
            |scope, visit| self.read(scope, visit),
            || self.at(),
            |_, _, left| {
                self.left.set(left);
                Err(SWEPT)
            },
            visitor,
        );
        match result {
            Ok(()) | Err(SWEPT) => Ok(self.lines.take()),
            Err(code) => Err(code),
        }
    }

    fn tracked(&self, budget: usize) -> Tracked<'_, impl Visitor> {
        let visit = |update| self.write(describe(update));
        Tracked {
            world: self,
            visitor: Tracker::new(self, budget, visit),
        }
    }
}

impl System for &World {
    fn now(&self) -> Instant {
        self.at()
    }

    fn is_stopped(&self) -> Result<bool, u32> {
        match self.stop_failure.take() {
            Some(code) => Err(code),
            None => self.stop.is_set(),
        }
    }

    fn status(&self) -> Result<Status, u32> {
        let next = self.next_status.borrow_mut().pop_front();
        self.write("status".to_owned());
        next.unwrap_or(self.status.get())
    }

    fn can_open(&self, sid: &Sid) -> bool {
        self.write(format!("open {}", sid_number(sid)));
        self.can_open.get()
    }

    fn exact(&self) -> Option<impl Fn(&Scope, &str, &str) -> Property> {
        self.write("load".to_owned());
        self.can_load
            .get()
            .then_some(|scope: &Scope, code: &str, property: &str| {
                let (scope, name) = (scope_name(scope), code_name(code));
                let question = format!("{scope} {name} {property}");
                self.write(format!("ask {question}"));
                if let Some(answer) = self.exact.borrow().get(&*question) {
                    return copy(answer);
                }
                let products = self.products.borrow();
                let mut made = products.get(&*scope).into_iter().flatten();
                match made.find(|made| made.name == name) {
                    Some(made) if property == "State" => copy(&made.state),
                    Some(made) => copy(&made.version),
                    None => Property::Failed(ERROR_UNKNOWN_PRODUCT),
                }
            })
    }
}

fn describe(update: MsiUpdate) -> String {
    match update {
        MsiUpdate::Raw(event) => describe_raw(&event),
        MsiUpdate::Change(change) => {
            let (scope, name) = (scope_name(&change.scope), code_name(&change.code));
            assert_eq!(change.code, code(name));
            match change.kind {
                MsiChangeKind::Installed => format!("{scope} +{name}"),
                MsiChangeKind::NoLongerInstalled => format!("{scope} -{name}"),
                MsiChangeKind::VersionChanged {
                    previous,
                    current,
                    direction,
                } => {
                    let (previous, current) = (string(&previous), string(&current));
                    format!("{scope} {name}: {previous} to {current}, {direction:?}")
                }
            }
        }
        MsiUpdate::Gap(gap) => match gap {
            MsiGap::Deferred(reason) => format!("{reason:?}"),
            MsiGap::Budget { scope, forgotten } => {
                format!("{} budget {forgotten}", scope_name(&scope))
            }
            MsiGap::Unconfirmed { scope } => format!("{} unconfirmed", scope_name(&scope)),
            MsiGap::Removal { scope, code } => {
                format!("{} removal {}", scope_name(&scope), code_name(&code))
            }
            MsiGap::Version { scope, code } => {
                format!("{} version {}", scope_name(&scope), code_name(&code))
            }
            MsiGap::Forgotten { scope, unconfirmed } => {
                format!("{} forgotten {unconfirmed}", scope_name(&scope))
            }
        },
    }
}

fn describe_raw(event: &MsiEvent) -> String {
    match event {
        MsiEvent::Discovery(..) => "raw found".to_owned(),
        MsiEvent::Begin(scope) => format!("raw begin {}", scope_name(scope)),
        MsiEvent::Product(product) => format!("raw {}", code_name(&product.code)),
        MsiEvent::End(scope, _) => format!("raw end {}", scope_name(scope)),
    }
}

fn is_raw(line: &str) -> bool {
    line.starts_with("raw ")
}

fn is_question(line: &str) -> bool {
    ["status", "open ", "load", "ask "]
        .iter()
        .any(|start| line.starts_with(start))
}

/// The real loop with the real comparison in a made-up world.
struct Tracked<'a, V> {
    world: &'a World,
    visitor: V,
}

impl<V: Visitor> Tracked<'_, V> {
    /// Sweeps once at this time and gives everything.
    fn all(&mut self, seconds: u64) -> Vec<String> {
        let lines = self.world.sweep(&mut self.visitor, seconds);
        lines.expect("nothing fails")
    }

    /// Sweeps once at this time and gives only the changes and gaps.
    fn at(&mut self, seconds: u64) -> String {
        let mut lines = self.all(seconds);
        lines.retain(|line| !is_raw(line) && !is_question(line));
        lines.join("; ")
    }

    /// Sweeps once at this time and gives everything that was asked after passes.
    fn questions(&mut self, seconds: u64) -> String {
        let mut lines = self.all(seconds);
        lines.retain(|line| is_question(line) && line != "status");
        lines.join("; ")
    }
}

#[test]
fn the_first_list_is_silent_and_every_change_comes_once() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0 2=- 3=2.0.0");
    assert_eq!(tracked.at(0), "");
    // Another order, an offer more, and no change.
    world.set("m", "3=2.0.0 4=- 2=- 1=1.0.0");
    assert_eq!(tracked.at(60), "");
    world.set("m", "1=1.0.1 2=3.0.0 3=2.0.0 5=1.0.0");
    let expected = "m 1: 1.0.0 to 1.0.1, Higher; m +2; m +5";
    assert_eq!(tracked.at(120), expected);
    assert_eq!(tracked.at(180), "");
    world.set("m", "1=1.0.0 2=3.0.0 5=1.0.0");
    assert_eq!(tracked.at(240), "m 1: 1.0.1 to 1.0.0, Lower");
    assert_eq!(tracked.at(300), "m -3");
    assert_eq!(tracked.at(360), "");
    // It is new again once it is back.
    world.set("m", "1=1.0.0 2=3.0.0 3=2.0.0 5=1.0.0");
    assert_eq!(tracked.at(420), "m +3");
}

#[test]
fn everything_about_a_pass_comes_between_its_end_and_the_next_raw_event() {
    let world = World::new(&[1]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0");
    world.set("1b", "3=1.0.0");
    tracked.at(0);
    world.set("m", "2=1.0.0 1=2.0.0");
    world.set("1b", "");
    let machine = [
        "raw found",
        "raw begin m",
        "status",
        "raw 2",
        "raw 1",
        "raw end m",
        "status",
        "load",
        "ask m 1 State",
        "ask m 1 VersionString",
        "ask m 2 State",
        "status",
        "m 1: 1.0.0 to 2.0.0, Higher",
        "m +2",
    ];
    let managed = ["raw begin 1a", "status", "raw end 1a", "status"];
    let missed = ["raw begin 1b", "status", "raw end 1b", "status", "open 1"];
    assert_eq!(tracked.all(60), [&machine[..], &managed, &missed].concat());
    let confirmed = ["load", "ask 1b 3 State", "open 1", "status", "1b -3"];
    let expected = [&missed[..], &confirmed].concat();
    let lines = tracked.all(120);
    assert_eq!(lines[lines.len() - expected.len()..], expected);
}

#[test]
fn scopes_with_the_same_product_have_nothing_in_common() {
    let scopes = ["m", "1a", "1b", "2a", "2b"];
    let world = World::new(&[1, 2]);
    let mut tracked = world.tracked(PLENTY);
    for scope in scopes {
        world.set(scope, "A=1.0.0");
    }
    assert_eq!(tracked.at(0), "");
    for (index, scope) in (1..).zip(scopes) {
        let time = index * 1000;
        world.set(scope, "A=2.0.0 B=1.0.0");
        let expected = format!("{scope} A: 1.0.0 to 2.0.0, Higher; {scope} +B");
        assert_eq!(tracked.at(time), expected);
        world.set(scope, "B=1.0.0");
        assert_eq!(tracked.at(time + 60), "");
        assert_eq!(tracked.at(time + 120), format!("{scope} -A"));
    }
}

#[test]
fn codes_that_differ_only_in_case_are_the_same_product() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "A=1.0.0 b=1.0.0");
    tracked.at(0);
    world.set("m", "B=1.0.0 a=1.0.0");
    assert_eq!(tracked.at(60), "");
    // Changes have the last spelling.
    world.set("m", "a=1.0.0");
    assert_eq!(tracked.at(120), "");
    assert_eq!(tracked.at(180), "m -B");
    world.set("m", "A=2.0.0");
    assert_eq!(tracked.at(240), "m A: 1.0.0 to 2.0.0, Higher");
}

#[test]
fn an_unknown_state_is_never_a_change() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=? 2=? 3=? 4=1.0.0");
    tracked.at(0);
    // The first was there before, as far as anyone knows. The last one stays installed.
    world.set("m", "1=1.0.0 2=- 4=? 5=?");
    assert_eq!(tracked.at(60), "");
    // The second was seen not to be installed, and so was the last, because it is new.
    world.set("m", "1=1.0.0 2=1.0.0 3=1.0.0 4=2.0.0 5=1.0.0");
    let expected = "m 4: 1.0.0 to 2.0.0, Higher; m +2; m +5";
    assert_eq!(tracked.at(120), expected);

    // It interrupts the time that a removal needs.
    for (time, words) in [(180, ""), (240, "1=? 2=? 3=? 4=? 5=?"), (300, "")] {
        world.set("m", words);
        assert_eq!(tracked.at(time), "");
    }
    assert_eq!(tracked.at(360), "m -1; m -2; m -3; m -4; m -5");
}

#[test]
fn a_product_is_gone_after_two_lists_far_enough_apart() {
    for words in ["", "1=-"] {
        let world = World::new(&[]);
        let mut tracked = world.tracked(PLENTY);
        world.work.set(5);
        world.set("m", "1=1.0.0");
        tracked.at(0);
        world.set("m", words);
        // The first of these passes ends at 105. None of the others starts the time over.
        for time in [100, 110, 134] {
            assert_eq!(tracked.questions(time), "", "{words} {time}");
        }
        assert_eq!(tracked.at(135), "m -1", "{words}");
        assert_eq!(tracked.at(200), "", "{words}");
    }
}

#[test]
fn being_offered_and_not_being_listed_are_different_evidence() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0");
    tracked.at(0);
    for (time, words) in [(100, ""), (140, "1=-"), (180, ""), (190, "1=-")] {
        world.set("m", words);
        assert_eq!(tracked.questions(time), "", "{time}");
    }
    assert_eq!(tracked.questions(219), "");
    assert_eq!(tracked.at(220), "m -1");
    world.set("m", "1=1.0.0");
    assert_eq!(tracked.at(280), "m +1");
}

#[test]
fn a_product_that_comes_back_in_time_is_only_compared() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0 2=1.0.0");
    tracked.at(0);
    world.set("m", "");
    assert_eq!(tracked.at(60), "");
    world.set("m", "1=1.0.0 2=2.0.0");
    assert_eq!(tracked.at(120), "m 2: 1.0.0 to 2.0.0, Higher");
    world.set("m", "");
    assert_eq!(tracked.at(180), "");
}

#[test]
fn only_the_exact_answer_confirms_a_removal() {
    let installed = || text("5");
    let denied = || Property::Failed(ERROR_ACCESS_DENIED);
    let unlisted = || Property::Failed(ERROR_UNKNOWN_PRODUCT);
    for (words, answers) in [
        ("", [installed(), denied(), text("1")]),
        ("1=-", [installed(), denied(), unlisted()]),
    ] {
        for answer in answers {
            let world = World::new(&[]);
            let mut tracked = world.tracked(PLENTY);
            world.set("m", "1=1.0.0");
            tracked.at(0);
            world.set("m", words);
            world.answer("m 1 State", answer);
            assert_eq!(tracked.at(60), "");
            assert_eq!(tracked.at(120), "m removal 1");
            // The time starts over, and the same gap is not given again.
            assert_eq!(tracked.questions(130), "");
            assert_eq!(tracked.questions(159), "");
            assert_eq!(tracked.at(160), "");
            // Seeing it ends that.
            world.set("m", "1=1.0.0");
            assert_eq!(tracked.at(220), "");
            world.set("m", words);
            assert_eq!(tracked.at(280), "");
            assert_eq!(tracked.at(340), "m removal 1");
            world.exact.take();
            assert_eq!(tracked.at(400), "");
            assert_eq!(tracked.at(460), "m -1");
        }
    }
}

#[test]
fn what_is_not_confirmed_is_tried_again_and_reported_once() {
    for (question, answer) in [
        ("m 2 State", Property::Failed(ERROR_UNKNOWN_PRODUCT)),
        ("m 2 State", text("1")),
        ("m 1 State", Property::Changed),
        ("m 1 VersionString", text("1.0.0")),
        ("m 1 VersionString", text("2.0.0.0")),
        ("m 1 VersionString", Property::Oversized { units: 513 }),
    ] {
        let world = World::new(&[]);
        let mut tracked = world.tracked(PLENTY);
        world.set("m", "1=1.0.0");
        tracked.at(0);
        world.set("m", "1=2.0.0 2=1.0.0");
        world.answer(question, answer);
        let changes = ["m 1: 1.0.0 to 2.0.0, Higher", "m +2"];
        let is_first = question.starts_with("m 1");
        let [failed, confirmed] = if is_first {
            changes
        } else {
            [changes[1], changes[0]]
        };
        assert_eq!(tracked.at(60), format!("{confirmed}; m unconfirmed"));
        assert_eq!(tracked.at(120), "");
        world.exact.take();
        assert_eq!(tracked.at(180), failed);
        assert_eq!(tracked.at(240), "");
    }
}

#[test]
fn nothing_is_confirmed_if_windows_installer_cannot_be_loaded_again() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0 2=1.0.0");
    tracked.at(0);
    world.can_load.set(false);
    world.set("m", "1=2.0.0 3=1.0.0");
    assert_eq!(tracked.at(60), "m unconfirmed");
    assert_eq!(tracked.at(120), "m removal 2");
    world.can_load.set(true);
    let expected = "m 1: 1.0.0 to 2.0.0, Higher; m +3";
    assert_eq!(tracked.at(180), expected);
    assert_eq!(tracked.at(240), "m -2");
}

#[test]
fn only_usable_versions_are_compared() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=");
    tracked.at(0);
    // The first usable one is no change.
    world.set_version("m", text("1.0.0"));
    assert_eq!(tracked.at(60), "");
    let long = || Property::Text(vec![u16::from(b'1'); MAX_VERSION + 1]);
    let unusable = [
        text(""),
        text(" \t"),
        text("2.0\0"),
        Property::Text(vec![0xD800]),
        Property::Changed,
        Property::Invalid,
        Property::Failed(ERROR_BAD_CONFIGURATION),
    ];
    for version in unusable {
        world.set_version("m", version);
        assert_eq!(tracked.at(120), "");
    }
    world.set_version("m", long());
    assert_eq!(tracked.at(180), "m version 1");
    world.set_version("m", Property::Oversized { units: 1 << 20 });
    assert_eq!(tracked.at(240), "");
    // All that time, the last usable one was kept.
    world.set_version("m", text("1.0.0"));
    assert_eq!(tracked.at(300), "");
    world.set_version("m", long());
    assert_eq!(tracked.at(360), "m version 1");
    let longest = "1".repeat(MAX_VERSION);
    world.set_version("m", text(&longest));
    let expected = format!("m 1: 1.0.0 to {longest}, Unknown");
    assert_eq!(tracked.at(420), expected);
}

#[test]
fn a_direction_needs_three_numbers_within_the_limits() {
    use Direction::{Higher, Lower, Unknown};
    for (previous, current, expected) in [
        ("1.2.3", "1.2.4", Higher),
        ("1.9.9", "1.10.0", Higher),
        ("2.0.0", "1.255.65535", Lower),
        ("255.255.65534", "255.255.65535", Higher),
        ("255.255.65535", "256.0.0", Unknown),
        ("1.255.0", "1.256.0", Unknown),
        ("1.0.65535", "1.0.65536", Unknown),
        ("1.0.0", "1.0.4294967296", Unknown),
        ("1.2.3.4", "1.2.3.5", Unknown),
        ("1.2.3.4", "2.2.3.4", Unknown),
        ("1.2.3", "1.2.3.4", Unknown),
        ("1.2", "1.3", Unknown),
        ("1.05.0", "1.1.0", Unknown),
        ("1.05.0", "1.06.0", Higher),
        ("1.0.0", "1.0.1a", Unknown),
        ("1.0.0", "1.0.+1", Unknown),
        ("1.0.0", "1.0.", Unknown),
        ("1.0.00", "1.0.0", Unknown),
    ] {
        let found = msi_direction(&utf16(previous), &utf16(current));
        assert_eq!(found, expected, "{previous} {current}");
    }
}

#[test]
fn a_failed_pass_compares_nothing_and_starts_removals_over() {
    let failures = [
        Stop::Enumeration(ERROR_ACCESS_DENIED),
        Stop::Repeated,
        Stop::InvalidProduct,
        Stop::Load(ERROR_BAD_CONFIGURATION),
    ];
    for failure in failures {
        let world = World::new(&[]);
        let mut tracked = world.tracked(PLENTY);
        // The first list that can be used is the first one.
        world.set("m", "1=1.0.0");
        world.end("m", Some(failure));
        assert_eq!(tracked.at(0), "");
        world.set("m", "1=2.0.0 2=1.0.0");
        world.end("m", None);
        assert_eq!(tracked.at(60), "");

        world.set("m", "1=2.0.0");
        assert_eq!(tracked.at(120), "");
        world.set("m", "1=3.0.0 3=1.0.0");
        world.end("m", Some(failure));
        assert_eq!(tracked.at(180), "");
        world.set("m", "1=2.0.0");
        world.end("m", None);
        assert_eq!(tracked.questions(240), "");
        assert_eq!(tracked.at(300), "m -2");
    }
}

#[test]
fn a_product_missing_from_the_first_list_looks_new() {
    // Windows gives no hint that a list is not complete.
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0");
    tracked.at(0);
    world.set("m", "1=1.0.0 2=1.0.0");
    assert_eq!(tracked.at(60), "m +2");
}

#[test]
fn only_known_answers_of_the_service_are_quiet() {
    for answer in [status(1, 0), IDLE] {
        assert_eq!(require_quiet(answer), Ok(()));
    }
    assert_eq!(require_quiet(BUSY), Err(MsiDeferral::Busy));
    let failed = Err(MsiDeferral::Failed(ERROR_ACCESS_DENIED));
    assert_eq!(require_quiet(DENIED), failed);
    // Starting, stopping, paused and running with other controls.
    for (state, controls) in [
        (2, 0),
        (3, 0),
        (7, 5),
        (4, 0),
        (4, 1),
        (4, 7),
        (2, 4),
        (4, 13),
    ] {
        let unexpected = Err(MsiDeferral::Unexpected { state, controls });
        assert_eq!(require_quiet(status(state, controls)), unexpected);
    }
}

#[test]
fn nothing_is_compared_or_forgotten_unless_windows_installer_is_quiet() {
    let reasons = [
        (BUSY, "Busy"),
        (status(3, 0), "Unexpected { state: 3, controls: 0 }"),
        (DENIED, "Failed(5)"),
    ];
    for (answer, reason) in reasons {
        // Before the pass, after it and after the separate questions.
        for quiet in 0..3 {
            let world = World::new(&[]);
            let mut tracked = world.tracked(PLENTY);
            world.set("m", "1=1.0.0 2=1.0.0");
            tracked.at(0);
            world.set("m", "1=1.0.0");
            assert_eq!(tracked.at(60), "");

            world.set("m", "1=2.0.0 3=1.0.0");
            let answers = [IDLE, IDLE, IDLE].into_iter().take(quiet);
            world
                .next_status
                .borrow_mut()
                .extend(answers.chain([answer]));
            let lines = tracked.all(120);
            assert_eq!(lines.last().map(String::as_str), Some(reason), "{quiet}");
            assert_eq!(
                lines.iter().filter(|line| *line == "status").count(),
                quiet + 1
            );
            let given = lines.iter().filter(|line| line.starts_with("m ")).count();
            assert_eq!(given, 0);
            // Only an installation is likely to be over soon.
            let left = if answer == BUSY { 1 } else { 60 };
            assert_eq!(world.left.get(), Duration::from_secs(left));

            // Everything is given now, except that the removal starts over.
            let expected = "m 1: 1.0.0 to 2.0.0, Higher; m +3";
            assert_eq!(tracked.at(180), expected);
            assert_eq!(tracked.at(240), "m -2");
        }
    }
}

#[test]
fn the_first_list_has_to_be_quiet_too() {
    let world = World::new(&[]);
    let mut tracked = world.tracked(PLENTY);
    world.status.set(BUSY);
    world.set("m", "1=1.0.0");
    assert_eq!(tracked.at(0), "Busy");
    world.status.set(IDLE);
    world.set("m", "1=2.0.0 2=1.0.0");
    assert_eq!(tracked.at(1), "");
    world.set("m", "1=2.0.0 2=2.0.0");
    assert_eq!(tracked.at(61), "m 2: 1.0.0 to 2.0.0, Higher");
}

#[test]
fn a_rollback_gives_nothing_but_what_it_leaves_does() {
    let world = World::new(&[1]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0");
    tracked.at(0);
    // An upgrade with a new code, and then a setup for one user, both undone. The second
    // leaves its registration.
    world.status.set(BUSY);
    world.set("m", "2=2.0.0");
    world.set("1b", "3=1.0.0");
    assert_eq!(tracked.at(60), "Busy");
    assert_eq!(tracked.at(120), "");
    world.status.set(IDLE);
    world.set("m", "1=1.0.0");
    assert_eq!(tracked.at(180), "1b +3");
    assert_eq!(tracked.at(240), "");
}

#[test]
fn a_reason_is_given_again_only_after_a_quiet_sweep_or_another_reason() {
    let world = World::new(&[1]);
    let mut tracked = world.tracked(PLENTY);
    world.status.set(BUSY);
    assert_eq!(tracked.at(0), "Busy");
    // Only the last scope is still affected.
    let quiet = [IDLE; 4];
    world.next_status.borrow_mut().extend(quiet);
    assert_eq!(tracked.at(60), "");
    world.status.set(DENIED);
    assert_eq!(tracked.at(120), "Failed(5)");
    world.status.set(BUSY);
    assert_eq!(tracked.at(180), "Busy");
    world.status.set(IDLE);
    assert_eq!(tracked.at(240), "");
    world.status.set(BUSY);
    assert_eq!(tracked.at(300), "Busy");
}

#[test]
fn products_of_users_are_compared_without_their_profile_but_never_gone() {
    let uncovered: [(_, Act); 7] = [
        ("unloaded", |world| {
            world.set_user(Source::ProfileListOnly, Err(KeyFailure::Missing))
        }),
        ("no profile", |world| {
            world.set_user(Source::UsersOnly, Ok(()))
        }),
        ("denied", |world| {
            world.set_user(Source::Both, Err(KeyFailure::AccessDenied))
        }),
        ("list of profiles", |world| {
            world.lists.set([Err(ListFailure::Changed), Ok(())])
        }),
        ("list of users", |world| {
            world.lists.set([Ok(()), Err(ListFailure::Changed)])
        }),
        ("neither list", |world| {
            world.users.take();
            world.lists.set([Ok(()), Err(ListFailure::Changed)]);
        }),
        ("no longer open", |world| world.can_open.set(false)),
    ];
    for scope in ["1a", "1b"] {
        for (case, lose) in uncovered {
            let world = World::new(&[1]);
            let mut tracked = world.tracked(PLENTY);
            world.set(scope, "1=1.0.0 2=1.0.0");
            tracked.at(0);
            for words in ["1=1.0.0", "1=1.0.0 2=-"] {
                let time = world.now.get();
                world.set(scope, words);
                assert_eq!(tracked.at(time + 60), "", "{case}");
                lose(&world);
                for sweep in 2..5 {
                    assert_eq!(tracked.at(time + 60 * sweep), "", "{case}");
                }
                world.cover();
                // What was seen before does not count anymore.
                assert_eq!(tracked.at(time + 300), "", "{case}");
                world.set(scope, "1=1.0.0 2=1.0.0");
                assert_eq!(tracked.at(time + 360), "", "{case}");
            }

            lose(&world);
            if !world.users.borrow().is_empty() {
                let time = world.now.get();
                world.set(scope, "1=2.0.0 2=1.0.0 3=1.0.0");
                let expected = format!("{scope} 1: 1.0.0 to 2.0.0, Higher; {scope} +3");
                assert_eq!(tracked.at(time + 60), expected, "{case}");
                // Nobody is asked about a profile for that.
                world.set(scope, "1=3.0.0 2=1.0.0 3=1.0.0");
                assert!(!tracked.questions(time + 120).contains("open"));
            }
        }
    }
}

#[test]
fn losing_a_profile_while_asking_only_cancels_removals() {
    let world = World::new(&[1]);
    let mut tracked = world.tracked(PLENTY);
    world.set("1b", "1=1.0.0 2=1.0.0");
    tracked.at(0);
    world.set("1b", "1=1.0.0");
    assert_eq!(tracked.at(60), "");
    world.set("1b", "1=2.0.0 3=1.0.0");
    let lose: Act = |world| world.can_open.set(false);
    world.then.replace(Some(("ask 1b 2 State", lose)));
    let expected = "1b 1: 1.0.0 to 2.0.0, Higher; 1b +3";
    assert_eq!(tracked.at(120), expected);
    world.can_open.set(true);
    assert_eq!(tracked.at(180), "");
    assert_eq!(tracked.at(240), "1b -2");
}

#[test]
fn only_users_missing_from_both_complete_lists_are_forgotten() {
    let world = World::new(&[1, 2]);
    let mut tracked = world.tracked(PLENTY);
    world.set("m", "1=1.0.0");
    world.set("1a", "1=1.0.0 2=? 3=-");
    world.set("1b", "1=1.0.0");
    world.set("2b", "1=1.0.0");
    tracked.at(0);
    world.users.borrow_mut().remove(&1);
    let failed = Err(ListFailure::Windows(ERROR_BAD_CONFIGURATION));
    for lists in [[failed, Ok(())], [Ok(()), failed]] {
        world.lists.set(lists);
        assert_eq!(tracked.at(60), "");
    }
    world.lists.set([Ok(()); 2]);
    let lines = tracked.all(120);
    assert_eq!(
        lines[..4],
        [
            "raw found",
            "1a forgotten 2",
            "1b forgotten 1",
            "raw begin m"
        ]
    );
    assert_eq!(tracked.at(180), "");
    // Whatever they have then is a first list.
    world.set_user(Source::Both, Ok(()));
    world.set("1b", "4=1.0.0");
    assert_eq!(tracked.at(240), "");
    assert_eq!(tracked.at(300), "");
}

/// The cost of this many products with versions of five units.
fn cost(products: usize) -> usize {
    LIST_COST + products * (ROW_COST + 38 + 10)
}

#[test]
fn a_scope_over_budget_starts_over_alone() {
    let world = World::new(&[1]);
    let mut tracked = world.tracked(cost(2));
    world.set("m", "1=1.0.0 2=1.0.0");
    world.set("1b", "1=1.0.0 2=1.0.0");
    assert_eq!(tracked.at(0), "");
    world.set("m", "1=1.0.0 2=1.0.0 3=1.0.0");
    world.set("1b", "1=2.0.0 2=1.0.0");
    let lines = tracked.all(60);
    for line in ["raw 3", "m budget 2", "1b 1: 1.0.0 to 2.0.0, Higher"] {
        assert!(lines.iter().any(|given| given == line), "{line}");
    }
    assert_eq!(tracked.at(120), "");
    // A busy service changes nothing about that.
    world.status.set(BUSY);
    assert_eq!(tracked.at(180), "Busy");
    world.status.set(IDLE);
    assert_eq!(tracked.at(240), "");
    world.set("m", "3=1.0.0 4=1.0.0");
    assert_eq!(tracked.at(300), "");
    world.set("m", "3=1.0.0 4=1.0.1");
    assert_eq!(tracked.at(360), "m 4: 1.0.0 to 1.0.1, Higher");
}

#[test]
fn a_budget_is_never_exceeded_by_what_has_to_be_kept() {
    // One that is missing and one that is new, which each fit alone.
    let world = World::new(&[]);
    let mut tracked = world.tracked(cost(2));
    world.set("m", "1=1.0.0 2=1.0.0");
    tracked.at(0);
    world.set("m", "2=1.0.0 3=1.0.0");
    // What is not known to be quiet does not count, so nothing is forgotten yet.
    world.status.set(BUSY);
    assert_eq!(tracked.at(60), "Busy");
    world.status.set(IDLE);
    let lines = tracked.all(120);
    assert_eq!(lines.last().map(String::as_str), Some("m budget 2"));
    assert!(!lines.contains(&"load".to_owned()));
    assert_eq!(tracked.at(180), "");

    // The longer version counts, because the change may not be confirmed.
    let world = World::new(&[]);
    let mut tracked = world.tracked(cost(2));
    world.set("m", "1=1.0.0 2=1.0.0");
    tracked.at(0);
    world.set("m", "1=1 2=1.0.0.0");
    assert_eq!(tracked.at(60), "m budget 2");

    // Offers that are not known are never kept.
    let world = World::new(&[]);
    let mut tracked = world.tracked(cost(2));
    world.set("m", "1=1.0.0 2=-");
    tracked.at(0);
    world.set("m", "1=1.0.0 3=-");
    assert_eq!(tracked.at(60), "");
    world.set("m", "1=1.0.0 4=1.0.0");
    assert_eq!(tracked.at(120), "m +4");
}

#[test]
fn without_any_budget_everything_is_still_given() {
    let world = World::new(&[]);
    world.set("m", "1=1.0.0 2=1.0.0");
    let mut tracked = world.tracked(0);
    assert_eq!(tracked.at(0), "m budget 0");
    let mut lines = tracked.all(60);
    lines.retain(|line| is_raw(line));
    let raw = ["raw found", "raw begin m", "raw 1", "raw 2", "raw end m"];
    assert_eq!(lines, raw);
}

/// A third sweep with something of every kind. Stops right after this many lines of it.
fn eventful(stop_after: usize) -> Vec<String> {
    let world = World::new(&[1, 2]);
    world.set("m", "1=1.0.0 2=1.0.0");
    world.set("1b", "1=1.0.0 2=1.0.0");
    world.set("2b", "1=1.0.0");
    let mut tracked = world.tracked(PLENTY);
    tracked.at(0);
    world.set("1b", "1=1.0.0");
    tracked.at(60);
    world.users.borrow_mut().remove(&2);
    world.set("m", "1=2.0.0 2=1.0.0 3=1.0.0");
    world.set("1b", "1=2.0.0");
    world.answer("m 3 State", Property::Changed);
    world.stop_after.set(stop_after);
    tracked.all(120)
}

#[test]
fn stopping_at_any_step_asks_and_gives_nothing_else() {
    let complete = eventful(usize::MAX);
    for line in ["2b forgotten 1", "m unconfirmed", "open 1", "1b -2"] {
        assert!(complete.iter().any(|given| given == line), "{line}");
    }
    for count in 1..=complete.len() {
        let mut lines = eventful(count);
        let last = &complete[..count];
        assert_eq!(lines[..count], *last);
        // Every pass that began still ends.
        let passes = last.iter().filter(|line| line.starts_with("raw begin"));
        let ends = last.iter().filter(|line| line.starts_with("raw end"));
        let rest = lines.split_off(count);
        assert_eq!(rest.len(), passes.count() - ends.count(), "{count}");
        assert!(rest.iter().all(|line| line.starts_with("raw end")));
    }
}

#[test]
fn a_failed_check_ends_the_monitor_after_the_end_of_the_pass() {
    // Where a single check fails, whether that is before the products are read, and
    // everything that is asked and given in that sweep.
    for (line, is_early, expected) in [
        ("raw found", true, "raw found; raw begin m; raw end m"),
        ("raw begin m", true, "raw found; raw begin m; raw end m"),
        ("status", true, "raw found; raw begin m; status; raw end m"),
        (
            "raw end m",
            false,
            "raw found; raw begin m; status; raw 1; raw end m",
        ),
        (
            "load",
            false,
            "raw found; raw begin m; status; raw 1; raw end m; status; load",
        ),
        (
            "ask m 1 State",
            false,
            "raw found; raw begin m; status; raw 1; raw end m; status; load; ask m 1 State",
        ),
    ] {
        let world = World::new(&[]);
        let ends = RefCell::new(Vec::new());
        let mut tracker = Tracker::new(&world, PLENTY, |update| {
            if let MsiUpdate::Raw(MsiEvent::End(_, outcome)) = &update {
                ends.borrow_mut().push(outcome.end);
            }
            world.write(describe(update));
        });
        world.set("m", "1=1.0.0");
        world.sweep(&mut tracker, 0).expect("nothing fails");
        ends.take();
        world.reads.set(0);
        world.set("m", "1=2.0.0");
        let fail: Act = |world| world.stop_failure.set(Some(ERROR_INVALID_HANDLE));
        world.then.replace(Some((line, fail)));
        let result = world.sweep(&mut tracker, 60);
        assert_eq!(result, Err(ERROR_INVALID_HANDLE), "{line}");
        assert_eq!(world.lines.take().join("; "), expected, "{line}");
        let (reads, end) = if is_early {
            (0, Err(Stop::Cancelled))
        } else {
            (1, Ok(()))
        };
        assert_eq!(
            (world.reads.get(), ends.take()),
            (reads, vec![end]),
            "{line}"
        );
    }
}

/// Runs the real monitor for this many sweeps. Gives when each began, in seconds.
fn times(world: &World, visitor: &mut impl Visitor, count: usize) -> Vec<u64> {
    let times = RefCell::new(Vec::new());
    let result = monitor_products(
        &world.stop,
        || {
            times.borrow_mut().push(world.now.get());
            if times.borrow().len() == count {
                world.stop.set().expect("stop");
            }
            Event::new().map(Rc::new)
        },
        || world.discover(),
        |scope, visit| world.read(scope, visit),
        || world.at(),
        |_, _, left| {
            world.now.set(world.now.get() + left.as_secs());
            Ok(())
        },
        visitor,
    );
    assert_eq!(result, Ok(()));
    times.into_inner()
}

#[test]
fn only_a_busy_service_is_tried_again_early_and_never_by_the_raw_monitor() {
    let busy = [0, 1, 3, 7, 15, 31, 63, 123, 183];
    let usual = [0, 60, 120, 180, 240, 300, 360, 420, 480];
    for (answer, expected) in [
        (BUSY, busy),
        (DENIED, usual),
        (status(2, 0), usual),
        (IDLE, usual),
    ] {
        let world = World::new(&[1]);
        world.status.set(answer);
        let found = times(&world, &mut world.tracked(PLENTY).visitor, expected.len());
        assert_eq!(found, expected);

        let world = World::new(&[1]);
        world.status.set(answer);
        let mut raw = Raw(|event| world.write(describe_raw(&event)));
        assert_eq!(times(&world, &mut raw, usual.len()), usual);
        assert!(world.lines.take().iter().all(|line| is_raw(line)));
    }
}

#[test]
fn raw_events_are_the_same_with_and_without_comparing() {
    let world = World::new(&[1, 2]);
    world.set("m", "1=1.0.0 2=-");
    world.set("1b", "1=1.0.0 1=1.0.0");
    world.end("1b", Some(Stop::Repeated));
    world.end("2a", Some(Stop::Enumeration(ERROR_ACCESS_DENIED)));
    let mut raw = Raw(|event| world.write(describe_raw(&event)));
    let expected = world.sweep(&mut raw, 0).expect("nothing fails");
    assert_eq!(expected.len(), 1 + 2 * 5 + 4);
    for answer in [IDLE, BUSY, DENIED] {
        world.status.set(answer);
        let mut lines = world.tracked(PLENTY).all(0);
        lines.retain(|line| is_raw(line));
        assert_eq!(lines, expected);
    }
}
