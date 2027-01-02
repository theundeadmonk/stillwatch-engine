//! Reads the products that Windows Installer knows in one scope. See
//! [`read_products`]. [`MsiMonitor`](crate::MsiMonitor) does so for all scopes, again and
//! again.
//!
//! This is separate from the registry readers of this crate. It asks Windows
//! Installer and never reads how that stores its data. It gives only identities,
//! states and versions, so no names, paths, features, components or patches.
//!
//! # Limits
//!
//! - A product is a registration with Windows Installer, not proof that its files
//!   exist. Other software is not listed.
//! - Advertised products are listed too. They are offered to users but not
//!   installed, so check [`Product::state`].
//! - Even [`Ok`] in [`Outcome::end`] only means that Windows gave no more products
//!   to this process. It is never proof that there are no others. Nothing here says
//!   that a list is complete.
//! - For users other than the one running this process, Windows leaves out
//!   unmanaged products that are only advertised, without any notice. It can also
//!   refuse some properties of their installed unmanaged products.
//! - Reading other users needs administrator rights. Without them the pass usually
//!   ends with `ERROR_ACCESS_DENIED`, which does not mean that the user has no
//!   products.
//! - A [`Sid`] comes only from [`discover_profiles`](crate::discover_profiles), so
//!   the products of users it does not list cannot be read. It always skips SYSTEM and
//!   other accounts whose SIDs have a different form. Service accounts whose SIDs have
//!   the form of a user's are included.
//! - Entries found by `discover_profiles` can be stale. Windows can answer with an
//!   empty list for a user who no longer exists.
//! - There is no snapshot and no check for changes. Windows lists products in no
//!   particular order, so one that is added or removed during a pass can make others
//!   appear twice or not at all. The properties of one product are read one after the
//!   other and may not belong together. A product that was not seen is therefore never
//!   proof that it was removed.

use std::cell::Cell;
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::time::SystemTime;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_MACHINE, MSIINSTALLCONTEXT_USERMANAGED,
    MSIINSTALLCONTEXT_USERUNMANAGED,
};

use crate::Sid;
use crate::sys::installer::{CODE_BUFFER, Installer, Listed, UNSET};

#[cfg(test)]
mod tests;

/// The most units read for one property, with the NUL. This is 1 MiB.
const MAX_UNITS: u32 = 1024 * 1024 / 2;

/// Enough for any usual state or version, so most properties need one call.
const FIRST_BUFFER: usize = 64;

/// Where Windows Installer keeps a product. The same product code in two scopes is
/// two independent products. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Products for all users.
    Machine,
    /// Products for this user that an administrator manages.
    UserManaged(Sid),
    /// All other products for this user.
    UserUnmanaged(Sid),
}

impl Scope {
    fn context(&self) -> MSIINSTALLCONTEXT {
        match self {
            Self::Machine => MSIINSTALLCONTEXT_MACHINE,
            Self::UserManaged(_) => MSIINSTALLCONTEXT_USERMANAGED,
            Self::UserUnmanaged(_) => MSIINSTALLCONTEXT_USERUNMANAGED,
        }
    }

    pub(crate) fn user(&self) -> Option<&Sid> {
        match self {
            Self::Machine => None,
            Self::UserManaged(sid) | Self::UserUnmanaged(sid) => Some(sid),
        }
    }
}

/// What one pass found for one product. Each property is read on its own, so one can
/// fail without the others. Not `Debug`, because it can be private.
pub struct Product {
    pub scope: Scope,
    /// The product code exactly as Windows gave it, a GUID in braces. Letters can have
    /// either case.
    pub code: String,
    /// The system time just before the properties were read.
    pub observed_at: SystemTime,
    /// The property `State`. [`Product::state`] interprets it.
    pub raw_state: Property,
    /// The property `VersionString`. Products that are only advertised usually fail
    /// with `ERROR_UNKNOWN_PROPERTY`.
    pub version_string: Property,
    /// The property `Version`, a number that Windows derives from the version and
    /// gives as text. It can exist without `version_string` and the other way around.
    pub version: Property,
}

impl Product {
    /// Uses only the property `State`, never whether there is a version.
    pub fn state(&self) -> State {
        State::new(&self.raw_state)
    }

    fn has_gaps(&self) -> bool {
        let is_missing =
            |property: &Property| !matches!(property, Property::Text(text) if !text.is_empty());
        self.state() == State::Unknown
            || is_missing(&self.version_string)
            || is_missing(&self.version)
    }
}

/// What Windows Installer says about a product.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Offered to users but not installed.
    Advertised,
    Installed,
    /// The property was not read or has any other content. It says nothing about
    /// whether the product is installed.
    Unknown,
}

impl State {
    pub(crate) fn new(property: &Property) -> Self {
        match property {
            Property::Text(text) if text[..] == [u16::from(b'1')] => Self::Advertised,
            Property::Text(text) if text[..] == [u16::from(b'5')] => Self::Installed,
            _ => Self::Unknown,
        }
    }
}

/// What was found for one property. Not `Debug`, because it can be private.
#[derive(PartialEq, Eq)]
pub enum Property {
    /// The exact UTF-16 text without the final NUL. It can be empty, have any content
    /// and may not be valid Unicode.
    Text(Vec<u16>),
    /// More than 1 MiB, so the text was not read. That is 524,288 units with the final
    /// NUL, which `units` does not count.
    Oversized { units: u32 },
    /// The text grew while it was being read.
    Changed,
    /// The answer from Windows contradicts itself, so it was not used.
    Invalid,
    /// Windows gave this error code.
    Failed(u32),
}

/// How a pass over one scope ended.
///
/// There is deliberately nothing here that says whether the list is complete. See the
/// [limits](self#limits).
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `Ok` only if Windows said that there are no more products that it would give.
    pub end: Result<(), Stop>,
    /// Whether any product given so far has an unknown state, or a version property
    /// that is empty or was not read. This is normal for some products, such as
    /// advertised ones, so it is not a reason to try again.
    pub has_gaps: bool,
}

/// Why a pass ended early. Any products already given are only a part, and there can
/// be others after them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// This thread is already in a pass.
    Nested,
    /// Windows Installer could not be loaded or lacks a function. Windows gave this
    /// error code.
    Load(u32),
    /// The next product could not be listed. Windows gave this error code.
    Enumeration(u32),
    /// Windows gave a product with a malformed code or from another scope. Nothing more
    /// was asked about it.
    InvalidProduct,
    /// Windows gave the same product code again, such as after a change. Codes that
    /// differ only in case are the same.
    Repeated,
    /// Every possible index was used.
    TooMany,
    /// The caller asked to stop.
    Cancelled,
}

/// Reads every product that Windows Installer gives for one scope, and gives each to
/// `visit` as soon as it is read, until `visit` breaks.
///
/// To cover the users that can be read now, call this for [`Scope::Machine`] and, for
/// every [`Candidate`](crate::Candidate) of
/// [`discover_profiles`](crate::discover_profiles), for both user scopes. Do so
/// whatever its `access` says, because Windows Installer can know products of users
/// whose profile is not loaded. Keep what the discovery reported as well.
/// [`MsiMonitor`](crate::MsiMonitor) does all of this again and again.
///
/// This blocks the calling thread, and a single answer from Windows can take long. It
/// tries nothing twice, except that it asks once more for text that did not fit. It
/// keeps one product at a time and the 16 bytes of each code seen. There is no limit on
/// the number of products, so memory for what `visit` keeps is up to the caller.
///
/// `visit` must not list products of Windows Installer in any other way or change any,
/// because both can disturb this pass. A call of this function inside `visit` is
/// refused with [`Stop::Nested`].
///
/// It never installs, repairs or configures a product, and uses no privilege to get
/// access.
///
/// # Failures
///
/// If a property cannot be read, the product is still given and the pass goes on. Any
/// failure to list a product ends the pass and can hide all later ones, because Windows
/// must be asked in order. Products given before stay valid as a part, and
/// [`Outcome::has_gaps`] covers only those.
pub fn read_products(scope: &Scope, visit: impl FnMut(Product) -> ControlFlow<()>) -> Outcome {
    let stopped = |stop| Outcome {
        end: Err(stop),
        has_gaps: false,
    };
    let Some(_active) = Active::enter() else {
        return stopped(Stop::Nested);
    };
    let installer = match Installer::load() {
        Ok(installer) => installer,
        Err(code) => return stopped(Stop::Load(code)),
    };
    visit_products(
        scope,
        |context, user, index| installer.product(context, user, index),
        |context, user, code, name, value| installer.property(context, user, code, name, value),
        visit,
    )
}

/// Loads Windows Installer once to ask for properties of single products, and gives the
/// function for that. It takes a scope, a product code from [`read_products`] and the name
/// of a property. `max_units` is the most to read for one, with the NUL. Longer text is
/// [`Property::Oversized`]. This lists nothing, but never use it during a pass.
pub(crate) fn exact_products(
    max_units: u32,
) -> Result<impl Fn(&Scope, &str, &str) -> Property, u32> {
    let installer = Installer::load()?;
    Ok(move |scope: &Scope, code: &str, name: &str| {
        read_up_to(max_units, |value| {
            installer.property(scope.context(), scope.user(), code, name, value)
        })
    })
}

thread_local! {
    static IS_ACTIVE: Cell<bool> = const { Cell::new(false) };
}

/// Exists while this thread is in a pass, and ends it on drop, even in a panic.
struct Active;

impl Active {
    fn enter() -> Option<Self> {
        // `then_some` would also drop a refused value, which would end the first pass.
        (!IS_ACTIVE.replace(true)).then(|| Self)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        IS_ACTIVE.set(false);
    }
}

/// Visits every product until the end or the first reason to stop. The closures stand
/// for what [`Installer`] does.
fn visit_products(
    scope: &Scope,
    product_at: impl Fn(MSIINSTALLCONTEXT, Option<&Sid>, u32) -> Result<Listed, u32>,
    query: impl Fn(MSIINSTALLCONTEXT, Option<&Sid>, &str, &str, &mut [u16]) -> (u32, u32),
    mut visit: impl FnMut(Product) -> ControlFlow<()>,
) -> Outcome {
    let (context, user) = (scope.context(), scope.user());
    let mut seen = HashSet::new();
    let mut has_gaps = false;
    let mut visit_each = || {
        for index in 0..=u32::MAX {
            let listed = match product_at(context, user, index) {
                Ok(listed) => listed,
                Err(ERROR_NO_MORE_ITEMS) => return Ok(()),
                // This includes an owner too long for the buffer, which cannot be `user`.
                Err(code) => return Err(Stop::Enumeration(code)),
            };
            if listed.context != context || !is_owner(&listed, user) {
                return Err(Stop::InvalidProduct);
            }
            let (code, number) = parse_code(&listed.code).ok_or(Stop::InvalidProduct)?;
            if !seen.insert(number) {
                return Err(Stop::Repeated);
            }
            let observed_at = SystemTime::now();
            let read = |name| read_property(|value| query(context, user, &code, name, value));
            let product = Product {
                raw_state: read("State"),
                version_string: read("VersionString"),
                version: read("Version"),
                scope: scope.clone(),
                observed_at,
                code,
            };
            has_gaps |= product.has_gaps();
            if visit(product).is_break() {
                return Err(Stop::Cancelled);
            }
        }
        Err(Stop::TooMany)
    };
    let end = visit_each();
    Outcome { end, has_gaps }
}

/// Products for all users have an empty owner.
fn is_owner(listed: &Listed, user: Option<&Sid>) -> bool {
    let length = listed.owner_length as usize;
    listed.owner.get(length) == Some(&0)
        && listed.owner[..length]
            .iter()
            .copied()
            .eq(user.map_or("", Sid::as_str).encode_utf16())
}

/// Accepts only `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` and a NUL. Gives the exact
/// text, and its digits as a number that is the same for either case.
fn parse_code(units: &[u16; CODE_BUFFER]) -> Option<(String, u128)> {
    let mut code = String::with_capacity(CODE_BUFFER);
    let mut number = 0;
    for (index, &unit) in units.iter().enumerate() {
        let unit = char::from_u32(unit.into())?;
        let expected = match index {
            0 => '{',
            9 | 14 | 19 | 24 => '-',
            37 => '}',
            38 => '\0',
            _ => {
                number = number << 4 | u128::from(unit.to_digit(16)?);
                unit
            }
        };
        if unit != expected {
            return None;
        }
        code.push(unit);
    }
    // The NUL.
    code.pop();
    Some((code, number))
}

fn read_property(query: impl FnMut(&mut [u16]) -> (u32, u32)) -> Property {
    read_up_to(MAX_UNITS, query)
}

/// Reads one property, with one larger buffer if Windows asks for it. `query` is
/// [`Installer::property`] for that property.
fn read_up_to(max_units: u32, mut query: impl FnMut(&mut [u16]) -> (u32, u32)) -> Property {
    let mut buffer = vec![UNSET; FIRST_BUFFER];
    let mut has_grown = false;
    loop {
        let (code, units) = query(&mut buffer);
        let length = units as usize;
        match code {
            ERROR_SUCCESS if buffer.get(length) == Some(&0) => {
                buffer.truncate(length);
                return Property::Text(buffer);
            }
            ERROR_SUCCESS => return Property::Invalid,
            // It would have fit.
            ERROR_MORE_DATA if length < buffer.len() => return Property::Invalid,
            ERROR_MORE_DATA if units >= max_units => return Property::Oversized { units },
            ERROR_MORE_DATA if has_grown => return Property::Changed,
            ERROR_MORE_DATA => {
                buffer = vec![UNSET; length + 1];
                has_grown = true;
            }
            code => return Property::Failed(code),
        }
    }
}
