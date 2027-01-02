//! The tables of the version 2 database.
//!
//! They hold what `stillwatch-collector` can read: the registrations in the
//! registry and the products of Windows Installer, as they were last seen, with
//! what could not be read. They keep no history and do not combine the sources.
//! Only [`record_enumeration_failure`](crate::record_enumeration_failure) writes
//! to them, and only to `scope`. **No program calls it yet.**
//!
//! # Exact text
//!
//! SQLite stores the text of each statement in the file, and verification
//! compares it byte for byte. Any edit to a statement here, even to its
//! spacing, is a new format and needs a new
//! [`USER_VERSION`](crate::USER_VERSION). SQLite only stores the text unchanged
//! if it starts with `CREATE TABLE` and the unqualified name, without extra
//! spaces, and if there is no semicolon at the end.
//!
//! # Conventions
//!
//! - Times count 100 ns from the start of 1970 in UTC. Clocks can go back, so
//!   only revisions tell which of two results is newer.
//! - `observed` is when the current result was first seen. Seeing the same
//!   again does not change it, so that an unchanged pass writes little.
//! - While a field can be read, it was last confirmed when its scope was, so
//!   its own `confirmed_at` can be older. When it can no longer be read, the
//!   time of the scope's last confirmation before that is copied there once and
//!   then stays.
//! - The `confirmed_at` of a scope is the time of a whole list, never the exact
//!   time at which one field was read.
//! - Key failures are `missing`, `deleted`, `denied`, `link`, `invalid_name`,
//!   or `windows` with an error code from Windows.
//!
//! # Limits
//!
//! The constraints catch rows with an impossible shape. They do not check the
//! syntax of a SID or product code, compare names as Windows does, or check
//! rules that span rows. Whatever reads or writes rows must do that itself.

use rusqlite::types::ValueRef;
use rusqlite::{Connection, Row};

#[cfg(test)]
mod tests;

/// A row of `sqlite_schema`, without the page number.
pub struct Object {
    kind: &'static str,
    name: &'static str,
    table: &'static str,
    /// `None` for an index that SQLite derives from a constraint.
    sql: Option<&'static str>,
}

impl Object {
    const fn table(name: &'static str, sql: &'static str) -> Self {
        Self {
            kind: "table",
            name,
            table: name,
            sql: Some(sql),
        }
    }

    const fn unique_index(name: &'static str, table: &'static str) -> Self {
        Self {
            kind: "index",
            name,
            table,
            sql: None,
        }
    }

    fn columns(&self) -> [ValueRef<'static>; 4] {
        [
            self.kind.into(),
            self.name.into(),
            self.table.into(),
            self.sql.into(),
        ]
    }
}

/// Everything in the schema. Each table comes after those it refers to.
pub const OBJECTS: &[Object] = &[
    Object::table("discovery", DISCOVERY),
    Object::table("scope", SCOPE),
    Object::table("registration", REGISTRATION),
    Object::unique_index("sqlite_autoindex_registration_1", "registration"),
    Object::table("reg_value", REG_VALUE),
    Object::table("product", PRODUCT),
    Object::unique_index("sqlite_autoindex_product_1", "product"),
    Object::table("msi_property", MSI_PROPERTY),
];

/// Creates all tables. SQLite adds the indexes.
pub fn create(connection: &Connection) -> rusqlite::Result<()> {
    OBJECTS
        .iter()
        .filter_map(|object| object.sql)
        .try_for_each(|sql| connection.execute_batch(sql))
}

/// Whether the schema has exactly these objects, in any order.
///
/// The file decides how many objects there are and how long their text is, so
/// this stops at the first unexpected one and copies nothing.
pub fn matches(connection: &Connection, expected: &[Object]) -> rusqlite::Result<bool> {
    let mut statement =
        connection.prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_schema")?;
    let mut rows = statement.query(())?;
    let mut seen = 0_u32;
    while let Some(row) = rows.next()? {
        let columns = columns(row)?;
        let Some(index) = expected
            .iter()
            .position(|object| object.columns() == columns)
        else {
            return Ok(false);
        };
        let bit = 1 << index;
        if seen & bit != 0 {
            return Ok(false);
        }
        seen |= bit;
    }
    Ok(seen.count_ones() as usize == expected.len())
}

fn columns<'a>(row: &'a Row) -> rusqlite::Result<[ValueRef<'a>; 4]> {
    Ok([
        row.get_ref(0)?,
        row.get_ref(1)?,
        row.get_ref(2)?,
        row.get_ref(3)?,
    ])
}

/// How the last search for user profiles went, and whether changes could be
/// compared since. There is at most one row for the registry (`reg`) and one
/// for Windows Installer (`msi`), because each searches on its own.
///
/// - `revision` grows with each saved search of this source. It is independent
///   of the revisions in `scope`.
/// - `profiles` and `loaded` are how listing `ProfileList` and `HKEY_USERS`
///   ended: `ok`, `open` with the key failure, `changed`, or `windows` with the
///   error code.
/// - `watch_error` is why Windows could not report profile changes. NULL means
///   it can.
/// - `comparison` is `unknown` until passes are known to be comparable, then
///   `ok`. For the registry, `unguarded` means that other profiles could not be
///   watched. For Windows Installer, `busy`, `unexpected` and `failed` are why
///   comparing was put off.
const DISCOVERY: &str = "CREATE TABLE discovery(
 source TEXT PRIMARY KEY CHECK(source IN ('reg','msi')),
 revision INTEGER NOT NULL CHECK(revision>0),
 observed INTEGER NOT NULL,
 profiles TEXT NOT NULL CHECK(profiles IN ('ok','open','changed','windows')),
 profiles_key TEXT CHECK(profiles_key IN ('missing','deleted','denied','link','invalid_name','windows')),
 profiles_error INTEGER CHECK(profiles_error BETWEEN 0 AND 4294967295),
 loaded TEXT NOT NULL CHECK(loaded IN ('ok','open','changed','windows')),
 loaded_key TEXT CHECK(loaded_key IN ('missing','deleted','denied','link','invalid_name','windows')),
 loaded_error INTEGER CHECK(loaded_error BETWEEN 0 AND 4294967295),
 watch_error INTEGER CHECK(watch_error BETWEEN 0 AND 4294967295),
 comparison TEXT NOT NULL,
 comparison_error INTEGER CHECK(comparison_error BETWEEN 0 AND 4294967295),
 CHECK((profiles='open')=(profiles_key IS NOT NULL)),
 CHECK((profiles='windows' OR profiles_key IS 'windows')=(profiles_error IS NOT NULL)),
 CHECK((loaded='open')=(loaded_key IS NOT NULL)),
 CHECK((loaded='windows' OR loaded_key IS 'windows')=(loaded_error IS NOT NULL)),
 CHECK(comparison IN ('unknown','ok') OR (source='reg' AND comparison='unguarded') OR
       (source='msi' AND comparison IN ('busy','unexpected','failed'))),
 CHECK((comparison IN ('failed','unguarded'))=(comparison_error IS NOT NULL))
) STRICT, WITHOUT ROWID";

/// Every place that is read on its own, with the progress made there. A place
/// without any entries has a row too, which tells it apart from one that was
/// never read.
///
/// - `kind` is `r64` or `r32` for a registry view of the whole machine, `user`
///   for the registry of a user, or `machine`, `managed` or `unmanaged` for the
///   contexts of Windows Installer. `sid` is empty for the whole machine, never
///   NULL.
/// - `discovery_revision`, `origin` and `access` are what the last search that
///   found this user said, and are NULL for the whole machine. `origin` is
///   where the user was listed: `profiles`, `loaded` or `both`. `access` is
///   only a hint and can be a key failure. If a newer search did not list the
///   user, everything here about the user is uncertain.
/// - `revision` grows each time the progress here is saved and is 0 before
///   that. `attempted`, `outcome` and `has_gaps` describe the last attempt to
///   read. `outcome` is `unread`, `ok` or why the pass stopped, with its key
///   failure or error code.
/// - `confirmed` and `confirmed_at` are the revision and time of the last list
///   that was accepted as a whole. They are NULL until there is one, and a
///   failed or uncertain pass leaves them alone.
/// - `uncertainty` adds up the reasons not to rely on the comparison, or is 0:
///
/// | Bit | Meaning |
/// | --- | --- |
/// | 1 | Coverage is unknown or incomplete, or a report was lost |
/// | 2 | The entries did not fit the budget |
/// | 4 | Registry names were ambiguous |
/// | 8 | Coverage started over |
/// | 16 | What was known was forgotten |
/// | 32 | A change in Windows Installer was not confirmed |
/// | 64 | A version could not be compared |
/// | 128 | A removal was not confirmed |
const SCOPE: &str = "CREATE TABLE scope(
 kind TEXT NOT NULL,
 sid TEXT NOT NULL,
 discovery_revision INTEGER CHECK(discovery_revision>0),
 origin TEXT CHECK(origin IN ('profiles','loaded','both')),
 access TEXT CHECK(access IN ('ok','missing','deleted','denied','link','invalid_name','windows')),
 access_error INTEGER CHECK(access_error BETWEEN 0 AND 4294967295),
 revision INTEGER NOT NULL CHECK(revision>=0),
 confirmed INTEGER CHECK(confirmed BETWEEN 1 AND revision),
 confirmed_at INTEGER,
 attempted INTEGER,
 outcome TEXT NOT NULL,
 key_failure TEXT CHECK(key_failure IN ('missing','deleted','denied','link','invalid_name','windows')),
 error INTEGER CHECK(error BETWEEN 0 AND 4294967295),
 has_gaps INTEGER CHECK(has_gaps IN (0,1)),
 uncertainty INTEGER NOT NULL CHECK(uncertainty BETWEEN 0 AND 255),
 PRIMARY KEY(kind,sid),
 CHECK(length(sid)=octet_length(sid)),
 CHECK((kind IN ('r32','r64','machine') AND sid='') OR
       (kind IN ('user','managed','unmanaged') AND length(sid) BETWEEN 1 AND 52)),
 CHECK((sid='')=(discovery_revision IS NULL)),
 CHECK((sid='')=(origin IS NULL) AND (sid='')=(access IS NULL)),
 CHECK((access IS 'windows')=(access_error IS NOT NULL)),
 CHECK((confirmed IS NULL)=(confirmed_at IS NULL)),
 CHECK((outcome='unread')=(attempted IS NULL) AND (outcome='unread')=(has_gaps IS NULL)),
 CHECK(revision>0 OR outcome='unread'),
 CHECK(confirmed IS NULL OR confirmed<revision OR outcome='ok'),
 CHECK(outcome IN ('unread','ok','enumeration') OR
       (kind='user' AND outcome='profile') OR
       (kind IN ('r32','r64','user') AND outcome IN ('ancestor','uninstall','watch','changed')) OR
       (kind IN ('machine','managed','unmanaged') AND outcome IN ('load','invalid_product','repeated','too_many'))),
 CHECK((outcome IN ('profile','ancestor','uninstall'))=(key_failure IS NOT NULL)),
 CHECK((outcome IN ('watch','enumeration','load') OR key_failure IS 'windows')=(error IS NOT NULL))
) STRICT, WITHOUT ROWID";

/// One registry key of an application for each scope and name. `id` only joins
/// `reg_value` and says nothing about the application.
///
/// - `name` is the exact UTF-16LE name, which may not be valid Unicode. SQLite
///   only keeps identical names apart. Windows ignores case by its own rules,
///   which can change, so whatever saves a name must first compare it as
///   Windows does.
/// - `key_status` is `ok` or why the key could not be read. Then none of its
///   values is current, whatever their own rows say.
/// - `missing_since` is the revision of the scope that first lacked the key,
///   and `last_listed_at` the time of the last list that had it. Both are NULL
///   while the key is listed. Being missing does not prove that it was removed.
const REGISTRATION: &str = "CREATE TABLE registration(
 id INTEGER PRIMARY KEY,
 kind TEXT NOT NULL CHECK(kind IN ('r32','r64','user')),
 sid TEXT NOT NULL,
 name BLOB NOT NULL CHECK(length(name)>0 AND length(name)%2=0),
 key_status TEXT NOT NULL CHECK(key_status IN ('ok','missing','deleted','denied','link','invalid_name','windows')),
 error INTEGER CHECK(error BETWEEN 0 AND 4294967295),
 observed INTEGER NOT NULL,
 missing_since INTEGER CHECK(missing_since>0),
 last_listed_at INTEGER,
 CHECK((missing_since IS NULL)=(last_listed_at IS NULL)),
 CHECK((key_status='windows')=(error IS NOT NULL)),
 UNIQUE(kind,sid,name),
 FOREIGN KEY(kind,sid) REFERENCES scope(kind,sid)
) STRICT";

/// The last result for each value of a registration. `slot` is the position of
/// the value's name, from 0, in this order: `DisplayName`, `Publisher`,
/// `DisplayVersion`, `InstallLocation`, `Version`, `VersionMajor`,
/// `VersionMinor`, `WindowsInstaller`, `SystemComponent`.
///
/// - `status` is `data`, `absent`, `failed` with the error code, `oversized`
///   with the type and size in bytes, or `changed` if the value changed while
///   it was read.
/// - `type` and `raw` are the exact registry type and bytes, which may not fit
///   each other. Empty data is not NULL. An absent value has neither.
/// - After the last three results, `type`, `raw` and `confirmed_at` keep what
///   was known before, which is out of date. All are NULL if nothing was ever
///   known, and only `confirmed_at` is set if the value was absent.
const REG_VALUE: &str = "CREATE TABLE reg_value(
 entry INTEGER NOT NULL REFERENCES registration(id) ON DELETE CASCADE,
 slot INTEGER NOT NULL CHECK(slot BETWEEN 0 AND 8),
 status TEXT NOT NULL CHECK(status IN ('data','absent','failed','oversized','changed')),
 observed INTEGER NOT NULL,
 error INTEGER CHECK(error BETWEEN 0 AND 4294967295),
 oversized_kind INTEGER CHECK(oversized_kind BETWEEN 0 AND 4294967295),
 size INTEGER CHECK(size BETWEEN 1048577 AND 4294967295),
 confirmed_at INTEGER,
 type INTEGER CHECK(type BETWEEN 0 AND 4294967295),
 raw BLOB CHECK(length(raw)<=1048576),
 PRIMARY KEY(entry,slot),
 CHECK((status='failed')=(error IS NOT NULL)),
 CHECK((status='oversized')=(size IS NOT NULL) AND (status='oversized')=(oversized_kind IS NOT NULL)),
 CHECK((type IS NULL)=(raw IS NULL) AND (raw IS NULL OR confirmed_at IS NOT NULL)),
 CHECK(status<>'data' OR raw IS NOT NULL),
 CHECK(status<>'absent' OR (confirmed_at IS NOT NULL AND raw IS NULL))
) STRICT, WITHOUT ROWID";

/// One product of Windows Installer for each scope and product code. `id` only
/// joins `msi_property`.
///
/// - `code` is the GUID in braces as Windows gave it. Codes that differ only in
///   case are the same.
/// - `missing_since` and `last_listed_at` mean the same as in `registration`.
/// - A row does not mean that the product is installed. It can be only
///   advertised.
const PRODUCT: &str = "CREATE TABLE product(
 id INTEGER PRIMARY KEY,
 kind TEXT NOT NULL CHECK(kind IN ('machine','managed','unmanaged')),
 sid TEXT NOT NULL,
 code TEXT NOT NULL COLLATE NOCASE CHECK(length(code)=38 AND octet_length(code)=38 AND substr(code,1,1)='{' AND substr(code,38,1)='}'),
 observed INTEGER NOT NULL,
 missing_since INTEGER CHECK(missing_since>0),
 last_listed_at INTEGER,
 CHECK((missing_since IS NULL)=(last_listed_at IS NULL)),
 UNIQUE(kind,sid,code),
 FOREIGN KEY(kind,sid) REFERENCES scope(kind,sid)
) STRICT";

/// The last result for each property of a product. `slot` is 0 for `State`, 1
/// for `VersionString` and 2 for `Version`.
///
/// - `status` is `text`, `failed` with the error code, `oversized` with the
///   length in UTF-16 units, `changed` if the text grew while it was read, or
///   `invalid` if the answer contradicted itself.
/// - `raw` is the exact UTF-16LE text without a final NUL. It can be empty and
///   may not be valid Unicode.
/// - After any result but `text`, `raw` and `confirmed_at` keep what was known
///   before, which is out of date, or are NULL. Only a current `State` says
///   anything: `5` is installed, `1` advertised and all else unknown.
const MSI_PROPERTY: &str = "CREATE TABLE msi_property(
 entry INTEGER NOT NULL REFERENCES product(id) ON DELETE CASCADE,
 slot INTEGER NOT NULL CHECK(slot BETWEEN 0 AND 2),
 status TEXT NOT NULL CHECK(status IN ('text','failed','changed','invalid','oversized')),
 observed INTEGER NOT NULL,
 error INTEGER CHECK(error BETWEEN 0 AND 4294967295),
 units INTEGER CHECK(units BETWEEN 524288 AND 4294967295),
 confirmed_at INTEGER,
 raw BLOB CHECK(length(raw)%2=0 AND length(raw)<=1048574),
 PRIMARY KEY(entry,slot),
 CHECK((status='failed')=(error IS NOT NULL)),
 CHECK((status='oversized')=(units IS NOT NULL)),
 CHECK((raw IS NULL)=(confirmed_at IS NULL)),
 CHECK(status<>'text' OR raw IS NOT NULL)
) STRICT, WITHOUT ROWID";
