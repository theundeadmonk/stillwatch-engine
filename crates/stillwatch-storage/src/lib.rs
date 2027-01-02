//! Creates or verifies the version 2 inventory database, saves in it that a pass
//! failed, or recovers from such a save that was interrupted.
//!
//! A new database has empty tables for the current software registrations,
//! described in `src/schema.rs`. Nothing here reads or saves any. The only thing
//! that can be saved is that listing one machine-wide source failed.
//!
//! The database lives in the protected directory from `stillwatch-directory`.
//! [`create_new`] creates both, adds an empty rollback journal and records the
//! identities of all three in the registry. Everything else finds them through that
//! record, so it works in a new process. No function accepts a path or an
//! identity.
//!
//! # The journal
//!
//! The journal is always the same file, `inventory.sqlite3-journal`. It belongs
//! to the administrators, like the database, so the service can write to it but
//! not delete it. It is empty unless a save is running or was not finished.
//! SQLite empties it to commit, instead of deleting it as it does by default.
//! Only [`recover_existing`] accepts a journal with contents.
//!
//! # Starting over
//!
//! Nothing can tell whether a save lasted that was interrupted or not confirmed.
//! It is therefore never counted or repeated. The caller starts over instead:
//!
//! ```no_run
//! use stillwatch_storage::{EnumerationFailure, MachineSource, recover_existing};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let recovered = recover_existing()?;
//! let pass = recovered.begin(MachineSource::Registry64)?;
//! // Only now read that source from its start. Listing its entries fails.
//! let failure = EnumerationFailure {
//!     attempted: 0,
//!     error: 5,
//!     has_gaps: false,
//! };
//! let recovered = pass.record_enumeration_failure(failure)?;
//! let pass = recovered.begin(MachineSource::Registry32)?;
//! # drop(pass);
//! # Ok(())
//! # }
//! ```
//!
//! [`Recovered::begin`] remembers the current revision of one source, and the
//! [`MachinePass`] only saves if it still is. Each step uses up the value before
//! it. After an error, or once a value is dropped, only another successful
//! [`recover_existing`] allows a pass to begin. That includes a pass that was
//! cancelled or succeeded, because there is no way to save that yet.
//!
//! The types cannot enforce the rest. The caller must:
//!
//! - Have only one writer, with one such chain of values at a time. It holds one
//!   pass, so passes that overlap, such as those of `DesktopMonitor` in
//!   `stillwatch-collector`, cannot use it as they are.
//! - Recover each time it starts and after every error. Before that, discard every
//!   earlier value and result, including a [`MachinePass`] that is left.
//! - Stop if recovery fails, as described below.
//! - Begin before the pass reads anything, and save only the failure of that pass,
//!   never an older result. If it also monitors changes, it must do so from before
//!   the pass until after it.
//!
//! # Caller obligations
//!
//! The [obligations of `stillwatch-directory`](stillwatch_directory#caller-obligations)
//! apply for the whole call: a permitted caller that is not impersonating
//! anyone, stable drive letters, the normal machine registry and no interference
//! from other privileged programs. The process token must not change either,
//! because it decides who owns the files that setup creates.
//!
//! Trusted, elevated setup code may use [`create_new`] and [`verify_existing`],
//! but only during a known first installation and before the `StillwatchWriter`
//! service is registered. It must never save anything.
//! The service's account can write to the database and add files next to it as
//! soon as they exist. Setup must first establish that nothing can act as that
//! account, then finish creation and any verification before it registers the
//! service.
//!
//! Once the service has ever run, the database and any files next to it are
//! untrusted input, even if it is now stopped. Elevated code must never open them
//! with SQLite again, so it must not call [`verify_existing`] either. From then
//! on only the service may call it, after checking that its own token is the
//! restricted one it should have. `stillwatch-writer` does that. The same is
//! always required for [`recover_existing`] and everything that follows from it,
//! which no program uses yet.
//!
//! If [`recover_existing`] fails, the caller must stop using the database until it
//! succeeds, whatever [`verify_existing`] says.
//!
//! None of this is checked here.
//!
//! # Safeguards
//!
//! Each call locks the directory, then opens the database and the journal, checks
//! their type, links, volume, owner and permissions, and keeps both open while
//! SQLite uses them. All calls but setup also compare the directory and the open
//! files with the record. Recovery requires a journal it recognizes, and everything
//! else an empty one. Only then does SQLite open anything. The directory
//! stays locked until SQLite and the files are closed.
//! Temporary storage stays in memory.
//!
//! Setup creates the journal once SQLite has committed and closed the new
//! database. The record is written last. Until then, verification reports that
//! there is no record.
//!
//! A save checks the contents, compares the revision and makes its change in one
//! transaction, so nothing can come in between. Once SQLite has closed the
//! database, it checks the journal again, because SQLite can report success
//! although Windows refused to empty it. The next connection would then undo the
//! save.
//!
//! Recovery lets SQLite undo an interrupted save only if the journal looks exactly
//! like one from a single transaction that never shortened the database, and if the
//! start and length of the database fit it. The save can have added pages.
//! If SQLite had not finished writing the journal, it had not touched the database,
//! so the journal is emptied once the database has passed every check. Recovery
//! always looks for damage in the whole database, in a new read-only connection.
//! Only then, and only beside an empty journal, does it cut off whole pages after
//! the end of the database, which SQLite leaves if Windows refuses to shorten the
//! file. Last, it checks both files again.
//!
//! # Concurrency
//!
//! Calls never wait for the directory or overlap in it. While another call is
//! running, all calls but setup report [`Error::Busy`], or a missing or
//! incomplete record if that call is setup. A second setup is always refused. The
//! record is checked first, then the directory, WAL and shared-memory files, the
//! database file, the journal and the contents. Recovery checks the header of the
//! database before what is in the journal. Only the first problem is reported.
//!
//! # Limits
//!
//! - Success means the file is the recorded one, with the expected markers and
//!   exactly the expected tables. Their rows are not checked, except that recovery
//!   looks for damaged pages and indexes and for rows that refer to missing ones.
//!   Nothing checks existing rows against the tables' constraints. It does not
//!   authenticate the file or prove its integrity. It cannot reveal edits made in
//!   place, an older copy restored over the same file, or earlier or offline
//!   tampering. It says nothing about what the service account does later.
//! - Any other version is refused and left as it is, whether older or newer.
//! - A failed or interrupted save can leave data in the journal. Everything but
//!   recovery then refuses the database and leaves both files alone.
//! - Recovery is for a process that ended during a save and for files that Windows
//!   could not shorten. Losing power was not tested. It refuses a journal it does
//!   not recognize, a database that does not fit its journal, lacks pages or is
//!   over 64 MiB, and anything damaged. Those cases need manual attention.
//! - Recovery compares headers, counters and checksums, but these authenticate
//!   nothing. It cannot tell whether a journal that looks right was altered or
//!   belongs to the database. Nor can it tell surplus pages that SQLite left from
//!   anything else added to the end of the file, so it removes both.
//! - Recovery cannot be taken back once SQLite starts to undo a save. If it fails
//!   after that, or after it removed surplus pages, the files have changed.
//! - A revision only orders the saves of one source that were kept. It reveals a
//!   competing save, but not whether an unconfirmed one was kept, nor whether the
//!   source itself changed or a result is fresh. Recovery cannot tell either.
//! - Holding the directory and files open blocks ordinary renames and deletion.
//!   It does not block POSIX-style renames, handles that were already open,
//!   hard links or other changes made by administrators or SYSTEM.
//! - A failed or interrupted creation can leave the directory, an empty, partial
//!   or complete database, a journal or a record. Nothing here migrates, adopts,
//!   resets, repairs or deletes them. Without a usable record even a complete
//!   database is refused, so these cases need manual attention. That includes
//!   every database from a build whose record had no journal.
//! - Losing power soon after creation can lose the record but keep the files.
//!   System Restore, backups and disk copies can also separate or replace them.
//!   See the [limits of `stillwatch-directory`](stillwatch_directory#limits).
//! - If Windows is set to make individual administrators the owners of what
//!   they create, creation is refused and leaves an empty file.

#![forbid(unsafe_code)]

mod pass;
mod recover;
mod save;
mod schema;
#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::windows::fs::OpenOptionsExt;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags, Transaction, TransactionBehavior};
use stillwatch_directory::{RecordedDirectory, Setup, begin_setup, open_recorded};

pub use pass::{MachinePass, Recovered, recover_existing};
pub use save::{EnumerationFailure, MachineSource, SaveError};
use schema::Object;

const FILE_NAME: &str = "inventory.sqlite3";
const JOURNAL_SUFFIX: &str = "-journal";
/// Only SQLite's other journal format uses these files.
const WAL_SUFFIXES: [&str; 2] = ["-wal", "-shm"];
const BUSY_TIMEOUT: Duration = Duration::from_secs(1);

/// "SWEN" in ASCII.
const APPLICATION_ID: i32 = 0x5357_454E;
const USER_VERSION: i32 = 2;
/// The value in the header that means UTF-8. It is 0 until there is a table.
const TEXT_ENCODING_UTF8: [u8; 4] = 1_u32.to_be_bytes();

const HEADER_LEN: usize = 100;
const HEADER_MAGIC: &[u8] = b"SQLite format 3\0";

/// The value of `PRAGMA temp_store` that means memory.
const TEMP_STORE_MEMORY: i32 = 2;

// Windows constants, defined here to avoid a direct windows-sys dependency.
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Why an operation failed. No variant carries a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The protected directory or the identity record could not be created or
    /// was refused, or a file could not be checked.
    Directory(stillwatch_directory::Error),
    /// The journal is not empty, or there is a WAL or shared-memory file. When
    /// creating, any existing journal counts, and when recovering, only one that
    /// is not recognized or does not fit the database. Everything was left in
    /// place, with one exception: if the journal is still not empty after a save or
    /// after SQLite undid one, the database may have changed.
    SidecarPresent,
    /// A file or link already has the name of the database or its journal.
    AlreadyExists,
    /// The database or its journal is missing.
    Absent,
    /// The database file is empty, as an interrupted creation can leave it.
    Uninitialized,
    /// The entry with the name of the database or its journal is not a regular
    /// file with one name and exactly the expected owner and permissions. If
    /// creation reports this, it left the new file in place.
    UnprotectedFile,
    /// The database or its journal is protected but is not the recorded one.
    ReplacedFile,
    /// Another application's database, or a version, journal format or text
    /// encoding this build does not support. When recovering, also a page size or
    /// length it does not support.
    Unsupported,
    /// Not a SQLite database, damaged, or with missing, changed or unexpected
    /// schema objects. When beginning a pass or saving, also a revision that cannot
    /// be continued, and when recovering, also missing pages or damage in the
    /// tables.
    Malformed,
    /// Another call is using the directory, or another program is using the
    /// directory or the database in a conflicting way.
    Busy,
    /// Any other file system failure.
    Io(io::ErrorKind),
    /// Any other SQLite failure, with its extended result code if it has one.
    Sqlite(Option<i32>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(error) => write!(f, "protected storage failure: {error}"),
            Self::SidecarPresent => f.write_str("the database has leftover recovery data"),
            Self::AlreadyExists => f.write_str("the database or its journal already exists"),
            Self::Absent => f.write_str("the database or its journal does not exist"),
            Self::Uninitialized => f.write_str("the database file is empty"),
            Self::UnprotectedFile => f.write_str("a database file is not protected as expected"),
            Self::ReplacedFile => f.write_str("a database file is not the recorded one"),
            Self::Unsupported => f.write_str("the database is foreign or unsupported"),
            Self::Malformed => f.write_str("the database is malformed or has unexpected contents"),
            Self::Busy => f.write_str("the database is busy"),
            Self::Io(kind) => write!(f, "file system failure: {kind}"),
            Self::Sqlite(Some(code)) => write!(f, "SQLite failure {code}"),
            Self::Sqlite(None) => f.write_str("SQLite failure"),
        }
    }
}

impl std::error::Error for Error {}

/// The answer of `stillwatch-directory` about one open file.
type Checked = Result<(), stillwatch_directory::Error>;

/// Creates the protected directory with a version 2 database whose tables are
/// empty and an empty journal, then records the identities of all three. Refuses
/// to touch anything that exists.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
/// After an error, whatever was created stays in place. If the error is
/// [`RecordUnconfirmed`](stillwatch_directory::Error::RecordUnconfirmed), use
/// [`verify_existing`] to find out whether creation succeeded, still before the
/// service is registered. After any other error this call recorded nothing, so a
/// database it left cannot be used.
pub fn create_new() -> Result<(), Error> {
    set_up(begin_setup())
}

/// Checks that the recorded directory, database and journal are the original ones,
/// still protected, that the journal is empty and that the database has exactly
/// the tables of version 2, without changing anything. What the tables contain is
/// not checked.
///
/// The caller must meet the [caller obligations](crate#caller-obligations). In
/// particular, this is only for setup before the service is registered, and
/// later for the service itself once it has checked its own token.
pub fn verify_existing() -> Result<(), Error> {
    verify_recorded(open_recorded())
}

fn set_up(setup: Result<Setup, stillwatch_directory::Error>) -> Result<(), Error> {
    let setup = setup.map_err(directory_error)?;
    let (database, journal) = create(setup.path(), |file| setup.check_file(file))?;
    // SQLite is closed, but the files and the directory are still held.
    setup.publish(database, journal).map_err(directory_error)
}

/// Holds the lock until [`verify`] has closed everything.
fn verify_recorded(
    directory: Result<RecordedDirectory, stillwatch_directory::Error>,
) -> Result<(), Error> {
    let directory = directory.map_err(directory_error)?;
    verify(
        directory.path(),
        |file| directory.check_database(file),
        |file| directory.check_journal(file),
    )
}

/// Gives the new database and its journal, each held open since it was created.
///
/// `directory` must be an ordinary absolute path to a locked directory.
fn create(directory: &str, check_file: impl Fn(&File) -> Checked) -> Result<(File, File), Error> {
    let path = database_path(directory);
    let journal_path = format!("{path}{JOURNAL_SUFFIX}");
    refuse_entry(&journal_path)?;
    refuse_wal(&path)?;
    // Reserve the name here because SQLite would accept an existing file.
    // Locals drop in reverse order, so the file outlives the connection.
    let database = open_file(&path, OpenOptions::new().write(true).create_new(true))?;
    check_file(&database).map_err(directory_error)?;
    if database.metadata().map_err(file_error)?.len() != 0 {
        return Err(Error::Malformed);
    }

    let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let result = initialize(&mut connection);
    result.and(close(connection))?;
    // SQLite deleted the journal it used for this, so the name is free again.
    let journal = open_file(
        &journal_path,
        OpenOptions::new().write(true).create_new(true),
    )?;
    check_empty_journal(&journal, check_file)?;
    Ok((database, journal))
}

/// `directory` has the same requirements as in [`create`].
fn verify(
    directory: &str,
    check_database: impl FnOnce(&File) -> Checked,
    check_journal: impl FnOnce(&File) -> Checked,
) -> Result<(), Error> {
    read(directory, check_database, check_journal, |connection| {
        check_contents(connection, APPLICATION_ID, USER_VERSION, schema::OBJECTS)
    })
}

/// Checks both files, then reads in one transaction. `read_contents` must check the
/// contents before it relies on them.
///
/// `directory` has the same requirements as in [`create`].
fn read<T>(
    directory: &str,
    check_database: impl FnOnce(&File) -> Checked,
    check_journal: impl FnOnce(&File) -> Checked,
    read_contents: impl FnOnce(&Connection) -> Result<T, Error>,
) -> Result<T, Error> {
    let access = OpenFlags::SQLITE_OPEN_READ_ONLY;
    let (_files, mut connection) = open_existing(directory, check_database, check_journal, access)?;
    let result = connection
        .transaction()
        .map_err(sqlite_error)
        .and_then(|transaction| read_contents(&transaction));
    let closed = close(connection);
    let value = result?;
    closed.map(|()| value)
}

/// The checked files that SQLite uses. Holding them pins their names.
struct Files {
    database: File,
    journal: File,
}

/// Checks both files before SQLite opens them. The caller must close the
/// connection before it drops the files.
///
/// `directory` has the same requirements as in [`create`], and `access` as in
/// [`open`].
fn open_existing(
    directory: &str,
    check_database: impl FnOnce(&File) -> Checked,
    check_journal: impl FnOnce(&File) -> Checked,
    access: OpenFlags,
) -> Result<(Files, Connection), Error> {
    let path = database_path(directory);
    let files = open_files(
        &path,
        check_database,
        |journal| check_empty_journal(journal, check_journal),
        &mut OpenOptions::new(),
    )?;
    let (header, length) = read_header(&files.database)?;
    check_header(&header, length)?;
    let connection = open(&path, access)?;
    Ok((files, connection))
}

/// Opens both files and checks them, but not what the database contains. Only the
/// journal can be opened for more than reading.
///
/// `path` must come from [`database_path`].
fn open_files(
    path: &str,
    check_database: impl FnOnce(&File) -> Checked,
    check_journal: impl FnOnce(&File) -> Result<(), Error>,
    journal_options: &mut OpenOptions,
) -> Result<Files, Error> {
    refuse_wal(path)?;
    let database = open_file(path, &mut OpenOptions::new())?;
    check_database(&database).map_err(directory_error)?;
    let journal = open_file(&format!("{path}{JOURNAL_SUFFIX}"), journal_options)?;
    check_journal(&journal)?;
    Ok(Files { database, journal })
}

/// A journal with contents can hold data needed for recovery, and SQLite may
/// replay or remove it on open.
fn check_empty_journal(
    journal: &File,
    check_journal: impl FnOnce(&File) -> Checked,
) -> Result<(), Error> {
    check_journal(journal).map_err(directory_error)?;
    match journal.metadata().map_err(file_error)?.len() {
        0 => Ok(()),
        _ => Err(Error::SidecarPresent),
    }
}

fn database_path(directory: &str) -> String {
    format!("{directory}\\{FILE_NAME}")
}

/// Nothing here creates these files for the database at `path`.
fn refuse_wal(path: &str) -> Result<(), Error> {
    WAL_SUFFIXES
        .iter()
        .try_for_each(|suffix| refuse_entry(&format!("{path}{suffix}")))
}

/// Any entry counts, including a dangling link.
fn refuse_entry(path: &str) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Error::SidecarPresent),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::Io(error.kind())),
    }
}

/// Opens the entry itself, even if it is a link or a directory, so that it can
/// be checked. While it is open, SQLite can use the file, but Windows refuses
/// ordinary attempts to delete, rename or replace it.
fn open_file(path: &str, options: &mut OpenOptions) -> Result<File, Error> {
    options
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(file_error)
}

/// Gives the start of the database and the length of the whole file.
fn read_header(mut file: &File) -> Result<([u8; HEADER_LEN], u64), Error> {
    let length = file.metadata().map_err(file_error)?.len();
    if length == 0 {
        return Err(Error::Uninitialized);
    }

    let mut header = [0; HEADER_LEN];
    file.rewind().map_err(file_error)?;
    file.read_exact(&mut header)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => Error::Malformed,
            _ => file_error(error),
        })?;
    Ok((header, length))
}

/// Checks the database before SQLite sees it, because even a read-only connection
/// can create sidecars for a WAL database.
fn check_header(header: &[u8; HEADER_LEN], length: u64) -> Result<(), Error> {
    if !header.starts_with(HEADER_MAGIC) {
        return Err(Error::Malformed);
    }
    // The write and read format versions are 1 for a rollback journal.
    if header[18..20] != [1, 1] {
        return Err(Error::Unsupported);
    }
    // SQLite reads a partial last page as if it were padded with zeros, so it
    // would accept a truncated file. A stored page size of 1 means 65536.
    let page_size = match u16::from_be_bytes([header[16], header[17]]) {
        1 => 65536,
        size => u64::from(size),
    };
    if !length.is_multiple_of(page_size) {
        return Err(Error::Malformed);
    }
    // The tables rely on UTF-8 to check the length of identifiers in bytes. The
    // markers are checked again in the transaction, but a save makes SQLite parse
    // the schema before that, and a foreign one should never be parsed.
    if header[56..60] != TEXT_ENCODING_UTF8
        || header[60..64] != USER_VERSION.to_be_bytes()
        || header[68..72] != APPLICATION_ID.to_be_bytes()
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

/// `access` must not include `SQLITE_OPEN_CREATE`. The bundled SQLite accepts
/// `file:` URIs whatever the flags, so `path` must come from [`database_path`].
fn open(path: &str, access: OpenFlags) -> Result<Connection, Error> {
    let connection = Connection::open_with_flags(path, access).map_err(sqlite_error)?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(sqlite_error)?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(sqlite_error)?;
    // This is set for each connection, and its default depends on the build.
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true)
        .map_err(sqlite_error)?;
    // Temporary files would go to a directory that others may be able to read.
    // SQLite ignores this setting in some builds, so a test checks ours.
    connection
        .pragma_update(None, "temp_store", "MEMORY")
        .map_err(sqlite_error)?;
    let temp_store: i32 = connection
        .pragma_query_value(None, "temp_store", |row| row.get(0))
        .map_err(sqlite_error)?;
    if temp_store != TEMP_STORE_MEMORY {
        return Err(Error::Sqlite(None));
    }
    Ok(connection)
}

fn close(connection: Connection) -> Result<(), Error> {
    connection.close().map_err(|(_, error)| sqlite_error(error))
}

fn begin_writing(connection: &mut Connection) -> Result<Transaction<'_>, Error> {
    // SQLite silently falls back to read-only when it cannot open for writing.
    if connection.is_readonly("main").map_err(sqlite_error)? {
        return Err(Error::Io(io::ErrorKind::PermissionDenied));
    }
    connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_error)
}

fn initialize(connection: &mut Connection) -> Result<(), Error> {
    let transaction = begin_writing(connection)?;
    check_contents(&transaction, 0, 0, &[])?;
    schema::create(&transaction).map_err(sqlite_error)?;
    transaction
        .pragma_update(Some("main"), "application_id", APPLICATION_ID)
        .map_err(sqlite_error)?;
    transaction
        .pragma_update(Some("main"), "user_version", USER_VERSION)
        .map_err(sqlite_error)?;
    check_contents(&transaction, APPLICATION_ID, USER_VERSION, schema::OBJECTS)?;
    #[cfg(test)]
    tests::before_commit(&transaction);
    transaction.commit().map_err(sqlite_error)
}

/// Checks the markers before the schema, so a foreign schema is never parsed.
fn check_contents(
    connection: &Connection,
    application_id: i32,
    user_version: i32,
    objects: &[Object],
) -> Result<(), Error> {
    for (pragma, expected) in [
        ("application_id", application_id),
        ("user_version", user_version),
    ] {
        let actual: i32 = connection
            .pragma_query_value(Some("main"), pragma, |row| row.get(0))
            .map_err(sqlite_error)?;
        if actual != expected {
            return Err(Error::Unsupported);
        }
    }

    if !schema::matches(connection, objects).map_err(sqlite_error)? {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn directory_error(error: stillwatch_directory::Error) -> Error {
    match error {
        stillwatch_directory::Error::Busy => Error::Busy,
        stillwatch_directory::Error::FileNotProtected => Error::UnprotectedFile,
        stillwatch_directory::Error::FileMismatch => Error::ReplacedFile,
        error => Error::Directory(error),
    }
}

fn file_error(error: io::Error) -> Error {
    match error.kind() {
        _ if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Error::Busy,
        io::ErrorKind::AlreadyExists => Error::AlreadyExists,
        io::ErrorKind::NotFound => Error::Absent,
        kind => Error::Io(kind),
    }
}

/// Drops the message, because rusqlite adds the path to some of them.
fn sqlite_error(error: rusqlite::Error) -> Error {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Error::Busy,
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Error::Malformed,
        _ => Error::Sqlite(error.sqlite_extended_error_code()),
    }
}
