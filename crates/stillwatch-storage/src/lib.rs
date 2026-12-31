//! Creates or verifies the empty version 1 inventory database.
//!
//! The database lives in the protected directory from `stillwatch-directory`.
//! Setup creates that directory first and keeps its [`DirectoryId`]. The
//! functions here take that identity, never a path.
//!
//! # Caller obligations
//!
//! The [obligations of `stillwatch-directory`](stillwatch_directory#caller-obligations)
//! apply for the whole call: trusted, elevated setup or maintenance code that
//! is not impersonating anyone, stable drive letters and no interference from
//! other privileged programs. The process token must not change either, because
//! it decides who owns the files that SQLite creates.
//!
//! # Safeguards
//!
//! Each call checks and locks the directory, then opens the database file,
//! checks its type, links, volume, owner and permissions, and keeps it open
//! while SQLite uses it. Only then is anything read or written. The directory
//! stays locked until SQLite and the file are closed, so calls never overlap.
//! Temporary storage stays in memory.
//!
//! # Limits
//!
//! - Success means the file has the expected markers and no schema objects. It
//!   does not authenticate the file or prove its integrity, and cannot reveal
//!   earlier or offline tampering.
//! - Holding the directory and file open blocks ordinary renames and deletion.
//!   It does not block POSIX-style renames, handles that were already open,
//!   hard links or other changes made by administrators or SYSTEM.
//! - The file is not remembered between calls. A valid replacement made in the
//!   meantime is accepted.
//! - The [`DirectoryId`] is not stored, so only the process that created the
//!   directory can use the database for now.
//! - A failed creation can leave an empty or partial file, or a journal. Later
//!   calls refuse these. Nothing here migrates, resets, repairs or deletes a
//!   database, so they need manual attention.
//! - If Windows is set to make individual administrators the owners of what
//!   they create, creation is refused and leaves an empty file.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};
use stillwatch_directory::{DirectoryId, DirectoryLock, lock_existing};

const FILE_NAME: &str = "inventory.sqlite3";
const SIDECAR_SUFFIXES: [&str; 3] = ["-journal", "-wal", "-shm"];
const BUSY_TIMEOUT: Duration = Duration::from_secs(1);

/// "SWEN" in ASCII.
const APPLICATION_ID: i32 = 0x5357_454E;
const USER_VERSION: i32 = 1;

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
    /// The protected directory could not be locked or a file in it could not
    /// be checked.
    Directory(stillwatch_directory::Error),
    /// A journal, WAL or shared-memory file is present and was left in place.
    /// This is checked first, so it can also mean the database is in use.
    SidecarPresent,
    /// A file or link already has the database's name.
    AlreadyExists,
    /// There is no database.
    Absent,
    /// The file is empty, as an interrupted creation can leave it.
    Uninitialized,
    /// The entry with the database's name is not a regular file with one name
    /// and exactly the expected owner and permissions. If creation reports
    /// this, it left the new, empty file in place.
    UnprotectedFile,
    /// Another application's database, or a version or journal format this
    /// build does not support.
    Unsupported,
    /// Not a SQLite database, damaged, or holding unexpected schema objects.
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
            Self::Directory(error) => write!(f, "protected directory failure: {error}"),
            Self::SidecarPresent => f.write_str("a database recovery file is present"),
            Self::AlreadyExists => f.write_str("the database already exists"),
            Self::Absent => f.write_str("the database does not exist"),
            Self::Uninitialized => f.write_str("the database file is empty"),
            Self::UnprotectedFile => f.write_str("the database file is not protected as expected"),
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

/// Creates an empty version 1 database in the `directory`, refusing to touch an
/// existing one.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
/// After an error the file may exist and is never deleted. Even a failed commit
/// may have taken effect, so use [`verify_existing`] to find out.
pub fn create_new(directory: &DirectoryId) -> Result<(), Error> {
    create_locked(lock_existing(directory))
}

/// Checks that an empty version 1 database exists in the `directory` and is
/// still protected, without changing it.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
pub fn verify_existing(directory: &DirectoryId) -> Result<(), Error> {
    verify_locked(lock_existing(directory))
}

type LockResult = Result<DirectoryLock, stillwatch_directory::Error>;

/// Holds the lock until [`create`] has closed everything.
fn create_locked(lock: LockResult) -> Result<(), Error> {
    let lock = lock.map_err(directory_error)?;
    create(lock.path(), |file| lock.is_protected_file(file))
}

/// Holds the lock until [`verify`] has closed everything.
fn verify_locked(lock: LockResult) -> Result<(), Error> {
    let lock = lock.map_err(directory_error)?;
    verify(lock.path(), |file| lock.is_protected_file(file))
}

/// `directory` must be an ordinary absolute path to a locked directory.
fn create(
    directory: &str,
    is_protected: impl FnOnce(&File) -> Result<bool, stillwatch_directory::Error>,
) -> Result<(), Error> {
    let path = database_path(directory);
    refuse_sidecars(&path)?;
    // Reserve the name here because SQLite would accept an existing file.
    // Locals drop in reverse order, so the file outlives the connection.
    let file = open_file(&path, OpenOptions::new().write(true).create_new(true))?;
    require_protected(is_protected(&file))?;
    if file.metadata().map_err(file_error)?.len() != 0 {
        return Err(Error::Malformed);
    }

    let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let result = initialize(&mut connection);
    result.and(close(connection))
}

/// `directory` has the same requirements as in [`create`].
fn verify(
    directory: &str,
    is_protected: impl FnOnce(&File) -> Result<bool, stillwatch_directory::Error>,
) -> Result<(), Error> {
    let path = database_path(directory);
    refuse_sidecars(&path)?;
    let file = open_file(&path, &mut OpenOptions::new())?;
    require_protected(is_protected(&file))?;
    check_header(&file)?;

    let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let result = connection
        .transaction()
        .map_err(sqlite_error)
        .and_then(|transaction| check_contents(&transaction, APPLICATION_ID, USER_VERSION));
    result.and(close(connection))
}

fn database_path(directory: &str) -> String {
    format!("{directory}\\{FILE_NAME}")
}

/// Sidecars can hold data needed for recovery, and SQLite may replay or delete
/// them on open. Any entry counts, including a dangling link.
fn refuse_sidecars(path: &str) -> Result<(), Error> {
    for suffix in SIDECAR_SUFFIXES {
        match fs::symlink_metadata(format!("{path}{suffix}")) {
            Ok(_) => return Err(Error::SidecarPresent),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(Error::Io(error.kind())),
        }
    }
    Ok(())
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

fn require_protected(result: Result<bool, stillwatch_directory::Error>) -> Result<(), Error> {
    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(Error::UnprotectedFile),
        Err(error) => Err(directory_error(error)),
    }
}

/// Checks the file before SQLite sees it, because even a read-only connection
/// can create sidecars for a WAL database.
fn check_header(mut file: &File) -> Result<(), Error> {
    let length = file.metadata().map_err(file_error)?.len();
    if length == 0 {
        return Err(Error::Uninitialized);
    }

    let mut header = [0; HEADER_LEN];
    file.read_exact(&mut header)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => Error::Malformed,
            _ => file_error(error),
        })?;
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

fn initialize(connection: &mut Connection) -> Result<(), Error> {
    // SQLite silently falls back to read-only when it cannot open for writing.
    if connection.is_readonly("main").map_err(sqlite_error)? {
        return Err(Error::Io(io::ErrorKind::PermissionDenied));
    }

    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_error)?;
    check_contents(&transaction, 0, 0)?;
    transaction
        .pragma_update(Some("main"), "application_id", APPLICATION_ID)
        .map_err(sqlite_error)?;
    transaction
        .pragma_update(Some("main"), "user_version", USER_VERSION)
        .map_err(sqlite_error)?;
    check_contents(&transaction, APPLICATION_ID, USER_VERSION)?;
    #[cfg(test)]
    tests::before_commit(&transaction);
    transaction.commit().map_err(sqlite_error)
}

/// Checks the markers before the schema, so a foreign schema is never parsed.
fn check_contents(
    connection: &Connection,
    application_id: i32,
    user_version: i32,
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

    let has_schema: bool = connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM main.sqlite_schema)",
            (),
            |row| row.get(0),
        )
        .map_err(sqlite_error)?;
    if has_schema {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn directory_error(error: stillwatch_directory::Error) -> Error {
    match error {
        stillwatch_directory::Error::Busy => Error::Busy,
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
