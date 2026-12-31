//! Creates or verifies the empty version 1 inventory database.
//!
//! # Caller obligations
//!
//! These functions do not check who may access the directory or where it is.
//! For the whole call, the caller must supply a dedicated local directory that
//! is stable, has correct permissions and trusted ancestors, contains no
//! reparse points or aliases, and is under the caller's exclusive control.
//! Never pass a path that came from user input.
//!
//! # Limits
//!
//! Success means the file has the expected markers and no schema objects. It
//! does not authenticate the file or prove its integrity. Nothing here
//! migrates, resets, repairs or deletes a database.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};

const FILE_NAME: &str = "inventory.sqlite3";
const SIDECAR_SUFFIXES: [&str; 3] = ["-journal", "-wal", "-shm"];
/// Windows `MAX_PATH`, which includes the terminating NUL.
const MAX_PATH_UNITS: usize = 260;
const BUSY_TIMEOUT: Duration = Duration::from_secs(1);

/// "SWEN" in ASCII.
const APPLICATION_ID: i32 = 0x5357_454E;
const USER_VERSION: i32 = 1;

const HEADER_LEN: usize = 100;
const HEADER_MAGIC: &[u8] = b"SQLite format 3\0";

/// Why an operation failed. No variant carries a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The directory path is not in the accepted form or is too long.
    InvalidPath,
    /// A journal, WAL or shared-memory file is present and was left in place.
    /// This is checked first, so it can also mean the database is in use.
    SidecarPresent,
    /// A file or link already has the database's name.
    AlreadyExists,
    /// There is no database.
    Absent,
    /// The file is empty, as an interrupted creation can leave it.
    Uninitialized,
    /// Not a regular file, another application's database, or a version or
    /// journal format this build does not support.
    Unsupported,
    /// Not a SQLite database, damaged, or holding unexpected schema objects.
    Malformed,
    /// Another connection holds a conflicting lock.
    Busy,
    /// Any other file system failure.
    Io(io::ErrorKind),
    /// Any other SQLite failure, with its extended result code if it has one.
    Sqlite(Option<i32>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => f.write_str("the database directory path is not acceptable"),
            Self::SidecarPresent => f.write_str("a database recovery file is present"),
            Self::AlreadyExists => f.write_str("the database already exists"),
            Self::Absent => f.write_str("the database does not exist"),
            Self::Uninitialized => f.write_str("the database file is empty"),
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

/// Creates an empty version 1 database, refusing to touch an existing one.
///
/// `directory` must meet the [caller obligations](crate#caller-obligations)
/// and be a plain `X:\...` path below the drive root, with no trailing
/// separator. After an error the file may exist and is never deleted. Even a
/// failed commit may have taken effect, so use [`verify_existing`] to find out.
pub fn create_new(directory: &Path) -> Result<(), Error> {
    let path = database_path(directory)?;
    refuse_sidecars(&path)?;
    // Reserve the name here because SQLite would accept an existing file.
    File::create_new(&path).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => Error::AlreadyExists,
        kind => Error::Io(kind),
    })?;

    let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let result = initialize(&mut connection);
    result.and(close(connection))
}

/// Checks that an empty version 1 database exists, without changing it.
///
/// `directory` has the same requirements as in [`create_new`].
pub fn verify_existing(directory: &Path) -> Result<(), Error> {
    let path = database_path(directory)?;
    refuse_sidecars(&path)?;
    check_file(&path)?;

    let mut connection = open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let result = connection
        .transaction()
        .map_err(sqlite_error)
        .and_then(|transaction| check_contents(&transaction, APPLICATION_ID, USER_VERSION));
    result.and(close(connection))
}

/// Accepts only `X:\name\...`, which rules out relative, UNC, device and URI
/// forms, then appends the fixed file name.
fn database_path(directory: &Path) -> Result<String, Error> {
    let directory = directory.to_str().ok_or(Error::InvalidPath)?;
    let names = directory
        .strip_prefix(|drive: char| drive.is_ascii_alphabetic())
        .and_then(|rest| rest.strip_prefix(":\\"))
        .ok_or(Error::InvalidPath)?;

    // Windows strips trailing dots and spaces. Refusing them also covers "..".
    let is_normal = |name: &str| {
        !name.is_empty()
            && !name.ends_with(['.', ' '])
            && !name.contains(|c: char| c.is_control() || "<>:\"/|?*".contains(c))
    };
    if !names.split('\\').all(is_normal) {
        return Err(Error::InvalidPath);
    }

    let path = format!("{directory}\\{FILE_NAME}");
    // Leave room for the longest sidecar name and the terminating NUL.
    if path.encode_utf16().count() + "-journal".len() + 1 > MAX_PATH_UNITS {
        return Err(Error::InvalidPath);
    }
    Ok(path)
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

/// Checks the file before SQLite sees it, because even a read-only connection
/// can create sidecars for a WAL database.
fn check_file(path: &str) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Error::Absent,
        kind => Error::Io(kind),
    })?;
    if !metadata.is_file() {
        return Err(Error::Unsupported);
    }
    if metadata.len() == 0 {
        return Err(Error::Uninitialized);
    }

    let mut header = [0; HEADER_LEN];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => Error::Malformed,
            kind => Error::Io(kind),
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
    if !metadata.len().is_multiple_of(page_size) {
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

/// Drops the message, because rusqlite adds the path to some of them.
fn sqlite_error(error: rusqlite::Error) -> Error {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Error::Busy,
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Error::Malformed,
        _ => Error::Sqlite(error.sqlite_extended_error_code()),
    }
}
