//! Saves that listing the entries of one machine-wide source failed.

use std::fmt;
use std::fs::File;

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use stillwatch_directory::{RecordedDirectory, open_recorded};

use crate::{
    APPLICATION_ID, Checked, Error, USER_VERSION, begin_writing, check_contents,
    check_empty_journal, close, directory_error, open_existing, schema, sqlite_error,
};

#[cfg(test)]
mod tests;

/// The value of `PRAGMA synchronous` that means FULL.
const SYNCHRONOUS_FULL: i32 = 2;

/// Keeps what was confirmed before, along with the reasons to doubt it, and adds
/// that coverage is incomplete.
const SAVE: &str = "
    INSERT INTO main.scope(kind, sid, revision, attempted, outcome, error,
        has_gaps, uncertainty)
    VALUES (?1, '', ?2, ?3, 'enumeration', ?4, ?5, 1)
    ON CONFLICT(kind, sid) DO UPDATE SET
        revision = excluded.revision,
        attempted = excluded.attempted,
        outcome = excluded.outcome,
        key_failure = NULL,
        error = excluded.error,
        has_gaps = excluded.has_gaps,
        uncertainty = scope.uncertainty | excluded.uncertainty";

/// A place that `stillwatch-collector` reads for the whole machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachineSource {
    /// The 64-bit view of the registry.
    Registry64,
    /// The 32-bit view of the registry.
    Registry32,
    /// The products that Windows Installer has for the whole machine.
    WindowsInstaller,
}

impl MachineSource {
    fn kind(self) -> &'static str {
        match self {
            Self::Registry64 => "r64",
            Self::Registry32 => "r32",
            Self::WindowsInstaller => "machine",
        }
    }
}

/// A pass that ended because the next entry could not be listed, which the
/// collector reports as `Stop::Enumeration`. No other ending belongs here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnumerationFailure {
    pub source: MachineSource,
    /// The revision of this source that was current when the pass started, or 0
    /// if nothing was ever saved for it.
    pub expected_revision: i64,
    /// When the pass started, in units of 100 ns since the start of 1970 in UTC.
    /// It can be earlier than what is already saved, because clocks can go back.
    pub attempted: i64,
    /// Any code in `Stop::Enumeration`, including for an unusable answer.
    pub error: u32,
    /// The `has_gaps` of the pass. It is only about the entries given before the
    /// error, none of which are saved.
    pub has_gaps: bool,
}

/// Why a save was not confirmed. After any of these, the journal may not be
/// empty, which makes every later call fail with [`Error::SidecarPresent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveError {
    /// Another revision is current, so this save may be stale or a repetition.
    /// Nothing was saved. `current` is only for diagnosis, and is 0 if nothing
    /// was ever saved. Never repeat the save with it.
    Conflict { current: i64 },
    /// The save failed before it was committed.
    NotSaved(Error),
    /// Committing, closing the database afterwards or checking that the journal
    /// is empty again failed. The save may or may not last. Do not count it, and
    /// do not repeat it blindly.
    Unconfirmed(Error),
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict { current } => write!(f, "not saved: revision {current} is current"),
            Self::NotSaved(error) => write!(f, "not saved: {error}"),
            Self::Unconfirmed(error) => write!(f, "the save is unconfirmed: {error}"),
        }
    }
}

impl std::error::Error for SaveError {}

/// Saves that a pass over one machine-wide source failed, and gives the new
/// revision of that source.
///
/// This only changes the progress of that source. The entries and the last
/// confirmed list stay as they are, but are marked as uncertain. Success means
/// that SQLite committed the change and closed the database, and that the journal
/// was then the same file and empty. See the [limits](crate#limits) for losing
/// power.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
/// Only the service may call this, after checking its own token. Setup and
/// other elevated programs must not. **Nothing may call it in production until
/// there is a safe way to recover from a leftover journal and to handle
/// unconfirmed saves after a restart.**
pub fn record_enumeration_failure(failure: EnumerationFailure) -> Result<i64, SaveError> {
    save_recorded(open_recorded(), failure)
}

/// Holds the lock until [`save`] has closed everything.
pub fn save_recorded(
    directory: Result<RecordedDirectory, stillwatch_directory::Error>,
    failure: EnumerationFailure,
) -> Result<i64, SaveError> {
    let directory = directory
        .map_err(directory_error)
        .map_err(SaveError::NotSaved)?;
    save(
        directory.path(),
        |file| directory.check_database(file),
        |file| directory.check_journal(file),
        failure,
    )
}

/// `directory` has the same requirements as in [`create`](crate::create).
pub fn save(
    directory: &str,
    check_database: impl FnOnce(&File) -> Checked,
    check_journal: impl Fn(&File) -> Checked,
    failure: EnumerationFailure,
) -> Result<i64, SaveError> {
    let access = OpenFlags::SQLITE_OPEN_READ_WRITE;
    let (files, mut connection) = open_existing(directory, check_database, &check_journal, access)
        .map_err(SaveError::NotSaved)?;
    let result = keep_journal(&connection)
        .map_err(SaveError::NotSaved)
        .and_then(|()| commit(&mut connection, failure));
    let closed = close(connection);
    let revision = result?;
    // SQLite ignores it if Windows cannot empty the journal because a program has
    // mapped it into memory. The next connection would then undo the change.
    closed
        .and_then(|()| check_empty_journal(&files.journal, check_journal))
        .map_err(SaveError::Unconfirmed)?;
    Ok(revision)
}

/// Makes SQLite commit by emptying its rollback journal, never by deleting it, and
/// checks that it waits for the disk. Call this before anything else.
///
/// The order matters. Setting the journal mode is the first step that reads the
/// database, and until it is done SQLite would delete a journal it is finished
/// with. Exclusive locking makes it keep the file even then, and the size limit
/// makes it empty the file instead of only clearing the start.
pub fn keep_journal(connection: &Connection) -> Result<(), Error> {
    let locking_mode: String = connection
        .query_row("PRAGMA main.locking_mode = EXCLUSIVE", (), |row| row.get(0))
        .map_err(sqlite_error)?;
    if locking_mode != "exclusive" {
        return Err(Error::Sqlite(None));
    }
    let size_limit: i64 = connection
        .query_row("PRAGMA main.journal_size_limit = 0", (), |row| row.get(0))
        .map_err(sqlite_error)?;
    if size_limit != 0 {
        return Err(Error::Sqlite(None));
    }
    let journal_mode: String = connection
        .query_row("PRAGMA main.journal_mode = TRUNCATE", (), |row| row.get(0))
        .map_err(sqlite_error)?;
    if journal_mode != "truncate" {
        return Err(Error::Sqlite(None));
    }
    // This is only known once the schema has been read.
    let synchronous: i32 = connection
        .pragma_query_value(Some("main"), "synchronous", |row| row.get(0))
        .map_err(sqlite_error)?;
    if synchronous != SYNCHRONOUS_FULL {
        return Err(Error::Sqlite(None));
    }
    Ok(())
}

fn commit(connection: &mut Connection, failure: EnumerationFailure) -> Result<i64, SaveError> {
    // Dropping this rolls it back. An error from that would change nothing here,
    // because the save is not committed either way.
    let transaction = begin_writing(connection).map_err(SaveError::NotSaved)?;
    let revision = stage(&transaction, failure)?;
    #[cfg(test)]
    tests::before_commit(&transaction);
    // SQLite can change the file and then fail to empty the journal. The next
    // connection would undo the change, even though this one seems to be done.
    transaction
        .commit()
        .map_err(|error| SaveError::Unconfirmed(sqlite_error(error)))?;
    Ok(revision)
}

/// Checks and changes the database inside the caller's transaction.
fn stage(transaction: &Connection, failure: EnumerationFailure) -> Result<i64, SaveError> {
    let current = current_revision(transaction, failure.source).map_err(SaveError::NotSaved)?;
    if current != failure.expected_revision {
        return Err(SaveError::Conflict { current });
    }
    write(transaction, failure, current).map_err(SaveError::NotSaved)
}

fn current_revision(transaction: &Connection, source: MachineSource) -> Result<i64, Error> {
    check_contents(transaction, APPLICATION_ID, USER_VERSION, schema::OBJECTS)?;
    let revision = transaction
        .query_row(
            "SELECT revision FROM main.scope WHERE kind = ?1 AND sid = ''",
            [source.kind()],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_error)?
        .unwrap_or(0);
    if revision < 0 {
        return Err(Error::Malformed);
    }
    Ok(revision)
}

fn write(
    transaction: &Connection,
    failure: EnumerationFailure,
    current: i64,
) -> Result<i64, Error> {
    // No real database gets this far.
    let revision = current.checked_add(1).ok_or(Error::Malformed)?;
    let changed = transaction
        .execute(
            SAVE,
            (
                failure.source.kind(),
                revision,
                failure.attempted,
                failure.error,
                failure.has_gaps,
            ),
        )
        .map_err(sqlite_error)?;
    if changed != 1 {
        return Err(Error::Malformed);
    }
    Ok(revision)
}
