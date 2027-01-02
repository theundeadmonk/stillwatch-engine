//! Lets a pass save its failure only after a recovery, and only once.

use std::fs::File;

use stillwatch_directory::{RecordedDirectory, open_recorded};

use crate::recover::recover_recorded;
use crate::save::{Request, current_revision, save_recorded};
use crate::{Checked, EnumerationFailure, Error, MachineSource, SaveError, directory_error, read};

#[cfg(test)]
mod tests;

/// Undoes a save that was interrupted, if the journal shows one, then checks the
/// whole database and that the journal is empty. Without an interrupted save or
/// surplus pages, this only checks. Success allows one pass to begin.
///
/// This only recovers from a process that ended, or from a file that Windows could
/// not shorten, during a save or an earlier recovery. An unfamiliar journal, or one
/// that does not fit the database, is refused and both files are left as they are.
/// SQLite itself restores the database. Neither file is ever replaced or deleted.
///
/// If the file is longer than the database in it, and that passes every check,
/// **the surplus pages are cut off**. SQLite can leave them when it undoes a save,
/// but anything that was added to the end of the file looks the same. This cannot
/// be undone. While another program has the file mapped into memory, it fails with
/// [`Error::Io`].
///
/// Success says nothing about which saves lasted. An earlier save that was
/// unconfirmed may have been kept or undone. Discard everything from before this
/// call, as described in [starting over](crate#starting-over).
///
/// **After any error, the caller must stop using the database, even if the journal
/// is empty now and [`verify_existing`] would succeed.** Once SQLite has started to
/// undo a save, there is no way back, so an error can leave changed files. Only this
/// function finds surplus pages and damage inside the tables. It checks everything
/// again each time, so only its success ends this. Do not call it in a loop.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
/// Only the service may call this, after checking its own token. Setup and
/// other elevated programs must not. No program calls it yet.
///
/// [`verify_existing`]: crate::verify_existing
pub fn recover_existing() -> Result<Recovered, Error> {
    recover_recorded(open_recorded()).map(Recovered)
}

/// Allows one pass to begin. Only a successful [`recover_existing`] or a confirmed
/// save gives one.
///
/// This holds no lock and no open file, and does not notice later changes.
// Copying or creating this elsewhere would allow passes without a recovery.
#[derive(Debug)]
#[must_use = "without it, the next pass needs another recovery"]
pub struct Recovered(());

impl Recovered {
    /// Call this just before a new pass starts to read `source`. It reads which
    /// revision of that source is current, without changing anything.
    ///
    /// This makes the same checks as [`verify_existing`](crate::verify_existing),
    /// but does not look for damage like [`recover_existing`]. A revision that
    /// cannot be continued is [`Error::Malformed`]. After any error, start over
    /// with [`recover_existing`].
    ///
    /// The caller must meet the [caller obligations](crate#caller-obligations).
    /// Only the service may call this, after checking its own token.
    pub fn begin(self, source: MachineSource) -> Result<MachinePass, Error> {
        begin_recorded(open_recorded(), source)
    }
}

/// A pass over one source that can save, once, that it failed.
///
/// If the pass ends in any other way, drop this. There is nothing to save then, and
/// the next pass needs another [`recover_existing`].
///
/// This holds no lock and no open file.
// Copying this would allow a save to be repeated.
#[derive(Debug)]
#[must_use = "without it, the pass cannot save its failure"]
pub struct MachinePass {
    source: MachineSource,
    revision: i64,
}

impl MachinePass {
    /// Saves that this pass failed. `failure` must come from the pass that started
    /// after [`Recovered::begin`], never from an earlier one.
    ///
    /// This only changes the progress of its source. The entries and the last
    /// confirmed list stay as they are, but are marked as uncertain. Success means
    /// that SQLite committed the change and closed the database, and that the
    /// journal was then the same file and empty. See the [limits](crate#limits) for
    /// losing power. Another pass can then begin.
    ///
    /// After any error, discard `failure` and start over with [`recover_existing`].
    ///
    /// The caller must meet the [caller obligations](crate#caller-obligations).
    /// Only the service may call this, after checking its own token. Setup and
    /// other elevated programs must not. No program calls it yet.
    pub fn record_enumeration_failure(
        self,
        failure: EnumerationFailure,
    ) -> Result<Recovered, SaveError> {
        self.record(failure, |request| save_recorded(open_recorded(), request))
    }

    pub(crate) fn record(
        self,
        failure: EnumerationFailure,
        save: impl FnOnce(Request) -> Result<i64, SaveError>,
    ) -> Result<Recovered, SaveError> {
        let request = Request {
            source: self.source,
            expected_revision: self.revision,
            failure,
        };
        save(request).map(|_| Recovered(()))
    }
}

/// Holds the lock until [`begin`] has closed everything.
pub fn begin_recorded(
    directory: Result<RecordedDirectory, stillwatch_directory::Error>,
    source: MachineSource,
) -> Result<MachinePass, Error> {
    let directory = directory.map_err(directory_error)?;
    begin(
        directory.path(),
        |file| directory.check_database(file),
        |file| directory.check_journal(file),
        source,
    )
}

/// `directory` has the same requirements as in [`create`](crate::create).
pub fn begin(
    directory: &str,
    check_database: impl FnOnce(&File) -> Checked,
    check_journal: impl FnOnce(&File) -> Checked,
    source: MachineSource,
) -> Result<MachinePass, Error> {
    let revision = read(directory, check_database, check_journal, |connection| {
        current_revision(connection, source)
    })?;
    if revision == i64::MAX {
        // The pass could never save anything.
        return Err(Error::Malformed);
    }
    Ok(MachinePass { source, revision })
}
