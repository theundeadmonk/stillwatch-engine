//! Recovers from the one kind of interruption that saving can leave behind.
//!
//! The only save there is fills at most three small rows, which fit in the pages
//! that a new database has. Its journal is therefore small and has a single header,
//! followed by the original pages. Anything else is refused before SQLite sees it,
//! because SQLite may follow a path in a journal, change the length of the database
//! or skip damaged records without an error. **A larger or longer save needs its
//! own review before this may recover from it.**

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use stillwatch_directory::{RecordedDirectory, open_recorded};

use crate::save::keep_journal;
use crate::{
    APPLICATION_ID, Checked, Error, Files, HEADER_LEN, USER_VERSION, check_contents,
    check_empty_journal, check_header, close, database_path, directory_error, file_error, open,
    open_files, read_header, schema, sqlite_error,
};

#[cfg(test)]
mod tests;

/// Limits the work of checking everything. Real files are far smaller.
const MAX_DATABASE_LEN: u64 = 64 << 20;
const MAX_JOURNAL_LEN: u64 = 1 << 20;

const PAGE_SIZE: u16 = 4096;
/// SQLite uses this on Windows, whatever the disk has. The header fills it.
const SECTOR_SIZE: usize = 512;
/// The number of a page, its contents and a checksum.
const RECORD_LEN: usize = 4 + PAGE_SIZE as usize + 4;
/// Starts the header once the records are on disk. A journal that names another
/// one, for a transaction over several databases, also ends with it.
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// What an interrupted save left in the journal.
#[derive(Debug, PartialEq, Eq)]
enum Leftover {
    Nothing,
    /// SQLite had not synced the journal yet, so it had not touched the database.
    Unsynced,
    /// The database may have been changed, and the journal undoes that.
    Synced,
}

/// Undoes a save that was interrupted, if the journal shows one, then checks the
/// whole database and that the journal is empty. Without an interrupted save,
/// this only checks.
///
/// This only recovers from a process that ended, or from a journal that Windows
/// could not empty, during [`record_enumeration_failure`]. An unfamiliar journal,
/// or a database whose length changed, is refused and left as it is. SQLite
/// itself restores the database. Neither file is ever replaced or deleted.
///
/// Success says nothing about which saves lasted. An earlier save that was
/// unconfirmed may have been kept or undone.
///
/// **After any error, the caller must stop using the database, even if the journal
/// is empty now and [`verify_existing`] would succeed.** Recovery may already have
/// changed the database or emptied the journal, and only this function finds
/// damage inside the tables. It checks everything again each time, so only its
/// success ends this. Do not call it in a loop.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
/// Only the service may call this, after checking its own token. Setup and
/// other elevated programs must not. No program calls it yet.
///
/// [`record_enumeration_failure`]: crate::record_enumeration_failure
/// [`verify_existing`]: crate::verify_existing
pub fn recover_existing() -> Result<(), Error> {
    recover_recorded(open_recorded())
}

/// Holds the lock until [`recover`] has closed everything.
pub fn recover_recorded(
    directory: Result<RecordedDirectory, stillwatch_directory::Error>,
) -> Result<(), Error> {
    let directory = directory.map_err(directory_error)?;
    recover(
        directory.path(),
        |file| directory.check_database(file),
        |file| directory.check_journal(file),
    )
}

/// `directory` has the same requirements as in [`create`](crate::create).
pub fn recover(
    directory: &str,
    check_database: impl Fn(&File) -> Checked,
    check_journal: impl Fn(&File) -> Checked,
) -> Result<(), Error> {
    let path = database_path(directory);
    let Files { database, journal } = open_files(
        &path,
        &check_database,
        |journal| check_journal(journal).map_err(directory_error),
        OpenOptions::new().write(true),
    )?;
    let pages = page_count(&database)?;
    let leftover = read_journal(&journal, pages)?;

    if leftover == Leftover::Synced {
        undo(&path)?;
        // As after a save, SQLite may not have been able to empty it.
        check_empty_journal(&journal, &check_journal)?;
    }
    check_all(&path, &database, pages)?;
    if leftover == Leftover::Unsynced {
        // SQLite ignores such a journal, so it would stay.
        journal
            .set_len(0)
            .and_then(|()| journal.sync_all())
            .map_err(file_error)?;
    }

    check_database(&database).map_err(directory_error)?;
    check_empty_journal(&journal, check_journal)
}

/// Checks the header and that the file has exactly the pages it mentions.
fn page_count(database: &File) -> Result<u32, Error> {
    let (header, length) = read_header(database)?;
    check_first_page(&header, length)
}

/// `length` is that of the whole database. Gives it in pages.
fn check_first_page(header: &[u8; HEADER_LEN], length: u64) -> Result<u32, Error> {
    check_header(header, length)?;
    if header[16..18] != PAGE_SIZE.to_be_bytes() || length > MAX_DATABASE_LEN {
        return Err(Error::Unsupported);
    }
    let pages = u32::from_be_bytes([header[28], header[29], header[30], header[31]]);
    if u64::from(pages) * u64::from(PAGE_SIZE) != length {
        return Err(Error::Malformed);
    }
    Ok(pages)
}

fn read_journal(mut journal: &File, pages: u32) -> Result<Leftover, Error> {
    let length = journal.metadata().map_err(file_error)?.len();
    if length == 0 {
        return Ok(Leftover::Nothing);
    }
    if length > MAX_JOURNAL_LEN {
        return Err(Error::SidecarPresent);
    }
    let mut bytes = Vec::new();
    journal.rewind().map_err(file_error)?;
    journal
        .take(length)
        .read_to_end(&mut bytes)
        .map_err(file_error)?;
    recognize(&bytes, pages).ok_or(Error::SidecarPresent)
}

/// Gives `None` unless the journal is exactly what an interrupted save leaves for
/// a database that still has its original number of `pages`.
///
/// This does not prove who wrote the journal. SQLite's checksum only covers a few
/// bytes of each page.
fn recognize(journal: &[u8], pages: u32) -> Option<Leftover> {
    let (header, records) = journal.split_first_chunk::<SECTOR_SIZE>()?;
    if header[16..20] != pages.to_be_bytes()
        || header[20..24] != (SECTOR_SIZE as u32).to_be_bytes()
        || header[24..28] != u32::from(PAGE_SIZE).to_be_bytes()
        || header[28..].iter().any(|&byte| byte != 0)
        || journal.ends_with(&JOURNAL_MAGIC)
    {
        return None;
    }
    // SQLite fills in the start only after it has synced the records. Until then
    // they can be incomplete, and nothing needs them.
    if header[..12] == [0; 12] {
        return Some(Leftover::Unsynced);
    }

    let (records, rest) = records.as_chunks::<RECORD_LEN>();
    let count = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let checksum_start = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    if !header.starts_with(&JOURNAL_MAGIC)
        || !(1..=pages).contains(&count)
        || records.len() != count as usize
        || !rest.is_empty()
    {
        return None;
    }
    let length = u64::from(pages) * u64::from(PAGE_SIZE);
    let mut numbers = BTreeSet::new();
    for record in records {
        let (number, record) = record.split_first_chunk()?;
        let (page, checksum) = record.split_last_chunk()?;
        let number = u32::from_be_bytes(*number);
        // SQLite adds up every 200th byte, counted back from the end.
        let sum = page
            .iter()
            .skip(usize::from(PAGE_SIZE % 200))
            .step_by(200)
            .fold(checksum_start, |sum, &byte| sum.wrapping_add(byte.into()));
        if !(1..=pages).contains(&number)
            || !numbers.insert(number)
            || sum != u32::from_be_bytes(*checksum)
            || (number == 1 && check_first_page(page.first_chunk()?, length).is_err())
        {
            return None;
        }
    }
    // Every save changes the counter in the first page.
    numbers.contains(&1).then_some(Leftover::Synced)
}

/// Lets SQLite restore the database from a journal that was recognized.
fn undo(path: &str) -> Result<(), Error> {
    let connection = open(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    // The first setting that reads the database makes SQLite do it.
    let result = keep_journal(&connection);
    result.and(close(connection))
}

/// Does what verifying does and also looks for damage, without changing anything.
fn check_all(path: &str, database: &File, pages: u32) -> Result<(), Error> {
    if page_count(database)? != pages {
        return Err(Error::Malformed);
    }
    let mut connection = open(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let result = connection
        .transaction()
        .map_err(sqlite_error)
        .and_then(|transaction| {
            check_contents(&transaction, APPLICATION_ID, USER_VERSION, schema::OBJECTS)?;
            match is_sound(&transaction).map_err(sqlite_error)? {
                true => Ok(()),
                false => Err(Error::Malformed),
            }
        });
    result.and(close(connection))
}

/// Checks every page and index, and the references between rows. A read-only
/// connection ignores the `CHECK` constraints, so this does not test them.
fn is_sound(connection: &Connection) -> rusqlite::Result<bool> {
    // This stops at the first problem, which is then the only row.
    let is_intact = connection.query_row("PRAGMA main.integrity_check(1)", (), |row| {
        Ok(row.get_ref(0)? == ValueRef::Text(b"ok"))
    })?;
    // Gives a row for each reference to something that does not exist.
    Ok(is_intact
        && !connection
            .prepare("PRAGMA main.foreign_key_check")?
            .exists(())?)
}
