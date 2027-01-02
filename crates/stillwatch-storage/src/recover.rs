//! Recovers from the one kind of interruption that saving can leave behind.
//!
//! A save is one transaction whose journal has a single header, followed by the
//! original pages. It may add pages to the database, but never removes any.
//! Anything else is refused before SQLite sees it, because SQLite may follow a path
//! in a journal, cut off the database or skip damaged records without an error.
//!
//! A save that changes many pages must therefore turn off `cache_spill`, or SQLite
//! writes more headers, and keep the database within [`MAX_PAGES`]. **The only save
//! there is changes a few small rows. A larger one needs its own review.**
//!
//! # Length
//!
//! The header of the database counts its pages, and the file can differ from that.
//! It is shorter if a save ended while it added pages, or if undoing one ended just
//! after SQLite had shortened the file. It is longer if the file was mapped into
//! memory when SQLite undid a save, because Windows then refuses to shorten it and
//! SQLite ignores that. SQLite does not use the surplus pages, but the next save
//! would record the wrong length in its journal. They are therefore removed, but
//! only once everything before them has passed every check.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::mem;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use stillwatch_directory::RecordedDirectory;

use crate::save::keep_journal;
use crate::{
    APPLICATION_ID, Checked, Error, Files, HEADER_LEN, USER_VERSION, check_contents,
    check_empty_journal, check_header, close, database_path, directory_error, file_error, open,
    open_file, open_files, read_header, schema, sqlite_error,
};

#[cfg(test)]
mod tests;

/// A new database has this many, and nothing ever removes any.
const MIN_PAGES: u32 = 11;
/// 64 MiB. Limits the work of checking everything. Real files are far smaller.
const MAX_PAGES: u32 = 16384;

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
    /// The database may have been changed, and the journal undoes that. It had this
    /// many pages before.
    Synced {
        pages: u32,
    },
}

/// The start of a supported database and its length in pages.
#[derive(PartialEq, Eq)]
struct Extent {
    header: [u8; HEADER_LEN],
    /// As counted in the header. SQLite goes by this.
    counted: u32,
    /// In the file.
    actual: u32,
}

impl Extent {
    fn read(database: &File) -> Result<Self, Error> {
        let (header, length) = read_header(database)?;
        Self::new(header, length)
    }

    /// `length` is that of the whole file.
    fn new(header: [u8; HEADER_LEN], length: u64) -> Result<Self, Error> {
        check_header(&header, length)?;
        if header[16..18] != PAGE_SIZE.to_be_bytes() || length > bytes(MAX_PAGES) {
            return Err(Error::Unsupported);
        }
        let counted = number(&header, 28);
        let actual = (length / u64::from(PAGE_SIZE)) as u32;
        // SQLite ignores its count of pages unless these two agree.
        if header[24..28] != header[92..96]
            || !(MIN_PAGES..=MAX_PAGES).contains(&counted)
            || actual < MIN_PAGES
        {
            return Err(Error::Malformed);
        }
        Ok(Self {
            header,
            counted,
            actual,
        })
    }

    /// Whether interrupting a save, or SQLite while it undid that save, can leave
    /// this. `original` is from before the save.
    fn can_follow(&self, original: &Self) -> bool {
        // Every save adds 1 to the change counter. SQLite writes the first page
        // before it adds any, so until that page is restored the header counts all
        // of them. After that only surplus pages can follow, if Windows refused to
        // shorten the file.
        let next = number(&original.header, 24).wrapping_add(1);
        self.actual >= original.actual
            && (self.header == original.header
                || (number(&self.header, 24) == next && self.actual <= self.counted))
    }
}

/// The length of this many pages.
fn bytes(pages: u32) -> u64 {
    u64::from(pages) * u64::from(PAGE_SIZE)
}

/// The big-endian number at `offset`, which must leave room for it.
fn number(bytes: &[u8], offset: usize) -> u32 {
    let bytes = &bytes[offset..];
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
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
    let found = Extent::read(&database)?;
    let leftover = read_journal(&journal, &found)?;

    let pages = match leftover {
        Leftover::Nothing | Leftover::Unsynced => found.counted,
        Leftover::Synced { pages } => {
            undo(&path)?;
            // As after a save, SQLite may not have been able to empty it.
            check_empty_journal(&journal, &check_journal)?;
            pages
        }
    };
    let checked = check_all(&path, &database, pages)?;
    if leftover == Leftover::Unsynced {
        // SQLite ignores such a journal, so it would stay.
        journal
            .set_len(0)
            .and_then(|()| journal.sync_all())
            .map_err(file_error)?;
    } else if checked.actual > pages {
        check_empty_journal(&journal, &check_journal)?;
        remove_surplus(&path, &checked, &check_database)?;
        let trimmed = Extent::read(&database)?;
        if trimmed.header != checked.header || trimmed.actual != pages {
            return Err(Error::Malformed);
        }
    }

    check_database(&database).map_err(directory_error)?;
    check_empty_journal(&journal, check_journal)
}

/// Refuses the journal unless it is exactly what an interrupted save leaves for a
/// database that is now like `database`.
///
/// This does not prove who wrote either file, or that they belong together.
/// SQLite's checksum only covers a few bytes of each page.
fn read_journal(mut journal: &File, database: &Extent) -> Result<Leftover, Error> {
    const REFUSED: Error = Error::SidecarPresent;
    let length = journal.metadata().map_err(file_error)?.len();
    if length == 0 {
        return Ok(Leftover::Nothing);
    }

    let mut header = [0; SECTOR_SIZE];
    journal.rewind().map_err(file_error)?;
    read_part(journal, &mut header)?;
    let mut end = [0; JOURNAL_MAGIC.len()];
    journal
        .seek(SeekFrom::End(-(end.len() as i64)))
        .map_err(file_error)?;
    read_part(journal, &mut end)?;

    let pages = number(&header, 16);
    let length_with = |records: u32| SECTOR_SIZE as u64 + u64::from(records) * RECORD_LEN as u64;
    if !(MIN_PAGES..=MAX_PAGES).contains(&pages)
        || number(&header, 20) != SECTOR_SIZE as u32
        || number(&header, 24) != u32::from(PAGE_SIZE)
        || header[28..].iter().any(|&byte| byte != 0)
        || end == JOURNAL_MAGIC
        // Each page is saved at most once. This limits everything below.
        || length > length_with(pages)
    {
        return Err(REFUSED);
    }
    // SQLite fills in the start only after it has synced the records. Until then
    // they can be incomplete, and nothing needs them.
    if header[..12] == [0; 12] {
        return match database.counted == pages && database.actual == pages {
            true => Ok(Leftover::Unsynced),
            false => Err(REFUSED),
        };
    }

    let count = number(&header, 8);
    if !header.starts_with(&JOURNAL_MAGIC)
        || !(1..=pages).contains(&count)
        || length != length_with(count)
    {
        return Err(REFUSED);
    }
    let mut original = None;
    let mut seen = vec![false; pages as usize];
    let mut record = [0; RECORD_LEN];
    journal
        .seek(SeekFrom::Start(SECTOR_SIZE as u64))
        .map_err(file_error)?;
    for _ in 0..count {
        read_part(journal, &mut record)?;
        let page_number = number(&record, 0);
        let page = &record[4..RECORD_LEN - 4];
        let is_new = (page_number as usize)
            .checked_sub(1)
            .and_then(|index| seen.get_mut(index))
            .is_some_and(|seen| !mem::replace(seen, true));
        if !is_new || checksum(number(&header, 12), page) != number(&record, RECORD_LEN - 4) {
            return Err(REFUSED);
        }
        if page_number == 1 {
            let header = *page.first_chunk().ok_or(REFUSED)?;
            original = Some(Extent::new(header, bytes(pages)).map_err(|_| REFUSED)?);
        }
    }
    // Every save changes the counter in the first page, so that is always there.
    match original {
        Some(original) if original.counted == pages && database.can_follow(&original) => {
            Ok(Leftover::Synced { pages })
        }
        _ => Err(REFUSED),
    }
}

/// SQLite adds every 200th byte, counted back from the end, to a random start.
fn checksum(start: u32, page: &[u8]) -> u32 {
    page.iter()
        .skip(usize::from(PAGE_SIZE % 200))
        .step_by(200)
        .fold(start, |sum, &byte| sum.wrapping_add(byte.into()))
}

/// A journal that ends too early is refused like any other.
fn read_part(mut journal: &File, part: &mut [u8]) -> Result<(), Error> {
    journal
        .read_exact(part)
        .map_err(|error| match error.kind() {
            ErrorKind::UnexpectedEof => Error::SidecarPresent,
            _ => file_error(error),
        })
}

/// Lets SQLite restore the database from a journal that was recognized.
fn undo(path: &str) -> Result<(), Error> {
    let connection = open(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    // The first setting that reads the database makes SQLite do it.
    let result = keep_journal(&connection);
    result.and(close(connection))
}

/// Does what verifying does and also looks for damage, without changing anything.
/// The database must have this many `pages`, but the file can have surplus ones.
fn check_all(path: &str, database: &File, pages: u32) -> Result<Extent, Error> {
    let extent = Extent::read(database)?;
    if extent.counted != pages || extent.actual < pages {
        return Err(Error::Malformed);
    }
    let mut connection = open(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let result = connection
        .transaction()
        .map_err(sqlite_error)
        .and_then(|transaction| {
            check_contents(&transaction, APPLICATION_ID, USER_VERSION, schema::OBJECTS)?;
            match is_sound(&transaction, pages).map_err(sqlite_error)? {
                true => Ok(()),
                false => Err(Error::Malformed),
            }
        });
    result.and(close(connection))?;
    Ok(extent)
}

/// Shortens the file to the pages that the database has. Only for a database that
/// is still as it was when it passed [`check_all`], beside an empty journal.
fn remove_surplus(
    path: &str,
    checked: &Extent,
    check_database: impl Fn(&File) -> Checked,
) -> Result<(), Error> {
    // Nothing else here needs to write to it directly.
    let database = open_file(path, OpenOptions::new().write(true))?;
    check_database(&database).map_err(directory_error)?;
    if Extent::read(&database)? != *checked {
        return Err(Error::Malformed);
    }
    database
        .set_len(bytes(checked.counted))
        .and_then(|()| database.sync_all())
        .map_err(file_error)
}

/// Checks that SQLite uses this many `pages`, every page and index, and the
/// references between rows. A read-only connection ignores the `CHECK`
/// constraints, so this does not test them.
fn is_sound(connection: &Connection, pages: u32) -> rusqlite::Result<bool> {
    let used: u32 = connection.query_row("PRAGMA main.page_count", (), |row| row.get(0))?;
    // This stops at the first problem, which is then the only row.
    let is_intact = connection.query_row("PRAGMA main.integrity_check(1)", (), |row| {
        Ok(row.get_ref(0)? == ValueRef::Text(b"ok"))
    })?;
    // Gives a row for each reference to something that does not exist.
    Ok(used == pages
        && is_intact
        && !connection
            .prepare("PRAGMA main.foreign_key_check")?
            .exists(())?)
}
