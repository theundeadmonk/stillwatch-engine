//! The databases are in ordinary temporary directories, as explained in
//! `src/tests.rs`. The journals come from SQLite, and some are then damaged.

use std::cell::Cell;
use std::fs;
use std::sync::LazyLock;

use stillwatch_directory::Error as DirectoryError;

use super::{JOURNAL_MAGIC, MAX_PAGES, RECORD_LEN, SECTOR_SIZE, bytes, number, recover};
use crate::save::Request;
use crate::save::tests::{map, map_file, save_mapped};
use crate::tests::{FIRST_FAILURE, Fixture, altered_database, snapshot};
use crate::{EnumerationFailure, Error, MachineSource, begin_writing};

const PAGE: usize = 4096;

/// The files of one save, before it and when it was interrupted.
struct Interrupted {
    before: Vec<u8>,
    database: Vec<u8>,
    journal: Vec<u8>,
}

fn read(fixture: &Fixture) -> (Vec<u8>, Vec<u8>) {
    let database = fs::read(fixture.database()).expect("read database");
    (database, fs::read(fixture.journal()).expect("read journal"))
}

fn write(fixture: &Fixture, database: &[u8], journal: &[u8]) {
    fs::write(fixture.database(), database).expect("write database");
    fs::write(fixture.journal(), journal).expect("write journal");
}

/// A save whose journal Windows could not empty.
static SYNCED: LazyLock<Interrupted> = LazyLock::new(|| {
    let fixture = Fixture::new("recover-synced");
    fixture.create().expect("create database");
    let (before, _) = read(&fixture);
    drop(save_mapped(&fixture));
    let (database, journal) = read(&fixture);
    Interrupted {
        before,
        database,
        journal,
    }
});

/// What a process leaves if it ends during a save, before SQLite syncs the
/// journal.
static UNSYNCED: LazyLock<Interrupted> = LazyLock::new(|| {
    let fixture = Fixture::new("recover-unsynced");
    fixture.create().expect("create database");
    let (before, _) = read(&fixture);
    let mut connection = fixture.open();
    let transaction = begin_writing(&mut connection).expect("begin");
    transaction
        .execute_batch(
            "INSERT INTO scope(kind, sid, revision, attempted, outcome, error, has_gaps,
                uncertainty)
             VALUES ('r64', '', 1, 100, 'enumeration', 5, 0, 1)",
        )
        .expect("change database");
    let (database, journal) = read(&fixture);
    drop(transaction);
    connection.close().expect("close database");
    assert!(journal.len() > SECTOR_SIZE, "has a record");
    assert!(database == before, "not written yet");
    Interrupted {
        before,
        database,
        journal,
    }
});

/// A large transaction that made the database longer, and whose journal Windows
/// could not empty. No program makes one yet. Another source was saved before.
static GROWN: LazyLock<Interrupted> = LazyLock::new(|| {
    let fixture = Fixture::new("recover-grown");
    fixture.create().expect("create database");
    let other = Request {
        source: MachineSource::WindowsInstaller,
        ..FIRST_FAILURE
    };
    assert_eq!(fixture.save(other), Ok(1));
    let open = || {
        let connection = fixture.open();
        // Otherwise SQLite writes changes early, with another header in the journal.
        connection
            .execute_batch("PRAGMA cache_spill = OFF")
            .expect("keep changes in memory");
        connection
    };
    let connection = open();
    connection
        .execute_batch(
            "BEGIN;
             INSERT INTO scope(kind, sid, revision, confirmed, confirmed_at, attempted,
                outcome, has_gaps, uncertainty)
             VALUES ('r32', '', 1, 1, 100, 100, 'ok', 0, 0);
             WITH RECURSIVE entry(id) AS
                (SELECT 1 UNION ALL SELECT id + 1 FROM entry WHERE id < 400)
             INSERT INTO registration(id, kind, sid, name, key_status, observed)
                SELECT id, 'r32', '', CAST(printf('%08d', id) AS BLOB), 'ok', 100
                FROM entry;
             INSERT INTO reg_value(entry, slot, status, observed, confirmed_at, type, raw)
                SELECT id, 0, 'data', 100, 100, 1, zeroblob(3000) FROM registration;
             COMMIT;",
        )
        .expect("save entries");
    connection.close().expect("close database");
    let (before, journal) = read(&fixture);
    assert!(journal.is_empty());

    let mut connection = open();
    let transaction = begin_writing(&mut connection).expect("begin");
    transaction
        .execute_batch(
            "UPDATE scope SET revision = 2, confirmed = 2 WHERE kind = 'r32';
             UPDATE reg_value SET raw = CAST(printf('%03000d', entry) AS BLOB);
             INSERT INTO reg_value(entry, slot, status, observed, confirmed_at, type, raw)
                SELECT id, 1, 'data', 200, 200, 1, zeroblob(3000) FROM registration
                WHERE id <= 20;",
        )
        .expect("change entries");
    let mapping = map(&transaction);
    transaction.commit().expect("commit");
    connection.close().expect("close database");
    drop(mapping);
    let (database, journal) = read(&fixture);
    assert!(database.len() >= before.len() + 10 * PAGE, "grew");
    assert!(journal.len() > 1 << 20, "large journal");
    Interrupted {
        before,
        database,
        journal,
    }
});

/// Damages the last page, the root of a table that no save changes.
fn damaged(database: &[u8]) -> Vec<u8> {
    let mut database = database.to_vec();
    let last = database.len() - PAGE;
    database[last..].fill(0xff);
    database
}

/// The database must have these bytes and an empty journal, and be usable.
fn assert_recovered(fixture: &Fixture, expected: &[u8], name: &str) {
    assert_eq!(snapshot(&fixture.0).len(), 2, "{name}");
    let (database, journal) = read(fixture);
    assert!(database == expected, "{name}: database");
    assert!(journal.is_empty(), "{name}: journal");
    assert_eq!(fixture.verify(), Ok(()), "{name}");
    assert_eq!(fixture.save(FIRST_FAILURE), Ok(1), "{name}");
}

#[track_caller]
fn assert_refused(fixture: &Fixture, expected: Error, name: &str) {
    let before = snapshot(&fixture.0);
    assert_eq!(fixture.recover(), Err(expected), "{name}");
    assert!(snapshot(&fixture.0) == before, "{name}: files changed");
}

#[test]
fn a_mapped_journal_is_recovered_once_it_is_released() {
    let fixture = Fixture::new("recover-mapped");
    fixture.create().expect("create database");
    let (before, _) = read(&fixture);
    let mapping = save_mapped(&fixture);
    let (changed, journal) = read(&fixture);
    assert!(changed != before);

    // SQLite restores the database, but again cannot empty the journal.
    assert_eq!(fixture.recover(), Err(Error::SidecarPresent));
    assert!(read(&fixture) == (before.clone(), journal));
    drop(mapping);
    assert_eq!(fixture.recover(), Ok(()));
    assert_recovered(&fixture, &before, "released");
}

#[test]
fn a_partly_written_database_is_restored() {
    let fixture = Fixture::new("recover-partial");
    let save = &*SYNCED;
    let changed: Vec<_> = (0..save.before.len())
        .step_by(PAGE)
        .filter(|&page| save.before[page..][..PAGE] != save.database[page..][..PAGE])
        .collect();
    assert_eq!(changed.len(), 2, "the first page and a table");

    let cases: [(&str, &[usize]); 4] = [
        ("before", &[]),
        ("only the first page", &changed[..1]),
        ("only the table", &changed[1..]),
        ("after", &changed),
    ];
    for (name, written) in cases {
        let mut database = save.before.clone();
        for &page in written {
            database[page..][..PAGE].copy_from_slice(&save.database[page..][..PAGE]);
        }
        write(&fixture, &database, &save.journal);
        assert_eq!(fixture.recover(), Ok(()), "{name}");
        assert_recovered(&fixture, &save.before, name);
    }
}

/// The start of one database, then the rest of another, cut to `length`.
fn mixed(start: &[u8], rest: &[u8], length: usize) -> Vec<u8> {
    [start, &rest[start.len()..length]].concat()
}

#[test]
fn a_save_that_added_pages_is_undone() {
    let fixture = Fixture::new("recover-added");
    let Interrupted {
        before,
        database: after,
        journal,
    } = &*GROWN;
    let (old, new) = (before.len(), after.len());
    let half = old / PAGE / 2 * PAGE;
    for (name, database) in [
        ("nothing written", before.clone()),
        ("first page written", mixed(&after[..PAGE], before, old)),
        ("half written", mixed(&after[..half], before, old)),
        ("some pages added", after[..old + 3 * PAGE].to_vec()),
        ("all written", after.clone()),
        // SQLite was interrupted while it undid the save.
        ("shortened", after[..old].to_vec()),
        ("half restored", mixed(&before[..half], after, old)),
        // It could not shorten the database, and the journal is still there.
        ("half restored, surplus", mixed(&before[..half], after, new)),
        ("restored, surplus", mixed(before, after, new)),
    ] {
        write(&fixture, &database, journal);
        assert_eq!(fixture.recover(), Ok(()), "{name}");
        assert_recovered(&fixture, before, name);
    }
}

#[test]
fn surplus_pages_are_removed_once_the_database_is_released() {
    let fixture = Fixture::new("recover-surplus");
    let save = &*GROWN;
    write(&fixture, &save.database, &save.journal);
    let mapping = map_file(fixture.database());

    // SQLite undoes the save, but cannot shorten the database. Nor can recovery.
    for attempt in ["first", "again"] {
        let result = fixture.recover();
        assert!(matches!(result, Err(Error::Io(_))), "{attempt}: {result:?}");
        let (database, journal) = read(&fixture);
        let (restored, surplus) = database.split_at(save.before.len());
        assert!(restored == save.before, "{attempt}");
        assert!(surplus == &save.database[restored.len()..], "{attempt}");
        assert!(journal.is_empty(), "{attempt}");
    }
    drop(mapping);
    assert_eq!(fixture.recover(), Ok(()));
    assert_recovered(&fixture, &save.before, "released");
}

#[test]
fn surplus_pages_of_another_file_are_kept() {
    let fixture = Fixture::new("recover-other");
    let mut database = GROWN.before.clone();
    database.extend([0; PAGE]);
    write(&fixture, &database, b"");
    let checks = Cell::new(0);
    let replaced_later = |_: &fs::File| match checks.replace(checks.get() + 1) {
        0 => Ok(()),
        _ => Err(DirectoryError::FileMismatch),
    };
    let result = recover(fixture.path(), replaced_later, |_| Ok(()));
    assert_eq!(result, Err(Error::ReplacedFile));
    assert!(read(&fixture) == (database, Vec::new()));
}

#[test]
fn a_save_that_does_not_fit_the_database_is_refused_unchanged() {
    let fixture = Fixture::new("recover-unrelated");
    let save = &*GROWN;
    let old = save.before.len();
    let counter = number(&save.before, 24);
    assert_eq!(number(&save.database, 24), counter + 1);
    let with_counter = |counter| {
        let mut database = save.database.clone();
        set(&mut database, 24, counter);
        set(&mut database, 92, counter);
        database
    };
    let with_count = |pages| {
        let mut database = save.database[..old].to_vec();
        set(&mut database, 28, pages);
        database
    };
    let mut without_count = save.database.clone();
    set(&mut without_count, 92, counter);
    let original_pages = (old / PAGE) as u32;
    for (name, database, expected) in [
        ("same counter", with_counter(counter), Error::SidecarPresent),
        (
            "later counter",
            with_counter(counter + 2),
            Error::SidecarPresent,
        ),
        (
            "counts fewer pages",
            with_count(original_pages - 1),
            Error::SidecarPresent,
        ),
        (
            "cut",
            save.database[..old - PAGE].to_vec(),
            Error::SidecarPresent,
        ),
        (
            "counts too many pages",
            with_count(MAX_PAGES + 1),
            Error::Malformed,
        ),
        ("count is not valid", without_count, Error::Malformed),
    ] {
        write(&fixture, &database, &save.journal);
        assert_refused(&fixture, expected, name);
    }

    // SQLite would restore everything before this record, then stop silently.
    let mut journal = save.journal.clone();
    let last = journal.len() - RECORD_LEN;
    journal[last + 4 + 96] ^= 1;
    write(&fixture, &save.database, &journal);
    assert_refused(&fixture, Error::SidecarPresent, "damaged last record");
}

#[test]
fn an_unsynced_journal_is_emptied() {
    let fixture = Fixture::new("recover-emptied");
    let save = &*UNSYNCED;
    for (name, length) in [
        ("whole", save.journal.len()),
        ("partial record", SECTOR_SIZE + 100),
        ("only the header", SECTOR_SIZE),
    ] {
        write(&fixture, &save.database, &save.journal[..length]);
        assert_eq!(fixture.recover(), Ok(()), "{name}");
        assert_recovered(&fixture, &save.before, name);
    }
}

#[test]
fn a_clean_database_is_only_checked() {
    let fixture = Fixture::new("recover-clean");
    fixture.create().expect("create database");
    assert_eq!(fixture.save(FIRST_FAILURE), Ok(1));
    let before = snapshot(&fixture.0);
    assert_eq!(fixture.recover(), Ok(()));
    assert!(snapshot(&fixture.0) == before);
}

#[test]
fn a_damaged_database_is_refused_unchanged() {
    let fixture = Fixture::new("recover-damaged");
    let without_scope = altered_database(
        "recover-reference",
        "PRAGMA foreign_keys = OFF;
         INSERT INTO registration(kind, sid, name, key_status, observed)
         VALUES ('r64', '', x'6100', 'ok', 100)",
    );
    let other_schema = altered_database("recover-schema", "DROP TABLE discovery");
    for (name, mut database) in [
        ("page", damaged(&UNSYNCED.database)),
        ("reference", without_scope),
        ("schema", other_schema),
    ] {
        for journal in [&[][..], &UNSYNCED.journal] {
            write(&fixture, &database, journal);
            assert_refused(&fixture, Error::Malformed, name);
        }
        // Surplus pages are only removed from a sound database.
        database.extend([0; PAGE]);
        write(&fixture, &database, b"");
        assert_refused(&fixture, Error::Malformed, name);
    }
}

#[test]
fn damage_is_still_found_after_the_journal_is_gone() {
    let fixture = Fixture::new("recover-again");
    write(&fixture, &damaged(&SYNCED.database), &SYNCED.journal);

    assert_eq!(fixture.recover(), Err(Error::Malformed));
    assert!(read(&fixture) == (damaged(&SYNCED.before), Vec::new()));
    // This is why a caller must stop, whatever verification says.
    assert_eq!(fixture.verify(), Ok(()));
    assert_refused(&fixture, Error::Malformed, "again");
}

/// Changes a copy of a journal.
type Change = fn(&mut Vec<u8>);

fn set(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..][..4].copy_from_slice(&value.to_be_bytes());
}

/// Makes SQLite consult another file, unless it is refused before that.
fn name_super_journal(journal: &mut Vec<u8>) {
    let name = b"canary";
    let checksum = name.iter().map(|&byte| u32::from(byte)).sum::<u32>();
    journal.extend([0; 4]);
    journal.extend(name);
    journal.extend((name.len() as u32).to_be_bytes());
    journal.extend(checksum.to_be_bytes());
    journal.extend(JOURNAL_MAGIC);
}

#[test]
fn unrecognized_journals_are_refused_unchanged() {
    const FIRST: usize = SECTOR_SIZE;
    const SECOND: usize = FIRST + RECORD_LEN;
    let synced_cases: [(&str, Change); 24] = [
        ("one zero", |journal| *journal = vec![0]),
        ("short header", |journal| journal.truncate(SECTOR_SIZE - 1)),
        ("short record", |journal| {
            journal.pop();
        }),
        ("missing record", |journal| journal.truncate(SECOND)),
        ("extra byte", |journal| journal.push(0)),
        ("unknown start", |journal| journal[7] ^= 1),
        ("start without the magic", |journal| journal[..8].fill(0)),
        ("no records", |journal| {
            set(journal, 8, 0);
            journal.truncate(SECTOR_SIZE);
        }),
        ("unknown number of records", |journal| {
            set(journal, 8, u32::MAX)
        }),
        ("other checksum start", |journal| journal[15] ^= 1),
        ("fewer original pages", |journal| set(journal, 16, 10)),
        ("more original pages", |journal| set(journal, 16, 12)),
        ("other sector size", |journal| set(journal, 20, 4096)),
        ("other page size", |journal| set(journal, 24, 1024)),
        ("padding", |journal| journal[SECTOR_SIZE - 1] = 1),
        ("changed page", |journal| journal[SECOND + 4 + 96] ^= 1),
        ("page 0", |journal| set(journal, FIRST, 0)),
        ("page after the end", |journal| set(journal, FIRST, 12)),
        ("repeated page", |journal| {
            set(journal, 8, 3);
            journal.extend_from_within(FIRST..SECOND);
        }),
        ("no first page", |journal| {
            assert_eq!(journal[SECOND..][..4], [0, 0, 0, 1]);
            set(journal, 8, 1);
            journal.truncate(SECOND);
        }),
        // The checksum does not cover this byte.
        ("first page of another length", |journal| {
            set(journal, SECOND + 4 + 28, 12)
        }),
        // SQLite would ignore the count in it.
        ("first page without a valid count", |journal| {
            journal[SECOND + 4 + 95] ^= 1
        }),
        // As if SQLite had written changes before the end of the transaction.
        ("second header", |journal| {
            journal.resize(journal.len().next_multiple_of(SECTOR_SIZE), 0);
            journal.extend_from_within(..SECTOR_SIZE);
        }),
        ("super-journal", name_super_journal),
    ];
    let unsynced_cases: [(&str, Change); 4] = [
        ("unsynced, too large", |journal| {
            journal.resize(SECTOR_SIZE + 11 * RECORD_LEN + 1, 0)
        }),
        ("unsynced, other length", |journal| set(journal, 16, 12)),
        ("unsynced, padding", |journal| journal[28] = 1),
        ("unsynced, super-journal", name_super_journal),
    ];

    let fixture = Fixture::new("recover-refused");
    assert_eq!(SYNCED.before.len(), 11 * PAGE);
    fs::write(fixture.0.join("canary"), b"canary").expect("write canary");
    for (save, cases) in [(&*SYNCED, &synced_cases[..]), (&*UNSYNCED, &unsynced_cases)] {
        for (name, change) in cases {
            let mut journal = save.journal.clone();
            change(&mut journal);
            write(&fixture, &save.database, &journal);
            assert_refused(&fixture, Error::SidecarPresent, name);
        }
    }
}

#[test]
fn a_database_of_another_length_is_refused_unchanged() {
    let fixture = Fixture::new("recover-length");
    let save = &*SYNCED;
    let pages = (save.before.len() / PAGE) as u32;
    let resized = |length: usize, pages: u32| {
        let mut database = save.database.clone();
        database.resize(length, 0);
        set(&mut database, 28, pages);
        database
    };
    let whole = save.before.len();
    for (name, database, expected) in [
        (
            "longer than counted",
            resized(whole + PAGE, pages),
            Error::SidecarPresent,
        ),
        (
            "partly grown",
            resized(whole + 100, pages),
            Error::Malformed,
        ),
        ("cut", resized(whole - PAGE, pages), Error::Malformed),
    ] {
        write(&fixture, &database, &save.journal);
        assert_refused(&fixture, expected, name);
    }

    // SQLite had not started to change the database when it left this journal.
    let mut database = UNSYNCED.database.clone();
    database.extend([0; PAGE]);
    write(&fixture, &database, &UNSYNCED.journal);
    assert_refused(&fixture, Error::SidecarPresent, "unsynced, surplus");

    // Without a journal, nothing explains missing pages.
    write(&fixture, &resized(whole, pages + 1), b"");
    assert_refused(&fixture, Error::Malformed, "no journal, pages missing");

    // Nothing writes the new part, so this is quick.
    let length = bytes(MAX_PAGES + 1);
    write(
        &fixture,
        &resized(whole, (length / PAGE as u64) as u32),
        b"",
    );
    fs::OpenOptions::new()
        .write(true)
        .open(fixture.database())
        .and_then(|file| file.set_len(length))
        .expect("extend database");
    assert_eq!(fixture.recover(), Err(Error::Unsupported));
}

#[test]
fn other_files_are_refused_before_and_after() {
    let fixture = Fixture::new("recover-checks");
    let save = &*SYNCED;
    write(&fixture, &save.database, &save.journal);
    let before = snapshot(&fixture.0);
    let mismatch = |_: &fs::File| Err(DirectoryError::FileMismatch);
    let refused = Err(Error::ReplacedFile);
    let path = fixture.path();
    assert_eq!(recover(path, mismatch, |_| Ok(())), refused);
    assert_eq!(recover(path, |_| Ok(()), mismatch), refused);
    assert!(snapshot(&fixture.0) == before);

    let checks = Cell::new(0);
    let changes_later = |_: &fs::File| match checks.replace(checks.get() + 1) {
        0 => Ok(()),
        _ => Err(DirectoryError::FileNotProtected),
    };
    let unprotected = Err(Error::UnprotectedFile);
    assert_eq!(recover(path, changes_later, |_| Ok(())), unprotected);
    assert!(read(&fixture) == (save.before.clone(), Vec::new()));
}

/// Recovery allows for added pages, but this save has none of the limits that adding
/// many would need, described in `src/recover.rs`.
#[test]
fn saving_never_makes_the_database_larger() {
    let fixture = Fixture::new("recover-growth");
    fixture.create().expect("create database");
    let length = read(&fixture).0.len();
    for expected_revision in [0, i64::MAX - 1] {
        for source in [
            MachineSource::Registry64,
            MachineSource::Registry32,
            MachineSource::WindowsInstaller,
        ] {
            let request = Request {
                source,
                expected_revision,
                failure: EnumerationFailure {
                    attempted: i64::MIN,
                    error: u32::MAX,
                    has_gaps: true,
                },
            };
            assert_eq!(fixture.save(request), Ok(expected_revision + 1));
            assert_eq!(read(&fixture).0.len(), length, "{source:?}");
        }
        // The largest values that there is room for.
        fixture
            .open()
            .execute("UPDATE scope SET revision = ?1", [i64::MAX - 1])
            .expect("raise revisions");
    }
}
