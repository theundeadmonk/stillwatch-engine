//! The failures here are made up. The databases are in ordinary temporary
//! directories, as explained in `src/tests.rs`.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use rusqlite::types::Value;
use rusqlite::{Connection, ffi};
use stillwatch_directory::Error as DirectoryError;

use super::{EnumerationFailure, MachineSource, Request, SaveError, keep_journal, save, stage};
use crate::tests::{FIRST_FAILURE, Fixture, altered_database, snapshot};
use crate::{Error, begin_writing};

const TABLES: [&str; 6] = [
    "discovery",
    "scope",
    "registration",
    "reg_value",
    "product",
    "msi_property",
];

pub const MACHINE_SCOPE: &str = "SELECT kind, sid, revision, confirmed, confirmed_at,
    attempted, outcome, key_failure, error, has_gaps, uncertainty
    FROM scope WHERE sid = '' ORDER BY kind";

pub const FIRST_ATTEMPT: EnumerationFailure = EnumerationFailure {
    attempted: 100,
    error: 5,
    has_gaps: false,
};

/// Gets in the way of this connection's journal until the result is dropped.
type Obstruct = fn(&Connection) -> Box<dyn Any>;

thread_local! {
    /// What happens to the journal of this thread's next save.
    static OBSTRUCT: Cell<Option<Obstruct>> = const { Cell::new(None) };
    static OBSTRUCTION: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
}

/// Called by every save inside its transaction, after the change.
pub fn before_commit(connection: &Connection) {
    if let Some(obstruct) = OBSTRUCT.take() {
        OBSTRUCTION.set(Some(obstruct(connection)));
    }
}

fn journal_path(connection: &Connection) -> String {
    format!("{}-journal", connection.path().expect("database path"))
}

/// SQLite can no longer write to the journal, so the commit fails.
fn lock(connection: &Connection) -> Box<dyn Any> {
    // This writes the journal, then the changed pages of the database.
    connection.cache_flush().expect("flush changes");
    let journal = OpenOptions::new()
        .read(true)
        .write(true)
        .open(journal_path(connection))
        .expect("open journal");
    journal.lock().expect("lock journal");
    Box::new(journal)
}

/// Windows refuses to shorten a file that any process has mapped into memory.
const MAP_SCRIPT: &str = "
    $ErrorActionPreference = 'Stop'
    $file = [IO.File]::Open($env:STILLWATCH_TEST_MAP, 'Open', 'Read', 'ReadWrite')
    $map = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile($file,
        [NullString]::Value, 0, 'Read',
        [IO.MemoryMappedFiles.MemoryMappedFileSecurity]$null, 'None', $true)
    $view = $map.CreateViewAccessor(0, 0, 'Read')
    [Console]::WriteLine('MAPPED')
    [void][Console]::ReadLine()";

/// A process that keeps a file mapped until this is dropped.
struct Mapping(Child);

impl Drop for Mapping {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// SQLite can no longer empty the journal, but commits without an error.
pub fn map(connection: &Connection) -> Box<dyn Any> {
    map_file(journal_path(connection))
}

/// Maps the file until the result is dropped. This needs unsafe code, so it is left
/// to PowerShell.
pub fn map_file(path: impl AsRef<OsStr>) -> Box<dyn Any> {
    let windows = env::var("SystemRoot").expect("find Windows");
    let powershell = format!("{windows}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    let mut mapping = Mapping(
        Command::new(powershell)
            .args(["-NoProfile", "-NonInteractive", "-Command", MAP_SCRIPT])
            .env("STILLWATCH_TEST_MAP", path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start PowerShell"),
    );
    let mut line = String::new();
    BufReader::new(mapping.0.stdout.take().expect("output"))
        .read_line(&mut line)
        .expect("wait for mapping");
    assert_eq!(line.trim_end(), "MAPPED");
    Box::new(mapping)
}

/// Saves while the journal is mapped, and gives the mapping.
pub fn save_mapped(fixture: &Fixture) -> Box<dyn Any> {
    save_obstructed(fixture, map, Error::SidecarPresent)
}

/// Saves while the journal is mapped, then releases it.
pub fn save_while_mapped(fixture: &Fixture, request: Request) -> Result<i64, SaveError> {
    OBSTRUCT.set(Some(map));
    let result = fixture.save(request);
    drop(OBSTRUCTION.take().expect("obstruction"));
    result
}

/// Saves, but the last check of the journal fails.
pub fn save_then_fail_check(fixture: &Fixture, request: Request) -> Result<i64, SaveError> {
    let is_first = Cell::new(true);
    let check_journal = |_: &fs::File| match is_first.replace(false) {
        true => Ok(()),
        false => Err(DirectoryError::FileNotProtected),
    };
    save(fixture.path(), |_| Ok(()), check_journal, request)
}

/// The save must be unconfirmed because of `expected`.
fn save_obstructed(fixture: &Fixture, obstruct: Obstruct, expected: Error) -> Box<dyn Any> {
    OBSTRUCT.set(Some(obstruct));
    let unconfirmed = Err(SaveError::Unconfirmed(expected));
    assert_eq!(fixture.save(FIRST_FAILURE), unconfirmed);
    OBSTRUCTION.take().expect("obstruction")
}

pub fn rows(connection: &Connection, sql: &str) -> Vec<Vec<Value>> {
    let mut statement = connection.prepare(sql).expect("prepare query");
    let columns = statement.column_count();
    statement
        .query_map((), |row| (0..columns).map(|index| row.get(index)).collect())
        .and_then(Iterator::collect)
        .expect("read rows")
}

/// A machine scope without a key failure, in the order of [`MACHINE_SCOPE`].
pub fn scope(
    kind: &str,
    revision: i64,
    confirmed: Option<(i64, i64)>,
    (attempted, error, has_gaps): (i64, i64, i64),
    uncertainty: i64,
) -> Vec<Value> {
    vec![
        kind.to_owned().into(),
        String::new().into(),
        revision.into(),
        confirmed.map(|(revision, _)| revision).into(),
        confirmed.map(|(_, time)| time).into(),
        attempted.into(),
        "enumeration".to_owned().into(),
        Value::Null,
        error.into(),
        has_gaps.into(),
        uncertainty.into(),
    ]
}

#[test]
fn first_failures_are_saved_for_each_source() {
    let fixture = Fixture::new("save-first");
    fixture.create().expect("create database");
    for (source, attempted, error, has_gaps) in [
        (MachineSource::Registry64, -1, u32::MAX, true),
        (MachineSource::Registry32, 200, 5, false),
        (MachineSource::WindowsInstaller, 300, 1610, true),
    ] {
        let request = Request {
            source,
            expected_revision: 0,
            failure: EnumerationFailure {
                attempted,
                error,
                has_gaps,
            },
        };
        assert_eq!(fixture.save(request), Ok(1), "{source:?}");
    }

    assert_eq!(fixture.verify(), Ok(()));
    assert_eq!(fs::read(fixture.journal()).expect("read journal"), b"");
    let expected = [
        scope("machine", 1, None, (300, 1610, 1), 1),
        scope("r32", 1, None, (200, 5, 0), 1),
        scope("r64", 1, None, (-1, i64::from(u32::MAX), 1), 1),
    ];
    assert_eq!(rows(&fixture.open(), MACHINE_SCOPE), expected);
}

#[test]
fn a_failure_keeps_everything_known_before() {
    let fixture = Fixture::new("save-known");
    fixture.create().expect("create database");
    let connection = fixture.open();
    connection
        .execute_batch(
            "INSERT INTO discovery(source, revision, observed, profiles, loaded, comparison)
             VALUES ('reg', 1, 100, 'ok', 'ok', 'ok');
             INSERT INTO scope(kind, sid, revision, confirmed, confirmed_at, attempted,
                outcome, key_failure, error, has_gaps, uncertainty) VALUES
                ('r64', '', 7, 5, 100, 120, 'uninstall', 'windows', 5, 0, 12),
                ('r32', '', 3, 3, 100, 100, 'ok', NULL, NULL, 0, 0),
                ('machine', '', 2, 2, 100, 100, 'ok', NULL, NULL, 0, 0);
             INSERT INTO scope(kind, sid, discovery_revision, origin, access, revision,
                outcome, uncertainty)
             VALUES ('user', 'S-1-5-21-1-2-3-1001', 1, 'both', 'ok', 0, 'unread', 1);
             INSERT INTO registration(id, kind, sid, name, key_status, observed,
                missing_since, last_listed_at) VALUES
                (1, 'r64', '', x'6100', 'ok', 100, NULL, NULL),
                (2, 'r64', '', x'6200', 'ok', 100, 5, 90);
             INSERT INTO reg_value(entry, slot, status, observed, confirmed_at, type, raw)
                SELECT id, 0, 'data', 100, 100, 1, x'6100' FROM registration;
             INSERT INTO product(id, kind, sid, code, observed)
             VALUES (1, 'machine', '', '{ABCDEF01-ABCD-1234-ABCD-012345678901}', 100);
             INSERT INTO msi_property(entry, slot, status, observed, confirmed_at, raw)
             VALUES (1, 0, 'text', 100, 100, x'3500');",
        )
        .expect("insert rows");
    let others = || {
        let connection = fixture.open();
        TABLES.map(|table| {
            let filter = match table {
                "scope" => " WHERE kind <> 'r64'",
                _ => "",
            };
            rows(&connection, &format!("SELECT * FROM {table}{filter}"))
        })
    };
    connection.close().expect("close database");
    let before = others();
    assert!(before.iter().all(|rows| !rows.is_empty()));

    // The clock went back to before the last confirmed list.
    let request = Request {
        source: MachineSource::Registry64,
        expected_revision: 7,
        failure: EnumerationFailure {
            attempted: 50,
            error: 234,
            has_gaps: true,
        },
    };
    assert_eq!(fixture.save(request), Ok(8));

    assert_eq!(others(), before);
    let saved = rows(&fixture.open(), MACHINE_SCOPE);
    let expected = scope("r64", 8, Some((5, 100)), (50, 234, 1), 13);
    assert_eq!(saved.last(), Some(&expected));
}

#[test]
fn only_the_expected_revision_is_replaced() {
    let fixture = Fixture::new("save-order");
    fixture.create().expect("create database");
    let save = |expected_revision| {
        fixture.save(Request {
            expected_revision,
            ..FIRST_FAILURE
        })
    };
    let assert_conflicts = |expected: &[i64], current| {
        let before = snapshot(&fixture.0);
        for &revision in expected {
            let conflict = Err(SaveError::Conflict { current });
            assert_eq!(save(revision), conflict, "{revision} after {current}");
        }
        assert_eq!(snapshot(&fixture.0), before, "files after {current}");
    };

    assert_conflicts(&[-1, 1], 0);
    assert_eq!(save(0), Ok(1));
    assert_conflicts(&[0, 2], 1);
    assert_eq!(save(1), Ok(2));
    assert_conflicts(&[1], 2);

    // A scope that was never read has a row, but no revision yet.
    fixture
        .open()
        .execute_batch(
            "UPDATE scope SET revision = 0, attempted = NULL, outcome = 'unread',
                error = NULL, has_gaps = NULL",
        )
        .expect("reset scope");
    assert_eq!(save(0), Ok(1));
}

#[test]
fn unusable_progress_is_refused_unchanged() {
    let fixture = Fixture::new("save-unusable");
    let constraint = Error::Sqlite(Some(ffi::SQLITE_CONSTRAINT_CHECK));
    for (revision, uncertainty, expected) in [
        (i64::MAX, 0, Error::Malformed),
        (-1, 0, Error::Malformed),
        // This fails in the statement that saves, so it is rolled back.
        (1, 256, constraint),
    ] {
        let bytes = altered_database(
            "save-unusable-altered",
            &format!(
                "PRAGMA ignore_check_constraints = ON;
                 INSERT INTO scope(kind, sid, revision, attempted, outcome, has_gaps,
                    uncertainty)
                 VALUES ('r64', '', {revision}, 100, 'ok', 0, {uncertainty})"
            ),
        );
        fixture.write(&bytes);
        let before = snapshot(&fixture.0);
        let request = Request {
            expected_revision: revision,
            ..FIRST_FAILURE
        };
        let refused = Err(SaveError::NotSaved(expected));
        assert_eq!(fixture.save(request), refused, "{revision}, {uncertainty}");
        assert_eq!(snapshot(&fixture.0), before, "{revision}, {uncertainty}");
    }
}

#[test]
fn a_staged_failure_is_rolled_back_without_a_commit() {
    let fixture = Fixture::new("save-rollback");
    fixture.create().expect("create database");
    let before = snapshot(&fixture.0);

    let mut connection = fixture.open();
    let transaction = begin_writing(&mut connection).expect("begin");
    assert_eq!(stage(&transaction, FIRST_FAILURE), Ok(1));
    assert_eq!(rows(&transaction, MACHINE_SCOPE).len(), 1);
    assert!(snapshot(&fixture.0) != before, "journal");
    drop(transaction);
    connection.close().expect("close database");

    assert_eq!(snapshot(&fixture.0), before);
}

#[test]
fn a_save_that_leaves_its_journal_is_unconfirmed() {
    let cases: [(&str, Obstruct, Error); 2] = [
        ("locked", lock, Error::Sqlite(Some(ffi::SQLITE_IOERR_WRITE))),
        // SQLite commits and closes without an error. Only the check of the
        // journal after that notices.
        ("mapped", map, Error::SidecarPresent),
    ];
    for (name, obstruct, expected) in cases {
        let fixture = Fixture::new(&format!("save-{name}"));
        fixture.create().expect("create database");
        let before = snapshot(&fixture.0);

        drop(save_obstructed(&fixture, obstruct, expected));

        let after = snapshot(&fixture.0);
        assert_eq!(after.len(), before.len(), "{name}");
        for (file, bytes) in &before {
            assert!(after[file] != *bytes, "{name}: unchanged {file:?}");
        }
        fixture.assert_refused(Error::SidecarPresent, name);
        assert_eq!(snapshot(&fixture.0), after, "{name}");

        // The database was changed, but the journal undoes that.
        let connection = Connection::open(fixture.database()).expect("open database");
        assert!(rows(&connection, MACHINE_SCOPE).is_empty(), "{name}");
        connection.close().expect("close database");
        let database = fixture.database();
        let restored = fs::read(&database).expect("read database");
        assert!(restored == before[database.file_name().expect("name")]);
    }
}

#[test]
fn a_journal_that_fails_its_last_check_is_unconfirmed() {
    let fixture = Fixture::new("save-check");
    fixture.create().expect("create database");
    let result = save_then_fail_check(&fixture, FIRST_FAILURE);
    let unconfirmed = Err(SaveError::Unconfirmed(Error::UnprotectedFile));
    assert_eq!(result, unconfirmed);
    // It was saved this time, but the caller could not know.
    let repeated = Err(SaveError::Conflict { current: 1 });
    assert_eq!(fixture.save(FIRST_FAILURE), repeated);
}

#[test]
fn saving_needs_a_kept_journal_and_full_sync() {
    let fixture = Fixture::new("save-settings");
    fixture.create().expect("create database");
    let connection = fixture.open();
    for (pragma, expected) in [
        ("locking_mode", Value::from("exclusive".to_owned())),
        ("journal_size_limit", 0.into()),
        ("journal_mode", "truncate".to_owned().into()),
        ("synchronous", 2.into()),
    ] {
        let actual = rows(&connection, &format!("PRAGMA main.{pragma}"));
        assert_eq!(actual, [[expected]], "{pragma}");
    }

    connection
        .execute_batch("PRAGMA synchronous = NORMAL")
        .expect("change setting");
    assert_eq!(keep_journal(&connection), Err(Error::Sqlite(None)));
}
