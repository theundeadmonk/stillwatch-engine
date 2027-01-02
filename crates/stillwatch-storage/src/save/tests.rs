//! The failures here are made up. The databases are in ordinary temporary
//! directories, as explained in `src/tests.rs`.

use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;

use rusqlite::types::Value;
use rusqlite::{Connection, ffi};

use super::{EnumerationFailure, MachineSource, SaveError, check_durability, stage};
use crate::tests::{FIRST_FAILURE, Fixture, altered_database, snapshot};
use crate::{Error, FILE_SHARE_READ, FILE_SHARE_WRITE, begin_writing};

const TABLES: [&str; 6] = [
    "discovery",
    "scope",
    "registration",
    "reg_value",
    "product",
    "msi_property",
];

const MACHINE_SCOPE: &str = "SELECT kind, sid, revision, confirmed, confirmed_at,
    attempted, outcome, key_failure, error, has_gaps, uncertainty
    FROM scope WHERE sid = '' ORDER BY kind";

thread_local! {
    /// Whether this thread's next save finds its journal held open.
    static HOLD_JOURNAL: Cell<bool> = const { Cell::new(false) };
    static HELD_JOURNAL: RefCell<Option<File>> = const { RefCell::new(None) };
}

/// Called by every save inside its transaction, after the change.
pub fn before_commit(connection: &Connection) {
    if HOLD_JOURNAL.take() {
        let journal = format!("{}-journal", connection.path().expect("database path"));
        // Without delete sharing, SQLite cannot delete the journal.
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(journal)
            .expect("hold journal");
        HELD_JOURNAL.set(Some(held));
    }
}

fn rows(connection: &Connection, sql: &str) -> Vec<Vec<Value>> {
    let mut statement = connection.prepare(sql).expect("prepare query");
    let columns = statement.column_count();
    statement
        .query_map((), |row| (0..columns).map(|index| row.get(index)).collect())
        .and_then(Iterator::collect)
        .expect("read rows")
}

/// A machine scope without a key failure, in the order of [`MACHINE_SCOPE`].
fn scope(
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
        let failure = EnumerationFailure {
            source,
            expected_revision: 0,
            attempted,
            error,
            has_gaps,
        };
        assert_eq!(fixture.save(failure), Ok(1), "{source:?}");
    }

    assert_eq!(fixture.verify(), Ok(()));
    assert_eq!(snapshot(&fixture.0).len(), 1, "no journal");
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
    let failure = EnumerationFailure {
        source: MachineSource::Registry64,
        expected_revision: 7,
        attempted: 50,
        error: 234,
        has_gaps: true,
    };
    assert_eq!(fixture.save(failure), Ok(8));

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
        fixture.save(EnumerationFailure {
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
        fs::write(fixture.database(), bytes).expect("write database");
        let before = snapshot(&fixture.0);
        let failure = EnumerationFailure {
            expected_revision: revision,
            ..FIRST_FAILURE
        };
        let refused = Err(SaveError::NotSaved(expected));
        assert_eq!(fixture.save(failure), refused, "{revision}, {uncertainty}");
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
    assert_eq!(snapshot(&fixture.0).len(), 2, "journal");
    drop(transaction);
    connection.close().expect("close database");

    assert_eq!(snapshot(&fixture.0), before);
}

#[test]
fn a_commit_that_keeps_its_journal_is_unconfirmed() {
    let fixture = Fixture::new("save-unconfirmed");
    fixture.create().expect("create database");
    let before = snapshot(&fixture.0);

    HOLD_JOURNAL.set(true);
    let failed = Error::Sqlite(Some(ffi::SQLITE_IOERR_DELETE));
    let unconfirmed = Err(SaveError::Unconfirmed(failed));
    assert_eq!(fixture.save(FIRST_FAILURE), unconfirmed);
    drop(HELD_JOURNAL.take().expect("held journal"));

    // The database was changed, but the journal would undo that.
    let after = snapshot(&fixture.0);
    assert_eq!(after.len(), 2, "journal");
    for (name, bytes) in &before {
        assert!(after[name] != *bytes, "changed database");
    }

    let refused = Err(SaveError::NotSaved(Error::SidecarPresent));
    assert_eq!(fixture.save(FIRST_FAILURE), refused);
    assert_eq!(fixture.verify(), Err(Error::SidecarPresent));
    assert_eq!(snapshot(&fixture.0), after);
}

#[test]
fn saving_needs_a_rollback_journal_and_full_sync() {
    let fixture = Fixture::new("save-settings");
    fixture.create().expect("create database");
    for (setting, expected) in [
        ("", Ok(())),
        ("PRAGMA synchronous = NORMAL", Err(Error::Sqlite(None))),
        ("PRAGMA journal_mode = MEMORY", Err(Error::Sqlite(None))),
    ] {
        let connection = fixture.open();
        connection.execute_batch(setting).expect("change setting");
        assert_eq!(check_durability(&connection), expected, "{setting}");
    }
}
