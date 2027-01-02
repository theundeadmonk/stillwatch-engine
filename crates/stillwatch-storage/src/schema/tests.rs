//! The rows here are made up. They show what the tables can hold and what they
//! refuse, not how anything will be saved.

use std::fs;

use rusqlite::{Connection, ffi};

use crate::Error;
use crate::tests::{Fixture, altered_database, snapshot};

const CHECK: i32 = ffi::SQLITE_CONSTRAINT_CHECK;
const FOREIGN_KEY: i32 = ffi::SQLITE_CONSTRAINT_FOREIGNKEY;
const NOT_NULL: i32 = ffi::SQLITE_CONSTRAINT_NOTNULL;
const PRIMARY_KEY: i32 = ffi::SQLITE_CONSTRAINT_PRIMARYKEY;
const UNIQUE: i32 = ffi::SQLITE_CONSTRAINT_UNIQUE;

/// Names in both registry views, of two users and with an unpaired surrogate,
/// and one product code in all three contexts.
const ROWS: &str = "
    INSERT INTO discovery(source, revision, observed, profiles, profiles_key,
        profiles_error, loaded, watch_error, comparison, comparison_error) VALUES
        ('reg', 1, 100, 'open', 'windows', 5, 'changed', 5, 'unguarded', 5),
        ('msi', 1, 100, 'windows', NULL, 5, 'ok', NULL, 'busy', NULL);
    INSERT INTO scope(kind, sid, revision, confirmed, confirmed_at, attempted,
        outcome, has_gaps, uncertainty) VALUES
        ('r64', '', 1, 1, 100, 100, 'ok', 0, 0),
        ('r32', '', 1, 1, 100, 100, 'ok', 0, 0),
        ('machine', '', 1, 1, 100, 100, 'ok', 0, 0);
    INSERT INTO scope(kind, sid, discovery_revision, origin, access,
        access_error, revision, outcome, uncertainty) VALUES
        ('user', 'S-1-5-21-1-2-3-1001', 1, 'both', 'ok', NULL, 0, 'unread', 1),
        ('user', 'S-1-5-21-1-2-3-1002', 1, 'loaded', 'denied', NULL, 0, 'unread', 1),
        ('managed', 'S-1-5-21-1-2-3-1001', 1, 'profiles', 'windows', 5, 0, 'unread', 1),
        ('unmanaged', 'S-1-5-21-1-2-3-1001', 1, 'both', 'ok', NULL, 0, 'unread', 1);
    INSERT INTO registration(id, kind, sid, name, key_status, observed) VALUES
        (1, 'r64', '', x'6100', 'ok', 100),
        (2, 'r32', '', x'6100', 'ok', 100),
        (3, 'user', 'S-1-5-21-1-2-3-1001', x'6100', 'ok', 100),
        (4, 'user', 'S-1-5-21-1-2-3-1002', x'6100', 'ok', 100),
        (5, 'r64', '', x'00D8', 'ok', 100);
    INSERT INTO reg_value(entry, slot, status, observed, confirmed_at, type, raw)
        SELECT id, 0, 'data', 100, 100, 1, x'123456' FROM registration;
    INSERT INTO product(id, kind, sid, code, observed) VALUES
        (1, 'machine', '', '{ABCDEF01-ABCD-1234-ABCD-012345678901}', 100),
        (2, 'managed', 'S-1-5-21-1-2-3-1001',
            '{ABCDEF01-ABCD-1234-ABCD-012345678901}', 100),
        (3, 'unmanaged', 'S-1-5-21-1-2-3-1001',
            '{abcdef01-abcd-1234-abcd-012345678901}', 100);
    INSERT INTO msi_property(entry, slot, status, observed, confirmed_at, raw)
        SELECT id, 0, 'text', 100, 100, x'3500' FROM product;
";

/// A new database with [`ROWS`], opened for writing as the crate opens it.
fn filled(name: &str) -> (Fixture, Connection) {
    let fixture = Fixture::new(name);
    fixture.create().expect("create database");
    let connection = fixture.open();
    connection.execute_batch(ROWS).expect("insert rows");
    (fixture, connection)
}

fn assert_accepted(connection: &Connection, statements: &[&str]) {
    for sql in statements {
        let changed = connection.execute(sql, ());
        assert!(matches!(changed, Ok(1..)), "{sql}: {changed:?}");
    }
}

/// Each statement must fail for this reason and not for another.
fn assert_refused(connection: &Connection, constraint: i32, statements: &[&str]) {
    for sql in statements {
        let error = connection.execute(sql, ()).expect_err(sql);
        let code = error.sqlite_extended_error_code();
        assert_eq!(code, Some(constraint), "{sql}: {error}");
    }
}

fn count(connection: &Connection, table: &str) -> i64 {
    connection
        .query_row(&format!("SELECT count(*) FROM {table}"), (), |row| {
            row.get(0)
        })
        .expect("count rows")
}

#[test]
fn a_new_database_has_only_empty_tables() {
    let fixture = Fixture::new("tables");
    fixture.create().expect("create database");
    let connection = fixture.open();

    let names: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .and_then(|mut statement| statement.query_map((), |row| row.get(0))?.collect())
        .expect("list tables");
    let expected = [
        "discovery",
        "msi_property",
        "product",
        "reg_value",
        "registration",
        "scope",
    ];
    assert_eq!(names, expected);
    for table in names {
        assert_eq!(count(&connection, &table), 0, "{table}");
    }
}

#[test]
fn a_filled_database_is_accepted_unchanged() {
    let (fixture, connection) = filled("filled");
    connection.close().expect("close database");
    let before = snapshot(&fixture.0);

    assert_eq!(fixture.verify(), Ok(()));
    assert_eq!(snapshot(&fixture.0), before);
}

#[test]
fn any_other_schema_is_refused_unchanged() {
    // SQLite normally protects its schema table.
    let edit = |sql: &str| format!("PRAGMA writable_schema = ON; {sql}");
    let cases = [
        ("missing table", "DROP TABLE discovery".to_owned()),
        ("extra table", "CREATE TABLE extra (value)".to_owned()),
        (
            "extra index",
            "CREATE INDEX extra ON product(observed)".to_owned(),
        ),
        ("extra view", "CREATE VIEW extra AS SELECT 1".to_owned()),
        (
            "extra trigger",
            "CREATE TRIGGER extra DELETE ON scope BEGIN SELECT 1; END".to_owned(),
        ),
        (
            "other constraint",
            edit(
                "UPDATE sqlite_schema SET sql = replace(sql, 'AND 255', 'AND 256')
                  WHERE name = 'scope'",
            ),
        ),
        (
            "other collation",
            edit(
                "UPDATE sqlite_schema SET sql = replace(sql, 'NOCASE', 'BINARY')
                  WHERE name = 'product'",
            ),
        ),
        (
            "other spacing",
            edit("UPDATE sqlite_schema SET sql = sql || ' ' WHERE name = 'scope'"),
        ),
        (
            "missing index",
            edit("DELETE FROM sqlite_schema WHERE name = 'sqlite_autoindex_product_1'"),
        ),
        (
            "table listed twice",
            edit("INSERT INTO sqlite_schema SELECT * FROM sqlite_schema WHERE name = 'scope'"),
        ),
    ];

    let valid = altered_database("schema-valid", "");
    let fixture = Fixture::new("schema");
    for (name, sql) in cases {
        let bytes = altered_database("schema-altered", &sql);
        assert!(bytes != valid, "{name} changes the file");
        fs::write(fixture.database(), bytes).expect("write database");
        let before = snapshot(&fixture.0);
        assert_eq!(fixture.verify(), Err(Error::Malformed), "{name}");
        assert_eq!(snapshot(&fixture.0), before, "files for {name}");
    }
}

#[test]
fn identities_are_separate_for_each_scope() {
    let (_fixture, connection) = filled("identities");
    assert_refused(
        &connection,
        PRIMARY_KEY,
        &[
            "INSERT INTO discovery SELECT * FROM discovery WHERE source = 'msi'",
            "INSERT INTO scope SELECT * FROM scope WHERE kind = 'machine'",
            "INSERT INTO scope SELECT * FROM scope WHERE kind = 'managed'",
            "INSERT INTO reg_value SELECT * FROM reg_value WHERE entry = 1",
            "INSERT INTO msi_property SELECT * FROM msi_property WHERE entry = 1",
        ],
    );
    assert_refused(
        &connection,
        UNIQUE,
        &[
            "INSERT INTO registration(kind, sid, name, key_status, observed)
             SELECT kind, sid, name, 'denied', 200 FROM registration WHERE id = 3",
            "INSERT INTO product(kind, sid, code, observed)
             SELECT kind, sid, lower(code), 200 FROM product WHERE id = 1",
        ],
    );
    assert_refused(
        &connection,
        NOT_NULL,
        &[
            "UPDATE scope SET sid = NULL WHERE kind = 'r64'",
            "UPDATE registration SET sid = NULL WHERE id = 1",
            "UPDATE product SET sid = NULL WHERE id = 1",
        ],
    );
    assert_refused(
        &connection,
        CHECK,
        &[
            // A user without a SID, a machine with one, and malformed ones.
            "UPDATE scope SET sid = '' WHERE kind = 'managed'",
            "UPDATE scope SET sid = 'S-1' WHERE kind = 'r64'",
            "UPDATE scope SET sid = 'S-1' || char(0) WHERE kind = 'managed'",
            "UPDATE scope SET sid = 'S-1-é' WHERE kind = 'managed'",
            "UPDATE scope SET sid = printf('%053d', 0) WHERE kind = 'managed'",
            "UPDATE scope SET kind = 'other' WHERE kind = 'managed'",
            "UPDATE registration SET kind = 'machine' WHERE id = 1",
            "UPDATE registration SET name = x'' WHERE id = 1",
            "UPDATE registration SET name = x'610062' WHERE id = 1",
            "UPDATE product SET kind = 'user' WHERE id = 2",
            "UPDATE product SET code = code || char(0) WHERE id = 1",
            "UPDATE product SET code = trim(code, '{}') WHERE id = 1",
        ],
    );
}

#[test]
fn progress_and_failures_have_consistent_details() {
    let (_fixture, connection) = filled("progress");
    assert_refused(
        &connection,
        CHECK,
        &[
            "UPDATE discovery SET profiles_key = NULL WHERE source = 'reg'",
            "UPDATE discovery SET profiles_error = NULL WHERE source = 'msi'",
            "UPDATE discovery SET loaded = 'other' WHERE source = 'msi'",
            "UPDATE discovery SET watch_error = 4294967296 WHERE source = 'msi'",
            "UPDATE discovery SET comparison = 'busy', comparison_error = NULL
             WHERE source = 'reg'",
            "UPDATE discovery SET comparison = 'unguarded', comparison_error = 5
             WHERE source = 'msi'",
            "UPDATE discovery SET comparison = 'failed' WHERE source = 'msi'",
            "UPDATE scope SET origin = NULL WHERE kind = 'managed'",
            "UPDATE scope SET access_error = NULL WHERE kind = 'managed'",
            "UPDATE scope SET discovery_revision = 1 WHERE kind = 'r64'",
            "UPDATE scope SET confirmed = 2 WHERE kind = 'r64'",
            "UPDATE scope SET confirmed_at = NULL WHERE kind = 'r64'",
            "UPDATE scope SET revision = 0, confirmed = NULL, confirmed_at = NULL
             WHERE kind = 'r64'",
            "UPDATE scope SET outcome = 'changed' WHERE kind = 'r64'",
            "UPDATE scope SET outcome = 'unread' WHERE kind = 'r64'",
            "UPDATE scope SET error = 5 WHERE kind = 'r64'",
            "UPDATE scope SET has_gaps = NULL WHERE kind = 'r64'",
            "UPDATE scope SET uncertainty = 256 WHERE kind = 'r64'",
            "UPDATE scope SET revision = 2, outcome = 'watch', error = 5
             WHERE kind = 'machine'",
            "UPDATE scope SET revision = 2, outcome = 'repeated' WHERE kind = 'r64'",
            "UPDATE scope SET revision = 2, outcome = 'profile', key_failure = 'missing'
             WHERE kind = 'r64'",
            "UPDATE scope SET revision = 2, outcome = 'ancestor' WHERE kind = 'r64'",
            "UPDATE registration SET key_status = 'windows' WHERE id = 1",
            "UPDATE registration SET missing_since = 2 WHERE id = 1",
            "UPDATE product SET last_listed_at = 100 WHERE id = 1",
        ],
    );
    // A failed attempt keeps what was confirmed, and an entry can go missing.
    assert_accepted(
        &connection,
        &[
            "UPDATE scope SET revision = 2, attempted = 50, outcome = 'uninstall',
                key_failure = 'windows', error = 5, uncertainty = 255
             WHERE kind = 'r64'",
            "UPDATE scope SET revision = 2, attempted = 200, outcome = 'too_many'
             WHERE kind = 'machine'",
            "UPDATE scope SET revision = 1, attempted = 200, outcome = 'profile',
                key_failure = 'missing', has_gaps = 0
             WHERE kind = 'user'",
            "UPDATE registration SET key_status = 'windows', error = 5,
                missing_since = 2, last_listed_at = 100
             WHERE id = 1",
            "UPDATE product SET missing_since = 2, last_listed_at = 100 WHERE id = 1",
        ],
    );
}

#[test]
fn fields_keep_exact_data_and_failures_apart() {
    let (_fixture, connection) = filled("fields");
    assert_refused(
        &connection,
        CHECK,
        &[
            "UPDATE reg_value SET slot = 9 WHERE entry = 1",
            "UPDATE reg_value SET status = 'text' WHERE entry = 1",
            "UPDATE reg_value SET status = 'absent' WHERE entry = 1",
            "UPDATE reg_value SET status = 'absent', type = NULL, raw = NULL,
                confirmed_at = NULL
             WHERE entry = 1",
            "UPDATE reg_value SET type = NULL, raw = NULL WHERE entry = 1",
            "UPDATE reg_value SET type = NULL WHERE entry = 1",
            "UPDATE reg_value SET confirmed_at = NULL WHERE entry = 1",
            "UPDATE reg_value SET error = 5 WHERE entry = 1",
            "UPDATE reg_value SET status = 'failed' WHERE entry = 1",
            "UPDATE reg_value SET status = 'failed', error = -1 WHERE entry = 1",
            "UPDATE reg_value SET status = 'oversized', size = 1048577 WHERE entry = 1",
            "UPDATE reg_value SET status = 'oversized', oversized_kind = 1,
                size = 1048576
             WHERE entry = 1",
            "UPDATE reg_value SET raw = zeroblob(1048577) WHERE entry = 1",
            "UPDATE msi_property SET slot = 3 WHERE entry = 1",
            "UPDATE msi_property SET status = 'absent' WHERE entry = 1",
            "UPDATE msi_property SET raw = NULL, confirmed_at = NULL WHERE entry = 1",
            "UPDATE msi_property SET confirmed_at = NULL WHERE entry = 1",
            "UPDATE msi_property SET status = 'failed' WHERE entry = 1",
            "UPDATE msi_property SET status = 'oversized', units = 524287 WHERE entry = 1",
            "UPDATE msi_property SET raw = x'350036' WHERE entry = 1",
            "UPDATE msi_property SET raw = zeroblob(1048576) WHERE entry = 1",
        ],
    );
    assert_accepted(
        &connection,
        &[
            // The largest and the smallest data, and then only older data.
            "UPDATE reg_value SET type = 4294967295, raw = zeroblob(1048576)
             WHERE entry = 1",
            "UPDATE reg_value SET raw = x'' WHERE entry = 1",
            "UPDATE reg_value SET status = 'failed', observed = 200, error = 5
             WHERE entry = 1",
            "UPDATE reg_value SET status = 'oversized', observed = 200,
                oversized_kind = 1, size = 4294967295
             WHERE entry = 2",
            // Absent, no longer known to be absent, and never known.
            "UPDATE reg_value SET status = 'absent', type = NULL, raw = NULL
             WHERE entry = 3",
            "UPDATE reg_value SET status = 'changed', observed = 200 WHERE entry = 3",
            "UPDATE reg_value SET status = 'changed', type = NULL, raw = NULL,
                confirmed_at = NULL
             WHERE entry = 4",
            "UPDATE msi_property SET raw = zeroblob(1048574) WHERE entry = 1",
            "UPDATE msi_property SET raw = x'' WHERE entry = 1",
            "UPDATE msi_property SET status = 'invalid', observed = 200 WHERE entry = 1",
            "UPDATE msi_property SET status = 'oversized', units = 524288 WHERE entry = 2",
            "UPDATE msi_property SET status = 'failed', error = 1608, raw = NULL,
                confirmed_at = NULL
             WHERE entry = 3",
        ],
    );
}

#[test]
fn rows_need_their_parent_and_go_with_their_entry() {
    let (_fixture, connection) = filled("parents");
    assert_refused(
        &connection,
        FOREIGN_KEY,
        &[
            "INSERT INTO registration(kind, sid, name, key_status, observed)
             VALUES ('user', 'S-1-5-21-1-2-3-1003', x'6100', 'ok', 100)",
            // This user has a scope, but only for the registry.
            "INSERT INTO product(kind, sid, code, observed)
             SELECT 'managed', 'S-1-5-21-1-2-3-1002', code, 100
             FROM product WHERE id = 1",
            "INSERT INTO reg_value(entry, slot, status, observed, confirmed_at)
             VALUES (99, 0, 'absent', 100, 100)",
            "INSERT INTO msi_property(entry, slot, status, observed)
             VALUES (99, 0, 'changed', 100)",
            // Scopes never take their entries with them.
            "DELETE FROM scope WHERE kind = 'r64'",
            "DELETE FROM scope WHERE kind = 'machine'",
        ],
    );

    // Registration 1 and product 1 share their number, but not their fields.
    assert_accepted(&connection, &["DELETE FROM registration WHERE id = 1"]);
    assert_eq!(count(&connection, "reg_value WHERE entry = 1"), 0);
    assert_eq!(count(&connection, "reg_value"), 4);
    assert_eq!(count(&connection, "msi_property"), 3);
    assert_accepted(&connection, &["DELETE FROM product WHERE id = 1"]);
    assert_eq!(count(&connection, "msi_property WHERE entry = 1"), 0);
    assert_eq!(count(&connection, "msi_property"), 2);
    assert_eq!(count(&connection, "reg_value"), 4);
    assert_eq!(count(&connection, "scope"), 7);

    assert_accepted(
        &connection,
        &[
            "DELETE FROM registration WHERE kind = 'r64'",
            "DELETE FROM scope WHERE kind = 'r64'",
        ],
    );
}
