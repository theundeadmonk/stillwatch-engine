use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::{env, fs, process};

use rusqlite::Connection;
use stillwatch_storage::{Error, create_new, verify_existing};

const FILE_NAME: &str = "inventory.sqlite3";

/// A new directory under the system temporary directory, removed on drop.
/// Avoiding Cargo's paths lets the test executable run on another host.
struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let path = env::temp_dir().join(format!("stillwatch-storage-{}-{name}", process::id()));
        fs::create_dir(&path).expect("create fixture");
        Self(path)
    }

    fn database(&self) -> PathBuf {
        self.0.join(FILE_NAME)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Every file in the directory with its contents.
fn snapshot(directory: &Path) -> BTreeMap<OsString, Vec<u8>> {
    fs::read_dir(directory)
        .expect("list fixture")
        .map(|entry| {
            let entry = entry.expect("read fixture entry");
            let bytes = fs::read(entry.path()).expect("read fixture file");
            (entry.file_name(), bytes)
        })
        .collect()
}

/// The bytes of a valid database after running `sql` on it.
fn altered_database(name: &str, sql: &str) -> Vec<u8> {
    let fixture = Fixture::new(name);
    create_new(&fixture.0).expect("create database");
    let connection = Connection::open(fixture.database()).expect("open database");
    connection.execute_batch(sql).expect("alter database");
    connection.close().expect("close database");
    fs::read(fixture.database()).expect("read database")
}

#[test]
fn bundled_sqlite_is_the_reviewed_version() {
    assert_eq!(rusqlite::version(), "3.55.0");
}

#[test]
fn creates_once_and_verifies() {
    let fixture = Fixture::new("créé-在庫-📦");
    assert_eq!(create_new(&fixture.0), Ok(()));

    let created = snapshot(&fixture.0);
    assert_eq!(created.keys().collect::<Vec<_>>(), [FILE_NAME]);
    let bytes = &created[&OsString::from(FILE_NAME)];
    assert_eq!(bytes[18..20], [1, 1], "rollback journal format");
    assert_eq!(bytes[60..64], 1_u32.to_be_bytes(), "user_version");
    assert_eq!(bytes[68..72], *b"SWEN", "application_id");

    assert_eq!(verify_existing(&fixture.0), Ok(()));
    assert_eq!(create_new(&fixture.0), Err(Error::AlreadyExists));
    assert_eq!(snapshot(&fixture.0), created);
}

#[test]
fn missing_locations_stay_missing() {
    let fixture = Fixture::new("missing");
    assert_eq!(verify_existing(&fixture.0), Err(Error::Absent));

    let missing = fixture.0.join("missing");
    assert_eq!(verify_existing(&missing), Err(Error::Absent));
    assert_eq!(create_new(&missing), Err(Error::Io(ErrorKind::NotFound)));
    assert!(snapshot(&fixture.0).is_empty());
}

#[test]
fn refused_files_are_unchanged() {
    let valid = altered_database("valid", "");
    let wal = altered_database("wal", "PRAGMA journal_mode = wal");
    assert_eq!(wal[18..20], [2, 2], "WAL format");
    let foreign = altered_database("foreign", "PRAGMA application_id = 1");
    let newer = altered_database("newer", "PRAGMA user_version = 2");
    let schema = altered_database("schema", "CREATE TABLE extra (value)");

    let cases: [(&str, &[u8], Error); 9] = [
        ("blank", b"", Error::Uninitialized),
        ("arbitrary", &[b'x'; 4096], Error::Malformed),
        ("short header", &valid[..99], Error::Malformed),
        ("header only", &valid[..100], Error::Malformed),
        ("partial page", &valid[..2048], Error::Malformed),
        ("wal", &wal, Error::Unsupported),
        ("foreign", &foreign, Error::Unsupported),
        ("newer", &newer, Error::Unsupported),
        ("extra schema", &schema, Error::Malformed),
    ];

    let fixture = Fixture::new("refused");
    for (name, bytes, expected) in cases {
        fs::write(fixture.database(), bytes).expect("write database");
        let before = snapshot(&fixture.0);

        assert_eq!(verify_existing(&fixture.0), Err(expected), "verify {name}");
        assert_eq!(
            create_new(&fixture.0),
            Err(Error::AlreadyExists),
            "create over {name}"
        );
        assert_eq!(snapshot(&fixture.0), before, "files for {name}");
    }
}

#[test]
fn directory_in_place_of_the_database_is_refused() {
    let fixture = Fixture::new("directory");
    fs::create_dir(fixture.database()).expect("create directory");

    assert_eq!(verify_existing(&fixture.0), Err(Error::Unsupported));
    // Windows reports a directory in the way as access denied.
    assert_eq!(
        create_new(&fixture.0),
        Err(Error::Io(ErrorKind::PermissionDenied))
    );
}

#[test]
fn sidecars_are_preserved() {
    let valid = altered_database("sidecar-valid", "");
    for suffix in ["-journal", "-wal", "-shm"] {
        let fixture = Fixture::new(&format!("sidecar{suffix}"));
        let sidecar = fixture.0.join(format!("{FILE_NAME}{suffix}"));
        fs::write(sidecar, b"recovery data").expect("write sidecar");

        // First without a database, then beside a valid one.
        for database in [None, Some(&valid)] {
            if let Some(bytes) = database {
                fs::write(fixture.database(), bytes).expect("write database");
            }
            let before = snapshot(&fixture.0);
            assert_eq!(create_new(&fixture.0), Err(Error::SidecarPresent));
            assert_eq!(verify_existing(&fixture.0), Err(Error::SidecarPresent));
            assert_eq!(snapshot(&fixture.0), before, "files for {suffix}");
        }
    }
}

#[test]
fn locked_database_is_busy_until_released() {
    let fixture = Fixture::new("busy");
    create_new(&fixture.0).expect("create database");
    let connection = Connection::open(fixture.database()).expect("open database");

    connection.execute_batch("BEGIN EXCLUSIVE").expect("lock");
    assert_eq!(verify_existing(&fixture.0), Err(Error::Busy));

    connection.execute_batch("ROLLBACK").expect("unlock");
    assert_eq!(verify_existing(&fixture.0), Ok(()));
}

#[test]
fn invalid_paths_are_refused_without_creating_files() {
    let fixture = Fixture::new("invalid");
    let valid = fixture.0.to_str().expect("UTF-8 fixture path");
    let paths = [
        String::new(),
        "relative".into(),
        "C:relative".into(),
        "C:\\".into(),
        "\\rooted".into(),
        "\\\\server\\share\\directory".into(),
        format!("\\\\?\\{valid}"),
        format!("\\\\.\\{valid}"),
        format!("file:///{valid}"),
        valid.replace('\\', "/"),
        format!("{valid}\\"),
        format!("{valid}\\."),
        format!("{valid}\\..\\sibling"),
        format!("{valid}."),
        format!("{valid} "),
        format!("{valid}:stream"),
        format!("{valid}\0"),
    ];

    for path in paths {
        let path = Path::new(&path);
        assert_eq!(create_new(path), Err(Error::InvalidPath), "{path:?}");
        assert_eq!(verify_existing(path), Err(Error::InvalidPath), "{path:?}");
    }
    assert!(snapshot(&fixture.0).is_empty());
}

#[test]
fn path_limit_counts_utf16_units_and_leaves_room_for_the_journal() {
    let fixture = Fixture::new("long");
    let root = fixture.0.to_str().expect("UTF-8 fixture path");
    let used = format!("{root}\\\\{FILE_NAME}-journal\0")
        .encode_utf16()
        .count();
    // "é" is one UTF-16 unit but two UTF-8 bytes.
    let longest = fixture.0.join("é".repeat(260 - used));
    let too_long = fixture.0.join("é".repeat(261 - used));
    fs::create_dir(&longest).expect("create longest directory");
    fs::create_dir(&too_long).expect("create overlong directory");

    assert_eq!(create_new(&longest), Ok(()));
    assert_eq!(verify_existing(&longest), Ok(()));
    assert_eq!(create_new(&too_long), Err(Error::InvalidPath));
    assert_eq!(verify_existing(&too_long), Err(Error::InvalidPath));
    assert!(snapshot(&too_long).is_empty());
}
