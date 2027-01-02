//! Tests of the drive checks and the directory operations. Those that need the
//! real drive root or registry are ignored by default.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::{env, fs, process};

use windows_sys::Win32::System::Registry::{REG_BINARY, REG_NONE};

use crate::fixture::{Fixture, is_generated, pause_if_requested, run};
use crate::record::{LINK_VALUE_NAME, Record, VALUE_NAME};
use crate::security::PROTECTED_KEY_SDDL;
use crate::{
    EntryId, Error, LEAF, SystemRoot, child_error, create, direct_volume, is_plain_file, lock, sys,
};

const RECORD: Record = Record {
    volume: 0x0102_0304_0506_0708,
    directory: [0xD1; 16],
    database: [0xF1; 16],
    journal: [0xA1; 16],
};

#[test]
fn only_a_single_direct_volume_mapping_is_accepted() {
    let device = r"\Device\HarddiskVolume3";
    assert_eq!(direct_volume(&format!("{device}\0\0")), Some(device));

    for mapping in [
        "",
        "\0\0",
        "\\Device\\HarddiskVolume3",
        "\\Device\\HarddiskVolume\0\0",
        "\\Device\\HarddiskVolume3\\folder\0\0",
        "\\Device\\HarddiskVolume3\0\\Device\\HarddiskVolume4\0\0",
        "\\Device\\CdRom0\0\0",
        "\\Device\\LanmanRedirector\\;Z:0\\server\\share\0\0",
        "\\??\\C:\\folder\0\0",
    ] {
        assert_eq!(direct_volume(mapping), None, "{mapping:?}");
    }
}

#[test]
fn directory_lock_excludes_others_until_released() {
    let path = env::temp_dir().join(format!("stillwatch-directory-{}-lock", process::id()));
    let moved = path.with_extension("moved");
    fs::create_dir(&path).expect("create directory");
    let name = path.to_str().expect("UTF-8 path");

    let lock = sys::open_locked(name).expect("lock directory");
    let conflict = sys::open_locked(name).map_err(child_error);
    assert_eq!(conflict.err(), Some(Error::Busy));
    assert!(fs::rename(&path, &moved).is_err());
    assert!(fs::remove_dir(&path).is_err());
    sys::open(name).expect("inspect locked directory");
    // The holder can still work with files inside.
    fs::write(path.join("file"), b"").expect("create file");
    fs::remove_file(path.join("file")).expect("remove file");

    drop(lock);
    drop(sys::open_locked(name).expect("lock again"));
    fs::rename(&path, &moved).expect("rename directory");
    let missing = sys::open_locked(name).map_err(child_error);
    assert_eq!(missing.err(), Some(Error::Absent));
    fs::remove_dir(&moved).expect("remove directory");
}

#[test]
fn plain_files_and_hard_links_are_recognized() {
    let directory = env::temp_dir().join(format!("stillwatch-directory-{}-file", process::id()));
    fs::create_dir(&directory).expect("create directory");
    let [file, second] = ["file", "second"].map(|name| directory.join(name));
    let open = |path: &std::path::Path| -> File {
        sys::open(path.to_str().expect("UTF-8 path")).expect("open entry")
    };

    fs::write(&file, b"").expect("create file");
    assert_eq!(is_plain_file(&open(&file)), Ok(true));
    assert_eq!(sys::link_count(&open(&file)), Ok(1));
    fs::hard_link(&file, &second).expect("create hard link");
    assert_eq!(sys::link_count(&open(&file)), Ok(2));

    assert_eq!(is_plain_file(&open(&directory)), Ok(false));

    fs::remove_file(&second).expect("remove hard link");
    fs::remove_file(&file).expect("remove file");
    fs::remove_dir(&directory).expect("remove directory");
}

#[test]
fn record_encoding_is_exact() {
    let mut expected = b"SWID\x02\0\0\0\x08\x07\x06\x05\x04\x03\x02\x01".to_vec();
    expected.extend([0xD1; 16]);
    expected.extend([0xF1; 16]);
    expected.extend([0xA1; 16]);
    assert_eq!(expected.len(), 64);
    let bytes = RECORD.encode();
    assert_eq!(bytes[..], expected);
    assert!(Record::decode(&bytes).is_some_and(|record| record == RECORD));

    for (name, at, value) in [
        ("marker", 0, b's'),
        ("earlier version", 4, 1),
        ("newer version", 4, 3),
        ("version, high byte", 7, 1),
    ] {
        let mut bytes = bytes;
        bytes[at] = value;
        assert!(Record::decode(&bytes).is_none(), "{name}");
    }
}

#[test]
fn only_generated_names_are_fixtures() {
    assert!(is_generated("sw2b-0123456789abcdef"));
    for name in [
        LEAF,
        "",
        "sw2b-",
        "sw2b-0123456789abcde",
        "sw2b-0123456789abcdef0",
        "sw2b-0123456789ABCDEF",
        r"sw2b-\..\0123456789a",
        "sw2c-0123456789abcdef",
    ] {
        assert!(!is_generated(name), "{name:?}");
    }
}

fn assert_refused(fixture: &Fixture, expected: &EntryId) {
    let leaf = fixture.leaf();
    assert_eq!(create(leaf), Err(Error::AlreadyExists));
    assert_eq!(lock(leaf, expected).err(), Some(Error::NotProtected));
}

#[test]
#[ignore = "reads the real drive root, without changing it"]
fn system_root_is_accepted() {
    SystemRoot::open().expect("check drive root");
}

#[test]
#[ignore = "needs elevation and creates entries at the drive root"]
fn protects_a_real_directory() {
    let fixture = Fixture::new(&[]);
    let id = fixture.create_directory();
    let leaf = fixture.leaf();
    assert_eq!(create(leaf), Err(Error::AlreadyExists));
    pause_if_requested(leaf);

    let held = lock(leaf, &id).expect("lock directory");
    assert_eq!(held.path, fixture.path());
    assert_eq!(lock(leaf, &id).err(), Some(Error::Busy));
    drop(held);

    // A link to a valid protected directory is still refused.
    let link = Fixture::new(&[]);
    link.create_entry(|path| {
        run(
            "cmd.exe",
            &["/d", "/c", "mklink", "/J", path, fixture.path()],
        );
    });
    assert_refused(&link, &id);
    drop(link);
    drop(lock(leaf, &id).expect("target after removing the link"));

    let file = Fixture::new(&[]);
    file.create_entry(|path| {
        File::create_new(path).expect("create file");
    });
    assert_refused(&file, &id);
    drop(file);

    // The same name with the same protection is still a different directory.
    fixture.remove_entry().expect("remove directory");
    assert_eq!(lock(leaf, &id).err(), Some(Error::Absent));
    let replacement = fixture.create_directory();
    assert_eq!(lock(leaf, &id).err(), Some(Error::IdentityMismatch));
    drop(lock(leaf, &replacement).expect("lock replacement"));

    fixture.grant_users_read(None);
    assert_refused(&fixture, &replacement);
}

fn create_file(path: &str) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .expect("create file")
}

#[test]
#[ignore = "needs elevation and creates entries at the drive root"]
fn one_file_cannot_be_a_real_record() {
    let fixture = Fixture::new(&["database"]);
    let setup = fixture
        .begin_setup()
        .expect("begin setup, which needs elevation");
    let file = create_file(&format!("{}\\database", setup.path()));
    let same = file.try_clone().expect("duplicate handle");
    let published = setup.publish(file, same);
    if matches!(published, Ok(()) | Err(Error::RecordUnconfirmed)) {
        fixture.claim_record();
    }
    assert_eq!(published, Err(Error::FileMismatch));
    assert_eq!(fixture.open_recorded().err(), Some(Error::RecordAbsent));
}

#[test]
#[ignore = "needs elevation and creates entries at the drive root and in HKLM"]
fn publishes_a_real_record() {
    let fixture = Fixture::new(&["database", "journal", "other"]);
    let refused = |setup, open, name| {
        assert_eq!(fixture.begin_setup().err(), Some(setup), "setup: {name}");
        assert_eq!(fixture.open_recorded().err(), Some(open), "open: {name}");
    };
    assert_eq!(fixture.open_recorded().err(), Some(Error::RecordAbsent));
    let setup = fixture
        .begin_setup()
        .expect("begin setup, which needs elevation");
    refused(Error::AlreadyExists, Error::RecordAbsent, "during setup");

    let [path, journal, other] =
        ["database", "journal", "other"].map(|name| format!("{}\\{name}", setup.path()));
    let [database_file, journal_file] = [&path, &journal].map(|path| create_file(path));
    for file in [&database_file, &journal_file] {
        assert_eq!(setup.check_file(file), Ok(()));
    }
    let published = setup.publish(database_file, journal_file);
    if matches!(published, Ok(()) | Err(Error::RecordUnconfirmed)) {
        fixture.claim_record();
    }
    assert_eq!(published, Ok(()));
    let state = fixture.record_state();

    let open = |path: &str| File::open(path).expect("open file");
    let recorded = fixture.open_recorded().expect("open by record");
    assert_eq!(recorded.path(), fixture.path());
    assert_eq!(recorded.check_database(&open(&path)), Ok(()));
    assert_eq!(recorded.check_journal(&open(&journal)), Ok(()));
    // Both are protected, but neither can stand in for the other.
    let swapped = Err(Error::FileMismatch);
    assert_eq!(recorded.check_database(&open(&journal)), swapped);
    assert_eq!(recorded.check_journal(&open(&path)), swapped);
    refused(Error::RecordExists, Error::Busy, "locked directory");

    // The original stays, so its identity cannot be reused. The lock would
    // block this rename.
    drop(recorded);
    fs::rename(&path, &other).expect("move file");
    File::create_new(&path).expect("replace file");
    let recorded = fixture.open_recorded().expect("open by record again");
    let replaced = recorded.check_database(&open(&path));
    assert_eq!(replaced, Err(Error::FileMismatch));
    let unprotected = Err(Error::FileNotProtected);
    fixture.grant_users_read(Some("database"));
    assert_eq!(recorded.check_database(&open(&path)), unprotected);
    fixture.grant_users_read(Some("journal"));
    assert_eq!(recorded.check_journal(&open(&journal)), unprotected);
    drop(recorded);

    fixture.grant_users_read(None);
    refused(Error::RecordExists, Error::NotProtected, "permissions");
    fixture.remove_entry().expect("remove directory");
    refused(Error::RecordExists, Error::Absent, "missing directory");
    fixture.create_directory();
    refused(Error::RecordExists, Error::IdentityMismatch, "replacement");
    // Not `assert_eq!`, which would print real identifiers.
    assert!(fixture.record_state() == state, "the record changed");

    fixture.remove_record().expect("remove record");
    refused(Error::AlreadyExists, Error::RecordAbsent, "missing record");
}

#[test]
#[ignore = "needs elevation and creates keys in HKLM"]
fn refuses_unsafe_real_records() {
    let valid = RECORD.encode();
    let mut newer = valid;
    newer[4] = 3;
    // Version 1 ended after the database.
    let mut earlier = valid[..48].to_vec();
    earlier[4] = 1;
    let long = [valid.as_slice(), &[0]].concat();
    let readable = format!("{PROTECTED_KEY_SDDL}(A;;KR;;;BU)");
    let link: &[u8] = &[b'x'; 200];

    type Values<'a> = &'a [(&'a str, u32, &'a [u8])];
    let cases: [(&str, &str, Values, Error); 8] = [
        ("empty", PROTECTED_KEY_SDDL, &[], Error::RecordIncomplete),
        (
            "wrong type",
            PROTECTED_KEY_SDDL,
            &[(VALUE_NAME, REG_NONE, &valid)],
            Error::RecordInvalid,
        ),
        (
            "short",
            PROTECTED_KEY_SDDL,
            &[(VALUE_NAME, REG_BINARY, &valid[1..])],
            Error::RecordInvalid,
        ),
        (
            "long",
            PROTECTED_KEY_SDDL,
            &[(VALUE_NAME, REG_BINARY, &long)],
            Error::RecordInvalid,
        ),
        (
            "earlier build",
            PROTECTED_KEY_SDDL,
            &[(VALUE_NAME, REG_BINARY, &earlier)],
            Error::RecordInvalid,
        ),
        (
            "newer",
            PROTECTED_KEY_SDDL,
            &[(VALUE_NAME, REG_BINARY, &newer)],
            Error::RecordInvalid,
        ),
        (
            "readable by users",
            &readable,
            &[(VALUE_NAME, REG_BINARY, &valid)],
            Error::RecordInvalid,
        ),
        // Real links are not tested because only native calls can delete them.
        (
            "link target",
            PROTECTED_KEY_SDDL,
            &[
                (VALUE_NAME, REG_BINARY, &valid),
                (LINK_VALUE_NAME, REG_BINARY, link),
            ],
            Error::RecordInvalid,
        ),
    ];
    for (name, sddl, values, expected) in cases {
        let fixture = Fixture::new(&[]);
        fixture.create_record(sddl, values);
        let before = fixture.record_state();
        assert_eq!(fixture.open_recorded().err(), Some(expected), "{name}");
        let setup = fixture.begin_setup().err();
        assert_eq!(setup, Some(Error::RecordExists), "{name}");
        assert!(fixture.record_state() == before, "{name}");
        let entry = fs::symlink_metadata(fixture.path()).map_err(|error| error.kind());
        assert_eq!(entry.err(), Some(ErrorKind::NotFound), "{name}");
    }
}
