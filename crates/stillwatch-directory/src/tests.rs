//! Tests of the drive checks and the directory operations. Those that need the
//! real drive root are ignored by default.

use std::fs::File;
use std::process::{self, Command};
use std::{env, fs};

use crate::fixture::{Fixture, pause_if_requested};
use crate::{
    DirectoryId, Error, SystemRoot, child_error, create, direct_volume, is_plain_file, sys, verify,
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
fn links_and_directories_are_not_plain_files() {
    let directory = env::temp_dir().join(format!("stillwatch-directory-{}-file", process::id()));
    fs::create_dir(&directory).expect("create directory");
    let [file, second, junction] = ["file", "second", "junction"].map(|name| directory.join(name));
    let open = |path: &std::path::Path| -> File {
        sys::open(path.to_str().expect("UTF-8 path")).expect("open entry")
    };

    fs::write(&file, b"").expect("create file");
    assert_eq!(is_plain_file(&open(&file)), Ok(true));
    assert_eq!(sys::link_count(&open(&file)), Ok(1));
    fs::hard_link(&file, &second).expect("create hard link");
    assert_eq!(sys::link_count(&open(&file)), Ok(2));

    assert_eq!(is_plain_file(&open(&directory)), Ok(false));
    let [link, target] = [&junction, &directory].map(|path| path.to_str().expect("UTF-8 path"));
    run("cmd.exe", &["/d", "/c", "mklink", "/J", link, target]);
    assert_eq!(is_plain_file(&open(&junction)), Ok(false));

    fs::remove_dir(&junction).expect("remove junction");
    fs::remove_file(&second).expect("remove hard link");
    fs::remove_file(&file).expect("remove file");
    fs::remove_dir(&directory).expect("remove directory");
}

fn run(program: &str, arguments: &[&str]) {
    let windows = sys::windows_directory().expect("find Windows");
    let output = Command::new(format!("{windows}\\System32\\{program}"))
        .args(arguments)
        .output()
        .expect("run Windows tool");
    assert!(output.status.success(), "{program} failed");
}

fn assert_refused(fixture: &Fixture, expected: &DirectoryId) {
    let leaf = &fixture.leaf;
    assert_eq!(create(leaf), Err(Error::AlreadyExists));
    assert_eq!(verify(leaf, expected), Err(Error::NotProtected));
    assert_eq!(fixture.lock(expected).err(), Some(Error::NotProtected));
}

#[test]
#[ignore = "reads the real drive root, without changing it"]
fn system_root_is_accepted() {
    SystemRoot::open().expect("check drive root");
}

#[test]
#[ignore = "needs elevation and creates entries at the drive root"]
fn protects_a_real_directory() {
    let (fixture, id) = Fixture::protected();
    let leaf = fixture.leaf.as_str();
    assert_eq!(verify(leaf, &id), Ok(()));
    assert_eq!(create(leaf), Err(Error::AlreadyExists));
    pause_if_requested(leaf);
    assert_eq!(verify(leaf, &id), Ok(()));

    let lock = fixture.lock(&id).expect("lock directory");
    assert_eq!(lock.path(), fixture.path.trim_start_matches(r"\\?\"));
    assert_eq!(fixture.lock(&id).err(), Some(Error::Busy));
    assert_eq!(verify(leaf, &id), Ok(()), "verify while locked");
    drop(lock);

    // A link to a valid protected directory is still refused.
    let (link, ()) = Fixture::new(|_, path| {
        let path = path.trim_start_matches(r"\\?\");
        let target = fixture.path.trim_start_matches(r"\\?\");
        run("cmd.exe", &["/d", "/c", "mklink", "/J", path, target]);
    });
    assert_refused(&link, &id);
    drop(link);
    assert_eq!(verify(leaf, &id), Ok(()), "target after removing the link");

    let (file, ()) = Fixture::new(|_, path| {
        File::create_new(path).expect("create file");
    });
    assert_refused(&file, &id);
    drop(file);

    // The same name with the same protection is still a different directory.
    fs::remove_dir(&fixture.path).expect("remove directory");
    assert_eq!(verify(leaf, &id), Err(Error::Absent));
    assert_eq!(fixture.lock(&id).err(), Some(Error::Absent));
    let replacement = create(leaf).expect("replace directory");
    assert_eq!(verify(leaf, &id), Err(Error::IdentityMismatch));
    assert_eq!(fixture.lock(&id).err(), Some(Error::IdentityMismatch));
    assert_eq!(verify(leaf, &replacement), Ok(()));

    run(
        "icacls.exe",
        &[&fixture.path, "/grant", "*S-1-5-32-545:(RX)"],
    );
    assert_refused(&fixture, &replacement);
}
