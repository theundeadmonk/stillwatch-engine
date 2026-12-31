//! Tests of the drive checks and the directory operations. Those that need the
//! real drive root are ignored by default.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Write};
use std::process::Command;
use std::{env, fs, thread};

use crate::{DirectoryId, Error, SystemRoot, create, direct_volume, sys, verify};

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

/// An entry with a generated name at the drive root, removed on drop.
struct Fixture {
    leaf: String,
    path: String,
}

impl Fixture {
    /// Runs `create` with a new name and path. It must panic only if it left
    /// nothing behind.
    fn new<T>(create: impl FnOnce(&str, &str) -> T) -> (Self, T) {
        let root = SystemRoot::open().expect("check drive root");
        let random = RandomState::new().build_hasher().finish();
        let leaf = format!("sw2b-{random:016x}");
        let path = root.child(&leaf);
        let created = create(&leaf, &path);
        (Self { leaf, path }, created)
    }

    fn protected() -> (Self, DirectoryId) {
        let (fixture, created) = Self::new(|leaf, _| {
            let created = create(leaf);
            assert!(
                matches!(created, Ok(_) | Err(Error::CreatedUnverified)),
                "create fixture, which needs elevation: {created:?}"
            );
            created
        });
        // Checked only now, so that an unverified directory is still removed.
        let id = created.expect("verify new fixture");
        (fixture, id)
    }

    fn assert_refused(&self, expected: &DirectoryId) {
        assert_eq!(create(&self.leaf), Err(Error::AlreadyExists));
        assert_eq!(verify(&self.leaf, expected), Err(Error::NotProtected));
    }
}

impl Drop for Fixture {
    /// Never recursive. For a junction this removes the link, not its target.
    fn drop(&mut self) {
        let removed = match fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.is_file() => fs::remove_file(&self.path),
            _ => fs::remove_dir(&self.path),
        };
        let is_gone = fs::symlink_metadata(&self.path)
            .is_err_and(|error| error.kind() == ErrorKind::NotFound);
        if !is_gone {
            eprintln!("fixture {} was not removed: {removed:?}", self.leaf);
            assert!(thread::panicking(), "fixture cleanup failed");
        }
    }
}

fn run(program: &str, arguments: &[&str]) {
    let windows = sys::windows_directory().expect("find Windows");
    let output = Command::new(format!("{windows}\\System32\\{program}"))
        .args(arguments)
        .output()
        .expect("run Windows tool");
    assert!(output.status.success(), "{program} failed");
}

/// Lets someone else test access to the fixture. See the README.
fn pause_if_requested(leaf: &str) {
    if env::var_os("STILLWATCH_TEST_PAUSE").is_some_and(|value| value == "1") {
        // The test harness may have left its own text on the current line.
        let mut stdout = io::stdout();
        writeln!(stdout, "\nREADY {leaf}").expect("announce fixture");
        stdout.flush().expect("flush announcement");
        io::stdin()
            .read_line(&mut String::new())
            .expect("wait for input");
    }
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

    // A link to a valid protected directory is still refused.
    let (link, ()) = Fixture::new(|_, path| {
        let path = path.trim_start_matches(r"\\?\");
        let target = fixture.path.trim_start_matches(r"\\?\");
        run("cmd.exe", &["/d", "/c", "mklink", "/J", path, target]);
    });
    link.assert_refused(&id);
    drop(link);
    assert_eq!(verify(leaf, &id), Ok(()), "target after removing the link");

    let (file, ()) = Fixture::new(|_, path| {
        fs::File::create_new(path).expect("create file");
    });
    file.assert_refused(&id);
    drop(file);

    // The same name with the same protection is still a different directory.
    fs::remove_dir(&fixture.path).expect("remove directory");
    assert_eq!(verify(leaf, &id), Err(Error::Absent));
    let replacement = create(leaf).expect("replace directory");
    assert_eq!(verify(leaf, &id), Err(Error::IdentityMismatch));
    assert_eq!(verify(leaf, &replacement), Ok(()));

    run(
        "icacls.exe",
        &[&fixture.path, "/grant", "*S-1-5-32-545:(RX)"],
    );
    fixture.assert_refused(&replacement);
}
