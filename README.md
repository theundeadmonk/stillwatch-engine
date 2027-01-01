# Stillwatch

Stillwatch is planned as a protected, offline inventory of the software on a
Windows PC. **It does not collect anything yet.**

The current version contains one program, `stillwatch-collector`, which can only
report its version. Any other use prints a short notice and exits with code 2.

Two internal libraries prepare for storing that inventory. The collector does
not use either yet, and neither adds a service or installer.

`stillwatch-directory` can create and lock the protected directory meant to hold
the database: `StillwatchData` at the root of the drive Windows runs from. It
needs a fixed NTFS drive with safe root permissions, and trusted, elevated setup
code. It never adopts or repairs an existing entry, so any user who can add
folders to the drive root can block setup by taking the name first. Other users
may see the directory's name when listing the drive root.

`stillwatch-storage` can create an empty, versioned SQLite database in that
directory or verify an existing one. Neither operation takes a path. There are
no inventory tables.

Setup is only for a known first installation. It creates the directory and the
database, then writes their Windows file identities to a protected registry key,
`HKLM\SOFTWARE\StillwatchData`. Verification reads that record first, so a new
process can tell the original directory and database from replacements, even
exact copies. It also checks their owner and permissions before reading the
database. The record is written once and never updated.

If anything is unexpected, such as a missing record, a leftover journal or
changed permissions, the call fails and leaves everything as it was. Nothing is
migrated, repaired, reset or deleted automatically, so these cases need manual
attention:

- **Failed or interrupted setup** can leave the directory, an empty, partial or
  complete database, a journal or an incomplete record. Without a usable record
  even a complete database is refused, and setup cannot be repeated.
- **Losing power** soon after setup can lose the record but keep the database,
  because Windows does not write the registry and the disk together.
- **System Restore, backups and disk copies** can bring back only one of the two
  or give the files new identities. Verification then refuses them.
- **Directories and keys from earlier builds** lack the service account's
  permissions described below. They are refused and never upgraded.

Only one call can use the directory at a time, and none of them wait. A second
setup is refused. Verification during another call reports that the database is
busy, or that the record is missing or incomplete if setup is still running.

These checks do not protect against administrators or offline changes. They do
not notice edits made inside the original file or an older version restored over
it, and Windows can reuse a file identity after the file is deleted. See the
documentation of [the directory and record](crates/stillwatch-directory/src/lib.rs)
and [the database](crates/stillwatch-storage/src/lib.rs) for all the limits.

### Access for the planned writer service

A later version will add a separate, restricted service to maintain the database,
so that everyday writes need no administrator rights. That service does not exist
yet. For now, new directories, databases and keys only give its account,
`NT SERVICE\StillwatchWriter`, the access it will need:

- List the directory and add files to it, but not folders.
- Read and write the database, but not delete it.
- Delete files it created itself, such as SQLite journals.
- Read the registry record, but not change it.

It cannot change the permissions of the directory, the database or the key.
SYSTEM and Administrators keep full control, and nobody else gets access.

The account's access starts as soon as the directory exists. Setup must therefore
finish in this order, which the libraries do not check:

1. Take exclusive control of the installation. Establish that the service name is
   unused and that no process or token can still act as its account.
2. Create the database and finish any verification. This includes checking the
   result if creation reports that the record is unconfirmed.
3. Only then register or start the service.

Once the service has ever run, elevated programs must never open the database or
the files next to it with SQLite again, even if the service is stopped. The
service could have changed them. For the same reason, `stillwatch-storage` must
only be used before the service is registered.

These permissions do not prove which program is using the account, and do not
protect the contents if the service is compromised. It could then change the
database, add files, attributes or data streams, and possibly add hard links or
reparse data that make later verification fail.

## Build and test

You need 64-bit Windows and stable Rust with the MSVC toolchain.

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\stillwatch-collector.exe --version
```

### Testing the protected directory, record and database

Normal test runs never change the drive root or the registry. One ignored test
only reads the drive root:

```powershell
cargo test --locked -p stillwatch-directory system_root -- --ignored
```

The others need an elevated terminal. They create and remove entries at the
drive root and keys in `HKLM\SOFTWARE`, both named `sw2b-` plus 16 random hex
digits, and never use `StillwatchData`. They have the same permissions as the real
ones, including those for the service account, but no test registers a service.
Each test removes only what it created. If a test is killed, remove any leftover
entry and key by hand.

```powershell
cargo test --locked -p stillwatch-directory a_real_directory -- --ignored --nocapture
cargo test --locked -p stillwatch-directory real_record -- --ignored --nocapture
cargo test --locked -p stillwatch-storage creates_and_reopens -- --ignored --nocapture
```

The storage test also verifies its database in new processes that are given only
the generated name. It starts them itself, as the ignored test
`reopens_a_real_database_by_name`, which does nothing when run alone. This shows
that a fresh process can verify the database after the handles used to create it
are closed. The process that created it is still running. Restarting Windows and
losing power are not tested.

To check access from a standard user account, set one or both of these variables
to `1` first. At each pause the test prints one line, then waits for a newline or
the end of standard input before it continues and cleans up.

| Variable | Line | What exists |
| --- | --- | --- |
| `STILLWATCH_TEST_PAUSE` | `READY sw2b-<hex digits>` | Directory test: the directory. Storage test: also `inventory.sqlite3` and `inventory.sqlite3-journal`, just before the commit. There is no key yet. |
| `STILLWATCH_TEST_PAUSE_RECORDED` | `RECORDED sw2b-<hex digits>` | Storage test only: the directory, the finished database and the key `HKLM\SOFTWARE\sw2b-<hex digits>`. |

With both set, the storage test pauses twice and needs a newline for each, unless
standard input has ended.

These disposable names come from the `test-fixture` feature of
`stillwatch-directory`. Only enable it for development dependencies.

## Updating SQLite

SQLite is compiled from the source bundled with `rusqlite`. After updating
`rusqlite` or `libsqlite3-sys`, compare the bundled version with the
[latest SQLite release](https://sqlite.org/changes.html), update the expected
version in `crates/stillwatch-storage/src/tests.rs`, then confirm the
version actually linked:

```powershell
cargo test --locked -p stillwatch-storage bundled_sqlite
```

## License

No license has been chosen yet.
