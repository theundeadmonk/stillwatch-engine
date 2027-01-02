# Stillwatch

Stillwatch is planned as a protected, offline inventory of the software on a
Windows PC. **It does not collect anything yet.**

The current version contains two programs:

- `stillwatch-collector` can only report its version. Any other use prints a
  short notice and exits with code 2.
- `stillwatch-writer` is a Windows service that checks its own restrictions and
  the inventory database, then stops. It saves nothing. **Nothing installs it
  yet**, and started in any other way it only prints a short notice and exits
  with code 2. See [The writer service](#the-writer-service).

An internal library can read the software registrations of the whole machine and
of single users, find the user profiles to try and read the products that Windows
Installer knows, once or again and again, but no program uses it yet. See
[Reading software registrations](#reading-software-registrations). It can also
[monitor all of these together](#monitoring-everything-together).

Two more internal libraries prepare for storing the inventory. The collector uses
neither. The writer only uses them to verify an existing database.

`stillwatch-directory` can create and lock the protected directory meant to hold
the database: `StillwatchData` at the root of the drive Windows runs from. It
needs a fixed NTFS drive with safe root permissions, and trusted, elevated setup
code. It never adopts or repairs an existing entry, so any user who can add
folders to the drive root can block setup by taking the name first. Other users
may see the directory's name when listing the drive root.

`stillwatch-storage` can create a versioned SQLite database in that directory or
verify an existing one. Neither operation takes a path. A new database has empty
tables for the current registrations from the registry and Windows Installer,
described in [`schema.rs`](crates/stillwatch-storage/src/schema.rs). **No program
fills them yet.** Verification checks that exactly these tables exist, not what
they contain.

The library can also save one kind of progress: that listing the entries of a
registry view or of Windows Installer failed for the whole machine. It keeps
everything already known and marks it as uncertain. It counts only if SQLite
commits it and closes the database without an error, and the journal is empty
afterwards.

A failed or interrupted save can leave data in the journal. Everything but
recovery then refuses the database. A separate recovery call lets SQLite undo such
a save, or empties a journal that SQLite had not finished writing. It only accepts
a journal exactly like those one transaction leaves, and a database that fits it.
The save can have made the database larger, up to 64 MiB. Anything else is refused
and left as it was. Recovery always looks for damage in the whole database before
it succeeds. If it fails, the database must not be used until it succeeds, even if
verification does.

Windows cannot shorten a file while a program has it mapped into memory, so undoing
a save can leave unused pages at the end of the database. Recovery cuts them off,
but only once everything before them has passed every check and the journal is
empty. It cannot tell them from anything else added to the end of the file, and the
checksums in a journal do not prove who wrote it. Once SQLite has started to undo a
save, or the unused pages are gone, that cannot be reversed.

Nothing can tell whether an unconfirmed save lasted, so it is never counted or
repeated. The library makes the caller start over instead:

1. Recover the database, each time the program starts and after any error. Discard
   all earlier results first, and stop if recovery fails.
2. Begin a pass for one source. This remembers the source's current revision, a
   number that grows with each save. Only then read the source from its start.
3. If listing its entries fails, save that. The save is refused if another one came
   in between. Once it is confirmed, the next pass can begin without a recovery.

A pass that succeeds or is cancelled has nothing to save yet, so the next one
needs another recovery. Only one pass can be under way at a time, so the
[combined monitor](#monitoring-everything-together), whose passes overlap, cannot
use this as it is. The caller must make sure that there is only one writer and
that each result is fresh. Revisions only reveal competing saves, not changes in
Windows.

**No program saves or recovers yet.** Recovery after a loss of power was not
tested.

Setup is only for a known first installation. It creates the directory, the
database and an empty journal, `inventory.sqlite3-journal`, which SQLite then uses
for every save and never deletes. Last, it writes the Windows file identities of
all three to a protected registry key, `HKLM\SOFTWARE\StillwatchData`.
Verification reads that record first, so a new process can tell the originals from
replacements, even exact copies. It also checks their owner and permissions, and
that the journal is empty, before SQLite opens the database. Recovery does the
same, except for what it accepts in the journal. The record is written once and
never updated.

If a check finds anything unexpected, such as a missing record, a journal with
contents or changed permissions, the call fails and leaves everything as it was.
Only recovery can already have undone a save, emptied the journal or cut off unused
pages by then. Nothing else is migrated, repaired, reset or deleted automatically,
so these cases need manual attention:

- **Failed or interrupted setup** can leave the directory, an empty, partial or
  complete database, a journal or an incomplete record. Without a usable record
  even a complete database is refused, and setup cannot be repeated.
- **Losing power** soon after setup can lose the record but keep the files,
  because Windows does not write the registry and the disk together.
- **System Restore, backups and disk copies** can bring back only some of them
  or give the files new identities. Verification then refuses them.
- **Directories and keys from earlier builds** lack the service account's
  permissions described below. They are refused and never upgraded.
- **Records from earlier builds** do not name a journal. They are refused and left
  unchanged, and no journal is added to their database.
- **Databases of another version**, such as version 1, which had no tables, are
  refused and left unchanged. This build only uses version 2, and setup does not
  replace an existing database.

Only one call can use the directory at a time, and none of them wait. A second
setup is refused. Any other call reports that the database is busy, or that the
record is missing or incomplete if setup is still running.

These checks do not protect against administrators or offline changes. They do
not notice edits made inside the original file or an older version restored over
it, and Windows can reuse a file identity after the file is deleted. See the
documentation of [the directory and record](crates/stillwatch-directory/src/lib.rs)
and [the database](crates/stillwatch-storage/src/lib.rs) for all the limits.

### Access for the writer service

A separate, restricted service is meant to maintain the database, so that
everyday writes need no administrator rights. New directories, databases and keys
give its account, `NT SERVICE\StillwatchWriter`, only the access it will need:

- List the directory and add files to it, but not folders.
- Read and write the database and its journal, but not delete them.
- Delete files it created itself.
- Read the registry record, but not change it.

It cannot change the permissions of the directory, either file or the key.
SYSTEM and Administrators keep full control, and nobody else gets access.

The account's access starts as soon as the directory exists. Setup must therefore
finish in this order, which the libraries do not check:

1. Take exclusive control of the installation. Establish that the service name is
   unused and that no process or token can still act as its account.
2. Create the database and its journal, and finish any verification. This includes
   checking the result if creation reports that the record is unconfirmed.
3. Only then register or start the service.

Once the service has ever run, elevated programs must never open the database or
the files next to it with SQLite again, even if the service is stopped. The
service could have changed them. From then on, only the service itself may verify
or recover the database, after checking its own restrictions.

These permissions do not prove which program is using the account, and do not
protect the contents if the service is compromised. It could then change the
database, add files, attributes or data streams, and possibly add hard links or
reparse data that make later verification fail.

### The writer service

`stillwatch-writer` does one check each time Windows starts it as a service, then
stops. It takes no options and ignores all arguments. There is no installer, and
no supported way to register it yet.

It first checks its own access token and opens the database only if all of this
is true:

- It runs as `NT SERVICE\StillwatchWriter`.
- It has exactly the restrictions of a service with a restricted service SID.
- Administrators is not among its groups, not even disabled.
- Its only privilege is `SeChangeNotifyPrivilege`, and it is enabled.

It then verifies the database as described above, without changing anything. The
result is the final status of the service. A successful start only means that the
check began.

| Exit code | Service-specific code | Meaning |
| --- | --- | --- |
| 0 | 0 | The token and the database are as expected |
| 1066 | 1 | Wrong account |
| 1066 | 2 | Wrong restrictions, or a member of Administrators |
| 1066 | 3 | Wrong privileges |
| 1066 | 4 | The token could not be read |
| 1066 | 5 | The database was refused |
| 1066 | 6 | Windows did not accept that the service was running |

Any other ending is a failure too. If Windows does not accept the service or its
final status, the process exits with code 3. The service writes no log and gives
no further details, but Windows may log that it failed.

A future installer must protect the program, its folder and its registration. It
must give the service its own process, its virtual account, a restricted service
SID and only the privilege above. The token check catches mistakes in that setup.
It does not prove that the installer, the program file or any other process can be
trusted, and it does not stop an administrator. The restrictions limit what the
service can write, not what it can read or whether it can use the network.

Another Windows version could give such a service a different token. The writer
would then refuse to open the database.

## Reading software registrations

The library in `stillwatch-collector` reads the entries directly below
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`. Windows keeps
separate 64-bit and 32-bit views of this key. `read_machine_registrations` reads
one view once and gives the entries one at a time, without merging, filtering
or saving them.

For each entry it gives the exact name of the key and the exact type and bytes of
nine values, such as `DisplayName` and `Publisher`. It only reads. It never
follows registry links, opens the paths it finds or runs anything.

Whatever could not be read is reported, not skipped silently. That includes
entries without access, registry links and values over 1 MiB. A pass ends early if
Windows reports a change to the key or anything below it.

`MachineMonitor` watches both machine views. It starts listening before reading
each view, then reads that view again when Windows signals a change. A burst of
changes can lead to just one new pass. Each pass reports how it ended. The
caller must keep the last known entries if a read fails or has gaps.

If a key disappears or changes during a pass, the monitor retries after one
second. Repeated interruptions can stretch that delay to a minute. A pass with
gaps stays responsive to changes and gets another try within about a minute.
The monitor also refreshes a complete view every 15 minutes in case Windows
missed a change. These times can slip during sleep or a slow read or callback.
`MachineMonitor::run` does not compare passes. Neither way to run it classifies
installations or saves a history.

`MachineMonitor::run_with_changes` gives the same passes and also compares those over
each view. It tells when an entry was added or removed and when the text of its
`DisplayVersion` changed. These are differences between registrations, not proof that
software was installed or removed.

- The first list of each view is only remembered. Nothing is kept after the monitor
  stops, so changes while it is not running are not noticed.
- Names are compared without case, like Windows does, and the views never with each
  other.
- A version that is missing or unusable is no change. One longer than 512 UTF-16 units
  is reported as a gap. A change says whether the numbers went up or down, if both have
  the same form. Otherwise that is unknown.
- An entry counts as removed once two passes at least 30 seconds apart did not list it
  and its exact key is missing too. A missing entry brings the next pass forward to
  about a minute after it was first missed. If its removal cannot be confirmed then,
  that is reported as a gap, and the entry is kept and checked again in later passes.
- A failed or interrupted pass, or a missing `Uninstall` key, never removes anything.
- The caller sets how many bytes to keep for the names and versions of each view. If
  they do not fit, that is reported as a gap, and the next list that fits starts over.
  All registrations are still given.

Even a complete pass has limits:

- It lists registrations, not installed software. Some programs register nothing,
  and entries can be stale or false.
- It does not cover programs registered only for one user, which are
  [read separately](#reading-the-registrations-of-one-user).
- It is not a snapshot. Restoring or replacing a key can go unnoticed, so an entry
  that was not seen is never proof that it was removed.

See [the library's documentation](crates/stillwatch-collector/src/lib.rs) for
details.

### Finding user profiles

Programs can also be registered for one user. `discover_profiles` finds the
profiles to try but does not read their registrations. It lists the names in two
places:

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, where Windows
  keeps the profiles it knows.
- `HKEY_USERS`, where Windows loads profiles in use.

For each SID it reports which of the two had it and whether the key of that user
could be opened. It also reports separately whether each list could be read to the
end without a noticed change. It checks the keys it opens for registry links but
never reads the data of any value. It loads no profile and keeps no key open. Call
it again for a newer answer.

These are only hints about what to try:

- This is not a list of all accounts. Accounts without a profile are missing, and
  entries can be stale.
- It skips names that do not have the exact form of a local, domain or Microsoft
  Entra user's SID, such as SYSTEM and `.bak` entries. Service accounts whose SIDs
  have that form are included.
- A loaded profile does not mean that someone is signed in, and a matching name
  does not prove whose it is.
- Access can change at once and depends on the account running the program. A
  reader must always try. A user whose key is missing or refused can still have
  software.
- It is not a snapshot, and changes can go unnoticed, such as one loaded profile
  replacing another. A profile that was not listed is never proof that it was
  removed.

### Reading the registrations of one user

`read_user_registrations` takes one SID that `discover_profiles` found. It reads the
same nine values from the entries directly below
`HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Uninstall`, which has no
separate 32-bit view. Each entry says which user, or which view of the whole
machine, it came from. Entries with the same name are never merged.

This reads one user once. [`UserMonitor`](#monitoring-the-registrations-of-users) goes
through all of them. A caller that does so itself should try each SID once, even if a
list was incomplete or the key could not be opened before, and keep what
`discover_profiles` reported next to the results.

An open key can delay Windows when it unloads a profile. By default Windows can
force the unload, which makes open keys unusable, but a policy can make it wait
until they are closed. The library therefore opens the keys again for each entry and
closes them before handing it over. The caller never holds one, however long it
takes. A delay while an entry is being read remains possible.

A pass ends early if `Uninstall` or a key above it cannot be opened, or if the list
of entries changes, such as when the profile is unloaded. Entries given before that
remain usable as a part. If only the key of one entry cannot be opened, such as when
access is denied, that entry is still given with the reason and counts as a gap. The
pass then tries the later entries as long as the list stays the same.

Beyond the limits above:

- A profile that is not loaded or not accessible is reported and has to be tried
  again later. Like a missing `Uninstall` key, this is never reported as an empty
  list, and it does not mean that the user has no software.
- The checks look only at the number of entries and the time the list itself was
  last written. They can miss changes to the values of an entry. They also miss a
  replaced entry, or even a replaced profile, if both stay the same. Reading a
  single value may still notice that it changed meanwhile, which counts as a gap.
- A complete pass only means that the list was read to its end without a noticed
  change and that no entry had a gap. It does not show that the user is signed in,
  that the entries are current or that one not seen was removed.

### Monitoring the registrations of users

`UserMonitor` finds the users and reads each of them as described above, then reads a
user again when something seems to have changed. It runs until it is stopped. Like
`MachineMonitor`, it gives complete new passes, each with how it ended, and does not
classify installations or save a history. `UserMonitor::run` does not compare the passes.

Windows only reports that something below `HKEY_USERS` changed, not for whom. After a
report, or after a minute without one, the monitor looks for users again. It compares
the names and times of last write of each user's entries with those before the last
pass, and reads the users for whom something differs. Each time it also gives the new
result of `discover_profiles` and whether Windows accepted the request to report
changes. Without that, changes are still looked for about once a minute.

- A stable change is normally read within a few seconds. Everyone else is read again
  15 minutes after a complete pass, and a minute after one that was not, such as when
  the profile is not loaded.
- If a list changes while it is read, the monitor tries again after one second.
  Repeated interruptions can stretch that to a minute.
- After any work it pauses for ten times as long as that took, and for at least a
  second. This limits the load if other programs write to `HKEY_USERS` all the time.
  The pause is at most a minute after looking for changes and 15 minutes for a user
  whose registrations take long to read.
- These times can slip during sleep, slow reads or a slow callback.

It keeps no key of a profile open while it waits or hands over a result, so that Windows
can unload the profile. A short delay remains possible.

A user who is no longer listed, or whose profile was unloaded, is only not covered for
now. The caller must keep what was last known about them. It is never proof that
software was removed. Names and times can also stay the same after a change, which is
then only noticed by the pass after 15 minutes.

`UserMonitor::run_with_changes` gives the same kind of passes and also compares those over
each user. Names, versions and removals follow the rules of
`MachineMonitor::run_with_changes`, and users are never compared with each other. A
profile can be unloaded, or another one loaded under the same SID, so there is more to it:

- Lists are only compared like those of the machine while the profile stays listed in
  `HKEY_USERS` and accessible. After anything else, the next list starts over. Versions of
  entries in both lists are still compared, although they can be from different profiles.
  Entries that are only in one of them are reported as two counts, not as added or
  removed.
- While a complete list of `HKEY_USERS` is not available, nothing is removed, and no first
  list is remembered. The user is read once more when it is available again.
- If only `Uninstall` is missing, what is known is kept, and missing entries have to be
  confirmed from the beginning. It counts as an empty list only if no entry was ever seen.
- The monitor also asks Windows to report names that are added or removed directly below
  `HKEY_USERS`. After such a report, every user starts over and is read once more. If
  Windows refuses, nothing is compared, which is reported as a gap.
- A user is forgotten once neither of the two lists has them, which is reported with the
  number of entries that were known. This never counts as a removal. While one of the
  lists cannot be read, nobody is forgotten, so users who are gone keep taking memory.
- The caller sets how many bytes to keep for each user. There is no limit for all users
  together.

That report is a hint and no proof. Windows was seen to send it when a profile is loaded,
but not reliably when one is unloaded, and a very quick replacement can go unnoticed. It
also does not say whose profile it was. On a computer where other profiles are loaded
often, everyone is read more often, additions and removals can become mere counts, and
removals may never be confirmed.

### Reading the products of Windows Installer

`msi::read_products` asks Windows Installer itself for the products in one scope:
those for the whole machine, or the managed or the unmanaged ones of one SID that
`discover_profiles` found. It never reads the private registry keys of Windows
Installer, compares the products with the registrations above or changes anything.

For each product it gives the scope, the product code and three properties exactly as
Windows gave them: `State`, `VersionString` and `Version`. Each is read on its own,
and a failure keeps its exact error code or reason. Text over 1 MiB is reported but
not read. Only a `State` of `5` means installed and only `1` means advertised, which
is offered to users but not installed. Anything else is unknown. A version never
decides this.

The result says how the pass ended and whether a product had gaps. Gaps can be normal.
Products that are only advertised usually have no `VersionString`, for example, so a
gap is not a reason to try again.

Nothing here says that a list is complete:

- Reaching the end only means that Windows gave no more products to this process.
- Windows leaves out unmanaged products of other users that are only advertised,
  without any notice. Some properties of their installed products can be missing.
- Reading other users needs administrator rights. Being refused does not mean that a
  user has no products.
- Products of users that `discover_profiles` does not list cannot be read. It always
  skips SYSTEM, but includes service accounts whose SIDs have the form of a user's.
  Its entries can be stale, and Windows can answer with an empty list for those.
- An error while listing ends the pass and can hide later products. So does a product
  code that appears twice, which is reported separately. Products given before remain
  usable as a part.
- It is not a snapshot, and changes are not checked for. A product that was not seen is
  never proof that it was removed.

### Monitoring the products of Windows Installer

`MsiMonitor` finds the users and reads the products of the machine and both scopes of
every user as described above, whether or not their profile is loaded. It does all of
this again and again until it is stopped. Like the other monitors, it gives complete new
passes, each with how it ended, and does not classify installations or save a history.
`MsiMonitor::run` does not compare the passes. Each time it also gives the new result of
`discover_profiles`.

Everything is read again about a minute after the last time. That also finds what Windows
Installer does not log, such as some products that an administrator assigns. To be faster
than that, the monitor asks Windows to report events that Windows Installer writes to the
local Application log, and starts about 150 milliseconds after the first one.

- An event is only a hint. The monitor never looks at what it says. Failed installations
  are logged too, and other programs can write such events. None of this tells what was
  installed, updated or removed.
- Not every account may read that log. The monitor then reports the error code and reads
  everything about once a minute, or sooner for the retries below. It asks again each time.
- The monitor tries again after one second if a list of users changed while it was read, a
  product code appeared twice or Windows could not list the next product for any reason but
  denied access. Repeated problems can stretch that to a minute. Any other problem waits
  for the next usual reading or event.
- After any work it pauses for ten times as long as that took, for at least a second and
  at most a minute.
- These times can slip during sleep, slow answers from Windows or a slow callback.

The first time it asks for events, it loads `wevtapi.dll` from the system directory. That
library stays loaded until the process ends, once for all monitors.

A user who is no longer listed is only not covered for now, and a product that was not
seen may still be installed. The caller must keep what was last known.

`MsiMonitor::run_with_changes` gives the same kind of passes and also compares those over
each scope. It tells when a product code became installed there, when it no longer was and
when the text of its `VersionString` changed. These are differences between what Windows
Installer said at two times, not a history. They do not prove that a setup succeeded or that
files exist. A setup for a single user that failed was seen to leave a registration that
Windows kept reporting as installed, and such a product is given as installed too.

- The first list of each scope is only remembered. Nothing is kept after the monitor stops.
- Scopes and product codes are never compared with each other. An upgrade that uses a new
  code is one product more and later one less. A product that is only advertised does not
  count as installed.
- A version that is missing or unusable is no change. One longer than 512 UTF-16 units is
  reported as a gap. A change only says whether the version went up or down if both are
  exactly three numbers within the limits of Windows Installer, which ignores a fourth.
- A product counts as no longer installed once two passes at least 30 seconds apart did not
  list it, or both gave it as only advertised. Windows leaves out unmanaged products of other
  users that are only advertised, so those look like they are missing.
- Every change is confirmed with a separate question about exactly that product. What is not
  confirmed is reported as a gap, and what was known is kept. A failed pass changes nothing.
- Products of a user can be newly installed or change while the profile is not loaded. They
  only count as no longer installed while both lists of users have the user and the key in
  `HKEY_USERS` can be opened. A user who is in neither list is forgotten, which is reported
  and never counts as a removal.
- The caller sets how many bytes to keep for each scope. If that is not enough, it is reported
  as a gap, and the next list that fits starts over. All products are still given.

An installation can be undone after Windows already showed its changes. So nothing is compared
while the service of Windows Installer is busy, which the monitor only asks about and never
changes. This is reported as a gap and tried again after one second, then ever later up to a
minute. If the service cannot be asked or gives an unusual answer, nothing is compared either,
without trying again early.

A quiet service is only what was observed, not a guarantee. Its status can be late, and an
installation can begin and end between two looks or pause between its parts. Any installation
defers all scopes, so many in a row can delay changes for as long as they last. What changed
before the first list that could be used, or between two passes, is never given.

### Monitoring everything together

`DesktopMonitor` runs the three monitors above at the same time, each on a thread of its
own, until it is stopped. It gives exactly what their `run_with_changes` gives, to one
callback for each:

```rust
let monitor = DesktopMonitor::new()?;
let stop = monitor.stop_handle(); // Stops all three, from any thread.
monitor.run_with_changes(budget, |machine| { /* ... */ }, |user| { /* ... */ }, |msi| { /* ... */ })
```

Nothing is merged. The same software can come from more than one source, and these stay
separate observations that can disagree. The order is only kept within one source. `budget`
applies to each machine view, each user and each scope of Windows Installer as before, and is
no limit for all of them together.

All three first ask Windows to report changes, and nothing is read before each has tried. A
slow start of one therefore leaves no time in which another already reads but this one
notices nothing. A request that fails is reported as in the separate monitors and holds
nobody up. This is still no snapshot. What changed before the first list that can be compared
is only part of that list. If Windows reports a change to either machine view before its first
pass is over, even before anything of it was read, that pass ends early and is tried again
after a second. This is likelier for the 32-bit view, because it is read after the 64-bit one.

- All callbacks must return promptly. They are called at the same time as each other, and must
  not wait for one another, run a monitor, read registrations or leave their thread
  impersonating someone. **None of the three may ask Windows Installer for products or change
  any**, because that can disturb a pass on another thread.
- After a request to stop, callbacks can still be called until the monitor returns, such as for
  the end of a pass. A call to Windows or a callback that takes long is not interrupted and
  delays the return.
- If one source cannot go on or a callback panics, all are stopped. Once every thread has
  ended, the error is returned or the panic goes on in the caller. Nothing is restarted. If
  Windows refused to set the event that stops them, which is not expected, the others would go
  on until a stop handle succeeds.
- Everything is read as the process. If the calling thread impersonates someone, or that cannot
  be ruled out, it refuses to start. It uses no privilege and never changes the identity of a
  thread.

## Build and test

You need 64-bit Windows and stable Rust with the MSVC toolchain.

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\stillwatch-collector.exe --version
```

On 64-bit x86, [`.cargo/config.toml`](.cargo/config.toml) links the C runtime into
both programs, so they do not need the Visual C++ Redistributable. Fixes to that
runtime therefore need a rebuild. Run Cargo inside this repository and leave
`RUSTFLAGS` unset, because either can bypass this setting. A test checks it. Other
processor types are not tested.

### Testing the registration reader

Normal test runs use made-up answers and read a few keys that every Windows
system has. They never read the real registrations or list profiles. They load the
library of Windows Installer but never ask it about products or its service. Two tests
ask Windows to report new events of Windows Installer in the Application log, but never
look at what one says or write there. One test briefly impersonates its own account on a
thread of its own, which needs no special rights.

Five ignored tests need an elevated terminal. Each creates temporary keys in
`HKLM\SOFTWARE`, named `sw5b-` plus 16 random hex digits, and removes them after use.
Three use both views. One of these checks that removals are noticed, which takes more
than a minute. The other two use only the 64-bit view. They check that a change while
looking for users is noticed, and that a watch for names reports a new key but not a
changed value. Neither lists or opens a profile. If a test is killed, restarting
Windows discards the temporary keys.

```powershell
cargo test --locked -p stillwatch-collector --lib -- --ignored --test-threads=1
```

### Testing the writer service

Normal test runs cover its decisions with made-up tokens and check that it refuses
to run outside the service manager. They never register a service. One ignored
test makes real restricted tokens from its own and only reads them. Nothing runs
with them. Run it from an ordinary terminal that is not elevated:

```powershell
cargo test --locked -p stillwatch-writer a_real_restricted_token -- --ignored
```

No test in this repository starts the writer as a real service.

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
cargo test --locked -p stillwatch-storage without_a_record -- --ignored --nocapture
```

The first storage test also verifies its database in new processes that are given
only the generated name. It starts them itself, as the ignored test
`reopens_a_real_database_by_name`, which does nothing when run alone. This shows
that a fresh process can verify the database after the handles used to create it
are closed. The process that created it is still running. The test also saves one
made-up failure and refuses a stale one, then checks that beginning a pass, saving
and recovery are refused wherever verification is. The second one stops setup just
before the record is written and checks that nothing adopts what is left. Normal
test runs also start PowerShell a few times, to keep a temporary journal mapped
into memory during a save, or a temporary database during recovery. Restarting
Windows and losing power are not tested.

To check access from a standard user account, set one or both of these variables
to `1` first. At each pause the test prints one line, then waits for a newline or
the end of standard input before it continues and cleans up.

| Variable | Line | What exists |
| --- | --- | --- |
| `STILLWATCH_TEST_PAUSE` | `READY sw2b-<hex digits>` | Directory test: the directory. Storage tests: also `inventory.sqlite3` and the journal that SQLite uses only for setup, just before the commit. There is no key yet. |
| `STILLWATCH_TEST_PAUSE_RECORDED` | `RECORDED sw2b-<hex digits>` | First storage test only: the directory, the finished database, its empty journal and the key `HKLM\SOFTWARE\sw2b-<hex digits>`. |

With both set, the first storage test pauses twice and needs a newline for each,
unless standard input has ended.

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
