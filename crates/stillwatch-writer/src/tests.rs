use std::cell::Cell;
use std::process::Command;

use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Security::{
    LUID_AND_ATTRIBUTES, TOKEN_INFORMATION_CLASS, TokenGroups, TokenLogonSid, TokenPrivileges,
    TokenRestrictedSids, TokenUser,
};
use windows_sys::Win32::System::Services::{SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS};

use crate::sys::testing::system_directory;
use crate::sys::{self, Token};
use crate::token::{
    ADMINISTRATORS, Account, EVERYONE, WRITE_RESTRICTED, WRITER, has_only_change_notify,
    has_writer_restrictions, is_same, logon_sid, privileges, sids,
};
use crate::{Failure, verify};

const SYSTEM: Account = Account(5, &[18]);
const LOGON: Account = Account(5, &[5, 0, 1234]);
const OTHER_LOGON: Account = Account(5, &[5, 0, 1235]);

/// Attributes that the service's token has in practice.
const ENABLED: u32 = 7;
const PRIVILEGE_ENABLED: u32 = 3;
const DENY_ONLY: u32 = 0x10;

/// The information blocks of a token, laid out as Windows does.
struct Blocks {
    user: Vec<u8>,
    restricting: Vec<u8>,
    logon: Vec<u8>,
    groups: Vec<u8>,
    privileges: Vec<u8>,
}

impl Blocks {
    /// What the intended registration gives.
    fn expected() -> Self {
        Self {
            user: user(&WRITER, 0),
            restricting: groups(&[WRITER, EVERYONE, LOGON, WRITE_RESTRICTED]),
            logon: groups(&[LOGON]),
            groups: groups(&[EVERYONE, LOGON, WRITE_RESTRICTED]),
            privileges: privilege_list(&[(change_notify(), PRIVILEGE_ENABLED)]),
        }
    }

    fn get(&self, class: TOKEN_INFORMATION_CLASS) -> &[u8] {
        #[allow(non_upper_case_globals)]
        match class {
            TokenUser => &self.user,
            TokenRestrictedSids => &self.restricting,
            TokenLogonSid => &self.logon,
            TokenGroups => &self.groups,
            TokenPrivileges => &self.privileges,
            _ => panic!("unexpected query"),
        }
    }

    fn outcome(&self) -> Result<(), Failure> {
        outcome(|class| Some(self.get(class)))
    }
}

const CLASSES: [TOKEN_INFORMATION_CLASS; 5] = [
    TokenUser,
    TokenRestrictedSids,
    TokenLogonSid,
    TokenGroups,
    TokenPrivileges,
];

/// Also checks that the store is verified only for an accepted token.
fn outcome<T: AsRef<[u8]>>(
    query: impl Fn(TOKEN_INFORMATION_CLASS) -> Option<T>,
) -> Result<(), Failure> {
    let store_verified = Cell::new(false);
    let result = verify(query, || {
        store_verified.set(true);
        Ok(())
    });
    assert_eq!(store_verified.get(), result.is_ok());
    result
}

fn change_notify() -> LUID {
    sys::change_notify_privilege().expect("look up privilege")
}

fn user(account: &Account, attributes: u32) -> Vec<u8> {
    with_sids(0, &[(account, attributes)])
}

fn groups(accounts: &[Account]) -> Vec<u8> {
    let entries: Vec<_> = accounts.iter().map(|account| (account, ENABLED)).collect();
    let mut block = with_sids(8, &entries);
    block[..4].copy_from_slice(&(accounts.len() as u32).to_le_bytes());
    block
}

/// Entries of an address, attributes and padding from `start`, then the SIDs.
fn with_sids(start: usize, entries: &[(&Account, u32)]) -> Vec<u8> {
    let mut block = vec![0; start + 16 * entries.len()];
    let mut offsets = Vec::new();
    for (account, _) in entries {
        offsets.push(block.len());
        block.extend(account.sid());
    }
    // The block no longer grows, so its address is final.
    for (index, (_, attributes)) in entries.iter().enumerate() {
        let entry = start + 16 * index;
        block[entry + 8..entry + 12].copy_from_slice(&attributes.to_le_bytes());
        point(&mut block, entry, offsets[index] as isize);
    }
    block
}

/// Makes the entry at `entry` refer to the given offset from the block's start.
fn point(block: &mut [u8], entry: usize, offset: isize) {
    let address = block.as_ptr().addr().wrapping_add_signed(offset);
    block[entry..entry + 8].copy_from_slice(&address.to_le_bytes());
}

fn privilege_list(entries: &[(LUID, u32)]) -> Vec<u8> {
    let mut block = (entries.len() as u32).to_le_bytes().to_vec();
    for (luid, attributes) in entries {
        block.extend(luid.LowPart.to_le_bytes());
        block.extend(luid.HighPart.to_le_bytes());
        block.extend(attributes.to_le_bytes());
    }
    block
}

#[test]
fn the_expected_token_leads_to_the_store() {
    let mut blocks = Blocks::expected();
    assert_eq!(blocks.outcome(), Ok(()));
    let refused = verify(
        |class| Some(blocks.get(class)),
        || Err(stillwatch_storage::Error::SidecarPresent),
    );
    assert_eq!(refused, Err(Failure::Storage));

    blocks.restricting = groups(&[WRITE_RESTRICTED, LOGON, EVERYONE, WRITER]);
    assert_eq!(blocks.outcome(), Ok(()), "another order");
    blocks.privileges.extend([0; 4]);
    assert_eq!(blocks.outcome(), Ok(()), "trailing padding");
}

#[test]
fn only_the_writer_is_accepted_as_user() {
    const OTHER_SERVICE: Account = Account(
        5,
        &[
            80, 568231547, 3340448206, 2455485816, 1894230109, 1971370168,
        ],
    );
    const OTHER_AUTHORITY: Account = Account(3, WRITER.1);
    for (name, user) in [
        ("SYSTEM", user(&SYSTEM, 0)),
        ("other service", user(&OTHER_SERVICE, 0)),
        ("other authority", user(&OTHER_AUTHORITY, 0)),
        ("only for denying", user(&WRITER, DENY_ONLY)),
    ] {
        let blocks = Blocks {
            user,
            ..Blocks::expected()
        };
        assert_eq!(blocks.outcome(), Err(Failure::WrongUser), "{name}");
    }

    // The user is checked before anything else is read.
    let system = user(&SYSTEM, 0);
    let result = outcome(|class| (class == TokenUser).then_some(&system));
    assert_eq!(result, Err(Failure::WrongUser));
}

#[test]
fn only_the_exact_restrictions_are_accepted() {
    for (name, restricting) in [
        ("none", groups(&[])),
        ("no writer", groups(&[EVERYONE, LOGON, WRITE_RESTRICTED])),
        ("no everyone", groups(&[WRITER, LOGON, WRITE_RESTRICTED])),
        ("no logon", groups(&[WRITER, EVERYONE, WRITE_RESTRICTED])),
        ("no write restricted", groups(&[WRITER, EVERYONE, LOGON])),
        (
            "other logon",
            groups(&[WRITER, EVERYONE, OTHER_LOGON, WRITE_RESTRICTED]),
        ),
        (
            "extra",
            groups(&[WRITER, EVERYONE, LOGON, WRITE_RESTRICTED, SYSTEM]),
        ),
        (
            "repeated",
            groups(&[WRITER, EVERYONE, LOGON, WRITE_RESTRICTED, WRITER]),
        ),
        (
            "repeated instead of another",
            groups(&[WRITER, EVERYONE, LOGON, LOGON]),
        ),
    ] {
        let blocks = Blocks {
            restricting,
            ..Blocks::expected()
        };
        assert_eq!(blocks.outcome(), Err(Failure::WrongRestrictions), "{name}");
    }

    for (name, attributes) in [("enabled", ENABLED), ("disabled", 0), ("deny", DENY_ONLY)] {
        let mut groups = groups(&[EVERYONE, ADMINISTRATORS]);
        groups[8 + 16 + 8] = attributes as u8;
        let blocks = Blocks {
            groups,
            ..Blocks::expected()
        };
        assert_eq!(blocks.outcome(), Err(Failure::WrongRestrictions), "{name}");
    }
}

#[test]
fn only_the_enabled_change_notify_privilege_is_accepted() {
    let expected = change_notify();
    let other = LUID {
        LowPart: expected.LowPart + 1,
        ..expected
    };
    let other_high = LUID {
        HighPart: 1,
        ..expected
    };
    for (name, entries) in [
        ("none", &[][..]),
        ("disabled", &[(expected, 0)]),
        ("enabled only by default", &[(expected, 1)]),
        ("other", &[(other, PRIVILEGE_ENABLED)]),
        ("other high part", &[(other_high, PRIVILEGE_ENABLED)]),
        (
            "disabled extra",
            &[(expected, PRIVILEGE_ENABLED), (other, 0)],
        ),
        (
            "repeated",
            &[(expected, PRIVILEGE_ENABLED), (expected, PRIVILEGE_ENABLED)],
        ),
    ] {
        let blocks = Blocks {
            privileges: privilege_list(entries),
            ..Blocks::expected()
        };
        assert_eq!(blocks.outcome(), Err(Failure::WrongPrivileges), "{name}");
    }
}

#[test]
fn unreadable_information_is_refused() {
    let expected = Blocks::expected();
    for class in CLASSES {
        let failed = outcome(|other| (other != class).then(|| expected.get(other)));
        assert_eq!(failed, Err(Failure::UnreadableToken), "query {class}");

        // Each block ends with data that matters, so no shorter one is complete.
        for length in 0..expected.get(class).len() {
            let cut = outcome(|other| {
                let block = expected.get(other);
                Some(if other == class {
                    &block[..length]
                } else {
                    block
                })
            });
            assert_eq!(
                cut,
                Err(Failure::UnreadableToken),
                "{length} bytes of {class}"
            );
        }
    }
}

#[test]
fn malformed_lists_are_refused() {
    let valid = || groups(&[WRITER, EVERYONE, LOGON]);
    assert_eq!(sids(&valid()).map(|sids| sids.len()), Some(3));
    let end = valid().len() as isize;
    let first_sid = 8 + 3 * 16;

    for offset in [-1, isize::MIN, end - 7, end, end + 1] {
        let mut block = valid();
        point(&mut block, 8, offset);
        assert_eq!(sids(&block), None, "SID at {offset}");
    }
    for (name, at, value) in [
        ("one more entry", 0, 4),
        ("huge count", 3, 0xFF),
        ("SID revision", first_sid, 2),
        ("too many subauthorities", first_sid + 1, 16),
    ] {
        let mut block = valid();
        block[at] = value;
        assert_eq!(sids(&block), None, "{name}");
    }
    let mut null = valid();
    null[8..16].fill(0);
    assert_eq!(sids(&null), None, "null SID");

    // A SID that would extend past the end.
    let mut block = valid();
    let last_sid = block.len() - LOGON.sid().len();
    block[last_sid + 1] += 1;
    assert_eq!(sids(&block), None, "long last SID");

    for (name, accounts) in [
        ("no logon", &[][..]),
        ("two logons", &[LOGON, OTHER_LOGON]),
        ("not a logon", &[SYSTEM]),
        ("short logon", &[Account(5, &[5, 0])]),
        ("other authority", &[Account(1, LOGON.1)]),
    ] {
        assert_eq!(logon_sid(&groups(accounts)), None, "{name}");
    }
}

/// The number of entries may be all there is, as Windows does not say whether an
/// empty list is padded.
#[test]
fn a_bare_count_of_zero_is_an_empty_list() {
    assert_eq!(sids(&[0; 4]), Some(vec![]));
    assert_eq!(privileges(&[0; 4]).map(|list| list.len()), Some(0));
}

/// Needs no such service, because Windows computes the SID from the name.
#[test]
fn writer_is_the_windows_sid_of_the_service_name() {
    let output = Command::new(format!("{}\\sc.exe", system_directory()))
        .args(["showsid", "StillwatchWriter"])
        .output()
        .expect("run sc.exe");
    assert!(output.status.success());
    // The labels are localized, but the SID is a word of its own.
    let output = String::from_utf8_lossy(&output.stdout);
    let printed: Vec<&str> = output
        .split_whitespace()
        .filter(|word| word.starts_with("S-1-"))
        .collect();

    let Account(authority, subauthorities) = WRITER;
    let mut expected = format!("S-1-{authority}");
    for value in subauthorities {
        expected += &format!("-{value}");
    }
    assert_eq!(printed, [expected]);
}

#[test]
fn the_token_of_this_process_is_refused() {
    let token = Token::of_this_process().expect("open own token");
    let read = |class| token.query(class).expect("query own token");
    assert!(sids(read(TokenGroups).as_ref()).is_some());
    assert!(sids(read(TokenRestrictedSids).as_ref()).is_some());
    assert!(privileges(read(TokenPrivileges).as_ref()).is_some());
    assert_eq!(outcome(|class| token.query(class)), Err(Failure::WrongUser));
}

/// Derives real tokens only to read them. No process or thread ever uses one.
#[test]
#[ignore = "needs an ordinary, unrestricted user token. See the README"]
fn a_real_restricted_token_is_read_correctly() {
    let own = Token::for_restricting();
    let read = |token: &Token, class| token.query(class).expect("query token");

    // Windows would combine existing restrictions with the new ones.
    let restrictions = read(&own, TokenRestrictedSids);
    assert_eq!(sids(restrictions.as_ref()), Some(vec![]), "unrestricted");

    let own_privileges = read(&own, TokenPrivileges);
    assert_eq!(
        has_only_change_notify(own_privileges.as_ref()),
        Some(false),
        "has privileges to delete"
    );
    // Windows only disables privileges unless they are listed.
    let (kept, deleted): (Vec<_>, Vec<LUID_AND_ATTRIBUTES>) = privileges(own_privileges.as_ref())
        .expect("parse privileges")
        .into_iter()
        .partition(|privilege| is_same(privilege.Luid, change_notify()));
    assert_eq!(kept.len(), 1, "has SeChangeNotifyPrivilege");

    let logon = read(&own, TokenLogonSid);
    let (writer, everyone, write_restricted) =
        (WRITER.sid(), EVERYONE.sid(), WRITE_RESTRICTED.sid());
    let all = [
        &writer[..],
        &everyone,
        &write_restricted,
        logon_sid(logon.as_ref()).expect("logon SID"),
    ];
    // The last case has every SID. The others lack the one with that index.
    for omitted in 0..=all.len() {
        let mut restricting = all.to_vec();
        if omitted < all.len() {
            restricting.remove(omitted);
        }
        let derived = own.restricted(&deleted, &restricting);

        assert_eq!(
            has_writer_restrictions(
                read(&derived, TokenRestrictedSids).as_ref(),
                read(&derived, TokenLogonSid).as_ref(),
            ),
            Some(omitted == all.len()),
            "without SID {omitted}"
        );
        assert_eq!(
            has_only_change_notify(read(&derived, TokenPrivileges).as_ref()),
            Some(true)
        );
        let result = outcome(|class| derived.query(class));
        assert_eq!(result, Err(Failure::WrongUser));
    }
}

#[test]
fn the_final_status_has_the_documented_codes() {
    for (result, exit_code, specific_code) in [
        (Ok(()), 0, 0),
        (Err(Failure::WrongUser), 1066, 1),
        (Err(Failure::WrongRestrictions), 1066, 2),
        (Err(Failure::WrongPrivileges), 1066, 3),
        (Err(Failure::UnreadableToken), 1066, 4),
        (Err(Failure::Storage), 1066, 5),
        (Err(Failure::NotRunning), 1066, 6),
    ] {
        let status = sys::stopped(result);
        assert_eq!(status.dwWin32ExitCode, exit_code, "{result:?}");
        assert_eq!(
            status.dwServiceSpecificExitCode, specific_code,
            "{result:?}"
        );
        assert_eq!(status.dwCurrentState, SERVICE_STOPPED);
        assert_eq!(status.dwServiceType, SERVICE_WIN32_OWN_PROCESS);
        assert_eq!(status.dwControlsAccepted, 0);
    }
}

/// Fails if something, such as `RUSTFLAGS`, bypasses `.cargo/config.toml`.
#[cfg(all(target_arch = "x86_64", target_env = "msvc"))]
#[allow(clippy::assertions_on_constants)]
#[test]
fn the_c_runtime_is_linked_statically() {
    assert!(cfg!(target_feature = "crt-static"));
}
