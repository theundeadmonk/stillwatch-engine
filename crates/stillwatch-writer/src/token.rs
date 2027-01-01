//! Decides whether a token is the one that the writer service should have.
//!
//! - Its user is `NT SERVICE\StillwatchWriter`.
//! - Its restricting SIDs are the four that Windows gives a service with a
//!   restricted service SID: the service, everyone, its logon session and
//!   `WRITE RESTRICTED`.
//! - Administrators is not among its groups, not even disabled. Other groups are
//!   not checked, because Windows adds several of its own.
//! - Its only privilege is `SeChangeNotifyPrivilege`, and it is enabled.
//!
//! Each piece of information is the block of bytes that Windows returned. It
//! holds the addresses of SIDs in the same block. They are turned into checked
//! offsets and never followed, so parsing needs no unsafe code. Anything
//! malformed is refused.

use std::mem::offset_of;

use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Security::{
    LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, SID_AND_ATTRIBUTES, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_PRIVILEGES, TokenGroups, TokenLogonSid, TokenPrivileges,
    TokenRestrictedSids, TokenUser,
};

use crate::{Failure, sys};

/// `NT SERVICE\StillwatchWriter`. Windows derives it from the name alone.
pub const WRITER: Account = Account(
    5,
    &[
        80, 568231547, 3340448206, 2455485816, 1894230109, 1971370167,
    ],
);
pub const EVERYONE: Account = Account(1, &[0]);
pub const WRITE_RESTRICTED: Account = Account(5, &[33]);
pub const ADMINISTRATORS: Account = Account(5, &[32, 544]);

/// The authority and subauthorities of a SID.
pub struct Account(pub u8, pub &'static [u32]);

impl Account {
    /// The complete SID, as Windows stores it.
    pub fn sid(&self) -> Vec<u8> {
        let mut sid = vec![1, self.1.len() as u8, 0, 0, 0, 0, 0, self.0];
        sid.extend(self.1.iter().flat_map(|value| value.to_le_bytes()));
        sid
    }
}

/// Checks the token that `query` reads, the user first. `query` gives `None` if
/// Windows fails.
pub fn check<T: AsRef<[u8]>>(
    query: impl Fn(TOKEN_INFORMATION_CLASS) -> Option<T>,
) -> Result<(), Failure> {
    let read = |class| query(class).ok_or(Failure::UnreadableToken);
    let require = |answer: Option<bool>, failure| match answer {
        Some(true) => Ok(()),
        Some(false) => Err(failure),
        None => Err(Failure::UnreadableToken),
    };

    require(is_writer(read(TokenUser)?.as_ref()), Failure::WrongUser)?;
    require(
        has_writer_restrictions(
            read(TokenRestrictedSids)?.as_ref(),
            read(TokenLogonSid)?.as_ref(),
        ),
        Failure::WrongRestrictions,
    )?;
    require(
        excludes_administrators(read(TokenGroups)?.as_ref()),
        Failure::WrongRestrictions,
    )?;
    require(
        has_only_change_notify(read(TokenPrivileges)?.as_ref()),
        Failure::WrongPrivileges,
    )
}

/// Any attribute is refused, because a user can be marked as only for denying
/// access.
fn is_writer(user: &[u8]) -> Option<bool> {
    let attributes = u32_at(user, offset_of!(SID_AND_ATTRIBUTES, Attributes))?;
    Some(sid_at(user, user)? == WRITER.sid() && attributes == 0)
}

/// Whether the restricting SIDs are exactly the expected four, in any order.
pub fn has_writer_restrictions(restricting: &[u8], logon: &[u8]) -> Option<bool> {
    let restricting = sids(restricting)?;
    let expected = [
        WRITER.sid(),
        EVERYONE.sid(),
        WRITE_RESTRICTED.sid(),
        logon_sid(logon)?.to_vec(),
    ];
    // These four differ, so a repeated SID would leave another one missing.
    Some(
        restricting.len() == expected.len()
            && expected.iter().all(|sid| restricting.contains(&&sid[..])),
    )
}

/// The SID of the logon session, `S-1-5-5-X-Y`.
pub fn logon_sid(logon: &[u8]) -> Option<&[u8]> {
    match sids(logon)?[..] {
        [sid] if sid.starts_with(&[1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0]) => Some(sid),
        _ => None,
    }
}

fn excludes_administrators(groups: &[u8]) -> Option<bool> {
    Some(!sids(groups)?.contains(&&ADMINISTRATORS.sid()[..]))
}

/// Even a disabled privilege counts, because the process could enable it.
pub fn has_only_change_notify(privileges: &[u8]) -> Option<bool> {
    let expected = sys::change_notify_privilege()?;
    Some(match self::privileges(privileges)?[..] {
        [only] => is_same(only.Luid, expected) && only.Attributes & SE_PRIVILEGE_ENABLED != 0,
        _ => false,
    })
}

pub fn is_same(a: LUID, b: LUID) -> bool {
    (a.LowPart, a.HighPart) == (b.LowPart, b.HighPart)
}

pub fn privileges(information: &[u8]) -> Option<Vec<LUID_AND_ATTRIBUTES>> {
    let start = offset_of!(TOKEN_PRIVILEGES, Privileges);
    entries(information, start, size_of::<LUID_AND_ATTRIBUTES>())?
        .map(|entry| {
            let low = u32_at(entry, offset_of!(LUID_AND_ATTRIBUTES, Luid.LowPart))?;
            let high = u32_at(entry, offset_of!(LUID_AND_ATTRIBUTES, Luid.HighPart))?;
            Some(LUID_AND_ATTRIBUTES {
                Luid: LUID {
                    LowPart: low,
                    HighPart: high.cast_signed(),
                },
                Attributes: u32_at(entry, offset_of!(LUID_AND_ATTRIBUTES, Attributes))?,
            })
        })
        .collect()
}

/// The SIDs of a group list, whatever their attributes.
pub fn sids(information: &[u8]) -> Option<Vec<&[u8]>> {
    let start = offset_of!(TOKEN_GROUPS, Groups);
    entries(information, start, size_of::<SID_AND_ATTRIBUTES>())?
        .map(|entry| sid_at(information, entry))
        .collect()
}

/// The entries of a list that starts with their number. An empty list may end
/// right after it. Anything may follow the last entry.
fn entries(information: &[u8], start: usize, size: usize) -> Option<impl Iterator<Item = &[u8]>> {
    let count = u32_at(information, 0)? as usize;
    let entries = match count {
        0 => &[],
        _ => information.get(start..)?.get(..count.checked_mul(size)?)?,
    };
    Some(entries.chunks_exact(size))
}

/// The SID whose address a `SID_AND_ATTRIBUTES` starts with. It must lie
/// completely inside `information`.
fn sid_at<'a>(information: &'a [u8], entry: &[u8]) -> Option<&'a [u8]> {
    let pointer = entry.get(offset_of!(SID_AND_ATTRIBUTES, Sid)..)?;
    let address = usize::from_le_bytes(*pointer.first_chunk()?);
    let offset = address.checked_sub(information.as_ptr().addr())?;
    let sid = information.get(offset..)?;
    match *sid {
        [1, count @ 0..=15, ..] => sid.get(..8 + 4 * usize::from(count)),
        _ => None,
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}
