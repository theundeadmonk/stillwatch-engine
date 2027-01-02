//! Decides whether an owner and access list are acceptable.
//!
//! Descriptors are parsed from self-relative bytes with bounds checks. Anything
//! missing, malformed or not understood is refused.

use windows_sys::Win32::Security::{
    CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE, INHERITED_ACE, OBJECT_INHERIT_ACE, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, SE_SELF_RELATIVE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, READ_CONTROL,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Registry::{KEY_ALL_ACCESS, KEY_QUERY_VALUE};

/// Owned by Administrators, with inheritance from the parent blocked.
///
/// SYSTEM and Administrators get full control of the directory and new files.
/// The [`WRITER`] may list the directory and add files, and may read and write
/// new files but not delete them or change their permissions. Whoever owns a new
/// file may also delete it, so the writer can remove files that it creates itself.
/// The database and its journal are not among them. Naming the owner (`OW`) takes
/// away the right to change permissions that Windows otherwise gives every owner.
pub const PROTECTED_SDDL: &str = "O:BAD:P(A;OIIO;0x110000;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\
    (A;OIIO;0x12019f;;;S-1-5-80-568231547-3340448206-2455485816-1894230109-1971370167)\
    (A;;0x120083;;;S-1-5-80-568231547-3340448206-2455485816-1894230109-1971370167)";

/// Owned by Administrators, with nothing inherited or inheritable. SYSTEM and
/// Administrators get full control. The [`WRITER`] may only read the values and
/// the security.
pub const PROTECTED_KEY_SDDL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)\
    (A;;0x20001;;;S-1-5-80-568231547-3340448206-2455485816-1894230109-1971370167)";

/// What [`PROTECTED_SDDL`] grants, in order.
const DIRECTORY_GRANTS: &[Grant] = &[
    Grant(
        OWNER_RIGHTS,
        OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
        OWNER_FILE_ACCESS,
    ),
    Grant(
        SYSTEM,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        FILE_ALL_ACCESS,
    ),
    Grant(
        ADMINISTRATORS,
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        FILE_ALL_ACCESS,
    ),
    Grant(
        WRITER,
        OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
        WRITER_FILE_ACCESS,
    ),
    Grant(WRITER, 0, WRITER_DIRECTORY_ACCESS),
];

/// What a new file inherits from [`DIRECTORY_GRANTS`], in order.
const FILE_GRANTS: &[Grant] = &[
    Grant(OWNER_RIGHTS, INHERITED_ACE, OWNER_FILE_ACCESS),
    Grant(SYSTEM, INHERITED_ACE, FILE_ALL_ACCESS),
    Grant(ADMINISTRATORS, INHERITED_ACE, FILE_ALL_ACCESS),
    Grant(WRITER, INHERITED_ACE, WRITER_FILE_ACCESS),
];

/// What [`PROTECTED_KEY_SDDL`] grants, in order.
const KEY_GRANTS: &[Grant] = &[
    Grant(SYSTEM, 0, KEY_ALL_ACCESS),
    Grant(ADMINISTRATORS, 0, KEY_ALL_ACCESS),
    Grant(WRITER, 0, KEY_QUERY_VALUE | READ_CONTROL),
];

const OWNER_FILE_ACCESS: u32 = DELETE | SYNCHRONIZE;
const WRITER_FILE_ACCESS: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
const WRITER_DIRECTORY_ACCESS: u32 =
    FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

const SYSTEM: Account = Account::nt(&[18]);
const ADMINISTRATORS: Account = Account::nt(&[32, 544]);
const TRUSTED_INSTALLER: Account = Account::nt(&[
    80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
]);
/// The planned service's own account, `NT SERVICE\StillwatchWriter`. Windows
/// derives this SID from the name alone, whether or not the service exists.
const WRITER: Account = Account::nt(&[
    80, 568231547, 3340448206, 2455485816, 1894230109, 1971370167,
]);
/// Stands for whoever owns the object. Unlike the others, it belongs to the
/// creator authority: `S-1-3-4`.
const OWNER_RIGHTS: Account = Account {
    authority: 3,
    subauthorities: &[4],
};

/// The most that anyone else may do to the drive root itself. Deleting
/// children, writing attributes and changing permissions are all excluded.
const UNTRUSTED_PARENT_ACCESS: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_ADD_SUBDIRECTORY;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// Whether only trusted accounts could redirect or replace a protected child.
pub fn is_safe_parent(descriptor: &[u8]) -> bool {
    let is_trusted = |sid: &Sid| {
        [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER]
            .iter()
            .any(|trusted| sid.is(trusted))
    };
    // Deny rules are ignored rather than credited, so they never make an
    // unsafe grant acceptable.
    Descriptor::parse(descriptor).is_some_and(|descriptor| {
        is_trusted(&descriptor.owner)
            && descriptor.rules.iter().all(|rule| {
                !rule.allows
                    || rule.flags & INHERIT_ONLY_ACE != 0
                    || is_trusted(&rule.sid)
                    || rule.mask & !UNTRUSTED_PARENT_ACCESS == 0
            })
    })
}

/// Whether the descriptor is exactly what [`PROTECTED_SDDL`] produces.
pub fn is_protected(descriptor: &[u8]) -> bool {
    Descriptor::parse(descriptor).is_some_and(|descriptor| {
        descriptor.blocks_inheritance
            && descriptor.owner.is(&ADMINISTRATORS)
            && descriptor.grants_exactly(DIRECTORY_GRANTS)
    })
}

/// Whether the descriptor is exactly what [`PROTECTED_KEY_SDDL`] produces.
pub fn is_protected_key(descriptor: &[u8]) -> bool {
    Descriptor::parse(descriptor).is_some_and(|descriptor| {
        descriptor.blocks_inheritance
            && descriptor.owner.is(&ADMINISTRATORS)
            && descriptor.grants_exactly(KEY_GRANTS)
    })
}

/// Whether the descriptor is exactly what a file gets when SYSTEM or an
/// administrator creates it in a directory created with [`PROTECTED_SDDL`].
///
/// The owner comes from the creating token and may delete the file. A file that
/// the writer created is therefore refused, although it inherits the same rules.
pub fn is_protected_file(descriptor: &[u8]) -> bool {
    Descriptor::parse(descriptor).is_some_and(|descriptor| {
        !descriptor.blocks_inheritance
            && (descriptor.owner.is(&ADMINISTRATORS) || descriptor.owner.is(&SYSTEM))
            && descriptor.grants_exactly(FILE_GRANTS)
    })
}

/// Whom a SID identifies: `S-1-`, the authority, then the subauthorities. The
/// authority matters, because each one numbers its accounts independently.
struct Account {
    authority: u8,
    subauthorities: &'static [u32],
}

impl Account {
    /// An account of the NT authority, `S-1-5-`.
    const fn nt(subauthorities: &'static [u32]) -> Self {
        Self {
            authority: 5,
            subauthorities,
        }
    }
}

/// The account, flags and access of one expected allow rule.
struct Grant(Account, u32, u32);

struct Descriptor<'a> {
    blocks_inheritance: bool,
    owner: Sid<'a>,
    rules: Vec<Rule<'a>>,
}

impl<'a> Descriptor<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let control = u16_at(bytes, 2)?;
        let required = SE_SELF_RELATIVE | SE_DACL_PRESENT;
        if bytes[0] != 1 || control & required != required {
            return None;
        }
        Some(Self {
            blocks_inheritance: control & SE_DACL_PROTECTED != 0,
            owner: Sid::parse(part(bytes, 4)?)?,
            // A null list has no offset. It grants everyone full access.
            rules: parse_rules(part(bytes, 16)?)?,
        })
    }

    /// Whether the rules are these grants, in this order, and nothing else.
    fn grants_exactly(&self, grants: &[Grant]) -> bool {
        self.rules.len() == grants.len()
            && self
                .rules
                .iter()
                .zip(grants)
                .all(|(rule, Grant(account, flags, access))| {
                    rule.allows
                        && rule.flags == *flags
                        && rule.mask == *access
                        && rule.sid.is(account)
                })
    }
}

/// A plain allow or deny entry.
struct Rule<'a> {
    allows: bool,
    flags: u32,
    mask: u32,
    sid: Sid<'a>,
}

fn parse_rules(bytes: &[u8]) -> Option<Vec<Rule<'_>>> {
    let size = usize::from(u16_at(bytes, 2)?);
    // Revision 4 only adds entry types, which are checked one by one.
    if !matches!(bytes[0], 2 | 4) {
        return None;
    }
    let mut rest = bytes.get(..size)?.get(8..)?;
    let count = u16_at(bytes, 4)?;
    let mut rules = Vec::new();
    for _ in 0..count {
        let entry;
        (entry, rest) = rest.split_at_checked(u16_at(rest, 2)?.into())?;
        let sid = entry.get(8..)?;
        rules.push(Rule {
            allows: match entry[0] {
                ACCESS_ALLOWED_ACE_TYPE => true,
                ACCESS_DENIED_ACE_TYPE => false,
                _ => return None,
            },
            flags: entry[1].into(),
            mask: u32_at(entry, 4)?,
            // Nothing may follow the SID, because it would go unchecked.
            sid: Sid::parse(sid).filter(|parsed| parsed.0.len() == sid.len())?,
        });
    }
    Some(rules)
}

/// The bytes of one complete SID.
struct Sid<'a>(&'a [u8]);

impl<'a> Sid<'a> {
    /// Reads the SID at the start of `bytes`, ignoring anything after it.
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        match *bytes {
            [1, count @ 0..=15, ..] => bytes.get(..8 + 4 * usize::from(count)).map(Self),
            _ => None,
        }
    }

    /// Whether this is exactly the account's SID.
    fn is(&self, account: &Account) -> bool {
        self.0[2..8] == [0, 0, 0, 0, 0, account.authority]
            && self.0[8..].as_chunks::<4>().0.iter().copied().eq(account
                .subauthorities
                .iter()
                .map(|value| value.to_le_bytes()))
    }
}

/// Follows the offset stored at `at`. Zero means the part is absent.
fn part(bytes: &[u8], at: usize) -> Option<&[u8]> {
    match u32_at(bytes, at)? {
        0 => None,
        offset => bytes.get(usize::try_from(offset).ok()?..),
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let value = bytes.get(at..)?.first_chunk()?;
    Some(u16::from_le_bytes(*value))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let value = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes(*value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::run;
    use crate::sys::LocalDescriptor;

    const INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    fn descriptor(sddl: &str) -> Vec<u8> {
        let descriptor = LocalDescriptor::from_sddl(sddl).expect(sddl);
        assert!(!descriptor.bytes().is_empty());
        descriptor.bytes().to_vec()
    }

    /// Accepts `valid`, but not with the first match of any `(name, from, to)`
    /// replaced.
    fn assert_exact(check: fn(&[u8]) -> bool, valid: &str, changes: &[(&str, &str, &str)]) {
        assert!(check(&descriptor(valid)), "{valid}");
        for (name, from, to) in changes {
            let changed = valid.replacen(from, to, 1);
            assert_ne!(changed, valid, "{name}");
            assert!(!check(&descriptor(&changed)), "{name}");
        }
    }

    // The rest of each rule for the writer, after its access.
    const WRITER_RULE_END: &str =
        ";;;S-1-5-80-568231547-3340448206-2455485816-1894230109-1971370167)";
    const OTHER_SERVICE_RULE_END: &str =
        ";;;S-1-5-80-568231547-3340448206-2455485816-1894230109-1971370168)";
    const FORGED_WRITER_RULE_END: &str =
        ";;;S-1-3-80-568231547-3340448206-2455485816-1894230109-1971370167)";
    const SERVICES_RULE_END: &str = ";;;S-1-5-80-0)";

    #[test]
    fn only_the_exact_protected_descriptor_is_accepted() {
        let inherited_grant = format!("(A;OIIO;0x12019f{WRITER_RULE_END}");
        let own_grant = format!("(A;;0x120083{WRITER_RULE_END}");
        let both = format!("{inherited_grant}{own_grant}");
        let swapped = format!("{own_grant}{inherited_grant}");
        let extra = format!("{own_grant}(A;;FR;;;BU)");
        assert_exact(
            is_protected,
            PROTECTED_SDDL,
            &[
                ("wrong owner", "O:BA", "O:SY"),
                ("no owner", "O:BA", ""),
                ("unprotected", "D:P", "D:"),
                ("no owner rule", "(A;OIIO;0x110000;;;OW)", ""),
                ("no SYSTEM rule", "(A;OICI;FA;;;SY)", ""),
                ("no inherited writer rule", &inherited_grant, ""),
                ("no writer rule", &own_grant, ""),
                ("neither writer rule", &both, ""),
                ("writer rules swapped", &both, &swapped),
                (
                    "trusted rules swapped",
                    "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                    "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
                ),
                ("extra grant", &own_grant, &extra),
                ("repeated rule", ";;;BA)", ";;;SY)"),
                ("other account", ";;;BA)", ";;;BU)"),
                ("other service", WRITER_RULE_END, OTHER_SERVICE_RULE_END),
                ("all services", WRITER_RULE_END, SERVICES_RULE_END),
                ("forged writer", WRITER_RULE_END, FORGED_WRITER_RULE_END),
                ("NT authority 4 as owner", ";;;OW)", ";;;S-1-5-4)"),
                ("creator as owner", ";;;OW)", ";;;CO)"),
                ("longer owner", ";;;OW)", ";;;S-1-3-4-0)"),
                ("large authority", ";;;OW)", ";;;S-1-0x010000000003-4)"),
                ("forged SYSTEM", ";;;SY)", ";;;S-1-3-18)"),
                ("deny rule", "(A;OICI;FA;;;SY)", "(D;OICI;FA;;;SY)"),
                ("inherit only", "OICI;", "OICIIO;"),
                ("inherited", "OICI;", "OICIID;"),
                ("not inheritable", "OICI;", ";"),
                ("owner of the directory", "OIIO;0x110000", "OI;0x110000"),
                ("owner of folders", "OIIO;0x110000", "OICIIO;0x110000"),
                ("writer of folders", "OIIO;0x12019f", "OICIIO;0x12019f"),
                ("less access", "FA;;;BA", "FR;;;BA"),
                ("generic access", "FA;;;SY", "GA;;;SY"),
                ("owner sets permissions", "0x110000", "0x150000"),
                ("writer deletes files", "0x12019f", "0x13019f"),
                ("writer runs files", "0x12019f", "0x1201bf"),
                ("writer sets file permissions", "0x12019f", "0x16019f"),
                ("writer adds folders", "0x120083", "0x120087"),
                ("writer deletes entries", "0x120083", "0x1200c3"),
                ("writer deletes the directory", "0x120083", "0x130083"),
                ("writer sets permissions", "0x120083", "0x160083"),
                ("writer sets the owner", "0x120083", "0x1a0083"),
                ("writer adds nothing", "0x120083", "0x120081"),
            ],
        );

        for (name, sddl) in [
            ("no DACL", "O:BA"),
            ("null DACL", "O:BAD:PNO_ACCESS_CONTROL"),
            ("empty DACL", "O:BAD:P"),
            ("earlier layout", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("key", PROTECTED_KEY_SDDL),
        ] {
            assert!(!is_protected(&descriptor(sddl)), "{name}");
        }
    }

    #[test]
    fn only_the_exact_inherited_file_descriptor_is_accepted() {
        let writer_grant = format!("(A;ID;0x12019f{WRITER_RULE_END}");
        let rules = format!("(A;ID;0x110000;;;OW)(A;ID;FA;;;SY)(A;ID;FA;;;BA){writer_grant}");
        let valid = format!("O:BAD:{rules}");
        let extra = format!("{writer_grant}(A;;FR;;;BU)");
        let writer_owner = format!("O:{}D:", &WRITER_RULE_END[3..WRITER_RULE_END.len() - 1]);
        assert!(is_protected_file(&descriptor(&format!("O:SYD:{rules}"))));
        assert_exact(
            is_protected_file,
            &valid,
            &[
                ("writer as owner", "O:BAD:", &writer_owner),
                ("other owner", "O:BA", "O:BU"),
                ("one user", "O:BA", "O:S-1-5-21-1-2-3-1001"),
                ("no owner", "O:BA", ""),
                ("protected", "D:", "D:P"),
                ("not inherited", "(A;ID;FA;;;SY)", "(A;;FA;;;SY)"),
                ("writer not inherited", "(A;ID;0x12019f", "(A;;0x12019f"),
                ("no owner rule", "(A;ID;0x110000;;;OW)", ""),
                ("no trusted rule", "(A;ID;FA;;;BA)", ""),
                ("no writer rule", &writer_grant, ""),
                (
                    "wrong order",
                    "(A;ID;FA;;;SY)(A;ID;FA;;;BA)",
                    "(A;ID;FA;;;BA)(A;ID;FA;;;SY)",
                ),
                ("other account", ";;;BA)", ";;;BU)"),
                ("other service", WRITER_RULE_END, OTHER_SERVICE_RULE_END),
                ("forged writer", WRITER_RULE_END, FORGED_WRITER_RULE_END),
                ("forged owner", ";;;OW)", ";;;S-1-5-4)"),
                ("less access", "FA;;;BA", "FR;;;BA"),
                ("writer deletes", "0x12019f", "0x13019f"),
                ("writer sets permissions", "0x12019f", "0x16019f"),
                ("writer has full control", "0x12019f", "FA"),
                ("owner sets permissions", "0x110000", "0x150000"),
                ("extra grant", &writer_grant, &extra),
            ],
        );

        for (name, sddl) in [
            ("null DACL", "O:BAD:NO_ACCESS_CONTROL"),
            ("earlier layout", "O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)"),
            ("directory", PROTECTED_SDDL),
        ] {
            assert!(!is_protected_file(&descriptor(sddl)), "{name}");
        }
    }

    #[test]
    fn only_the_exact_key_descriptor_is_accepted() {
        let writer_grant = format!("(A;;0x20001{WRITER_RULE_END}");
        let extra = format!("{writer_grant}(A;;KR;;;BU)");
        assert_exact(
            is_protected_key,
            PROTECTED_KEY_SDDL,
            &[
                ("wrong owner", "O:BA", "O:SY"),
                ("unprotected", "D:P", "D:"),
                ("no trusted rule", "(A;;KA;;;BA)", ""),
                ("no writer rule", &writer_grant, ""),
                (
                    "wrong order",
                    "(A;;KA;;;SY)(A;;KA;;;BA)",
                    "(A;;KA;;;BA)(A;;KA;;;SY)",
                ),
                ("inheritable", "(A;;KA", "(A;CI;KA"),
                ("inherited", "(A;;KA", "(A;ID;KA"),
                ("writer inheritable", "(A;;0x20001", "(A;CI;0x20001"),
                ("less access", "KA;;;BA", "KR;;;BA"),
                ("deny rule", "(A;;KA;;;SY)", "(D;;KA;;;SY)"),
                ("other service", WRITER_RULE_END, OTHER_SERVICE_RULE_END),
                ("forged writer", WRITER_RULE_END, FORGED_WRITER_RULE_END),
                ("writer sets values", "0x20001", "0x20003"),
                ("writer adds keys", "0x20001", "0x20005"),
                ("writer deletes", "0x20001", "0x30001"),
                ("writer sets permissions", "0x20001", "0x60001"),
                ("writer reads all", "0x20001", "KR"),
                ("extra grant", &writer_grant, &extra),
            ],
        );

        for (name, sddl) in [
            ("null DACL", "O:BAD:PNO_ACCESS_CONTROL"),
            ("earlier layout", "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)"),
            ("directory", PROTECTED_SDDL),
        ] {
            assert!(!is_protected_key(&descriptor(sddl)), "{name}");
        }
    }

    /// Needs no such service, because Windows computes the SID from the name.
    #[test]
    fn writer_is_the_windows_sid_of_the_service_name() {
        let output = run("sc.exe", &["showsid", "StillwatchWriter"]);
        // The labels are localized, but the SID is a word of its own.
        let output = String::from_utf8_lossy(&output);
        let mut sids = output
            .split_whitespace()
            .filter(|word| word.starts_with("S-1-"));
        let sid = sids.next().expect("a SID");
        assert_eq!(sids.next(), None, "one SID");

        let owned = descriptor(&format!("O:{sid}D:"));
        let owned = Descriptor::parse(&owned).expect("valid descriptor");
        assert!(owned.owner.is(&WRITER), "{sid}");
    }

    #[test]
    fn parent_must_not_let_others_replace_the_child() {
        // Rights: 0x2 add file, 0x4 add folder, 0x10 write extended attributes,
        // 0x40 delete child, 0x100 write attributes.
        let cases = [
            ("no grants", "O:SYD:", true),
            (
                "trusted full control",
                "O:BAD:(A;;FA;;;SY)(A;;GA;;;BA)",
                true,
            ),
            ("read and execute", "O:SYD:(A;OICI;0x1200a9;;;BU)", true),
            ("add folder", "O:SYD:(A;;0x4;;;AU)", true),
            ("largest allowed", "O:SYD:(A;;0x1200ad;;;WD)", true),
            ("inherit-only write", "O:SYD:(A;OICIIO;SDGXGWGR;;;AU)", true),
            ("deny", "O:SYD:(D;;FA;;;BU)(A;;0x1200a9;;;BU)", true),
            ("untrusted owner", "O:BUD:(A;;FA;;;SY)", false),
            ("no owner", "D:(A;;FA;;;SY)", false),
            ("no DACL", "O:SY", false),
            ("null DACL", "O:SYD:NO_ACCESS_CONTROL", false),
            ("add file", "O:SYD:(A;;0x2;;;BU)", false),
            ("write extended attributes", "O:SYD:(A;;0x10;;;BU)", false),
            ("delete child", "O:SYD:(A;;0x40;;;BU)", false),
            ("write attributes", "O:SYD:(A;;0x100;;;BU)", false),
            ("delete", "O:SYD:(A;;SD;;;BU)", false),
            ("change permissions", "O:SYD:(A;;WD;;;BU)", false),
            ("change owner", "O:SYD:(A;;WO;;;BU)", false),
            ("generic read", "O:SYD:(A;;GR;;;BU)", false),
            ("generic all", "O:SYD:(A;;GA;;;BU)", false),
            ("forged SYSTEM", "O:SYD:(A;;FA;;;S-1-3-18)", false),
            ("forged SYSTEM owner", "O:S-1-3-18D:", false),
            ("owner rights", "O:SYD:(A;;FA;;;OW)", false),
            // The writer can add files, so it could prepare a replacement.
            ("protected directory", PROTECTED_SDDL, false),
            (
                "denied unsafe grant",
                "O:SYD:(D;;FA;;;BU)(A;;FA;;;BU)",
                false,
            ),
            (
                "unsafe grant last",
                "O:SYD:(A;;0x4;;;AU)(A;;0x40;;;WD)",
                false,
            ),
            (
                "conditional rule",
                "O:SYD:(XA;;FR;;;BU;(Member_of {SID(BA)}))",
                false,
            ),
            (
                "object rule",
                "O:SYD:(OA;;FR;ab721a53-1e2f-11d0-9819-00aa0040529b;;BU)",
                false,
            ),
        ];
        for (name, sddl, expected) in cases {
            assert_eq!(is_safe_parent(&descriptor(sddl)), expected, "{name}");
        }

        for (name, sddl) in [
            // A stock drive root, including the installer's ownership.
            (
                "stock root",
                format!(
                    "O:{INSTALLER}D:PAI(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)\
                     (A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
                ),
            ),
            ("installer grant", format!("O:SYD:(A;;FA;;;{INSTALLER})")),
        ] {
            assert!(is_safe_parent(&descriptor(&sddl)), "{name}");
        }
        // Another service's SID shares only the first value.
        let service = "O:SYD:(A;;FA;;;S-1-5-80-1-2-3-4-5)";
        assert!(!is_safe_parent(&descriptor(service)));
    }

    /// Accepts `sddl`, but not once its bytes are cut short or damaged.
    fn assert_malformed_is_refused(check: fn(&[u8]) -> bool, sddl: &str) {
        let valid = descriptor(sddl);
        assert!(check(&valid));
        for length in 0..valid.len() {
            assert!(!check(&valid[..length]), "{length}");
        }

        let dacl = u32_at(&valid, 16).expect("DACL offset") as usize;
        let count = valid[dacl + 4];
        let mut changes = vec![
            ("descriptor revision", 0, 2),
            ("absolute layout", 3, valid[3] & 0x7F),
            ("owner offset", 7, 0xFF),
            ("DACL offset", 19, 0xFF),
            ("ACL revision", dacl, 3),
            ("ACL too short", dacl + 2, 7),
            ("ACL too long", dacl + 3, 0xFF),
            ("too many rules", dacl + 4, count + 1),
        ];
        let mut rule = dacl + 8;
        for _ in 0..count {
            let (size, subauthorities) = (valid[rule + 2], valid[rule + 9]);
            changes.extend([
                ("empty rule", rule + 2, 0),
                ("short rule", rule + 2, size - 4),
                ("long rule", rule + 3, 0xFF),
                ("SID revision", rule + 8, 2),
                ("SID shorter than rule", rule + 9, subauthorities - 1),
                ("SID longer than rule", rule + 9, subauthorities + 1),
                ("SID too long", rule + 9, 16),
            ]);
            rule += usize::from(size);
        }
        let size = usize::from(u16_at(&valid, dacl + 2).expect("DACL size"));
        assert_eq!(rule, dacl + size, "every rule was damaged");
        for (name, at, value) in changes {
            let mut bytes = valid.clone();
            bytes[at] = value;
            assert!(!check(&bytes), "{name} at {at}");
        }
    }

    #[test]
    fn malformed_parents_are_refused() {
        let parent = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        assert_malformed_is_refused(is_safe_parent, parent);
    }

    #[test]
    fn malformed_directories_are_refused() {
        assert_malformed_is_refused(is_protected, PROTECTED_SDDL);
    }
}
