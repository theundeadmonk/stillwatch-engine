//! Decides whether an owner and access list are acceptable.
//!
//! Descriptors are parsed from self-relative bytes with bounds checks. Anything
//! missing, malformed or not understood is refused.

use windows_sys::Win32::Security::{
    CONTAINER_INHERIT_ACE, INHERIT_ONLY_ACE, INHERITED_ACE, OBJECT_INHERIT_ACE, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, SE_SELF_RELATIVE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
};
use windows_sys::Win32::System::Registry::KEY_ALL_ACCESS;

/// Owned by Administrators, with inheritance from the parent blocked and
/// inheritable full control for SYSTEM and Administrators only.
pub const PROTECTED_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The same for a registry key, except that nothing is inheritable.
pub const PROTECTED_KEY_SDDL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";

const SYSTEM: &[u32] = &[18];
const ADMINISTRATORS: &[u32] = &[32, 544];
const TRUSTED_INSTALLER: &[u32] = &[
    80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
];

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
            && descriptor.owner.is(ADMINISTRATORS)
            && descriptor.is_private(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, FILE_ALL_ACCESS)
    })
}

/// Whether the descriptor is exactly what [`PROTECTED_KEY_SDDL`] produces.
pub fn is_protected_key(descriptor: &[u8]) -> bool {
    Descriptor::parse(descriptor).is_some_and(|descriptor| {
        descriptor.blocks_inheritance
            && descriptor.owner.is(ADMINISTRATORS)
            && descriptor.is_private(0, KEY_ALL_ACCESS)
    })
}

/// Whether the descriptor is exactly what a new file inherits from a directory
/// created with [`PROTECTED_SDDL`].
///
/// The owner comes from the creating token. It can always change permissions,
/// so only the accounts that already have full control are accepted.
pub fn is_protected_file(descriptor: &[u8]) -> bool {
    Descriptor::parse(descriptor).is_some_and(|descriptor| {
        !descriptor.blocks_inheritance
            && (descriptor.owner.is(ADMINISTRATORS) || descriptor.owner.is(SYSTEM))
            && descriptor.is_private(INHERITED_ACE, FILE_ALL_ACCESS)
    })
}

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

    /// Whether the rules allow this access to SYSTEM, then to Administrators,
    /// each with exactly these flags, and nothing else.
    fn is_private(&self, flags: u32, access: u32) -> bool {
        let is_expected = |rule: &Rule, sid| {
            rule.allows && rule.flags == flags && rule.mask == access && rule.sid.is(sid)
        };
        matches!(&self.rules[..], [first, second]
            if is_expected(first, SYSTEM) && is_expected(second, ADMINISTRATORS))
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

    /// Whether this is `S-1-5-` followed by exactly these values.
    fn is(&self, subauthorities: &[u32]) -> bool {
        self.0[2..8] == [0, 0, 0, 0, 0, 5]
            && self.0[8..]
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .eq(subauthorities.iter().map(|value| value.to_le_bytes()))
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
    use crate::sys::LocalDescriptor;

    const INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    fn descriptor(sddl: &str) -> Vec<u8> {
        let descriptor = LocalDescriptor::from_sddl(sddl).expect(sddl);
        assert!(!descriptor.bytes().is_empty());
        descriptor.bytes().to_vec()
    }

    #[test]
    fn only_the_exact_protected_descriptor_is_accepted() {
        assert!(is_protected(&descriptor(PROTECTED_SDDL)));

        let refused = [
            ("wrong owner", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("no owner", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("unprotected", "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("no DACL", "O:BA"),
            ("null DACL", "O:BAD:PNO_ACCESS_CONTROL"),
            ("empty DACL", "O:BAD:P"),
            ("missing rule", "O:BAD:P(A;OICI;FA;;;SY)"),
            ("repeated rule", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;SY)"),
            ("other account", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BU)"),
            (
                "extra grant",
                "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FR;;;BU)",
            ),
            ("deny rule", "O:BAD:P(D;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("inherit only", "O:BAD:P(A;OICIIO;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("inherited", "O:BAD:P(A;OICIID;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("not inheritable", "O:BAD:P(A;;FA;;;SY)(A;OICI;FA;;;BA)"),
            ("less access", "O:BAD:P(A;OICI;FR;;;SY)(A;OICI;FA;;;BA)"),
            ("generic access", "O:BAD:P(A;OICI;GA;;;SY)(A;OICI;FA;;;BA)"),
        ];
        for (name, sddl) in refused {
            assert!(!is_protected(&descriptor(sddl)), "{name}");
        }
    }

    #[test]
    fn only_the_exact_inherited_file_descriptor_is_accepted() {
        for owner in ["BA", "SY"] {
            let sddl = format!("O:{owner}D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)");
            assert!(is_protected_file(&descriptor(&sddl)), "{owner}");
        }

        let refused = [
            ("directory", PROTECTED_SDDL),
            ("other owner", "O:BUD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)"),
            (
                "one user",
                "O:S-1-5-21-1-2-3-1001D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)",
            ),
            ("no owner", "D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)"),
            ("protected", "O:BAD:P(A;ID;FA;;;SY)(A;ID;FA;;;BA)"),
            ("null DACL", "O:BAD:NO_ACCESS_CONTROL"),
            ("not inherited", "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)"),
            ("missing rule", "O:BAD:(A;ID;FA;;;SY)"),
            ("wrong order", "O:BAD:(A;ID;FA;;;BA)(A;ID;FA;;;SY)"),
            ("other account", "O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BU)"),
            ("less access", "O:BAD:(A;ID;FA;;;SY)(A;ID;FR;;;BA)"),
            (
                "extra grant",
                "O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;;FR;;;BU)",
            ),
        ];
        for (name, sddl) in refused {
            assert!(!is_protected_file(&descriptor(sddl)), "{name}");
        }
    }

    #[test]
    fn only_the_exact_key_descriptor_is_accepted() {
        assert!(is_protected_key(&descriptor(PROTECTED_KEY_SDDL)));

        let refused = [
            ("directory", PROTECTED_SDDL),
            ("wrong owner", "O:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)"),
            ("unprotected", "O:BAD:(A;;KA;;;SY)(A;;KA;;;BA)"),
            ("null DACL", "O:BAD:PNO_ACCESS_CONTROL"),
            ("missing rule", "O:BAD:P(A;;KA;;;SY)"),
            ("wrong order", "O:BAD:P(A;;KA;;;BA)(A;;KA;;;SY)"),
            ("inheritable", "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)"),
            ("inherited", "O:BAD:P(A;ID;KA;;;SY)(A;ID;KA;;;BA)"),
            ("less access", "O:BAD:P(A;;KA;;;SY)(A;;KR;;;BA)"),
            ("deny rule", "O:BAD:P(D;;KA;;;SY)(A;;KA;;;BA)"),
            ("extra grant", "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)"),
        ];
        for (name, sddl) in refused {
            assert!(!is_protected_key(&descriptor(sddl)), "{name}");
        }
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

    #[test]
    fn malformed_descriptors_are_refused() {
        let valid = descriptor(PROTECTED_SDDL);
        assert!(is_safe_parent(&valid) && is_protected(&valid));
        for length in 0..valid.len() {
            let bytes = &valid[..length];
            assert!(!is_safe_parent(bytes) && !is_protected(bytes), "{length}");
        }

        let dacl = u32_at(&valid, 16).expect("DACL offset") as usize;
        let changes = [
            ("descriptor revision", 0, 2),
            ("absolute layout", 3, valid[3] & 0x7F),
            ("owner offset", 7, 0xFF),
            ("DACL offset", 19, 0xFF),
            ("ACL revision", dacl, 3),
            ("ACL too short", dacl + 2, 7),
            ("ACL too long", dacl + 3, 0xFF),
            ("too many rules", dacl + 4, 3),
            ("empty rule", dacl + 10, 0),
            ("short rule", dacl + 10, 16),
            ("long rule", dacl + 11, 0xFF),
            ("SID revision", dacl + 16, 2),
            ("SID shorter than rule", dacl + 17, 0),
            ("SID longer than rule", dacl + 17, 2),
            ("SID too long", dacl + 17, 16),
        ];
        for (name, at, value) in changes {
            let mut bytes = valid.clone();
            bytes[at] = value;
            assert!(!is_safe_parent(&bytes) && !is_protected(&bytes), "{name}");
        }
    }
}
