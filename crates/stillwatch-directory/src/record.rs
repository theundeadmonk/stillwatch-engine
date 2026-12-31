//! The registry record that remembers one directory and one file.
//!
//! It is a single value, written once in a new, protected key. It lives in the
//! registry so that it cannot travel with a copied or replaced directory.

use crate::security::{PROTECTED_KEY_SDDL, is_protected_key};
use crate::sys::{Key, REG_BINARY, Value};
use crate::{EntryId, Error};

pub const VALUE_NAME: &str = "Identity";
/// Windows keeps the target of a registry link in this value.
pub const LINK_VALUE_NAME: &str = "SymbolicLinkValue";

/// The marker, the version, the volume, the directory, then the file. Numbers
/// are little-endian.
pub const LEN: usize = 4 + 4 + 8 + 16 + 16;
const MAGIC: [u8; 4] = *b"SWID";
const VERSION: u32 = 1;

/// Both entries are on the same volume.
#[derive(PartialEq, Eq)]
pub struct Record {
    pub volume: u64,
    pub directory: [u8; 16],
    pub file: [u8; 16],
}

impl Record {
    pub fn directory(&self) -> EntryId {
        EntryId {
            volume: self.volume,
            file: self.directory,
        }
    }

    pub fn file(&self) -> EntryId {
        EntryId {
            volume: self.volume,
            file: self.file,
        }
    }

    pub fn encode(&self) -> [u8; LEN] {
        let mut bytes = [0; LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..8].copy_from_slice(&VERSION.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.volume.to_le_bytes());
        bytes[16..32].copy_from_slice(&self.directory);
        bytes[32..].copy_from_slice(&self.file);
        bytes
    }

    pub fn decode(bytes: &[u8; LEN]) -> Option<Self> {
        let (magic, rest) = bytes.split_first_chunk()?;
        let (version, rest) = rest.split_first_chunk()?;
        let (volume, rest) = rest.split_first_chunk()?;
        let (directory, rest) = rest.split_first_chunk()?;
        (*magic == MAGIC && u32::from_le_bytes(*version) == VERSION).then_some(Self {
            volume: u64::from_le_bytes(*volume),
            directory: *directory,
            file: rest.try_into().ok()?,
        })
    }
}

/// Any key with the name counts, whatever it holds. Uncertainty is an error.
pub fn require_absent(leaf: &str) -> Result<(), Error> {
    match Key::open(leaf)? {
        None => Ok(()),
        Some(_) => Err(Error::RecordExists),
    }
}

/// Reads the record without changing it. The result is only a claim until it
/// is compared with open handles.
pub fn read(leaf: &str) -> Result<Record, Error> {
    let key = Key::open(leaf)?.ok_or(Error::RecordAbsent)?;
    if !is_protected_key(key.security_descriptor()?.bytes())
        || key.value::<LEN>(LINK_VALUE_NAME)? != Value::Absent
    {
        return Err(Error::RecordInvalid);
    }
    match key.value(VALUE_NAME)? {
        Value::Absent => Err(Error::RecordIncomplete),
        Value::Exact(bytes) => Record::decode(&bytes).ok_or(Error::RecordInvalid),
        Value::Other => Err(Error::RecordInvalid),
    }
}

/// Writes the record in a new key, then reads it back. Once the key exists,
/// every failure is [`Error::RecordUnconfirmed`].
pub fn publish(leaf: &str, record: &Record) -> Result<(), Error> {
    let key = Key::create(leaf, PROTECTED_KEY_SDDL)?.ok_or(Error::RecordExists)?;
    let write = || {
        if !is_protected_key(key.security_descriptor()?.bytes()) {
            return Err(Error::RecordInvalid);
        }
        key.set_value(VALUE_NAME, REG_BINARY, &record.encode())?;
        read(leaf)
    };
    match write() {
        Ok(written) if written == *record => Ok(()),
        _ => Err(Error::RecordUnconfirmed),
    }
}
