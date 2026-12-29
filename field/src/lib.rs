//! Hacash fields and schemas, built on the codecs from `hacash-field`.
//!
//! `types` groups records by the value on the wire. Start with [`Address`]
//! and [`Amount`] for account data, then [`WireAmount`] for transaction
//! fields that preserve the incoming representation. [`schema`] describes
//! layouts for SDK tooling. Binary and JSON codecs are separate contracts.

#![forbid(unsafe_code)]

extern crate self as field;

// Old-sys codec error shorthands, mapped onto the new-sys error model (the
// message texts are preserved byte-for-byte):
// - decode/input errors (`normalf!`) carry the stable `invalid_format` class;
// - plain faults (`errf!`) stay plain faults;
// - reverts use `sys::Error::revert` directly at the two revert sites.
// Defined before the module tree so every module sees them (macro_rules are
// textually scoped).
macro_rules! normalf {
    ($($arg:tt)*) => {
        Err(sys::errc(sys::codes::INVALID_FORMAT, format!($($arg)*)))
    };
}

macro_rules! errf {
    ($($arg:tt)*) => {
        Err(sys::Error::fault(format!($($arg)*)))
    };
}

pub mod descfmt;
mod json;
pub mod schema;
mod types;

pub use descfmt::{DESC_SPEC_VERSION, PAYLOAD_PREVIEW_MAX_BYTES};
pub use hacash_field::*;
// Prefer the schema-generating entry point over the basic codec glob import.
pub use field_derive::FieldCodec;
pub use json::*;
pub use schema::*;
pub use types::*;

pub type Cursor<'a> = hacash_field::Reader<'a, DecodeContext>;

/// A field policy describes wire admission only.
///
/// Each chain explicitly selects its accepted address versions.
///
/// Versions 20 and above are wire markers, never literal addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AddressPolicy {
    bits: u32,
}
impl AddressPolicy {
    pub const VERSION_COUNT: u8 = 20;

    pub const fn new(bits: u32) -> Option<Self> {
        if bits == 0 || bits >= 1 << Self::VERSION_COUNT {
            return None;
        }
        Some(Self { bits })
    }
    pub const fn bits(self) -> u32 {
        self.bits
    }
    pub const fn accepts(self, version: u8) -> bool {
        version < Self::VERSION_COUNT && self.bits & (1 << version) != 0
    }
    /// Admitted wire versions in ascending order.
    pub fn versions(self) -> impl Iterator<Item = u8> {
        (0..Self::VERSION_COUNT).filter(move |&v| self.accepts(v))
    }
    pub const fn context(self) -> DecodeContext {
        DecodeContext {
            address_policy: self,
        }
    }
}
/// Passed by value, including when decoding nested values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeContext {
    pub address_policy: AddressPolicy,
}

/// The only information a field codec can ask its caller for.
pub trait Admission: Copy {
    fn admission(self) -> AddressPolicy;
}
impl Admission for DecodeContext {
    fn admission(self) -> AddressPolicy {
        self.address_policy
    }
}
