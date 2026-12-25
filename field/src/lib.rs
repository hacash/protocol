//! Hacash wire types and schema, with the shared codecs from `hacash-field`.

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
pub use json::*;
pub use schema::*;
pub use types::*;
