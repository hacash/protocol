//! Hacash account operations and the shared system primitives.

#![forbid(unsafe_code)]

#[cfg(feature = "accounts")]
mod account;
pub mod error;

#[cfg(feature = "accounts")]
pub use account::*;
pub use error::{codes, errc, origin};
pub use hacash_sys::*;
