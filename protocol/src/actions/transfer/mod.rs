//! Thirteen transfer wire types. Each declares an asset and endpoints.
//! With `execute`, a single implementation resolves the intent, applies the
//! balance or ownership change and returns the completed account operation.

#[cfg(feature = "execute")]
mod execute;
#[cfg(feature = "execute")]
pub use execute::diamond_form;
#[cfg(feature = "execute")]
pub(crate) use execute::diamonds_transfer;

use base::action::AddrOrPtr;

// Wire note: `#[action]` derives Encode/Decode writing the u16 BE kind
// prefix first, then each field in declaration order — byte-identical to
// the old codec (whose leading `kind: Uint2` field carried the same bytes).

/// Readable rendering of a wire destination / source (address or pointer).
pub fn addr_or_ptr_readable(ptr: &AddrOrPtr) -> String {
    match ptr {
        AddrOrPtr::Addr(a) => a.to_readable(),
        AddrOrPtr::Ptr(i) => format!("<address pointer {i}>"),
    }
}

mod hac;
pub use hac::*;
mod satoshi;
pub use satoshi::*;
mod asset;
pub use asset::*;
mod diamond;
pub use diamond::*;
