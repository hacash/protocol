//! Keep the protocol diagnostic API shared with offline VM wire decoders.
pub use hacash_sys::diagnostic::*;

/// Formatted protocol or generic fault.
#[macro_export]
macro_rules! errfc {
    ($code:expr, $($arg:tt)*) => {
        $crate::errc($code, format!($($arg)*))
    };
}
