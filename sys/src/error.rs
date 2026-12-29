//! Stable protocol error classes. The numeric origin describes a source, not
//! a VM instruction result or a storage error code.
use hacash_sys::{Error, ErrorKind, OriginClass};

// One definition for both strings and numbers. The catalog is static, so
// offline tools and executing nodes cannot disagree due to registration order.
macro_rules! domain {
    ($($class:ident = $text:literal => $origin:ident = $number:literal),+ $(,)?) => {
        pub mod codes {
            pub use hacash_sys::codes::*;
            $(pub const $class: &str = $text;)+
        }
        pub mod origin {
            pub use hacash_sys::origin::*;
            $(pub const $origin: u8 = $number;)+
        }
        fn descriptor(origin: u8) -> Option<&'static OriginClass> {
            match origin {
                $(origin::$origin => Some(&OriginClass {
                    origin: origin::$origin, class: codes::$class,
                }),)+
                _ => None,
            }
        }

        /// Classify a stable string from either the protocol or the shared library.
        pub fn errc(class: &'static str, msg: impl Into<String>) -> Error {
            match class {
                $(codes::$class => fault_origin(origin::$origin, msg),)+
                _ => hacash_sys::errc(class, msg),
            }
        }
    };
}

domain! {
    LEDGER_RULE = "ledger_rule" => ACTION_LEDGER = 10,
    MISSING_PARAM_SECTION = "missing_param_section" => MISSING_PARAM = 13,
    MISSING_REGISTRY_ENTRY = "missing_registry_entry" => MISSING_REGISTRY = 14,
    ALREADY_REGISTERED = "already_registered" => ALREADY_REGISTERED = 15,
    OUT_OF_GAS = "out_of_gas" => OUT_OF_GAS = 17,
    ENTRY_LIMIT = "entry_limit" => ENTRY_LIMIT = 18,
}

pub use errc as from_class;

/// Reconstruct a numeric diagnostic without changing kind or detail code.
pub fn from_parts(kind: ErrorKind, code: u16, origin: u8, msg: impl Into<String>) -> Error {
    let error = Error::from_parts(kind, code, origin, msg);
    match descriptor(origin) {
        Some(domain) => error.with_origin_class(domain),
        None => error,
    }
}

pub fn fault_origin(origin: u8, msg: impl Into<String>) -> Error {
    from_parts(ErrorKind::Fault, 0, origin, msg)
}

/// Formatted protocol or generic fault.
#[macro_export]
macro_rules! errfc {
    ($code:expr, $($arg:tt)*) => {
        $crate::errc($code, format!($($arg)*))
    };
}
