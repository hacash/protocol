//! Mock `sys` for the action-derive integration tests. Mirrors the pinned
//! surface the generated code touches: `Ret`, `Error` with a revert/fault
//! split, `errc(class, msg)` and the `codes` class strings.

/// Result alias used across the protocol stack.
pub type Ret<T> = Result<T, Error>;
/// Result without a payload.
pub type Rerr = Result<(), Error>;

/// The two error kinds of the execution stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// User-level abort; AST containers skip it.
    Revert,
    /// Everything else (format, missing entry, host fault).
    Fault,
}

impl ErrorKind {
    /// Two reverts stay revert; any fault upgrades the pair.
    pub fn merge_upgrade(self, other: ErrorKind) -> ErrorKind {
        match (self, other) {
            (ErrorKind::Revert, ErrorKind::Revert) => ErrorKind::Revert,
            _ => ErrorKind::Fault,
        }
    }
}

/// The single error type (message only in the mock).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub msg: String,
}

impl Error {
    pub fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        Error {
            kind,
            msg: msg.into(),
        }
    }

    pub fn is_revert(&self) -> bool {
        self.kind == ErrorKind::Revert
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

/// Error constructor matching the real `sys::errc(class, msg)` signature.
pub fn errc(class: &'static str, msg: impl Into<String>) -> Error {
    let _ = class;
    Error::new(ErrorKind::Fault, msg)
}

/// Stable error-class strings (mirror of sys::codes).
pub mod codes {
    /// Wire format or user input failed to decode.
    pub const INVALID_FORMAT: &str = "invalid_format";
    /// A required registry entry is absent; feature not in this build.
    pub const UNSUPPORTED: &str = "unsupported";
}
