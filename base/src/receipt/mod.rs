//! Generic non-consensus envelope. A ledger assigns the path at emission.
pub mod codec;
mod standard;
mod wire;
pub use codec::{get_var, put_var};
pub use standard::*;
use std::sync::Arc;
pub use wire::*;

/// A producer supplies the identity and bytes, never the location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub kind: EventKind,
    pub data: Vec<u8>,
}

/// Transaction-local events, emitted in execution order. An action path
/// starts with its transaction action index and continues with AST child
/// indexes. An IF uses indexes 0 (condition), 1 (then), 2 (else).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub path: ActionPath,
    pub kind: EventKind,
    pub data: Vec<u8>,
}

/// Paths of up to seven indexes are stored inline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionPath(PathStorage);

#[derive(Clone, Debug, PartialEq, Eq)]
enum PathStorage {
    Inline { len: u8, indexes: [u32; 7] },
    Heap(Arc<[u32]>),
}

impl Default for ActionPath {
    fn default() -> Self {
        Self::from_slice(&[])
    }
}

impl ActionPath {
    pub fn from_slice(path: &[u32]) -> Self {
        if path.len() <= 7 {
            let mut indexes = [0; 7];
            indexes[..path.len()].copy_from_slice(path);
            Self(PathStorage::Inline {
                len: path.len() as u8,
                indexes,
            })
        } else {
            Self(PathStorage::Heap(path.into()))
        }
    }

    pub fn as_slice(&self) -> &[u32] {
        match &self.0 {
            PathStorage::Inline { len, indexes } => &indexes[..*len as usize],
            PathStorage::Heap(indexes) => indexes,
        }
    }
}

impl Event {
    pub fn new(path: ActionPath, record: impl Into<Record>) -> Self {
        let Record { kind, data } = record.into();
        Self { path, kind, data }
    }
}
