//! State interfaces and the in-memory implementation used for overlays.
//! [`StateRead`] distinguishes missing keys from failures. [`StateLayer`] adds
//! writes, while [`MemDB`] enumerates a batch including its deletions.

mod memory;
mod overlay;
pub use memory::{MemKV, MemState};
pub use overlay::LayeredState;

use sys::Ret;

/// Read-only state access. Read failures are errors, never a synthesized
/// "missing" answer (D10/D24).
pub trait StateRead: Send + Sync {
    fn decode_context(&self) -> chain_policy::DecodeContext<'_>;
    /// Read one key; `Ok(None)` = absent. Backend errors surface as `Err`.
    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>>;
}

/// A writable state view: reads through the whole stack, writes land in the
/// top overlay.
pub trait StateLayer: StateRead {
    /// Write one key into the top overlay.
    fn set(&mut self, key: &[u8], val: Vec<u8>);
    /// Tombstone one key in the top overlay.
    fn del(&mut self, key: &[u8]);
}

/// In-memory batch facet handed to disk backends (D24). Entries flow to the
/// backend as `&[u8]` via `for_each`; tombstones travel as `None` values so
/// the backend can issue its own deletes. The backend WriteBatch is NEVER
/// exposed as a state layer.
pub trait MemDB: Send + Sync {
    /// Number of tracked entries (tombstones included).
    fn len(&self) -> usize;
    /// Visit every tracked entry; `None` values are tombstones.
    fn for_each(&self, each: &mut dyn FnMut(&[u8], Option<&[u8]>));
}
