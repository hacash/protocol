//! A mutable batch with tombstones and a simple read-through backing store.

use super::{MemDB, StateRead};
use std::collections::HashMap;
use std::sync::RwLock;
use sys::{codes, errc, Ret};

/// Tombstone-carrying KV layer (D24): `get` distinguishes absent (outer
/// `None`) from deleted (a `Some(None)` tombstone). Tombstones survive
/// commits so an overlay delete can shadow an older base value.
#[derive(Clone, Debug, Default)]
pub struct MemKV {
    map: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl MemKV {
    /// New empty store.
    pub fn new() -> Self {
        MemKV {
            map: HashMap::new(),
        }
    }

    /// Put a live value (revives a tombstoned key).
    pub fn put(&mut self, key: Vec<u8>, val: Vec<u8>) {
        self.map.insert(key, Some(val));
    }

    /// Absorb every entry of `other` (commits merge overlays this way);
    /// newer entries win.
    pub(crate) fn absorb(&mut self, other: MemKV) {
        for (k, v) in other.map {
            self.map.insert(k, v);
        }
    }

    /// Write a tombstone; the key stays tracked so merges keep the delete.
    pub fn del(&mut self, key: Vec<u8>) {
        self.map.insert(key, None);
    }

    /// Raw lookup: `None` = key never touched here, `Some(None)` = tombstone,
    /// `Some(Some(v))` = live value.
    pub fn get(&self, key: &[u8]) -> Option<&Option<Vec<u8>>> {
        self.map.get(key)
    }

    /// Number of tracked keys, tombstones included.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True when no key is tracked (tombstones included).
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl MemDB for MemKV {
    fn len(&self) -> usize {
        MemKV::len(self)
    }

    fn for_each(&self, each: &mut dyn FnMut(&[u8], Option<&[u8]>)) {
        for (k, v) in &self.map {
            each(k.as_slice(), v.as_deref());
        }
    }
}

/// Simple in-memory `StateRead` backed by a `HashMap` (the stable base under
/// a `LayeredState` in tests and the TestContext).
pub struct MemState {
    policy: chain_policy::ChainPolicy,
    map: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
}

impl MemState {
    /// New empty base state.
    pub fn new(ctx: chain_policy::DecodeContext) -> Self {
        MemState {
            policy: ctx.address_policy.clone(),
            map: RwLock::new(HashMap::new()),
        }
    }

    /// Preset one key (test/setup helper).
    pub fn put(&self, key: Vec<u8>, val: Vec<u8>) {
        self.map.write().expect("mem state lock").insert(key, val);
    }
}

impl StateRead for MemState {
    fn decode_context(&self) -> chain_policy::DecodeContext<'_> {
        self.policy.context()
    }
    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        self.map
            .read()
            .map_err(|_| errc(codes::STORAGE_READ_FAILED, "mem state lock poisoned"))
            .map(|guard| guard.get(key).cloned())
    }
}
