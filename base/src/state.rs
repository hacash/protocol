
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use sys::{codes, errc, Ret, Rerr};


/// Read-only state access. Read failures are errors, never a synthesized
/// "missing" answer (D10/D24).
pub trait StateRead: Send + Sync {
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
        MemKV { map: HashMap::new() }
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

/// Layered state: a base reader plus a stack of overlay `MemKV`s
/// (contract 3.4). A fresh instance starts with exactly one ROOT overlay
/// (depth token 0) so writes always have a home; sub-scopes `push` further
/// overlays and `commit`/`discard` them.
///
/// Reads go top -> ... -> base; a tombstone in any overlay shadows the older
/// value below. Writes and deletes land in the top overlay only.
pub struct LayeredState {
    base: Arc<dyn StateRead>,
    overlays: Vec<MemKV>,
}

impl LayeredState {
    /// New layered state over `base`, with the root overlay (token 0) ready.
    pub fn new(base: Arc<dyn StateRead>) -> Self {
        LayeredState { base, overlays: vec![MemKV::new()] }
    }

    /// Push a fresh sub-scope overlay and return its depth token: the depth
    /// that remains after `commit_to(token)` / `discard_to(token)` collapse
    /// the sub-scope (i.e. the parent depth). Depth 0 is the root overlay,
    /// which always exists; `checkpoint`-style flows store the token and
    /// later `rollback_to(token)` to erase every write above it.
    pub fn push(&mut self) -> u64 {
        let token = (self.overlays.len() - 1) as u64;
        self.overlays.push(MemKV::new());
        token
    }

    /// Merge the top overlay into the one below. Never merges the root
    /// overlay away: at least one overlay always remains.
    pub fn commit_top(&mut self) -> Rerr {
        if self.overlays.len() < 2 {
            return Err(errc(codes::INVALID_FORMAT, "no overlay above the root to commit"));
        }
        let top = self.overlays.pop().expect("len checked above");
        let parent = self.overlays.last_mut().expect("len >= 1");
        parent.absorb(top);
        Ok(())
    }

    /// Drop the top overlay (sub-scope rollback).
    pub fn discard_top(&mut self) -> Rerr {
        if self.overlays.len() < 2 {
            return Err(errc(codes::INVALID_FORMAT, "no overlay above the root to discard"));
        }
        self.overlays.pop();
        Ok(())
    }

    /// Commit every overlay above `token` (merge until depth == token).
    /// Stale tokens (above the current stack) are an error.
    pub fn commit_to(&mut self, token: u64) -> Rerr {
        let target = self.token_target(token)?;
        while self.overlays.len() > target {
            self.commit_top()?;
        }
        Ok(())
    }

    /// Discard every overlay above `token` (rollback until depth == token).
    pub fn discard_to(&mut self, token: u64) -> Rerr {
        let target = self.token_target(token)?;
        while self.overlays.len() > target {
            self.discard_top()?;
        }
        Ok(())
    }

    /// Validate a depth token: valid tokens name an existing overlay depth
    /// (0..len-1); returns the target stack length (token + 1 overlays).
    fn token_target(&self, token: u64) -> Ret<usize> {
        if token as usize >= self.overlays.len() {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("overlay token {} is above the current depth {}", token, self.overlays.len() - 1),
            ));
        }
        Ok(token as usize + 1)
    }
}

impl StateRead for LayeredState {
    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        for overlay in self.overlays.iter().rev() {
            match overlay.get(key) {
                Some(Some(v)) => return Ok(Some(v.clone())),
                // Tombstone: the delete shadows every older layer including
                // the base (D24).
                Some(None) => return Ok(None),
                None => continue,
            }
        }
        self.base.get(key)
    }
}

impl StateLayer for LayeredState {
    fn set(&mut self, key: &[u8], val: Vec<u8>) {
        let top = self.overlays.last_mut().expect("root overlay always present");
        top.put(key.to_vec(), val);
    }

    fn del(&mut self, key: &[u8]) {
        let top = self.overlays.last_mut().expect("root overlay always present");
        top.del(key.to_vec());
    }
}

/// Simple in-memory `StateRead` backed by a `HashMap` (the stable base under
/// a `LayeredState` in tests and the TestContext).
#[derive(Default)]
pub struct MemState {
    map: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
}

impl MemState {
    /// New empty base state.
    pub fn new() -> Self {
        MemState { map: RwLock::new(HashMap::new()) }
    }

    /// Preset one key (test/setup helper).
    pub fn put(&self, key: Vec<u8>, val: Vec<u8>) {
        self.map.write().expect("mem state lock").insert(key, val);
    }
}

impl StateRead for MemState {
    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        self.map
            .read()
            .map_err(|_| errc(codes::STORAGE_READ_FAILED, "mem state lock poisoned"))
            .map(|guard| guard.get(key).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layered() -> LayeredState {
        LayeredState::new(Arc::new(MemState::new()))
    }

    /// MemKV distinguishes absent (outer None) from deleted (Some(None)).
    #[test]
    fn memkv_tombstone_semantics() {
        let mut kv = MemKV::new();
        assert!(kv.is_empty());
        assert_eq!(kv.get(b"k"), None, "untouched key is absent");

        kv.put(b"k".to_vec(), vec![1, 2]);
        assert_eq!(kv.get(b"k"), Some(&Some(vec![1, 2])));
        assert_eq!(kv.len(), 1);

        kv.del(b"k".to_vec());
        assert_eq!(kv.get(b"k"), Some(&None), "deleted key is a tracked tombstone");
        assert_eq!(kv.len(), 1, "tombstones count in len");

        kv.put(b"k".to_vec(), vec![3]);
        assert_eq!(kv.get(b"k"), Some(&Some(vec![3])), "put revives a tombstone");
    }

    /// MemDB::for_each yields values as Some and tombstones as None.
    #[test]
    fn memdb_for_each_yields_tombstones() {
        let mut kv = MemKV::new();
        kv.put(b"live".to_vec(), vec![9]);
        kv.del(b"gone".to_vec());
        let mut seen: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        kv.for_each(&mut |k, v| seen.push((k.to_vec(), v.map(|s| s.to_vec()))));
        seen.sort();
        assert_eq!(
            seen,
            vec![
                (b"gone".to_vec(), None),
                (b"live".to_vec(), Some(vec![9])),
            ]
        );
        assert_eq!(MemDB::len(&kv), 2);
    }

    /// Overlay writes shadow the base; deletes tombstone; commits merge down;
    /// discards drop writes; tombstones survive a commit and cover an older
    /// base value.
    #[test]
    fn layered_overlay_commit_discard_and_tombstone() {
        let base = Arc::new(MemState::new());
        base.put(b"old".to_vec(), vec![1]);
        base.put(b"keep".to_vec(), vec![7]);
        let mut st = LayeredState::new(base);

        // Root overlay write shadows the base until tombstoned.
        st.set(b"old", vec![2]);
        assert_eq!(st.get(b"old").unwrap(), Some(vec![2]));
        st.set(b"fresh", vec![5]);
        assert_eq!(st.get(b"fresh").unwrap(), Some(vec![5]));

        // Sub-scope: commit keeps, discard drops. The token names the parent
        // depth, so discarding to it erases the whole sub-scope.
        let t1 = st.push();
        assert_eq!(t1, 0, "first sub-scope sits above the root (depth 0)");
        st.set(b"tmp", vec![3]);
        assert_eq!(st.get(b"tmp").unwrap(), Some(vec![3]));
        st.discard_to(t1).unwrap();
        assert_eq!(st.get(b"tmp").unwrap(), None, "discarded write disappears");

        let t2 = st.push();
        st.set(b"c", vec![30]);
        let deeper = st.push();
        st.set(b"c", vec![31]);
        assert_eq!(deeper, 1, "nested sub-scope token is its parent depth");
        assert_eq!(st.get(b"c").unwrap(), Some(vec![31]));
        st.commit_to(t2).unwrap();
        assert_eq!(st.get(b"c").unwrap(), Some(vec![31]), "inner (newer) write wins on merge");
        assert_eq!(st.get(b"fresh").unwrap(), Some(vec![5]), "root writes survive the merges");

        // Tombstone covering an older value across a commit.
        st.del(b"old");
        st.commit_to(0).unwrap();
        assert_eq!(st.get(b"old").unwrap(), None, "tombstone shadows the base value");
        assert_eq!(st.get(b"keep").unwrap(), Some(vec![7]));

        // Everything above landed in the root overlay.
        assert_eq!(st.get(b"fresh").unwrap(), Some(vec![5]));
    }

    /// Tokens above the current stack are rejected, and the root overlay
    /// can never be committed or discarded away. Depth tokens stay valid
    /// (idempotent) while their depth exists.
    #[test]
    fn layered_token_errors() {
        let mut st = layered();
        assert!(st.commit_top().is_err(), "cannot commit the root overlay");
        assert!(st.discard_top().is_err());
        assert!(st.commit_to(3).unwrap_err().msg.contains("above the current depth"));
        assert!(st.discard_to(3).is_err());

        let t0 = st.push();
        let t1 = st.push();
        st.commit_to(t1).unwrap(); // collapse the deepest sub-scope
        st.commit_to(t0).unwrap(); // collapse to the root
        assert!(st.commit_to(t1).is_err(), "depth 1 no longer exists");
        assert!(st.discard_to(t1).is_err());
        // Depth 0 (root) remains valid forever.
        st.commit_to(0).unwrap();
        st.discard_to(0).unwrap();
    }

    /// MemState acts as a functioning base reader.
    #[test]
    fn mem_state_read() {
        let base = MemState::new();
        assert_eq!(base.get(b"x").unwrap(), None);
        base.put(b"x".to_vec(), vec![1]);
        assert_eq!(base.get(b"x").unwrap(), Some(vec![1]));
    }
}
