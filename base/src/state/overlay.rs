use super::{MemKV, StateLayer, StateRead};
use std::sync::Arc;
use sys::{codes, errc, Rerr, Ret};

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
        LayeredState {
            base,
            overlays: vec![MemKV::new()],
        }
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
            return Err(errc(
                codes::INVALID_FORMAT,
                "no overlay above the root to commit",
            ));
        }
        let top = self.overlays.pop().expect("len checked above");
        let parent = self.overlays.last_mut().expect("len >= 1");
        parent.absorb(top);
        Ok(())
    }

    /// Drop the top overlay (sub-scope rollback).
    pub fn discard_top(&mut self) -> Rerr {
        if self.overlays.len() < 2 {
            return Err(errc(
                codes::INVALID_FORMAT,
                "no overlay above the root to discard",
            ));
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
                format!(
                    "overlay token {} is above the current depth {}",
                    token,
                    self.overlays.len() - 1
                ),
            ));
        }
        Ok(token as usize + 1)
    }
}

impl StateRead for LayeredState {
    fn decode_context(&self) -> chain_policy::DecodeContext<'_> {
        self.base.decode_context()
    }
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
        let top = self
            .overlays
            .last_mut()
            .expect("root overlay always present");
        top.put(key.to_vec(), val);
    }

    fn del(&mut self, key: &[u8]) {
        let top = self
            .overlays
            .last_mut()
            .expect("root overlay always present");
        top.del(key.to_vec());
    }
}
