//! Mutable ledger surface (spec §8.1, level 2).
//!
//! [`Ledger`] is everything an action or a host call may mutate that is
//! **not** the VM port: the state layer and its checkpoints, the gas meter,
//! logs, exec-origin override, signature verification, the P2SH witness table and TEX scratch space.
//!
//! There is deliberately NO machine accessor, NO `action_call`, and NO
//! `vm_log_relaxed` on this trait.
//!
//! ## Not on this trait
//!
//! * **Balance** is a view over the layer: `crate::corestate::CoreStateRead::wrap(ctx.layer())`.
//!   It is not a [`Ledger`] method, so two crates can share the namespace
//!   without a context dependency between them.
//! * **Channel, diamond, and asset views** stay out of [`Ledger`] the same
//!   way: each is a view over `layer()`, constructed by its own crate.
//! * **Signature cache** ([`SignCache`]) sits on the concrete chain
//!   context; the trait defaults here verify standalone signatures
//!   directly and leave per-tx caching to the implementor.

use field::{Address, Hash, Sign};
use sys::{codes, errc, Ret, Rerr};

use crate::action::ExecFrom;
use crate::port::P2shUnlock;
use crate::state::StateLayer;
use crate::tx_view::{GasMeter, TxView};

/// Real verification of one standalone (bundle-style) signature: the
/// address derived from the public key must match the signer address and
/// the ECDSA must verify over the message bytes (old
/// `verify_standalone_sign`). Shared by [`Ledger::check_bundle_sign`]
/// implementors.
pub fn verify_standalone_sign(msg: &Hash, addr: &Address, sign: &Sign) -> Rerr {
    let got = Address::from(sys::Account::get_address_by_public_key(
        *sign.publickey.as_array(),
    ));
    if got != *addr {
        return Err(errc(
            codes::LEDGER_RULE,
            format!("address {} signature verification failed", addr.to_readable()),
        ));
    }
    if !sys::Account::verify_signature(msg.as_array(), sign.publickey.as_array(), sign.signature.as_array()) {
        return Err(errc(
            codes::LEDGER_RULE,
            format!("address {} signature verification failed", addr.to_readable()),
        ));
    }
    Ok(())
}

/// Mutable ledger half of execution. Supertrait of [`TxView`]: every ledger
/// is also a read-only view.
///
/// Object-safe. [`crate::exec_session::ExecSession`] handles VM entries,
/// hooks, snapshots and restores.
pub trait Ledger: TxView {
    /// Mutable state layer (writes land in the top overlay).
    fn layer(&mut self) -> &mut dyn StateLayer;
    /// Push an overlay and return its depth token.
    fn checkpoint(&mut self) -> u64;
    /// Merge the overlay down to `cp` (commit).
    fn commit_to(&mut self, cp: u64) -> Rerr;
    /// Discard the overlay down to `cp` (state-only rollback).
    fn rollback_to(&mut self, cp: u64) -> Rerr;
    /// Swap the current state chunk for an AST child.
    fn begin_ast(&mut self) -> Rerr;
    /// Swap the parent back. `commit` merges the child; otherwise discard it.
    fn end_ast(&mut self, commit: bool) -> Rerr;
    /// Shared tx gas meter.
    fn gas(&mut self) -> &mut GasMeter;
    /// Emit a log entry.
    fn emit_log(&mut self, topic: &str, data: &[u8]);
    /// Enabled non-consensus receipt features for this execution.
    fn receipt_features(&self) -> u64 { 0 }
    /// Record a receipt event without changing consensus state or VM logs.
    fn record_event(&mut self, _event: crate::receipt::EventData) {}
    /// Push an action index for nested receipt paths.
    fn push_action_path(&mut self, _index: u32) {}
    /// Pop an action index after the action finishes.
    fn pop_action_path(&mut self) {}
    /// Override the execution origin (the VM sets `Call` around an entry;
    /// the dispatcher save/set/restores it around an execute).
    fn set_exec_from(&mut self, f: ExecFrom);

    /// Admission gating check of the CURRENT tx against `adr`
    /// (spec §8.2 check 4): reject-only, never feeds state, so fast sync
    /// may answer `Ok` without verifying.
    fn check_sign(&mut self, adr: &Address) -> Rerr;

    /// Consensus-visible signature query whose RESULT FEEDS STATE (the
    /// `CheckSignature`/`Sigset*` actions). Must return the same answer in
    /// every execution mode: a mode-dependent value would write different
    /// state for one block under strict execution vs fast-sync replay.
    /// Default: same as [`Self::check_sign`]; implementors split the two
    /// when their fast path differs.
    fn check_sign_data(&mut self, adr: &Address) -> Rerr {
        self.check_sign(adr)
    }

    /// Verify a standalone (bundle-style) signature: one whose message
    /// bytes are independent of the carrying transaction — a
    /// `TexCellExecute` signs `addr + cells`, so the same signed bundle can
    /// repeat N times inside one transaction and replay across many.
    ///
    /// Default: under [`ExecMode::Sync`](crate::tx_view::ExecMode::Sync)
    /// the synced chain (PoW) is trusted and the check is skipped,
    /// mirroring [`Self::check_sign`]; otherwise
    /// [`verify_standalone_sign`] runs (address match + ECDSA). A failure
    /// reverts the whole transaction and the result never feeds
    /// consensus-visible state, so skipping cannot change replayed state.
    /// Implementations SHOULD cache results per transaction — replaying
    /// one bundle N times must not run N ECDSA verifications (see
    /// [`SignCache`]).
    fn check_bundle_sign(&mut self, msg: &Hash, addr: &Address, sign: &Sign) -> Rerr {
        if self.env().mode == crate::tx_view::ExecMode::Sync {
            return Ok(());
        }
        verify_standalone_sign(msg, addr, sign)
    }

    /// Register a transaction-scoped P2SH witness table and TEX scratch space.. Duplicate address =>
    /// `already_registered`.
    fn set_p2sh_unlock(&mut self, addr: Address, unlock: P2shUnlock) -> Rerr;

    /// Top-level write entry of the TEX side table (spec §8.1). Errors
    /// unless the execution origin is `Top` — the table must never be
    /// visible to host paths or in-machine actions. Concrete ledgers that
    /// carry a table override this; the default checks the origin first and
    /// then reports the missing table.
    fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexTable> {
        if self.exec_from() != ExecFrom::Top {
            return Err(errc(
                codes::LEDGER_RULE,
                format!(
                    "tex ledger write only allowed in TOP context, got {}",
                    self.exec_from()
                ),
            ));
        }
        Err(errc(codes::NOT_FOUND, "no tex side table on this ledger"))
    }


    /// Sibling `Message` payloads in tx order, for host-path envfunc calls
    /// (`execute_ledger` has no `ExecSession` adapter). Default `None`
    /// means the ledger carries no sibling content.
    fn sibling_messages(&self) -> Option<Vec<Vec<u8>>> {
        None
    }

    /// Sibling `Blob` payloads in tx order (see [`Self::sibling_messages`]).
    fn sibling_blobs(&self) -> Option<Vec<Vec<u8>>> {
        None
    }
}

/// One row of the Top-only TEX side table. Not a state-layer key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TexRow {
    /// Row key (flesh defines the encoding).
    pub key: Vec<u8>,
    /// Row value.
    pub val: Vec<u8>,
}

/// TEX ledger side table. Top-execution scratch, dropped with the tx
/// context. Not part of [`Ledger`] reads — the host and in-machine actions
/// must not see it; the only write path is
/// [`Ledger::tex_ledger_mut_top`].
///
/// `tex` is the typed escrow ledger of the old implementation (see
/// [`crate::tex_ledger`]): residual counters, the FIFO DiaPay records, the
/// DiaGet deliveries, asset entries and the settled flag. `rows` stays for
/// raw side-table rows; the protocol legs use the typed field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TexTable {
    /// Side-table rows.
    pub rows: Vec<TexRow>,
    /// Typed tx-scoped escrow ledger (old `TexLedger`).
    pub tex: crate::tex_ledger::TexLedger,
}

/// Placeholder for a per-transaction signature cache. The default
/// [`Ledger::check_bundle_sign`] verifies directly; implementors that run
/// repeatable bundles store verified `(msg, addr, sign)` entries here for
/// the lifetime of ONE transaction so a bundle replayed N times verifies
/// once. Never persisted, never consensus-visible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignCache {
    /// Cached verified sign-check blobs. Implementor-managed.
    pub blobs: Vec<Vec<u8>>,
}
