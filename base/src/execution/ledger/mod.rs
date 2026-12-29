//! [`Ledger`] extends the transaction view with state access,
//! logs, signature checks, and temporary TEX entries.
//!
//! For typed balance reads, wrap the layer in [`crate::corestate::CoreStateRead`].
//! A concrete context can cache signatures. The default methods verify each
//! signature directly.

use field::{Address, Hash, Sign};
use sys::{codes, errc, Rerr, Ret};

use crate::action::ExecFrom;
use crate::state::StateLayer;
use crate::tex_ledger::TexLedger;
use crate::tx_view::TxView;

mod signature;
pub use signature::verify_standalone_sign;

/// Mutable ledger half of execution. Extends [`TxView`]: every ledger
/// is also a read-only view.
///
/// Transaction scheduling and extension scopes belong to the execution session.
pub trait Ledger: TxView {
    /// Mutable state layer (writes land in the top overlay).
    fn layer(&mut self) -> &mut dyn StateLayer;
    /// Swap the current state chunk for an AST child.
    fn begin_ast(&mut self) -> Rerr;
    /// Swap the parent back. `commit` merges the child; otherwise discard it.
    fn end_ast(&mut self, commit: bool) -> Rerr;
    /// Emit a log entry.
    fn emit_log(&mut self, topic: &str, data: &[u8]);
    /// Debug output has no persisted event identity.
    fn emit_diagnostic_log(&mut self, topic: &str, data: &[u8]) {
        self.emit_log(topic, data)
    }
    /// Standalone contexts retain diagnostic output unless they opt out.
    fn wants_diagnostic_logs(&self) -> bool {
        true
    }
    /// The producer validates the log before delivery, independently of collection.
    fn emit_typed_log(
        &mut self,
        kind: crate::receipt::EventKind,
        topic: &str,
        log: &dyn field::Encode,
    ) {
        let diagnostic = self.wants_diagnostic_logs();
        let receipt = self.receipt_features().contains(kind.selector());
        if !diagnostic && !receipt {
            return;
        }
        let data = log.encode();
        if diagnostic {
            self.emit_diagnostic_log(topic, &data);
        }
        if receipt {
            self.record_event(crate::receipt::Record { kind, data });
        }
    }
    /// Enabled non-consensus receipt features for this execution.
    fn receipt_features(&self) -> crate::receipt::Features {
        Default::default()
    }
    /// Record a receipt event without changing consensus state or VM logs.
    fn record_event(&mut self, _event: crate::receipt::Record) {}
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
    /// one bundle N times must not run N ECDSA verifications.
    fn check_bundle_sign(&mut self, msg: &Hash, addr: &Address, sign: &Sign) -> Rerr {
        if self.env().mode == crate::tx_view::ExecMode::Sync {
            return Ok(());
        }
        verify_standalone_sign(msg, addr, sign, &self.env().address_policy)
    }

    /// Top-level write entry of the TEX side table (spec §8.1). Errors
    /// unless the execution origin is `Top` — the table must never be
    /// visible to host paths or in-machine actions. Concrete ledgers that
    /// carry a table override this; the default checks the origin first and
    /// then reports the missing table.
    fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexLedger> {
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

    /// Borrowed message payloads in transaction order, if a transaction is available.
    fn sibling_messages(&self) -> Option<Vec<&[u8]>> {
        None
    }

    /// Sibling `Blob` payloads in tx order (see [`Self::sibling_messages`]).
    fn sibling_blobs(&self) -> Option<Vec<&[u8]>> {
        None
    }
}
