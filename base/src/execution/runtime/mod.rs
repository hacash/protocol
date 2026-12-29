//! Top-level actions, AST children and host calls share admission rules.
//! The transaction consumes account operations from Top and AST actions.
//! A host call returns the operation to the caller.

#[cfg(feature = "execute")]
mod origin;
#[cfg(feature = "execute")]
pub use origin::{with_exec_from, ExecFromGuard};

#[cfg(feature = "execute")]
use field::Address;
#[cfg(feature = "execute")]
use sys::{codes, errc, Ret};

#[cfg(feature = "execute")]
use crate::action::{ActScope, ExecFrom};
#[cfg(feature = "execute")]
use crate::ledger::Ledger;

/// Shared admission and hook firing for the three execution entries
/// (feature `execute`). Holds no state; every decision reads the action
/// metadata, the env and the concrete ledger.
pub struct Dispatcher;

#[cfg(feature = "execute")]
impl Dispatcher {
    /// Admission checks (spec §8.2, contract 4), in order:
    ///
    /// 1. Scope: `scope.allows(from)`.
    /// 2. Minimum tx type: `min_tx_type` not above the current tx type.
    /// 3. Activation flags: `required_flags` is a subset of the consensus
    ///    flags in the env.
    /// 4. Signatures: dedup `req_sign`, then `check_sign` each PRIVKEY
    ///    address; non-privkey targets are silently skipped (old
    ///    dispatcher). Address-table bounds were already resolved by the
    ///    caller (the action's `req_sign(&addrs)` errors on an
    ///    out-of-range `Ptr` before this function runs).
    /// 5. Exec origin: the caller wraps the execute in [`ExecFromGuard`] /
    ///    [`with_exec_from`] — or simply calls [`Dispatcher::with_admission`],
    ///    which runs all five checks plus the execute with unconditional
    ///    restore.
    ///
    /// Gas is NOT charged here (settlement per spec §8.4 happens after the
    /// execute returns `ActOut`).
    pub fn admit(
        ctx: &mut dyn Ledger,
        scope: ActScope,
        min_tx_type: u8,
        required_flags: u64,
        req_sign: &[Address],
        from: ExecFrom,
    ) -> Ret<()> {
        // (1) scope.
        if !scope.allows(from) {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!(
                    "action scope {:?} does not allow execution from {}",
                    scope,
                    from.name(),
                ),
            ));
        }
        // (2) minimum tx type vs the current tx.
        let tx_ty = ctx.env().tx.ty;
        if min_tx_type > tx_ty {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!(
                    "action requires tx type >= {} but current tx type is {}",
                    min_tx_type, tx_ty
                ),
            ));
        }
        // (3) activation flags subset of the consensus flags.
        let have = ctx.env().flags.0;
        if required_flags & !have != 0 {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!(
                    "action not activated (flags need {:#x} have {:#x})",
                    required_flags, have
                ),
            ));
        }
        // (4) signatures: dedup, privkey-only checks.
        // A single address is already unique. Keep the ledger callback
        // in every mode, including for custom Sync ledgers.
        if let [adr] = req_sign {
            if ctx.env().address_policy.is_signer(adr) {
                ctx.check_sign(adr)?;
            }
            return Ok(());
        }
        let mut seen: Vec<Address> = Vec::with_capacity(req_sign.len());
        for adr in req_sign {
            if seen.contains(adr) {
                continue;
            }
            seen.push(*adr);
            if ctx.env().address_policy.is_signer(adr) {
                ctx.check_sign(adr)?;
            }
        }
        Ok(())
    }

    /// All five checks plus the execute in one call: [`Self::admit`], then
    /// the exec-origin guard around `execute`, restore on success AND on
    /// error (old dispatcher semantics). Gas settlement stays with the
    /// caller (it needs the returned `ActOut`).
    pub fn with_admission<R>(
        ctx: &mut dyn Ledger,
        scope: ActScope,
        min_tx_type: u8,
        required_flags: u64,
        req_sign: &[Address],
        from: ExecFrom,
        execute: impl FnOnce(&mut dyn Ledger) -> Ret<R>,
    ) -> Ret<R> {
        Self::admit(ctx, scope, min_tx_type, required_flags, req_sign, from)?;
        with_exec_from(ctx, from, execute)
    }
}
