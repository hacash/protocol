//! Contracts implemented by the chain's concrete action enum.
//!
//! Read in order: [`ActionWire`] decodes a payload, [`ActionConf`] describes
//! admission and signers, [`ActionDescribe`] provides JSON and metadata.
//! With `execute`, ActionExec uses a ledger and ActionDispatch borrows the transaction session.

mod scope;
mod transfer;
pub use scope::{ActScope, ExecFrom, NestedActions, RepeatShape, ScopeKind, TopRule};
#[cfg(any(feature = "execute", feature = "test-context", test))]
pub use transfer::AccountOperation;
#[cfg(feature = "execute")]
pub use transfer::ActOut;
pub use transfer::{intent_against, resolve_ptr, ResolvedTransfer, TransferAsset, TransferIntent};

use field::Address;
use sys::{Rerr, Ret};

#[cfg(feature = "execute")]
use crate::ledger::Ledger;

/// Inline address or index into the transaction address table.
pub use field::AddrOrPtr;

/// Wire layer of the four-trait set (spec §4.1). Wire bytes carry the u16
/// BE `KIND` prefix: `Encode` writes it first and `Decode` reads and
/// validates it. The macro generates the kind-prefix glue; single action
/// types keep their own field codecs.
pub trait ActionWire:
    field::Encode + for<'p> field::Decode<chain_policy::DecodeContext<'p>> + Send + Sync
{
    /// Canonical SDK-facing name (macro: snake_case of the type name unless
    /// overridden).
    const NAME: &'static str;
    /// Decode from `cur`. `depth` is the number of containers already
    /// entered; the default implementation ignores it. Only the AST
    /// containers override it (spec §4.3: `depth >= 64` is invalid_format,
    /// `AstSelect` occupies 1 level, `AstIf` 2).
    fn decode_in(cur: &mut chain_policy::Cursor, depth: u8) -> Ret<Self> {
        let _ = depth;
        cur.read::<Self>()
    }
    /// Per-instance name accessor (spec §4.2 table). Default: the const.
    /// The macro-generated leaf enum overrides this with a static match
    /// forward; NO inherent copy may exist (it would shadow this method and
    /// trap generic callers).
    fn name(&self) -> &'static str {
        Self::NAME
    }
}

/// Configuration layer (spec §4.1 + §8.8): placement facts and the
/// declared-content readers the protocol layer walks instead of
/// downcasting. Attribute-macro generated except for the handwritten
/// `declared_intent` / `req_sign` / `execute` bodies.
pub trait ActionConf: ActionWire {
    /// Registry kind key (wire prefix, central-list key).
    const KIND: u16;
    /// Static consensus placement scope.
    const SCOPE: ActScope;
    /// Minimum tx format type that may carry this action.
    const MIN_TX_TYPE: u8;
    /// Declared value flow; `None` = the action declares no transfer, so no
    /// Permit/Payable hook fires (D17/D18).
    fn declared_intent(&self) -> Option<TransferIntent> {
        None
    }
    /// Required signers. `addrs` is the tx address table used to resolve
    /// `Ptr` endpoints; the default declares no extra signer.
    fn req_sign(&self, addrs: &[Address]) -> Ret<Vec<Address>> {
        let _ = addrs;
        Ok(Vec::new())
    }
    /// `extra9` actions pay `gas x 9` instead of `gas` in type-3
    /// settlement (spec §8.4).
    fn extra9(&self) -> bool {
        false
    }
    /// Reserved activation switches; currently always 0. Admission checks
    /// the subset against the consensus flags (spec §8.2 check 3).
    fn required_flags(&self) -> u64 {
        0
    }
    /// Nested control-flow children. Only the leaf `Action` enum and the
    /// two AST containers return `Some` (macro-generated).
    fn nested(&self) -> Option<NestedActions<'_, Self>> {
        None
    }

    // ---- per-instance accessors (spec §4.2 table) ----
    // Defaults read the consts; the macro-generated leaf enum overrides all
    // three with static match forwards. NO inherent copies on the enum
    // (inherent methods shadow trait methods — the shadowing trap).

    /// Wire kind of this instance.
    fn kind(&self) -> u16 {
        Self::KIND
    }
    /// Scope of this instance.
    fn scope(&self) -> ActScope {
        Self::SCOPE
    }
    /// Minimum tx type of this instance.
    fn min_tx_type(&self) -> u8 {
        Self::MIN_TX_TYPE
    }

    // ---- spec §8.8 downcast replacements (no as_any, no dyn) ----
    // These read INSTANCE payload data (the old downcast points read the
    // concrete action's fields), so they take `&self`.

    /// Repeat expansion (`TexCellRepeat` shape) for precheck and gas
    /// budgeting. Default: not a repeat action.
    fn repeat_expand(&self) -> Option<RepeatShape> {
        None
    }
    /// Declared extra signers (`RequiredSigners` content) for the type-3
    /// deterministic signer set. `addrs` is the transaction address table,
    /// so `AddrOrPtr` entries resolve exactly like the old
    /// `validate_against(&addrs)`. Default: no extra signers.
    fn extra_signers(
        &self,
        addrs: &[Address],
        _policy: &chain_policy::ChainPolicy,
    ) -> Ret<Vec<Address>> {
        let _ = addrs;
        Ok(Vec::new())
    }
    /// Sibling-readable message content (`Message` action). Default: no
    /// message.
    fn message_bytes(&self) -> Option<&[u8]> {
        None
    }
    /// Sibling-readable blob content (`Blob` action). Default: no blob.
    fn blob_bytes(&self) -> Option<&[u8]> {
        None
    }
    /// Evaluate a `ChainAllow` action against the given chain ID.
    /// Other actions return `None`.
    fn chain_id_guard(&self, _chain_id: u32) -> Option<Rerr> {
        None
    }
}

/// Describe layer (spec §4.1 + §10): SDK/API view. `description`/`to_json`
/// are dead-code-eliminated when nothing calls them. `from_json` follows
/// spec §10 (lenient input, strict output; `depth` as in `decode_in`).
pub trait ActionDescribe: ActionConf {
    /// Human-readable description.
    fn description(&self) -> String;
    /// Static wire schema, when the action declares one.
    fn schema(&self) -> Option<&'static field::ActionSchema>;
    /// Write this action's JSON into `out` (strict output form).
    fn to_json(&self, out: &mut field::Json);
    /// Parse from JSON. `depth` has the same meaning as in
    /// [`ActionWire::decode_in`].
    fn from_json(json: &str, depth: u8, ctx: chain_policy::DecodeContext) -> Ret<Self>;
}

/// Ledger-only business execution. Admission is handled by the dispatcher.
#[cfg(feature = "execute")]
pub trait ActionExec: ActionConf {
    fn execute(&self, ledger: &mut dyn Ledger) -> Ret<ActOut>;
}

/// Implemented by the chain's generated action enum and its AST containers.
#[cfg(feature = "execute")]
pub trait ActionDispatch: ActionConf {
    type TxExt: crate::TxExtension;
    fn dispatch(&self, session: &mut crate::ExecSession<'_, Self::TxExt>) -> Ret<ActOut>;
}
