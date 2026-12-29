//! A block contains a header and ordered, sealed transaction references.
//!
//! - [`transaction`] defines the prelude/standard envelope, the read and signing
//!   contracts, wire encoding, signer rules and the mutation path [`TxBuilder`].
//! - [`package`] seals bytes and cached hashes. The view traits let consensus
//!   inspect a package without knowing its action enum or prelude type.
//! - [`block`] assembles and decodes blocks. [`header`] owns the fixed intro
//!   and [`merkle`] commits to the fee-inclusive hashes in transaction order.
//!
//! A chain chooses one action enum `A` and one prelude type `T0`.
//! All public entry points below remain available through `base::types`.

pub mod block;
pub mod header;
pub mod merkle;
pub mod package;
pub mod transaction;

pub use block::{decode_block_prefix, Block, BlockBuilder};
pub use header::{BlockHeader, BLOCK_INTRO_SIZE};
pub use merkle::{
    calculate_mrkl_prelude_modify, calculate_mrkl_prelude_update, calculate_mrklroot,
};
pub use package::{
    BlockPkg, BlockPkgView, BlockRef, BlockView, SealedStandardTx, TransactionView, TxPkg,
    TxPkgView, TxRef,
};
#[cfg(feature = "execute")]
pub use transaction::TxExec;
pub use transaction::{
    insert_sign, sign_address, sign_hash_for, verify_one_sign, MempoolPolicy, StandardTx,
    Transaction, TxBuilder, TxProtocol, TxSign, REQUIRED_SIGNERS_KIND, TX_TYPE_1, TX_TYPE_2,
    TX_TYPE_3, TX_TYPE_PRELUDE,
};

/// Fixed header image size in bytes (spec §7.3): version(1) + height(5) +
/// timestamp(5) + prev hash(32) + mrkl root(32) + transaction count(4) + nonce(4) +
/// difficulty(4) + witness stage(2).
const _: () = assert!(BLOCK_INTRO_SIZE == 89);
