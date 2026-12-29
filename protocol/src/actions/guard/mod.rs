//! Guard actions (ChainAllow 0x0411 / HeightScope 0x0412 / BalanceFloor
//! 0x0413 / RequiredSigners 0x0414) and the guard-scoped payload carriers
//! (Message 0x0401 / Blob 0x0402), ported from old
//! protocol/src/codec/action/{guard.rs,blob.rs} + exec/action/guard.rs onto
//! `#[action]` types.
//!
//! `RequiredSigners` carries the type-3 declared extra signer set E: its
//! [`base::ActionConf::extra_signers`] returns the VALIDATED resolved list
//! (old `RequiredSigners::validate_against`), and its `req_sign` resolves
//! the same pointers for admission (old `req_sign: this.signers`).

#[cfg(feature = "execute")]
mod execute;

mod payload;
pub use payload::*;
mod scope;
pub use scope::*;
mod balance;
pub use balance::*;
mod signers;
pub use signers::*;
