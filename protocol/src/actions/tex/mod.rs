//! A signed TEX bundle executes once (kind 22) or repeats (kind 23).
//! Both use the same signature over the address and ordered cells.
//!
//! [`TexCell`] defines the operations and their wire IDs. The binary and
//! JSON codecs preserve those IDs. Execution applies cells to the ledger
//! and a transaction-local escrow. Settlement checks residuals and delivers
//! the reserved diamonds in FIFO order.

mod cell;
mod codec;
mod json;
pub use cell::TexCell;

#[cfg(feature = "execute")]
pub(crate) mod exec;
#[cfg(feature = "execute")]
pub use exec::execute_repeat;

use base::action::RepeatShape;

use field::Address;
use field::{Encode, ListW1, Sign, Uint2};
use sys::Ret;

use crate::params::ProtocolParams;

/// The `extra9` tier reader of kind 22 (asset cells ride gas×9, spec §8.4).
pub fn tex_exec_extra9(action: &TexCellExecute) -> bool {
    action.cells.as_list().iter().any(|c| c.is_asset_transfer())
}

/// The `extra9` tier reader of kind 23.
pub fn tex_repeat_extra9(action: &TexCellRepeat) -> bool {
    action.cells.as_list().iter().any(|c| c.is_asset_transfer())
}

/// The `repeat_expand()` §8.8 reader of kind 23: the precheck/gas shape.
pub fn tex_repeat_shape(action: &TexCellRepeat) -> Option<RepeatShape> {
    Some(RepeatShape {
        repeats: action.times.uint() as u32,
        cells: action.cells.length() as u32,
    })
}

/// Execute a `TexCell` bundle, wire
/// `kind(2) ‖ addr(21) ‖ Uint1 count ‖ cells ‖ sign(97)` (kind 23 puts the
/// `times` operator prefix before the maker bytes, signature trailer last).
#[action_derive::action(
    kind = 22,
    tx_min = 3,
    scope = TOP,
    name = "TexCellExecute",
    ctor = none,
    extra9 = self::tex_exec_extra9,
)]
pub struct TexCellExecute {
    /// The bundle authorizer (signer of the cells).
    pub addr: Address,
    /// The cells to execute.
    pub cells: ListW1<TexCell>,
    /// The bundle signature over `sha3(addr ‖ cells)`.
    pub sign: Sign,
}

/// Repeat an already-signed bundle `times` times (kind 23).
#[action_derive::action(
    kind = 23,
    tx_min = 3,
    scope = TOP,
    name = "TexCellRepeat",
    ctor = none,
    extra9 = self::tex_repeat_extra9,
    validate = self::validate_repeat_bundle,
    repeat_expand = self::tex_repeat_shape,
)]
pub struct TexCellRepeat {
    /// The taker's amplification count (operator prefix, decode floor ≥ 2).
    pub times: Uint2,
    /// The bundle authorizer.
    pub addr: Address,
    /// The cells to execute.
    pub cells: ListW1<TexCell>,
    /// The maker's signature over `sha3(addr ‖ cells)`.
    pub sign: Sign,
}

impl TexCellExecute {
    /// Whether any cell rides the asset gas tier (old
    /// `has_asset_transfer_cell`).
    pub fn has_asset_transfer_cell(&self) -> bool {
        self.cells.as_list().iter().any(|c| c.is_asset_transfer())
    }

    /// Final TEX authorization signing digest, shared with external signing
    /// tools (old `get_sign_stuff`).
    pub fn get_sign_stuff(&self) -> field::Hash {
        tex_bundle_sign_stuff(&self.addr, self.cells.as_list())
    }

    /// Read-only view of the bundle's cells for SDK review.
    pub fn cells(&self) -> &[TexCell] {
        self.cells.as_list()
    }

    /// The signing digest (alias of [`Self::get_sign_stuff`]).
    pub fn sign_hash(&self) -> field::Hash {
        self.get_sign_stuff()
    }

    /// Build and sign a TEX bundle. The signature covers exactly `addr` and
    /// the encoded cells, matching consensus verification; the transaction
    /// envelope is intentionally not part of this replayable bundle (old
    /// `create_signed`).
    pub fn create_signed(addr: Address, cells: Vec<TexCell>, account: &sys::Account) -> Ret<Self> {
        account.check_addr(addr.as_bytes())?;
        let mut action = TexCellExecute {
            addr,
            cells: ListW1::from(cells)?,
            sign: Sign {
                publickey: field::Fixed::from([0u8; 33]),
                signature: field::Fixed::from([0u8; 64]),
            },
        };
        action.sign = Sign::create_by(account, &action.get_sign_stuff());
        Ok(action)
    }
}

impl TexCellRepeat {
    /// The taker's amplification count (old `times()`).
    pub fn times_count(&self) -> u16 {
        self.times.uint()
    }

    /// Wrap an already-signed kind-22 bundle under `params` ceilings (old
    /// `from_signed_with_params`). `addr/cells/sign` are copied verbatim —
    /// the maker's signature stays valid because the digest covers neither
    /// the kind nor `times` — and no re-signing happens.
    pub fn from_signed_with_params(
        exec: &TexCellExecute,
        times: u16,
        params: &ProtocolParams,
    ) -> Ret<Self> {
        let action = TexCellRepeat {
            times: Uint2::from(times),
            addr: exec.addr,
            cells: exec.cells.clone(),
            sign: exec.sign.clone(),
        };
        validate_repeat_bundle(&action)?;
        check_repeat_action_caps(params, &action)?;
        Ok(action)
    }

    /// Wrap under the standard-network inline ceilings.
    pub fn from_signed(exec: &TexCellExecute, times: u16) -> Ret<Self> {
        Self::from_signed_with_params(exec, times, &crate::params::ProtocolParams::default())
    }

    /// Build with explicit fields + validation (tests and tooling).
    pub fn create(times: u16, addr: Address, cells: Vec<TexCell>, sign: Sign) -> Ret<Self> {
        let action = TexCellRepeat {
            times: Uint2::from(times),
            addr,
            cells: ListW1::from(cells)?,
            sign,
        };
        validate_repeat_bundle(&action)?;
        Ok(action)
    }

    /// The signing digest (same as the wrapped bundle's).
    pub fn sign_hash(&self) -> field::Hash {
        tex_bundle_sign_stuff(&self.addr, self.cells.as_list())
    }
}

/// Decode-level rules for `TexCellRepeat` (parameter-free, old
/// `validate_repeat_bundle`): `times ≥ 2` (a one-shot execution is exactly
/// kind 22 at lower cost) and no named-diamond cells.
pub(crate) fn validate_repeat_bundle(action: &TexCellRepeat) -> Ret<()> {
    let times = action.times.uint() as usize;
    if times < 2 {
        return Err(sys::errf!(
            "TexCellRepeat times must be at least 2 (use kind 22 for one-shot execution)"
        ));
    }
    for cell in action.cells.as_list() {
        if cell.is_named_diamond() {
            return Err(sys::errf!(
                "TEX named diamond cell cannot repeat (times {}): {}",
                times,
                cell.describe()
            ));
        }
    }
    Ok(())
}

/// Runtime per-action ceilings for `TexCellRepeat`, read from the network's
/// `ProtocolParams` at precheck/execute (old `check_repeat_action_caps`).
pub fn check_repeat_action_caps(params: &ProtocolParams, action: &TexCellRepeat) -> Ret<()> {
    let times = action.times.uint() as usize;
    if times > params.tex_repeat_times_max as usize {
        return Err(sys::errf!(
            "TexCellRepeat times {} exceeds max {}",
            times,
            params.tex_repeat_times_max
        ));
    }
    let expanded = times.saturating_mul(action.cells.as_list().len());
    if expanded > params.tex_repeat_cells_max as usize {
        return Err(sys::errf!(
            "TexCellRepeat expands to {} cell executions per action, exceeding max {}",
            expanded,
            params.tex_repeat_cells_max
        ));
    }
    Ok(())
}

/// Sign digest shared by kind 22 and kind 23: `sha3(addr ‖ cells)` (old
/// `tex_bundle_sign_stuff`). Neither the action kind nor `times` is
/// covered.
pub fn tex_bundle_sign_stuff(addr: &Address, cells: &[TexCell]) -> field::Hash {
    let mut stf =
        Vec::with_capacity(addr.size() + 1 + cells.iter().map(|c| c.size()).sum::<usize>());
    addr.encode_to(&mut stf);
    field::Uint1::from_usize(cells.len())
        .expect("tex cell count overflow")
        .encode_to(&mut stf);
    for cell in cells {
        cell.encode_to(&mut stf);
    }
    field::Hash::from(sys::calculate_hash(stf))
}
