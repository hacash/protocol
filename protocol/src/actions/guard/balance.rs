//! Declare minimum holdings and validate the requested assets.

use base::action::AddrOrPtr;
use field::{Amount, AssetAmtW1, DiamondNumber, Satoshi};
use sys::{Rerr, Ret};

/// Require the balance of `addr` to be at least the declared floor
/// (kind 0x0413). Zero components impose no check (old
/// `validate_balance_floor_struct`).
#[action_derive::action(
    kind = 0x0413,
    tx_min = 2,
    scope = GUARD,
    name = "BalanceFloor",
    ctor = none,
)]
pub struct BalanceFloor {
    /// The checked account (address or pointer).
    pub addr: AddrOrPtr,
    /// HAC floor (zero = unchecked).
    pub hacash: Amount,
    /// SAT floor (zero = unchecked).
    pub satoshi: Satoshi,
    /// HACD count floor (zero = unchecked).
    pub diamond: DiamondNumber,
    /// Per-asset floors (empty = unchecked).
    pub assets: AssetAmtW1,
}

impl BalanceFloor {
    /// Constructor with an empty asset floor (old `BalanceFloor::new`).
    pub fn new(addr: AddrOrPtr, hacash: Amount, satoshi: Satoshi, diamond: DiamondNumber) -> Self {
        BalanceFloor {
            addr,
            hacash,
            satoshi,
            diamond,
            assets: AssetAmtW1::default(),
        }
    }
}

/// Structural (chain-state-free) validation of a `BalanceFloor`; returns the
/// per-asset check flags (old `validate_balance_floor_struct`).
pub fn validate_balance_floor_struct(floor: &BalanceFloor) -> Ret<(bool, bool, bool, bool)> {
    if floor.hacash.is_negative() {
        return Err(sys::errf!(
            "balance floor hacash {} cannot be negative",
            floor.hacash
        ));
    }
    check_balance_floor_assets(&floor.assets)?;
    let check_hac = !floor.hacash.is_zero();
    let check_sat = floor.satoshi.uint() > 0;
    let check_dia = floor.diamond.uint() > 0;
    let check_assets = floor.assets.length() > 0;
    if !(check_hac || check_sat || check_dia || check_assets) {
        return Err(sys::errf!("balance floor is empty"));
    }
    Ok((check_hac, check_sat, check_dia, check_assets))
}

fn check_balance_floor_assets(assets: &AssetAmtW1) -> Rerr {
    const BALANCE_ASSET_MAX: usize = 20;
    if assets.length() > BALANCE_ASSET_MAX {
        return Err(sys::errf!(
            "balance floor assets item quantity cannot exceed {}",
            BALANCE_ASSET_MAX
        ));
    }
    let mut seen: Vec<u64> = Vec::new();
    for ast in assets.as_list() {
        let serial = ast.serial.uint();
        let amount = ast.amount.uint();
        if serial == 0 {
            return Err(sys::errf!("balance floor asset serial cannot be zero"));
        }
        if amount == 0 {
            return Err(sys::errf!(
                "balance floor asset {} amount cannot be zero",
                serial
            ));
        }
        if seen.contains(&serial) {
            return Err(sys::errf!(
                "balance floor asset serial {} is duplicated",
                serial
            ));
        }
        seen.push(serial);
    }
    Ok(())
}
