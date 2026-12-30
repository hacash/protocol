//! Mainnet state uses stable numeric key prefixes. Start at [`CoreStateRead`]
//! or [`CoreState`] to see the typed records, then follow the asset operations.
//! The keys and value encodings are shared with the original node.

mod read;
mod write;
pub use read::CoreStateRead;
pub use write::CoreState;

mod balances;
mod diamonds;
mod keys;
mod reconciliation;
mod totals;
pub use reconciliation::HacReconciliation;

pub use balances::{
    asset_add, asset_check, asset_sub, asset_transfer, check_asset_issued, hac_add, hac_check,
    hac_miner_credit, hac_protocol_burn, hac_sub, hac_transfer, sat_add, sat_check, sat_sub,
    sat_transfer,
};
pub use diamonds::{
    check_diamond_delivery, check_diamond_owner, check_diamond_payment, check_diamond_status,
    check_diamonds_ownership, diamond_owned_append, diamond_owned_move, diamond_owned_push_one,
    hacd_add, hacd_move_one_diamond, hacd_sub, hacd_transfer, load_diamond, DiamondBatch,
    DIAMOND_STATUS_NORMAL,
};
pub use keys::{
    asset_key, balance_key, base_total_key, diamond_key, diamond_name_key, diamond_owned_key,
    diamond_smelt_key, latest_diamond_key, numeric_state_empty_key, numeric_state_key,
    numeric_state_prefix, read_typed, KEY_BALANCE, KEY_DIAMOND_OWNED, TEXT_KEY_PREFIX,
};
pub use totals::{
    total_add_amount_238, total_add_diamond_number, total_add_u12, total_add_u8,
    total_record_blackhole_asset, total_record_blackhole_hac, total_record_blackhole_hacd,
    total_record_blackhole_sat, total_sub_u12, total_sub_u8, with_base_total, BaseTotal,
    ContractTotals,
};

use field::{Address, Balance};

use sys::{errf, Ret};

pub const BLACKHOLE_ADDR: Address = Address::from([0u8; 21]);

fn check_transfer_recipient_allowed(to: &Address, policy: &chain_policy::ChainPolicy) -> Ret<()> {
    if policy.is_unknown(&to) && *to != BLACKHOLE_ADDR {
        return Err(errf!(
            "cannot transfer to system address {} (privkey unknown)",
            to.to_readable()
        ));
    }
    Ok(())
}

fn check_supported_address(ctx: chain_policy::DecodeContext, addr: &Address) -> Ret<()> {
    if addr.is_supported_by(ctx.address_policy.admission()) {
        return Ok(());
    }
    Err(errf!("address version {} not supported", addr.version()))
}

pub fn blackhole_engulf(state: &mut CoreState, addr: &Address) -> Ret<bool> {
    if *addr != BLACKHOLE_ADDR {
        return Ok(false);
    }
    state.balance_set(addr, &Balance::default());
    if state.diamond_owned_exist(addr)? {
        state.diamond_owned_del(addr);
    }
    Ok(true)
}
