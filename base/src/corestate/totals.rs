//! Supply counters, including the four forms of black-hole burn.

use super::CoreState;
use field::{Amount, Decode, DiamondNumber, Encode, Satoshi, Uint12, Uint8};
use sys::Ret;

// One declaration fixes the field order for both readers and the writer.
// Every bit pattern of a complete Uint8 or Uint12 is valid.
macro_rules! base_total {
    ($total:ident, $($name:ident: $ty:ident,)+) => {
        /// Statistics maintained by the base execution layer. Field order is part
        /// of the state codec and must remain append-only.
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct $total {
            $(pub $name: $ty,)+
        }

        impl $total {
            const SIZE: usize = 0 $(+ $ty::SIZE)+;
        }

        impl Encode for $total {
            fn size(&self) -> usize {
                Self::SIZE
            }

            fn encode_to(&self, out: &mut Vec<u8>) {
                $(self.$name.encode_to(out);)+
            }
        }

        impl<C: Copy> Decode<C> for $total {
            fn validate(&self, _ctx: C) -> sys::Ret<()> { Ok(()) }
            fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
                if buf.len() < Self::SIZE {
                    // Preserve the original error for the first truncated field.
                    let mut reader = field::Reader::new(buf, ());
                    let value = Self { $($name: reader.read()?,)+ };
                    return Ok((value, reader.used()));
                }
                let mut bytes = buf;
                let value = Self { $($name: base_total!(@read bytes, $ty),)+ };
                Ok((value, buf.len() - bytes.len()))
            }
        }
    };
    (@read $bytes:ident, ContractTotals) => {{
        let (totals, used) = ContractTotals::decode($bytes, ())?;
        $bytes = &$bytes[used..];
        totals
    }};
    (@read $bytes:ident, Uint8) => {{
        let (raw, rest) = $bytes.split_first_chunk::<{ Uint8::SIZE }>().expect("checked total size");
        $bytes = rest;
        Uint8::from(u64::from_be_bytes(*raw))
    }};
    (@read $bytes:ident, Uint12) => {{
        let (raw, rest) = $bytes.split_first_chunk::<{ Uint12::SIZE }>().expect("checked total size");
        $bytes = rest;
        let mut full = [0; 16];
        full[16 - Uint12::SIZE..].copy_from_slice(raw);
        Uint12::from(u128::from_be_bytes(full))
    }};
}

// Preserve the four historical counters at their exact offset in BaseTotal.
base_total! { ContractTotals,
    protocol_cost_burn_238: Uint12,
    deploy_count: Uint8,
    update_count: Uint8,
    charge_bytes_total: Uint12,
}

base_total! { BaseTotal,
    tx_fee_burn90_238: Uint12,
    ast_vm_gas_burn_238: Uint12,
    contracts: ContractTotals,
    tx_fee_pay_total_238: Uint12,
    tx_fee_got_total_238: Uint12,
    blackhole_hac_burn_238: Uint12,
    blackhole_sat_burn: Uint8,
    blackhole_asset_burn_count: Uint8,
    blackhole_hacd_burn_count: Uint8,
}

fn u64_to_uint8(v: u64, name: &str) -> Ret<Uint8> {
    Uint8::from_checked(v).ok_or_else(|| sys::Error::fault(format!("{name} overflow")))
}

fn u128_to_uint12(v: u128, name: &str) -> Ret<Uint12> {
    Uint12::from_checked(v).ok_or_else(|| sys::Error::fault(format!("{name} overflow")))
}

pub fn with_base_total<R>(
    state: &mut CoreState,
    f: impl FnOnce(&mut BaseTotal) -> Ret<R>,
) -> Ret<R> {
    let key = super::base_total_key();
    let raw = state.0.get(&key)?;
    let mut total: BaseTotal = raw
        .as_deref()
        .map(|bytes| super::keys::decode_value(bytes, state.0.decode_context()))
        .transpose()?
        .unwrap_or_default();
    let res = f(&mut total)?;
    // Only keep an exact-sized allocation. A tolerated trailing suffix must
    // not be preserved or leave an oversized buffer in the overlay.
    if let Some(mut bytes) = raw.filter(|v| v.capacity() == total.size()) {
        bytes.clear();
        total.encode_to(&mut bytes);
        state.0.set(&key, bytes);
    } else {
        state.set_base_total(&total);
    }
    Ok(res)
}

pub fn total_add_u8(cur: &mut Uint8, add: u64, name: &str) -> Ret<()> {
    let next = cur
        .uint()
        .checked_add(add)
        .ok_or_else(|| sys::Error::fault(format!("{name} overflow")))?;
    *cur = u64_to_uint8(next, name)?;
    Ok(())
}

pub fn total_add_u12(cur: &mut Uint12, add: u128, name: &str) -> Ret<()> {
    let next = cur
        .uint()
        .checked_add(add)
        .ok_or_else(|| sys::Error::fault(format!("{name} overflow")))?;
    *cur = u128_to_uint12(next, name)?;
    Ok(())
}

pub fn total_add_diamond_number(cur: &mut DiamondNumber, add: usize, name: &str) -> Ret<()> {
    let next = (cur.uint() as usize)
        .checked_add(add)
        .ok_or_else(|| sys::Error::fault(format!("{name} overflow")))?;
    *cur = DiamondNumber::from_usize(next)?;
    Ok(())
}

pub fn total_sub_u8(cur: &mut Uint8, sub: u64, name: &str) -> Ret<()> {
    let next = cur
        .uint()
        .checked_sub(sub)
        .ok_or_else(|| sys::Error::fault(format!("{name} underflow")))?;
    *cur = u64_to_uint8(next, name)?;
    Ok(())
}

pub fn total_sub_u12(cur: &mut Uint12, sub: u128, name: &str) -> Ret<()> {
    let next = cur
        .uint()
        .checked_sub(sub)
        .ok_or_else(|| sys::Error::fault(format!("{name} underflow")))?;
    *cur = u128_to_uint12(next, name)?;
    Ok(())
}

pub fn total_add_amount_238(cur: &mut Uint12, amt: &Amount, name: &str) -> Ret<()> {
    total_add_u12(cur, amt.to_238_u64()? as u128, name)
}

pub fn total_record_blackhole_hac(state: &mut CoreState, amt: &Amount) -> Ret<()> {
    if !amt.is_positive() {
        return Ok(());
    }
    with_base_total(state, |total| {
        // A single credit can include every fee in the block.
        total_add_u12(
            &mut total.blackhole_hac_burn_238,
            amt.to_238_u128()?,
            "blackhole_hac_burn_238",
        )
    })
}

pub fn total_record_blackhole_sat(state: &mut CoreState, sat: &Satoshi) -> Ret<()> {
    if sat.uint() == 0 {
        return Ok(());
    }
    with_base_total(state, |total| {
        total_add_u8(
            &mut total.blackhole_sat_burn,
            sat.uint(),
            "blackhole_sat_burn",
        )
    })
}

pub fn total_record_blackhole_asset(state: &mut CoreState) -> Ret<()> {
    with_base_total(state, |total| {
        total_add_u8(
            &mut total.blackhole_asset_burn_count,
            1,
            "blackhole_asset_burn_count",
        )
    })
}

pub fn total_record_blackhole_hacd(state: &mut CoreState) -> Ret<()> {
    with_base_total(state, |total| {
        total_add_u8(
            &mut total.blackhole_hacd_burn_count,
            1,
            "blackhole_hacd_burn_count",
        )
    })
}
