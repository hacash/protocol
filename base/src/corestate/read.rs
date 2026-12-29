//! Typed balance, diamond and transaction lookups on the pinned state.

use super::keys::{decode_value, tx_exist_key};
use super::{
    asset_key, balance_key, base_total_key, diamond_key, diamond_name_key, diamond_owned_key,
    diamond_smelt_key, latest_diamond_key, read_typed, BaseTotal,
};
use crate::state::StateRead;
use field::{
    Address, Amount, Balance, BlockHeight, BytesW4, Decode, DiamondName, DiamondNumber,
    DiamondOwnedForm, DiamondSmelt, DiamondSto, Fold64, Hash, Uint4,
};
use sys::Ret;

/// Typed read facade over the old namespace. Decode failures surface as a
/// fatal `state_decode_failed`, missing keys stay `Ok(None)`.
pub struct CoreStateRead<'a>(pub &'a dyn StateRead);

impl<'a> CoreStateRead<'a> {
    pub fn wrap(read: &'a dyn StateRead) -> Self {
        Self(read)
    }

    fn get_value<T: for<'p> Decode<chain_policy::DecodeContext<'p>>>(
        &self,
        key: &[u8],
    ) -> Ret<Option<T>> {
        read_typed(self.0, key)
    }

    pub fn base_total(&self) -> Ret<Option<BaseTotal>> {
        self.get_value(&base_total_key())
    }

    pub fn get_base_total(&self) -> Ret<BaseTotal> {
        Ok(self.base_total()?.unwrap_or_default())
    }

    pub fn latest_diamond(&self) -> Ret<Option<DiamondSmelt>> {
        self.get_value(&latest_diamond_key())
    }

    pub fn tx_exist(&self, tx_id: &Hash) -> Ret<Option<BlockHeight>> {
        self.get_value(&tx_exist_key(tx_id))
    }

    pub fn balance(&self, addr: &Address) -> Ret<Option<Balance>> {
        self.get_value(&balance_key(addr))
    }

    /// The HAC segment of the composite balance record; an absent record
    /// reads as zero (dev/test convenience over [`CoreStateRead::balance`]).
    pub fn balance_hac(&self, addr: &Address) -> Ret<Amount> {
        Ok(self.balance(addr)?.map(|b| b.hacash).unwrap_or_default())
    }

    pub fn diamond(&self, name: &DiamondName) -> Ret<Option<DiamondSto>> {
        self.get_value(&diamond_key(name))
    }

    pub fn diamond_name(&self, number: &DiamondNumber) -> Ret<Option<DiamondName>> {
        self.get_value(&diamond_name_key(*number))
    }

    pub fn diamond_smelt(&self, name: &DiamondName) -> Ret<Option<DiamondSmelt>> {
        self.get_value(&diamond_smelt_key(name))
    }

    pub fn diamond_owned(&self, addr: &Address) -> Ret<Option<DiamondOwnedForm>> {
        let Some(mut bytes) = self.0.get(&diamond_owned_key(addr))? else {
            return Ok(None);
        };
        // The record is a single BytesW4. Reuse the backend's allocation
        // only for an exact frame. Let the typed codec handle trailing
        // bytes and report malformed prefixes with its original errors.
        if let Some((prefix, names)) = bytes.split_first_chunk::<{ Uint4::SIZE }>() {
            let len = names.len();
            if u32::from_be_bytes(*prefix) as usize == len {
                bytes.copy_within(Uint4::SIZE.., 0);
                bytes.truncate(len);
                return Ok(Some(DiamondOwnedForm {
                    names: BytesW4::from(bytes)?,
                }));
            }
        }
        decode_value(&bytes, self.0.decode_context()).map(Some)
    }

    pub fn asset(&self, serial: &Fold64) -> Ret<Option<field::AssetSmelt>> {
        self.get_value(&asset_key(serial))
    }
}
