//! Update typed records on the active ledger layer.

use super::keys::tx_exist_key;
use super::{
    asset_key, balance_key, base_total_key, diamond_key, diamond_name_key, diamond_owned_key,
    diamond_smelt_key, latest_diamond_key, read_typed, BaseTotal, CoreStateRead,
};
use crate::state::StateLayer;
use field::{
    Address, Balance, BlockHeight, Decode, DiamondName, DiamondNumber, DiamondOwnedForm,
    DiamondOwnedFrame, DiamondSmelt, DiamondSto, Encode, Fold64, Hash,
};
use sys::Ret;

/// Typed read/write facade over the old namespace. Writes land in the top
/// overlay of the layer (tx rollback discards them).
pub struct CoreState<'a>(pub &'a mut dyn StateLayer);

impl<'a> CoreState<'a> {
    pub fn wrap(layer: &'a mut dyn StateLayer) -> Self {
        Self(layer)
    }

    fn get_value<T: for<'p> Decode<chain_policy::DecodeContext<'p>>>(
        &self,
        key: &[u8],
    ) -> Ret<Option<T>> {
        read_typed(&*self.0, key)
    }

    fn set_value<T: Encode>(&mut self, key: &[u8], val: &T) {
        self.0.set(key, val.encode());
    }

    pub fn base_total(&self) -> Ret<Option<BaseTotal>> {
        self.get_value(&base_total_key())
    }

    pub fn get_base_total(&self) -> Ret<BaseTotal> {
        Ok(self.base_total()?.unwrap_or_default())
    }

    pub fn base_total_set(&mut self, v: &BaseTotal) {
        self.set_value(&base_total_key(), v);
    }

    pub fn set_base_total(&mut self, v: &BaseTotal) {
        self.base_total_set(v);
    }

    pub fn base_total_del(&mut self) {
        self.0.del(&base_total_key());
    }

    pub fn latest_diamond(&self) -> Ret<Option<DiamondSmelt>> {
        self.get_value(&latest_diamond_key())
    }

    pub fn latest_diamond_set(&mut self, v: &DiamondSmelt) {
        self.set_value(&latest_diamond_key(), v);
    }

    pub fn latest_diamond_del(&mut self) {
        self.0.del(&latest_diamond_key());
    }

    pub fn tx_exist(&self, tx_id: &Hash) -> Ret<Option<BlockHeight>> {
        self.get_value(&tx_exist_key(tx_id))
    }

    pub fn tx_exist_set(&mut self, tx_id: &Hash, v: &BlockHeight) {
        self.set_value(&tx_exist_key(tx_id), v);
    }

    pub fn tx_exist_del(&mut self, tx_id: &Hash) {
        self.0.del(&tx_exist_key(tx_id));
    }

    pub fn balance(&self, addr: &Address) -> Ret<Option<Balance>> {
        self.get_value(&balance_key(addr))
    }

    pub fn balance_set(&mut self, addr: &Address, v: &Balance) -> Ret<()> {
        Balance::check_hac_amount(&v.hacash)?;
        self.0.set(&balance_key(addr), v.encode());
        Ok(())
    }

    pub fn balance_del(&mut self, addr: &Address) {
        self.0.del(&balance_key(addr));
    }

    pub fn diamond(&self, name: &DiamondName) -> Ret<Option<DiamondSto>> {
        self.get_value(&diamond_key(name))
    }

    pub fn diamond_set(&mut self, name: &DiamondName, v: &DiamondSto) {
        self.0.set(&diamond_key(name), v.encode());
    }

    pub fn diamond_del(&mut self, name: &DiamondName) {
        self.0.del(&diamond_key(name));
    }

    pub fn diamond_name(&self, number: &DiamondNumber) -> Ret<Option<DiamondName>> {
        self.get_value(&diamond_name_key(*number))
    }

    pub fn diamond_name_set(&mut self, number: &DiamondNumber, v: &DiamondName) {
        self.0.set(&diamond_name_key(*number), v.encode());
    }

    pub fn diamond_smelt(&self, name: &DiamondName) -> Ret<Option<DiamondSmelt>> {
        self.get_value(&diamond_smelt_key(name))
    }

    pub fn diamond_smelt_set(&mut self, name: &DiamondName, v: &DiamondSmelt) {
        self.0.set(&diamond_smelt_key(name), v.encode());
    }

    pub fn diamond_owned(&self, addr: &Address) -> Ret<Option<DiamondOwnedForm>> {
        CoreStateRead::wrap(&*self.0).diamond_owned(addr)
    }

    pub fn diamond_owned_exist(&self, addr: &Address) -> Ret<bool> {
        Ok(self.get(&diamond_owned_key(addr))?.is_some())
    }

    pub fn diamond_owned_set(&mut self, addr: &Address, v: &DiamondOwnedForm) {
        self.0.set(&diamond_owned_key(addr), v.encode());
    }

    pub(super) fn diamond_owned_for_update(
        &self,
        addr: &Address,
    ) -> Ret<Option<DiamondOwnedFrame>> {
        self.0
            .get(&diamond_owned_key(addr))?
            .map(|bytes| {
                DiamondOwnedFrame::from_exact(bytes).or_else(|bytes| {
                    super::keys::decode_value::<DiamondOwnedForm>(&bytes, self.0.decode_context())
                        .map(Into::into)
                })
            })
            .transpose()
    }

    pub(super) fn diamond_owned_for_append(
        &self,
        addr: &Address,
        count: usize,
    ) -> Ret<DiamondOwnedFrame> {
        Ok(self
            .diamond_owned_for_update(addr)?
            .unwrap_or_else(|| DiamondOwnedFrame::with_capacity(count)))
    }

    pub(super) fn put_diamond_owned(&mut self, addr: &Address, owned: DiamondOwnedFrame) {
        self.0.set(&diamond_owned_key(addr), owned.into_bytes());
    }

    pub fn diamond_owned_del(&mut self, addr: &Address) {
        self.0.del(&diamond_owned_key(addr));
    }

    pub fn asset(&self, serial: &Fold64) -> Ret<Option<field::AssetSmelt>> {
        self.get_value(&asset_key(serial))
    }

    pub fn asset_set(&mut self, serial: &Fold64, v: &field::AssetSmelt) {
        self.0.set(&asset_key(serial), v.encode());
    }

    pub fn asset_del(&mut self, serial: &Fold64) {
        self.0.del(&asset_key(serial));
    }

    fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        self.0.get(key)
    }
}
