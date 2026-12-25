//! The OLD-mainnet core state namespace, ported byte-exact from the
//! reference tree (`old/base/src/state/{key,typed}.rs`, `old/base/src/
//! ledger/{state,total,operate}.rs`). Every key prefix, key shape and
//! stored value encoding here is consensus-compat surface: the mainnet
//! replay comparison reads the same bytes the old node wrote.
//!
//! Legs take `&mut dyn StateLayer` (plus explicit chain facts the old
//! `Context` carried — block height, diamond-form flag) so protocol action
//! bodies resolve those facts once at their call sites.

use field::{
    Address, Amount, AssetAmt, Balance, BlockHeight, Decode, DiamondName, DiamondNameListMax200,
    DiamondNameListMax60000, DiamondNumber, DiamondNumberAuto, DiamondOwnedForm, DiamondSmelt,
    DiamondSto, Encode, Fold64, Hash, Satoshi, SatoshiAuto, Uint1, Uint12, Uint8,
};
use sys::{errf, revertf, Ret};

use crate::state::{StateLayer, StateRead};

// ---------------------------------------------------------------------------
// Key namespace (old `state/key.rs`, verbatim semantics)
// ---------------------------------------------------------------------------

/// First byte reserved for human-readable persistent keys.
pub const TEXT_KEY_PREFIX: u8 = b'_';

/// Validate a numeric state namespace byte.
pub const fn numeric_state_prefix(prefix: u8) -> u8 {
    assert!(prefix != 0, "0x00 is reserved in the state key space");
    assert!(
        prefix != TEXT_KEY_PREFIX,
        "0x5f is reserved for textual state keys"
    );
    prefix
}

pub fn numeric_state_key(prefix: u8, key: &impl Encode) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + key.size());
    out.push(numeric_state_prefix(prefix));
    key.encode_to(&mut out);
    out
}

pub fn numeric_state_empty_key(prefix: u8) -> [u8; 1] {
    [numeric_state_prefix(prefix)]
}

/// Decode a typed value via the shared read helper (old `state/typed.rs`
/// `read_typed`): backend failures propagate, undecodable bytes surface as a
/// fatal `state_decode_failed`, a missing key stays `Ok(None)`.
pub fn read_typed<T: Decode>(state: &dyn StateRead, key: &[u8]) -> Ret<Option<T>> {
    match state.get(key)? {
        Some(bytes) => match T::decode(bytes.as_ref()) {
            Ok((value, _)) => Ok(Some(value)),
            Err(e) => Err(sys::Error::from_class(
                sys::codes::STATE_DECODE_FAILED,
                format!("state decode failed: {}", e.msg),
            )),
        },
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Key indexes (old `ledger/state.rs` consts — byte-exact)
// ---------------------------------------------------------------------------

const KEY_BASE_TOTAL: u8 = numeric_state_prefix(0x01);
const KEY_LATEST_DIAMOND: u8 = numeric_state_prefix(0x02);
const KEY_TX_EXIST: u8 = numeric_state_prefix(0x0a);
pub const KEY_BALANCE: u8 = numeric_state_prefix(0x0b);
const KEY_DIAMOND: u8 = numeric_state_prefix(0x0d);
const KEY_DIAMOND_NAME: u8 = numeric_state_prefix(0x0e);
const KEY_DIAMOND_SMELT: u8 = numeric_state_prefix(0x0f);
const KEY_DIAMOND_OWNED: u8 = numeric_state_prefix(0x10);
const KEY_ASSET: u8 = numeric_state_prefix(0x11);

// ---------------------------------------------------------------------------
// Per-table key builders (single source of every fixed-shape key).
// ---------------------------------------------------------------------------

/// Key of the base-totals record: `0x01` (empty suffix).
pub fn base_total_key() -> [u8; 1] {
    numeric_state_empty_key(KEY_BASE_TOTAL)
}

/// Key of the latest-diamond record: `0x02` (empty suffix).
pub fn latest_diamond_key() -> [u8; 1] {
    numeric_state_empty_key(KEY_LATEST_DIAMOND)
}

/// Key of a composite balance record: `0x0B ‖ address`.
pub fn balance_key(addr: &Address) -> [u8; 1 + Address::SIZE] {
    fixed_key(KEY_BALANCE, addr)
}

/// Key of a diamond record: `0x0D ‖ name`.
pub fn diamond_key(name: &DiamondName) -> [u8; 1 + DiamondName::SIZE] {
    fixed_key(KEY_DIAMOND, name)
}

/// Key of a diamond-name-by-number record: `0x0E ‖ number` — the suffix is
/// the number's 3-byte `Uint3` encoding (NOT the u32 BE image).
pub fn diamond_name_key(number: DiamondNumber) -> [u8; 4] {
    numeric_state_key(KEY_DIAMOND_NAME, &number)
        .try_into()
        .expect("a Uint3-encoded suffix is exactly 3 bytes")
}

/// Key of a diamond-smelt record: `0x0F ‖ name`.
pub fn diamond_smelt_key(name: &DiamondName) -> [u8; 1 + DiamondName::SIZE] {
    fixed_key(KEY_DIAMOND_SMELT, name)
}

/// Key of a diamond-owned record: `0x10 ‖ address`.
pub fn diamond_owned_key(addr: &Address) -> [u8; 1 + Address::SIZE] {
    fixed_key(KEY_DIAMOND_OWNED, addr)
}

/// Key of an asset-smelt record: `0x11 ‖ Fold64(serial)` — the suffix is
/// the FOLD-ENCODED serial (variable width), exactly as the old
/// `numeric_state_key(KEY_ASSET, serial)` wrote it.
pub fn asset_key(serial: &Fold64) -> Vec<u8> {
    numeric_state_key(KEY_ASSET, serial)
}

/// Encode `key` after `prefix` into a fixed-size array (the suffix's
/// `Encode::size` must be exactly the array tail).
fn fixed_key<K: Encode, const N: usize>(prefix: u8, key: &K) -> [u8; N] {
    numeric_state_key(prefix, key)
        .try_into()
        .expect("fixed-shape state key suffix")
}

// ---------------------------------------------------------------------------
// BaseTotal (old `ledger/total.rs`, verbatim field order — state codec)
// ---------------------------------------------------------------------------

/// Statistics maintained by the base execution layer. Field order is part
/// of the state codec and must remain append-only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaseTotal {
    pub tx_fee_burn90_238: Uint12,
    pub ast_vm_gas_burn_238: Uint12,
    pub contract_protocol_cost_burn_238: Uint12,
    pub contract_deploy_count: Uint8,
    pub contract_update_count: Uint8,
    pub contract_charge_bytes_total: Uint12,
    pub tx_fee_pay_total_238: Uint12,
    pub tx_fee_got_total_238: Uint12,
    pub blackhole_hac_burn_238: Uint12,
    pub blackhole_sat_burn: Uint8,
    pub blackhole_asset_burn_count: Uint8,
    pub blackhole_hacd_burn_count: Uint8,
}

impl Encode for BaseTotal {
    fn size(&self) -> usize {
        self.tx_fee_burn90_238.size()
            + self.ast_vm_gas_burn_238.size()
            + self.contract_protocol_cost_burn_238.size()
            + self.contract_deploy_count.size()
            + self.contract_update_count.size()
            + self.contract_charge_bytes_total.size()
            + self.tx_fee_pay_total_238.size()
            + self.tx_fee_got_total_238.size()
            + self.blackhole_hac_burn_238.size()
            + self.blackhole_sat_burn.size()
            + self.blackhole_asset_burn_count.size()
            + self.blackhole_hacd_burn_count.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.tx_fee_burn90_238.encode_to(out);
        self.ast_vm_gas_burn_238.encode_to(out);
        self.contract_protocol_cost_burn_238.encode_to(out);
        self.contract_deploy_count.encode_to(out);
        self.contract_update_count.encode_to(out);
        self.contract_charge_bytes_total.encode_to(out);
        self.tx_fee_pay_total_238.encode_to(out);
        self.tx_fee_got_total_238.encode_to(out);
        self.blackhole_hac_burn_238.encode_to(out);
        self.blackhole_sat_burn.encode_to(out);
        self.blackhole_asset_burn_count.encode_to(out);
        self.blackhole_hacd_burn_count.encode_to(out);
    }
}

impl Decode for BaseTotal {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut reader = field::Reader::new(buf);
        Ok((
            Self {
                tx_fee_burn90_238: reader.read()?,
                ast_vm_gas_burn_238: reader.read()?,
                contract_protocol_cost_burn_238: reader.read()?,
                contract_deploy_count: reader.read()?,
                contract_update_count: reader.read()?,
                contract_charge_bytes_total: reader.read()?,
                tx_fee_pay_total_238: reader.read()?,
                tx_fee_got_total_238: reader.read()?,
                blackhole_hac_burn_238: reader.read()?,
                blackhole_sat_burn: reader.read()?,
                blackhole_asset_burn_count: reader.read()?,
                blackhole_hacd_burn_count: reader.read()?,
            },
            reader.used(),
        ))
    }
}

// ---------------------------------------------------------------------------
// CoreState / CoreStateRead (old `ledger/state.rs`, verbatim keys)
// ---------------------------------------------------------------------------

/// Typed read facade over the old namespace. Decode failures surface as a
/// fatal `state_decode_failed`, missing keys stay `Ok(None)`.
pub struct CoreStateRead<'a>(pub &'a dyn StateRead);

impl<'a> CoreStateRead<'a> {
    pub fn wrap(read: &'a dyn StateRead) -> Self {
        Self(read)
    }

    fn get_value<T: Decode>(&self, key: &[u8]) -> Ret<Option<T>> {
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

    pub fn tx_exist(&self, hash: &Hash) -> Ret<Option<BlockHeight>> {
        self.get_value(&numeric_state_key(KEY_TX_EXIST, hash))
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
        self.get_value(&diamond_owned_key(addr))
    }

    pub fn asset(&self, serial: &Fold64) -> Ret<Option<field::AssetSmelt>> {
        self.get_value(&asset_key(serial))
    }
}

/// Typed read/write facade over the old namespace. Writes land in the top
/// overlay of the layer (tx rollback discards them).
pub struct CoreState<'a>(pub &'a mut dyn StateLayer);

impl<'a> CoreState<'a> {
    pub fn wrap(layer: &'a mut dyn StateLayer) -> Self {
        Self(layer)
    }

    fn get_value<T: Decode>(&self, key: &[u8]) -> Ret<Option<T>> {
        read_typed(&*self.0, key)
    }

    fn set_value<T: Encode>(&mut self, key: Vec<u8>, val: &T) {
        self.0.set(&key, val.encode());
    }

    pub fn base_total(&self) -> Ret<Option<BaseTotal>> {
        self.get_value(&base_total_key())
    }

    pub fn get_base_total(&self) -> Ret<BaseTotal> {
        Ok(self.base_total()?.unwrap_or_default())
    }

    pub fn base_total_set(&mut self, v: &BaseTotal) {
        self.set_value(base_total_key().to_vec(), v);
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
        self.set_value(latest_diamond_key().to_vec(), v);
    }

    pub fn latest_diamond_del(&mut self) {
        self.0.del(&latest_diamond_key());
    }

    pub fn tx_exist(&self, hash: &Hash) -> Ret<Option<BlockHeight>> {
        self.get_value(&numeric_state_key(KEY_TX_EXIST, hash))
    }

    pub fn tx_exist_set(&mut self, hash: &Hash, v: &BlockHeight) {
        self.set_value(numeric_state_key(KEY_TX_EXIST, hash), v);
    }

    pub fn tx_exist_del(&mut self, hash: &Hash) {
        self.0.del(&numeric_state_key(KEY_TX_EXIST, hash));
    }

    pub fn balance(&self, addr: &Address) -> Ret<Option<Balance>> {
        self.get_value(&balance_key(addr))
    }

    pub fn balance_set(&mut self, addr: &Address, v: &Balance) {
        self.0.set(&balance_key(addr), v.encode());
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
        self.get_value(&diamond_owned_key(addr))
    }

    pub fn diamond_owned_exist(&self, addr: &Address) -> Ret<bool> {
        Ok(self.get(&diamond_owned_key(addr))?.is_some())
    }

    pub fn diamond_owned_set(&mut self, addr: &Address, v: &DiamondOwnedForm) {
        self.0.set(&diamond_owned_key(addr), v.encode());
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

// ---------------------------------------------------------------------------
// Operate legs (old `ledger/operate.rs` — semantics + error classes verbatim)
// ---------------------------------------------------------------------------

fn check_amount_is_positive(amt: &Amount) -> Ret<()> {
    if !amt.is_positive() {
        return Err(errf!(
            "amount {} value is not positive",
            amt.to_fin_string()
        ));
    }
    Ok(())
}

pub const BLACKHOLE_ADDR: Address = Address::from([0u8; 21]);

fn check_transfer_recipient_allowed(to: &Address) -> Ret<()> {
    if to.is_privkey_unknown() && *to != BLACKHOLE_ADDR {
        return Err(errf!(
            "cannot transfer to system address {} (privkey unknown)",
            to.to_readable()
        ));
    }
    Ok(())
}

fn check_supported_address(addr: &Address) -> Ret<()> {
    if addr.is_supported() {
        return Ok(());
    }
    Err(errf!("address version {} not supported", addr.version()))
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
    let mut total = state.get_base_total()?;
    let res = f(&mut total)?;
    state.set_base_total(&total);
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
        total_add_amount_238(
            &mut total.blackhole_hac_burn_238,
            amt,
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

fn do_hac_add(state: &mut CoreState, addr: &Address, amt: &Amount) -> Ret<Amount> {
    check_supported_address(addr)?;
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let new_hac = balance.hacash.add_mode_u128(amt)?;
    new_hac.check_store_long()?;
    balance.hacash = new_hac.clone();
    state.balance_set(addr, &balance);
    Ok(new_hac)
}

fn do_hac_sub(state: &mut CoreState, addr: &Address, amt: &Amount) -> Ret<Amount> {
    check_supported_address(addr)?;
    let mut balance = state.balance(addr)?.unwrap_or_default();
    if balance.hacash < *amt {
        return Err(revertf!(
            "address {} balance {} is insufficient, at least {}",
            addr.to_readable(),
            balance.hacash.to_fin_string(),
            amt.to_fin_string()
        ));
    }
    let new_hac = balance.hacash.sub_mode_u128(amt)?;
    new_hac.check_store_long()?;
    balance.hacash = new_hac.clone();
    state.balance_set(addr, &balance);
    Ok(new_hac)
}

pub fn hac_check(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<Amount> {
    check_amount_is_positive(amt)?;
    check_supported_address(addr)?;
    let state = CoreState::wrap(layer);
    if let Some(balance) = state.balance(addr)? {
        if balance.hacash >= *amt {
            return Ok(balance.hacash);
        }
    }
    Err(revertf!(
        "address {} balance is insufficient, at least {}",
        addr.to_readable(),
        amt.to_fin_string()
    ))
}

/// Add HAC through the composite balance record (a blackhole credit burns
/// through the engulf rule; old `hac_add` / `hac_add_state`).
pub fn hac_add(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<Vec<u8>> {
    check_amount_is_positive(amt)?;
    let mut state = CoreState::wrap(layer);
    do_hac_add(&mut state, addr, amt)?;
    if blackhole_engulf(&mut state, addr)? {
        total_record_blackhole_hac(&mut state, amt)?;
    }
    Ok(vec![])
}

pub fn hac_sub(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<Vec<u8>> {
    check_amount_is_positive(amt)?;
    let mut state = CoreState::wrap(layer);
    do_hac_sub(&mut state, addr, amt)?;
    Ok(vec![])
}

/// HAC transfer over the composite balance record. A chain may waive the
/// balance check for a self-transfer while replaying its history.
pub fn hac_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    amt: &Amount,
    skip_self_transfer_balance_check: bool,
) -> Ret<Vec<u8>> {
    check_transfer_recipient_allowed(to)?;
    if from == to {
        if !from.is_privkey() {
            return Err(errf!("non-privkey address cannot transfer HAC to self"));
        }
        if !skip_self_transfer_balance_check {
            hac_check(layer, from, amt)?;
        }
        return Ok(vec![]);
    }
    check_amount_is_positive(amt)?;
    hac_sub(layer, from, amt)?;
    hac_add(layer, to, amt)?;
    Ok(vec![])
}

fn check_satoshi_nonzero(sat: &Satoshi, what: &str) -> Ret<()> {
    if sat.uint() == 0 {
        return Err(errf!("satoshi {} amount cannot be empty", what));
    }
    SatoshiAuto::check_satoshi(sat)
}

pub fn sat_add(layer: &mut dyn StateLayer, addr: &Address, sat: &Satoshi) -> Ret<Satoshi> {
    check_satoshi_nonzero(sat, "add")?;
    check_supported_address(addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.satoshi.to_satoshi();
    let sum = old
        .uint()
        .checked_add(sat.uint())
        .ok_or_else(|| sys::Error::fault("satoshi add overflow"))?;
    let next = Satoshi::from(sum);
    balance.satoshi = SatoshiAuto::from_satoshi(&next)?;
    state.balance_set(addr, &balance);
    if blackhole_engulf(&mut state, addr)? {
        total_record_blackhole_sat(&mut state, sat)?;
    }
    Ok(next)
}

pub fn sat_sub(layer: &mut dyn StateLayer, addr: &Address, sat: &Satoshi) -> Ret<Satoshi> {
    check_satoshi_nonzero(sat, "sub")?;
    check_supported_address(addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.satoshi.to_satoshi();
    if old < *sat {
        return Err(revertf!(
            "address {} satoshi {} is insufficient, at least {}",
            addr.to_readable(),
            old.uint(),
            sat.uint()
        ));
    }
    let next = Satoshi::from(old.uint() - sat.uint());
    balance.satoshi = SatoshiAuto::from_satoshi(&next)?;
    state.balance_set(addr, &balance);
    Ok(next)
}

pub fn sat_check(layer: &mut dyn StateLayer, addr: &Address, sat: &Satoshi) -> Ret<Satoshi> {
    check_satoshi_nonzero(sat, "check")?;
    check_supported_address(addr)?;
    let state = CoreState::wrap(layer);
    if let Some(balance) = state.balance(addr)? {
        let old = balance.satoshi.to_satoshi();
        if old >= *sat {
            return Ok(old);
        }
    }
    Err(revertf!(
        "address {} satoshi is insufficient",
        addr.to_readable()
    ))
}

pub fn sat_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    sat: &Satoshi,
) -> Ret<Vec<u8>> {
    check_transfer_recipient_allowed(to)?;
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    sat_sub(layer, from, sat)?;
    sat_add(layer, to, sat)?;
    Ok(vec![])
}

fn check_asset_nonzero(asset: &AssetAmt, what: &str) -> Ret<()> {
    if asset.amount.is_zero() {
        return Err(errf!("asset {} amount cannot be empty", what));
    }
    Ok(())
}

pub fn asset_add(layer: &mut dyn StateLayer, addr: &Address, asset: &AssetAmt) -> Ret<AssetAmt> {
    check_asset_nonzero(asset, "add")?;
    check_supported_address(addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.asset_must(asset.serial)?;
    let next = old.checked_add(asset)?;
    balance.asset_set(next.clone())?;
    state.balance_set(addr, &balance);
    if blackhole_engulf(&mut state, addr)? {
        total_record_blackhole_asset(&mut state)?;
    }
    Ok(next)
}

pub fn asset_sub(layer: &mut dyn StateLayer, addr: &Address, asset: &AssetAmt) -> Ret<AssetAmt> {
    check_asset_nonzero(asset, "sub")?;
    check_supported_address(addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.asset_must(asset.serial)?;
    if old < *asset {
        return Err(revertf!(
            "address {} asset is insufficient, at least {}",
            addr.to_readable(),
            asset.amount.uint()
        ));
    }
    let next = old.checked_sub(asset)?;
    balance.asset_set(next.clone())?;
    state.balance_set(addr, &balance);
    Ok(next)
}

pub fn asset_check(layer: &mut dyn StateLayer, addr: &Address, asset: &AssetAmt) -> Ret<AssetAmt> {
    check_asset_nonzero(asset, "check")?;
    check_supported_address(addr)?;
    let state = CoreState::wrap(layer);
    if let Some(balance) = state.balance(addr)? {
        if let Some(old) = balance.asset(asset.serial) {
            if old >= *asset {
                return Ok(old);
            }
        }
    }
    Err(revertf!(
        "address {} asset is insufficient",
        addr.to_readable()
    ))
}

pub fn asset_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    asset: &AssetAmt,
) -> Ret<Vec<u8>> {
    check_transfer_recipient_allowed(to)?;
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    asset_sub(layer, from, asset)?;
    asset_add(layer, to, asset)?;
    Ok(vec![])
}

pub const DIAMOND_STATUS_NORMAL: Uint1 = Uint1::from(1);

pub fn hacd_add(
    layer: &mut dyn StateLayer,
    addr: &Address,
    hacd: &DiamondNumber,
) -> Ret<DiamondNumber> {
    check_supported_address(addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.diamond.to_diamond()?;
    let sum = old
        .uint()
        .checked_add(hacd.uint())
        .ok_or_else(|| sys::Error::fault("diamond add overflow"))?;
    let next = DiamondNumber::from(sum);
    balance.diamond = DiamondNumberAuto::from_diamond(&next);
    state.balance_set(addr, &balance);
    if blackhole_engulf(&mut state, addr)? {
        total_record_blackhole_hacd(&mut state)?;
    }
    Ok(next)
}

pub fn hacd_sub(
    layer: &mut dyn StateLayer,
    addr: &Address,
    hacd: &DiamondNumber,
) -> Ret<DiamondNumber> {
    check_supported_address(addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.diamond.to_diamond()?;
    if old < *hacd {
        return Err(revertf!(
            "address {} diamond {} is insufficient, at least {}",
            addr.to_readable(),
            old.uint(),
            hacd.uint()
        ));
    }
    let next = DiamondNumber::from(old.uint() - hacd.uint());
    balance.diamond = DiamondNumberAuto::from_diamond(&next);
    state.balance_set(addr, &balance);
    Ok(next)
}

fn hacd_adjust_count(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    hacd: &DiamondNumber,
) -> Ret<Vec<u8>> {
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    hacd_sub(layer, from, hacd)?;
    hacd_add(layer, to, hacd)?;
    Ok(vec![])
}

/// Check-only ownership query: every named diamond must exist, be unmortgaged
/// and belong to `owner`. Moves nothing.
pub fn check_diamonds_ownership(
    layer: &mut dyn StateLayer,
    owner: &Address,
    diamonds: &DiamondNameListMax200,
) -> Ret<()> {
    for name in diamonds.as_list() {
        check_diamond_status(layer, owner, name)?;
    }
    Ok(())
}

/// Named diamond transfer: per-name ownership, optional owned-list, then
/// count. The recipient guard (no system addresses) lives in the protocol
/// apply path (old `protocol::exec::apply::diamonds_transfer`).
pub fn hacd_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    diamonds: &DiamondNameListMax200,
    diamond_form: bool,
) -> Ret<Vec<u8>> {
    let dianum = diamonds.check()?;
    for name in diamonds.as_list() {
        hacd_move_one_diamond(layer, from, to, name)?;
    }
    if diamond_form {
        diamond_owned_move(layer, from, to, diamonds)?;
    }
    hacd_adjust_count(layer, from, to, &DiamondNumber::from(dianum as u32))
}

pub fn check_diamond_status(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    hacd_name: &DiamondName,
) -> Ret<DiamondSto> {
    check_supported_address(addr_from)?;
    let state = CoreState::wrap(layer);
    let Some(diaitem) = state.diamond(hacd_name)? else {
        return Err(errf!(
            "diamond status {} not found",
            String::from_utf8_lossy(hacd_name.as_ref())
        ));
    };
    if diaitem.status != DIAMOND_STATUS_NORMAL {
        return Err(revertf!(
            "diamond {} has been mortgaged and cannot be transferred",
            String::from_utf8_lossy(hacd_name.as_ref())
        ));
    }
    if *addr_from != diaitem.address {
        return Err(revertf!(
            "diamond {} does not belong to address {}",
            String::from_utf8_lossy(hacd_name.as_ref()),
            addr_from.to_readable()
        ));
    }
    Ok(diaitem)
}

pub fn hacd_move_one_diamond(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    addr_to: &Address,
    hacd_name: &DiamondName,
) -> Ret<()> {
    check_supported_address(addr_from)?;
    check_supported_address(addr_to)?;
    if addr_from == addr_to {
        return Err(errf!("cannot transfer to self"));
    }
    let mut diaitem = check_diamond_status(layer, addr_from, hacd_name)?;
    diaitem.address = *addr_to;
    let mut state = CoreState::wrap(layer);
    state.diamond_set(hacd_name, &diaitem);
    Ok(())
}

pub fn diamond_owned_push_one(
    layer: &mut dyn StateLayer,
    address: &Address,
    name: &DiamondName,
) -> Ret<()> {
    check_supported_address(address)?;
    let mut state = CoreState::wrap(layer);
    let mut owned = state.diamond_owned(address)?.unwrap_or_default();
    owned.push_one(name)?;
    state.diamond_owned_set(address, &owned);
    Ok(())
}

pub fn diamond_owned_append(
    layer: &mut dyn StateLayer,
    address: &Address,
    list: DiamondNameListMax60000,
) -> Ret<()> {
    check_supported_address(address)?;
    let mut state = CoreState::wrap(layer);
    let mut owned = state.diamond_owned(address)?.unwrap_or_default();
    for name in list.as_list() {
        owned.push_one(name)?;
    }
    state.diamond_owned_set(address, &owned);
    Ok(())
}

pub fn diamond_owned_move(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    list: &DiamondNameListMax200,
) -> Ret<()> {
    check_supported_address(from)?;
    check_supported_address(to)?;
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    let mut state = CoreState::wrap(layer);
    let Some(mut from_owned) = state.diamond_owned(from)? else {
        return Err(errf!("diamond owner record not found"));
    };
    from_owned.drop(list)?;
    if from_owned.names.length() > 0 {
        state.diamond_owned_set(from, &from_owned);
    } else {
        state.diamond_owned_del(from);
    }

    let mut to_owned = state.diamond_owned(to)?.unwrap_or_default();
    to_owned.push(list)?;
    state.diamond_owned_set(to, &to_owned);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{LayeredState, MemState};
    use std::sync::Arc;

    fn privkey(n: u8) -> Address {
        let mut b = [0u8; 21];
        b[0] = Address::VERSION_PRIVAKEY;
        b[1] = n;
        Address::from(b)
    }

    fn state() -> LayeredState {
        LayeredState::new(Arc::new(MemState::new()))
    }

    /// The balance key is the old mainnet layout: `0x0b || address(21)`, and
    /// the stored value is the composite field::Balance encode.
    #[test]
    fn balance_key_and_value_bytes_match_the_old_layout() {
        let mut st = state();
        let a = privkey(1);
        let bal = Balance {
            hacash: Amount::zhu(123),
            ..Default::default()
        };
        CoreState::wrap(&mut st).balance_set(&a, &bal);
        let mut key = Vec::with_capacity(22);
        key.push(0x0b);
        key.extend_from_slice(a.as_bytes());
        let raw = st.get(&key).unwrap().unwrap();
        assert_eq!(raw, bal.encode(), "stored value is the composite encode");
        assert_eq!(key[0], 0x0b, "prefix byte is the old numeric index");
    }

    /// The other namespace prefixes keep the old numeric indexes.
    #[test]
    fn namespace_prefixes_match_the_old_indexes() {
        let mut st = state();
        let h = Hash::from(sys::calculate_hash(b"tx"));
        CoreState::wrap(&mut st).tx_exist_set(&h, &BlockHeight::from(7));
        let mut txk = vec![0x0a];
        h.encode_to(&mut txk);
        assert!(
            st.get(&txk).unwrap().is_some(),
            "tx exist lives at [0x0a]||hash"
        );

        CoreState::wrap(&mut st).set_base_total(&BaseTotal::default());
        assert_eq!(
            st.get(&[0x01]).unwrap(),
            Some(BaseTotal::default().encode())
        );
    }

    /// HAC transfer moves the composite record; sat and asset legs move
    /// their own segments of the SAME record.
    #[test]
    fn transfer_legs_move_the_composite_record() {
        let mut st = state();
        let a = privkey(3);
        let b = privkey(4);
        hac_add(&mut st, &a, &Amount::zhu(100)).unwrap();
        hac_transfer(&mut st, &a, &b, &Amount::zhu(40), false).unwrap();
        let read = CoreStateRead::wrap(&st);
        assert_eq!(read.balance(&a).unwrap().unwrap().hacash, Amount::zhu(60));
        assert_eq!(read.balance(&b).unwrap().unwrap().hacash, Amount::zhu(40));

        sat_add(&mut st, &a, &Satoshi::from(50)).unwrap();
        sat_transfer(&mut st, &a, &b, &Satoshi::from(20)).unwrap();
        let read = CoreStateRead::wrap(&st);
        assert_eq!(read.balance(&a).unwrap().unwrap().satoshi.uint(), 30);
        assert_eq!(read.balance(&b).unwrap().unwrap().satoshi.uint(), 20);
        assert_eq!(
            read.balance(&a).unwrap().unwrap().hacash,
            Amount::zhu(60),
            "the sat leg leaves the hac segment intact"
        );

        let asset = AssetAmt {
            serial: Fold64::from(11).unwrap(),
            amount: Fold64::from(9).unwrap(),
        };
        asset_add(&mut st, &a, &asset).unwrap();
        let four = AssetAmt {
            serial: Fold64::from(11).unwrap(),
            amount: Fold64::from(4).unwrap(),
        };
        asset_transfer(&mut st, &a, &b, &four).unwrap();
        let read = CoreStateRead::wrap(&st);
        assert_eq!(
            read.balance(&a)
                .unwrap()
                .unwrap()
                .asset(Fold64::from(11).unwrap())
                .unwrap()
                .amount
                .uint(),
            5
        );
        assert_eq!(
            read.balance(&b)
                .unwrap()
                .unwrap()
                .asset(Fold64::from(11).unwrap())
                .unwrap()
                .amount
                .uint(),
            4
        );
    }

    /// Insufficient funds are REVERT-grade on hac/sat/asset sub; the HAC
    /// self-transfer uses the policy selected by the chain.
    #[test]
    fn insufficient_legs_revert() {
        let mut st = state();
        let a = privkey(5);
        let b = privkey(6);
        hac_add(&mut st, &a, &Amount::zhu(5)).unwrap();
        let e = hac_transfer(&mut st, &a, &b, &Amount::zhu(6), true).unwrap_err();
        assert!(e.is_revert(), "got {:?}", e);
        assert!(e.msg.contains("is insufficient"), "{}", e.msg);
        sat_add(&mut st, &a, &Satoshi::from(1)).unwrap();
        let e = sat_transfer(&mut st, &a, &b, &Satoshi::from(2)).unwrap_err();
        assert!(e.is_revert(), "sat sub must revert, got {:?}", e);
        let e = hac_transfer(&mut st, &a, &a, &Amount::zhu(6), false).unwrap_err();
        assert!(e.is_revert(), "got {:?}", e);
        hac_transfer(&mut st, &a, &a, &Amount::zhu(6), true).unwrap();
        assert_eq!(
            CoreStateRead::wrap(&st)
                .balance(&a)
                .unwrap()
                .unwrap()
                .hacash,
            Amount::zhu(5)
        );
    }

    /// Crediting the blackhole wipes the record and books the hac burn
    /// total; the zero-amount records stay untouched.
    #[test]
    fn blackhole_engulf_books_burn_totals() {
        let mut st = state();
        hac_add(&mut st, &BLACKHOLE_ADDR, &Amount::zhu(7)).unwrap();
        let read = CoreStateRead::wrap(&st);
        let total = read.get_base_total().unwrap();
        let burn = Amount::zhu(7).to_238_u64().unwrap() as u128;
        assert_eq!(total.blackhole_hac_burn_238.uint(), burn);
        assert_eq!(
            read.balance(&BLACKHOLE_ADDR).unwrap().unwrap().hacash,
            Amount::zero(),
            "engulf wipes the record"
        );

        sat_add(&mut st, &BLACKHOLE_ADDR, &Satoshi::from(3)).unwrap();
        let read = CoreStateRead::wrap(&st);
        assert_eq!(read.get_base_total().unwrap().blackhole_sat_burn.uint(), 3);

        let asset = AssetAmt {
            serial: Fold64::from(9).unwrap(),
            amount: Fold64::from(1).unwrap(),
        };
        asset_add(&mut st, &BLACKHOLE_ADDR, &asset).unwrap();
        let read = CoreStateRead::wrap(&st);
        assert_eq!(
            read.get_base_total()
                .unwrap()
                .blackhole_asset_burn_count
                .uint(),
            1
        );
    }

    /// The hacd count legs move the diamond counter segment; a count under
    /// the balance reverts.
    #[test]
    fn hacd_count_legs() {
        let mut st = state();
        let a = privkey(7);
        let b = privkey(8);
        hacd_add(&mut st, &a, &DiamondNumber::from(5)).unwrap();
        hacd_add(&mut st, &a, &DiamondNumber::from(2)).unwrap();
        let read = CoreStateRead::wrap(&st);
        assert_eq!(read.balance(&a).unwrap().unwrap().diamond.uint(), 7);
        let e = hacd_sub(&mut st, &a, &DiamondNumber::from(8)).unwrap_err();
        assert!(e.is_revert(), "got {:?}", e);
        hacd_add(&mut st, &b, &DiamondNumber::from(1)).unwrap();
        hacd_sub(&mut st, &a, &DiamondNumber::from(7)).unwrap();
        hacd_add(&mut st, &a, &DiamondNumber::from(7)).unwrap();
        hacd_sub(&mut st, &a, &DiamondNumber::from(3)).unwrap();
        hacd_add(&mut st, &b, &DiamondNumber::from(3)).unwrap();
        let read = CoreStateRead::wrap(&st);
        assert_eq!(read.balance(&a).unwrap().unwrap().diamond.uint(), 4);
        assert_eq!(read.balance(&b).unwrap().unwrap().diamond.uint(), 4);
    }

    /// A corrupted persisted record reads as a fatal state-decode failure,
    /// never as a missing key (old §3/§12.1 rule).
    #[test]
    fn corrupted_persisted_bytes_decode_as_fatal() {
        let mut st = state();
        let a = privkey(9);
        CoreState::wrap(&mut st).balance_set(&a, &Balance::default());
        st.set(&numeric_state_key(0x0b, &a), vec![0xff, 0x01, 0x02]);
        let read = CoreStateRead::wrap(&st);
        let e = read.balance(&a).unwrap_err();
        assert!(e.is_fatal(), "state decode failure must be fatal: {:?}", e);
    }
}
