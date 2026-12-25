//! Mint-specific persistent state: totals, channel records and HACD bid-burn.
//! Shared registry, balance and counter operations use `base::corestate`.
//!
//! Mint-only key table (numeric keys = `prefix byte ‖ Encode(suffix)`):
//!
//! | table                    | key                                   | value codec            |
//! |--------------------------|---------------------------------------|------------------------|
//! | mint totals              | `"_mint.total"`                       | [`MintTotal`]          |
//! | HACD bid-burn accumulator| `"_mint.hacd_bid_burn"`               | `field::Uint12`        |
//! | channel record           | `0x0C ‖ channel_id (16)`              | `field::ChannelSto`    |
//!
//! The shared tables (composite balance `0x0B ‖ addr(21)`, diamond `0x0D`,
//! name-by-number `0x0E`, smelt `0x0F`, owned form `0x10`, asset smelt
//! `0x11`, latest diamond `0x02`, base totals `0x01`) are owned by
//! `base::corestate` — see that module for the byte-exact layout and the
//! consensus legs over them.

use field::{
    Address, AssetSmelt, Balance, ChannelId, ChannelSto, Decode, DiamondName,
    DiamondNumber, Encode, Satoshi, Uint12, Uint8,
};
use sys::Ret;

use base::state::{StateLayer, StateRead};

use base::corestate::{
    diamond_owned_key, hac_add as core_hac_add, sat_add as core_sat_add, total_add_u12, BaseTotal, CoreState, CoreStateRead,
};

/// The mint-only channel-table namespace byte (`0x0C ‖ channel_id`; the
/// shared numeric namespaces live in `base::corestate`).
pub const KEY_CHANNEL: u8 = 0x0C;

/// Statistics maintained by mint consensus actions. Field order is part of
/// the state codec and must remain append-only (old `MintTotal`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MintTotal {
    pub minted_diamond: DiamondNumber,
    pub hacd_bid_burn_238: Uint12,
    pub opening_channel: Uint8,
    pub channel_deposit_238: Uint12,
    pub channel_deposit_sat: Uint8,
    pub channel_interest_238: Uint8,
    pub created_asset: Uint8,
    pub asset_issue_burn_238: Uint12,
    pub diamond_engraved: Uint8,
    pub diamond_insc_burn_238: Uint12,
    pub dia_insc_push: Uint8,
    pub dia_insc_clean: Uint8,
    pub dia_insc_edit: Uint8,
    pub dia_insc_move: Uint8,
    pub dia_insc_drop: Uint8,
    pub dia_insc_live_diamond: Uint8,
    pub channel_open_total: Uint8,
    pub channel_close_total: Uint8,
    pub channel_closed_hac_volume_238: Uint12,
}

impl Encode for MintTotal {
    fn size(&self) -> usize {
        self.minted_diamond.size()
            + self.hacd_bid_burn_238.size()
            + self.opening_channel.size()
            + self.channel_deposit_238.size()
            + self.channel_deposit_sat.size()
            + self.channel_interest_238.size()
            + self.created_asset.size()
            + self.asset_issue_burn_238.size()
            + self.diamond_engraved.size()
            + self.diamond_insc_burn_238.size()
            + self.dia_insc_push.size()
            + self.dia_insc_clean.size()
            + self.dia_insc_edit.size()
            + self.dia_insc_move.size()
            + self.dia_insc_drop.size()
            + self.dia_insc_live_diamond.size()
            + self.channel_open_total.size()
            + self.channel_close_total.size()
            + self.channel_closed_hac_volume_238.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.minted_diamond.encode_to(out);
        self.hacd_bid_burn_238.encode_to(out);
        self.opening_channel.encode_to(out);
        self.channel_deposit_238.encode_to(out);
        self.channel_deposit_sat.encode_to(out);
        self.channel_interest_238.encode_to(out);
        self.created_asset.encode_to(out);
        self.asset_issue_burn_238.encode_to(out);
        self.diamond_engraved.encode_to(out);
        self.diamond_insc_burn_238.encode_to(out);
        self.dia_insc_push.encode_to(out);
        self.dia_insc_clean.encode_to(out);
        self.dia_insc_edit.encode_to(out);
        self.dia_insc_move.encode_to(out);
        self.dia_insc_drop.encode_to(out);
        self.dia_insc_live_diamond.encode_to(out);
        self.channel_open_total.encode_to(out);
        self.channel_close_total.encode_to(out);
        self.channel_closed_hac_volume_238.encode_to(out);
    }
}

impl Decode for MintTotal {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut reader = field::Reader::new(buf);
        let total = Self {
            minted_diamond: reader.read()?,
            hacd_bid_burn_238: reader.read()?,
            opening_channel: reader.read()?,
            channel_deposit_238: reader.read()?,
            channel_deposit_sat: reader.read()?,
            channel_interest_238: reader.read()?,
            created_asset: reader.read()?,
            asset_issue_burn_238: reader.read()?,
            diamond_engraved: reader.read()?,
            diamond_insc_burn_238: reader.read()?,
            dia_insc_push: reader.read()?,
            dia_insc_clean: reader.read()?,
            dia_insc_edit: reader.read()?,
            dia_insc_move: reader.read()?,
            dia_insc_drop: reader.read()?,
            dia_insc_live_diamond: reader.read()?,
            channel_open_total: reader.read()?,
            channel_close_total: reader.read()?,
            channel_closed_hac_volume_238: reader.read()?,
        };
        Ok((total, reader.used()))
    }
}

/// Key of a channel record: `0x0C ‖ channel_id` (mint-only table).
pub fn channel_key(id: &ChannelId) -> [u8; 1 + ChannelId::SIZE] {
    base::corestate::numeric_state_key(KEY_CHANNEL, id)
        .try_into()
        .expect("channel id suffix is exactly 16 bytes")
}

/// Read half of the mint tables over a shared state read.
pub struct MintStateRead<'a>(pub &'a dyn StateRead);

impl MintStateRead<'_> {
    /// Textual key of the mint-total record.
    pub const TOTAL_KEY: &'static [u8] = b"_mint.total";
    /// Consensus accumulator for diamond bid-fee HAC burned (238 units).
    /// `MintTotal.hacd_bid_burn_238` is a display copy of this value, not a
    /// second increment. Missing reads as 0.
    pub const HACD_BID_BURN_KEY: &'static [u8] = b"_mint.hacd_bid_burn";
}

impl<'a> MintStateRead<'a> {
    pub fn wrap(read: &'a dyn StateRead) -> Self {
        Self(read)
    }

    /// Channel record (any status).
    pub fn channel(&self, id: &ChannelId) -> Ret<Option<ChannelSto>> {
        base::corestate::read_typed(self.0, &channel_key(id))
    }

    /// Mint totals; missing reads as the default (all zeros).
    pub fn get_mint_total(&self) -> Ret<MintTotal> {
        Ok(base::corestate::read_typed::<MintTotal>(
            self.0,
            Self::TOTAL_KEY,
        )?
        .unwrap_or_default())
    }

    /// HACD bid-burn accumulator; missing reads as zero.
    pub fn get_hacd_bid_burn_238(&self) -> Ret<Uint12> {
        Ok(
            base::corestate::read_typed::<Uint12>(self.0, Self::HACD_BID_BURN_KEY)?
                .unwrap_or_default(),
        )
    }

    /// Diamond record (status/owner/inscriptions/prev engrave height).
    pub fn diamond(&self, name: &DiamondName) -> Ret<Option<field::DiamondSto>> {
        CoreStateRead::wrap(self.0).diamond(name)
    }

    /// Diamond name by mint number.
    pub fn diamond_name(&self, number: DiamondNumber) -> Ret<Option<DiamondName>> {
        CoreStateRead::wrap(self.0).diamond_name(&number)
    }

    /// Diamond smelt (genes/fees of the mint).
    pub fn diamond_smelt(&self, name: &DiamondName) -> Ret<Option<field::DiamondSmelt>> {
        CoreStateRead::wrap(self.0).diamond_smelt(name)
    }

    /// Owned-diamond name list of an address.
    pub fn diamond_owned(&self, addr: &field::Address) -> Ret<Option<field::DiamondOwnedForm>> {
        CoreStateRead::wrap(self.0).diamond_owned(addr)
    }

    /// Whether an owned-diamond record exists (old `diamond_owned_exist`).
    pub fn diamond_owned_exist(&self, addr: &field::Address) -> Ret<bool> {
        Ok(self.0.get(&diamond_owned_key(addr))?.is_some())
    }

    /// Asset smelt of a serial.
    pub fn asset(&self, serial: &field::Fold64) -> Ret<Option<AssetSmelt>> {
        CoreStateRead::wrap(self.0).asset(serial)
    }

    /// The latest minted diamond's smelt record (`0x02` empty key).
    pub fn latest_diamond(&self) -> Ret<Option<field::DiamondSmelt>> {
        CoreStateRead::wrap(self.0).latest_diamond()
    }

    /// Composite balance record of an address.
    pub fn balance(&self, addr: &Address) -> Ret<Option<Balance>> {
        CoreStateRead::wrap(self.0).balance(addr)
    }

    /// The HAC segment of a balance; absent reads as zero.
    pub fn balance_hac(&self, addr: &Address) -> Ret<field::Amount> {
        CoreStateRead::wrap(self.0).balance_hac(addr)
    }

    /// Base-totals record; missing reads as the default.
    pub fn get_base_total(&self) -> Ret<BaseTotal> {
        CoreStateRead::wrap(self.0).get_base_total()
    }
}

/// Write half of the mint tables over a mutable state layer.
pub struct MintState<'a>(pub &'a mut dyn StateLayer);

impl<'a> MintState<'a> {
    /// Textual key of the mint-total record.
    pub const TOTAL_KEY: &'static [u8] = MintStateRead::TOTAL_KEY;
    /// Consensus accumulator for diamond bid-fee HAC burned (238 units).
    /// `MintTotal.hacd_bid_burn_238` is a display copy of this value, not a
    /// second increment. Missing reads as 0.
    pub const HACD_BID_BURN_KEY: &'static [u8] = MintStateRead::HACD_BID_BURN_KEY;

    pub fn wrap(layer: &'a mut dyn StateLayer) -> Self {
        Self(layer)
    }

    /// Read half over the same layer.
    pub fn read(&self) -> MintStateRead<'_> {
        MintStateRead(self.0)
    }

    pub fn channel_set(&mut self, id: &ChannelId, v: &ChannelSto) {
        self.0.set(&channel_key(id), v.encode());
    }

    pub fn channel_del(&mut self, id: &ChannelId) {
        self.0.del(&channel_key(id));
    }

    pub fn set_mint_total(&mut self, total: &MintTotal) {
        self.0.set(Self::TOTAL_KEY, total.encode());
    }

    pub fn set_hacd_bid_burn_238(&mut self, burn: &Uint12) {
        self.0.set(Self::HACD_BID_BURN_KEY, burn.encode());
    }

    /// Add to the consensus accumulator. Zero is a no-op (key stays absent).
    /// Callers copy the returned value into `MintTotal` for display
    /// (old `add_hacd_bid_burn`).
    pub fn add_hacd_bid_burn(&mut self, burn_238: u128) -> Ret<Uint12> {
        let mut acc = self.read().get_hacd_bid_burn_238()?;
        if burn_238 != 0 {
            total_add_u12(&mut acc, burn_238, "hacd_bid_burn")?;
            self.set_hacd_bid_burn_238(&acc);
        }
        Ok(acc)
    }

    pub fn diamond_set(&mut self, name: &DiamondName, v: &field::DiamondSto) {
        CoreState::wrap(&mut *self.0).diamond_set(name, v);
    }

    pub fn diamond_del(&mut self, name: &DiamondName) {
        CoreState::wrap(&mut *self.0).diamond_del(name);
    }

    pub fn diamond_name_set(&mut self, number: DiamondNumber, v: &DiamondName) {
        CoreState::wrap(&mut *self.0).diamond_name_set(&number, v);
    }

    pub fn diamond_smelt_set(&mut self, name: &DiamondName, v: &field::DiamondSmelt) {
        CoreState::wrap(&mut *self.0).diamond_smelt_set(name, v);
    }

    pub fn diamond_owned_set(&mut self, addr: &field::Address, v: &field::DiamondOwnedForm) {
        CoreState::wrap(&mut *self.0).diamond_owned_set(addr, v);
    }

    pub fn diamond_owned_del(&mut self, addr: &field::Address) {
        CoreState::wrap(&mut *self.0).diamond_owned_del(addr);
    }

    pub fn asset_set(&mut self, serial: &field::Fold64, v: &AssetSmelt) {
        CoreState::wrap(&mut *self.0).asset_set(serial, v);
    }

    pub fn asset_del(&mut self, serial: &field::Fold64) {
        CoreState::wrap(&mut *self.0).asset_del(serial);
    }

    pub fn latest_diamond_set(&mut self, v: &field::DiamondSmelt) {
        CoreState::wrap(&mut *self.0).latest_diamond_set(v);
    }

    pub fn latest_diamond_del(&mut self) {
        CoreState::wrap(&mut *self.0).latest_diamond_del();
    }

    pub fn balance_set(&mut self, addr: &Address, v: &Balance) {
        CoreState::wrap(&mut *self.0).balance_set(addr, v);
    }

    pub fn balance_del(&mut self, addr: &Address) {
        CoreState::wrap(&mut *self.0).balance_del(addr);
    }

    pub fn set_base_total(&mut self, total: &BaseTotal) {
        CoreState::wrap(&mut *self.0).set_base_total(total);
    }
}

/// Convenience: write a balance record carrying ONLY the `hacash` segment
/// (genesis rows and test setups; the consensus paths use
/// [`balance_hac_add`] and `base::corestate::hac_sub`).
pub fn balance_hac_set(layer: &mut dyn StateLayer, addr: &Address, hac: &field::Amount) {
    CoreState::wrap(layer).balance_set(
        addr,
        &Balance { hacash: hac.clone(), ..Default::default() },
    );
}

/// Credit HAC (old `hac_add` balance leg): a positive amount onto the
/// composite record's `hacash` segment; a blackhole credit engulfs the
/// record and records the burn. Thin delegation to
/// `base::corestate::hac_add` (the shared implementation; identical bytes
/// and error classes).
pub fn balance_hac_add(state: &mut MintState, addr: &Address, amt: &field::Amount) -> Ret<()> {
    core_hac_add(&mut *state.0, addr, amt).map(|_| ())
}

/// Credit satoshi (old `sat_add` balance leg): a non-zero amount onto the
/// composite record's `satoshi` segment; a blackhole credit engulfs the
/// record and records the burn. Thin delegation to `base::corestate::sat_add`.
pub fn balance_sat_add(state: &mut MintState, addr: &Address, sat: &Satoshi) -> Ret<()> {
    core_sat_add(&mut *state.0, addr, sat).map(|_| ())
}

/// Credit diamonds to the count segment (old `hacd_add` balance leg); a
/// blackhole credit engulfs the record and records the burn count. Thin
/// delegation to `base::corestate::hacd_add`.
pub fn balance_hacd_add(state: &mut MintState, addr: &Address, hacd: &DiamondNumber) -> Ret<()> {
    base::corestate::hacd_add(&mut *state.0, addr, hacd).map(|_| ())
}

/// Load, mutate, store the mint totals (old `with_mint_total`).
pub fn with_mint_total<R>(
    state: &mut MintState,
    apply: impl FnOnce(&mut MintTotal) -> Ret<R>,
) -> Ret<R> {
    let mut total = state.read().get_mint_total()?;
    let result = apply(&mut total)?;
    state.set_mint_total(&total);
    Ok(result)
}

/// Debit HAC from an address through the executing ledger (old
/// `base::hac_sub`): the amount must be positive and sufficient; an
/// insufficient balance is a REVERT (old `revertf!` semantics — an
/// `AstSelect` may skip the candidate). Writes the composite record at
/// `0x0B ‖ address` (BYTE-EXACT mainnet layout).
#[cfg(feature = "execute")]
pub(crate) fn hac_sub(
    ctx: &mut dyn base::ledger::Ledger,
    addr: &field::Address,
    amt: &field::Amount,
) -> Ret<()> {
    base::corestate::hac_sub(ctx.layer(), addr, amt).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::corestate::{
        asset_key, balance_key, base_total_key, diamond_key, diamond_name_key, diamond_smelt_key,
        latest_diamond_key, total_add_diamond_number, total_add_u8, total_sub_u12, total_sub_u8,
        BLACKHOLE_ADDR,
    };
    use base::state::{LayeredState, MemState};
    use field::Fold64;
    use std::sync::Arc;

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = 0;
        bytes[20] = n;
        Address::from(bytes)
    }

    /// The numeric key layout is byte-exact: prefix byte then the encoded
    /// suffix; pinned hex images for each table.
    #[test]
    fn key_layout_is_byte_exact() {
        let name = DiamondName::from_readable("WTYUIA").unwrap();
        // 0x0D || "WTYUIA"
        assert_eq!(diamond_key(&name)[0], 0x0D);
        assert_eq!(&diamond_key(&name)[1..], b"WTYUIA");
        // 0x0E || number 1 as u32 BE
        assert_eq!(diamond_name_key(DiamondNumber::from(1)), [0x0E, 0, 0, 1]);
        // 0x0F || name
        assert_eq!(diamond_smelt_key(&name)[0], 0x0F);
        // 0x10 || address
        assert_eq!(diamond_owned_key(&addr(7))[0], 0x10);
        assert_eq!(diamond_owned_key(&addr(7)).len(), 22);
        // 0x0C || channel id
        assert_eq!(channel_key(&field::ChannelId::from([9u8; 16]))[0], 0x0C);
        // latest-diamond record: bare 0x02
        assert_eq!(latest_diamond_key(), [0x02]);

        // Asset: 0x11 || the FOLD-ENCODED serial (the fold width depends on
        // the value; 1025 folds into 3 bytes).
        let serial = field::Fold64::from(1025).unwrap();
        let key = asset_key(&serial);
        assert_eq!(key[0], 0x11);
        assert_eq!(key.len(), 1 + serial.encode().len());
        assert_eq!(&key[1..], serial.encode().as_slice());
    }

    /// SINGLE-SOURCE SANITY (E-I1): the mint public key builders and the
    /// base generic primitive encode the SAME bytes — a drift in either the
    /// prefix constants or the suffix encodings breaks this equality.
    #[test]
    fn shared_key_builders_match_the_base_primitive_byte_for_byte() {
        let name = DiamondName::from_readable("HYXYHY").unwrap();
        let num = DiamondNumber::from(4321);
        let a = addr(9);
        let serial = field::Fold64::from(1025).unwrap();

        assert_eq!(
            balance_key(&a).as_slice(),
            base::corestate::numeric_state_key(0x0b, &a),
            "balance 0x0B || addr"
        );
        assert_eq!(
            base_total_key().as_slice(),
            base::corestate::numeric_state_empty_key(0x01),
            "base total bare 0x01"
        );
        assert_eq!(
            latest_diamond_key().as_slice(),
            base::corestate::numeric_state_empty_key(0x02),
            "latest diamond bare 0x02"
        );
        assert_eq!(
            diamond_key(&name).as_slice(),
            base::corestate::numeric_state_key(0x0d, &name),
            "diamond 0x0D || name"
        );
        assert_eq!(
            diamond_name_key(num).as_slice(),
            base::corestate::numeric_state_key(0x0e, &num),
            "diamond name 0x0E || Uint3(number)"
        );
        assert_eq!(
            diamond_smelt_key(&name).as_slice(),
            base::corestate::numeric_state_key(0x0f, &name),
            "smelt 0x0F || name"
        );
        assert_eq!(
            diamond_owned_key(&a).as_slice(),
            base::corestate::numeric_state_key(0x10, &a),
            "owned 0x10 || addr"
        );
        assert_eq!(
            asset_key(&serial),
            base::corestate::numeric_state_key(0x11, &serial),
            "asset 0x11 || Fold64(serial)"
        );
        // The BaseTotal codec is the SAME type after the dedupe.
        let bytes = Encode::encode(&BaseTotal::default());
        let (back, used) = <BaseTotal as Decode>::decode(&bytes).unwrap();
        assert_eq!(back, BaseTotal::default());
        assert_eq!(used, bytes.len());
    }

    /// MintTotal codec roundtrip; the 19 fields keep the append-only order
    /// (values chosen so every field carries a distinct image).
    #[test]
    fn mint_total_codec_roundtrip() {
        let total = MintTotal {
            minted_diamond: DiamondNumber::from(1234),
            hacd_bid_burn_238: Uint12::from_checked(7).unwrap(),
            opening_channel: Uint8::from(1),
            channel_deposit_238: Uint12::from_checked(9).unwrap(),
            channel_deposit_sat: Uint8::from(2),
            channel_interest_238: Uint8::from(3),
            created_asset: Uint8::from(4),
            asset_issue_burn_238: Uint12::from_checked(11).unwrap(),
            diamond_engraved: Uint8::from(5),
            diamond_insc_burn_238: Uint12::from_checked(13).unwrap(),
            dia_insc_push: Uint8::from(6),
            dia_insc_clean: Uint8::from(7),
            dia_insc_edit: Uint8::from(8),
            dia_insc_move: Uint8::from(9),
            dia_insc_drop: Uint8::from(10),
            dia_insc_live_diamond: Uint8::from(11),
            channel_open_total: Uint8::from(12),
            channel_close_total: Uint8::from(13),
            channel_closed_hac_volume_238: Uint12::from_checked(15).unwrap(),
        };
        let bytes = Encode::encode(&total);
        assert_eq!(total.size(), bytes.len());
        let (back, used) = MintTotal::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, total);
        // Default encodes to the default (missing reads as default).
        let (dflt, used) = MintTotal::decode(&Encode::encode(&MintTotal::default())).unwrap();
        assert_eq!(dflt, MintTotal::default());
        assert_eq!(used, Encode::encode(&MintTotal::default()).len());
    }

    /// Set/get roundtrips across every table on a layered state; the
    /// accumulator ignores zero additions (key stays absent).
    #[test]
    fn tables_roundtrip_through_the_layer() {
        let mut st = LayeredState::new(Arc::new(MemState::new()));
        let name = DiamondName::from_readable("HYXYHY").unwrap();

        let mut mint = MintState::wrap(&mut st);
        // Accumulator: zero add is a no-op.
        let acc = mint.add_hacd_bid_burn(0).unwrap();
        assert_eq!(acc.uint(), 0);
        assert!(mint.read().get_hacd_bid_burn_238().unwrap().uint() == 0);
        let acc = mint.add_hacd_bid_burn(42).unwrap();
        assert_eq!(acc.uint(), 42);
        assert_eq!(mint.read().get_hacd_bid_burn_238().unwrap().uint(), 42);

        let sto = field::DiamondSto {
            status: field::Uint1::from(1),
            address: addr(3),
            prev_engraved_height: field::BlockHeight::from(500),
            inscripts: Default::default(),
        };
        mint.diamond_set(&name, &sto);
        mint.diamond_name_set(DiamondNumber::from(9), &name);
        let smelt = field::DiamondSmelt {
            diamond: name,
            number: DiamondNumber::from(9),
            born_height: field::BlockHeight::from(500),
            born_hash: field::Hash::from([1u8; 32]),
            prev_hash: field::Hash::from([2u8; 32]),
            miner_address: addr(3),
            bid_fee: field::Amount::mei(5),
            nonce: field::Fixed8::from([3u8; 8]),
            average_bid_burn: field::Uint2::from(10),
            life_gene: field::Hash::from([4u8; 32]),
        };
        mint.diamond_smelt_set(&name, &smelt);
        mint.latest_diamond_set(&smelt);
        let mut owned = field::DiamondOwnedForm::default();
        owned.push_one(&name).unwrap();
        mint.diamond_owned_set(&addr(3), &owned);
        let serial = field::Fold64::from(1025).unwrap();
        let smelt_asset = AssetSmelt {
            serial,
            supply: field::Fold64::from(1000).unwrap(),
            decimal: field::Uint1::from(2),
            issuer: addr(3),
            ticket: field::BytesW1::from(b"SAT".to_vec()).unwrap(),
            name: field::BytesW1::from(b"Satoshi".to_vec()).unwrap(),
        };
        mint.asset_set(&serial, &smelt_asset);

        let read = mint.read();
        assert_eq!(read.diamond(&name).unwrap(), Some(sto));
        assert_eq!(read.diamond_name(DiamondNumber::from(9)).unwrap(), Some(name));
        assert_eq!(read.diamond_smelt(&name).unwrap(), Some(smelt.clone()));
        assert_eq!(read.latest_diamond().unwrap(), Some(smelt));
        assert!(read.diamond_owned_exist(&addr(3)).unwrap());
        assert_eq!(read.diamond_owned(&addr(3)).unwrap().unwrap().readable(), "HYXYHY");
        assert_eq!(read.asset(&serial).unwrap(), Some(smelt_asset));
        assert!(read.asset(&field::Fold64::from(1026).unwrap()).unwrap().is_none());
    }

    /// The balance legs move the composite record through the shared
    /// base::corestate implementations: hac add/sub, sat, hacd and asset
    /// all land on `0x0B ‖ address`, insufficient hac/sat reverts, and a
    /// blackhole credit engulfs the record into the burn totals.
    #[test]
    fn balance_legs_ride_the_shared_composite_store() {
        let mut st = LayeredState::new(Arc::new(MemState::new()));
        let a = addr(3);

        let mut mint = MintState::wrap(&mut st);
        balance_hac_add(&mut mint, &a, &field::Amount::zhu(100)).unwrap();
        base::corestate::hac_sub(&mut *mint.0, &a, &field::Amount::zhu(40)).unwrap();
        balance_sat_add(&mut mint, &a, &Satoshi::from(50)).unwrap();
        balance_hacd_add(&mut mint, &a, &DiamondNumber::from(5)).unwrap();
        let asset = field::AssetAmt {
            serial: field::Fold64::from(11).unwrap(),
            amount: Fold64::from(9).unwrap(),
        };
        base::corestate::asset_add(&mut *mint.0, &a, &asset).unwrap();

        let read = mint.read();
        let bal = read.balance(&a).unwrap().unwrap();
        assert_eq!(bal.hacash, field::Amount::zhu(60));
        assert_eq!(bal.satoshi.uint(), 50);
        assert_eq!(bal.diamond.uint(), 5);
        assert_eq!(bal.asset(field::Fold64::from(11).unwrap()).unwrap().amount.uint(), 9);

        // Insufficient hac is a REVERT (same class as the protocol legs).
        let e = base::corestate::hac_sub(&mut *mint.0, &a, &field::Amount::zhu(61)).unwrap_err();
        assert!(e.is_revert(), "got {:?}", e);
        assert!(e.msg.contains("is insufficient"), "{}", e.msg);

        // A blackhole credit engulfs the record and books the burn total.
        balance_hac_add(&mut mint, &BLACKHOLE_ADDR, &field::Amount::zhu(7)).unwrap();
        let read = mint.read();
        assert_eq!(read.get_base_total().unwrap().blackhole_hac_burn_238.uint(),
            field::Amount::zhu(7).to_238_u64().unwrap() as u128);
        assert_eq!(read.balance(&BLACKHOLE_ADDR).unwrap().unwrap().hacash, field::Amount::zero());

        // Cross-check against the base facade over the SAME layer bytes.
        let hac = CoreStateRead::wrap(&st).balance_hac(&a).unwrap();
        assert_eq!(hac, field::Amount::zhu(60));
    }

    /// Corrupted stored bytes surface as `state_decode_failed`, never as a
    /// missing record.
    #[test]
    fn corrupted_records_are_state_decode_failed() {
        let mut st = LayeredState::new(Arc::new(MemState::new()));
        let name = DiamondName::from_readable("WTYUIA").unwrap();
        st.set(&diamond_key(&name), vec![0xff, 0x01]);
        let e = MintStateRead::wrap(&st).diamond(&name).unwrap_err();
        assert!(e.is(sys::codes::STATE_DECODE_FAILED), "got {:?}", e);
    }

    /// `with_mint_total` loads, applies and stores; counter helpers are
    /// checked (overflow faults).
    #[test]
    fn with_mint_total_and_checked_counters() {
        let mut st = LayeredState::new(Arc::new(MemState::new()));
        let mut mint = MintState::wrap(&mut st);
        with_mint_total(&mut mint, |t| {
            total_add_diamond_number(&mut t.minted_diamond, 3, "minted_diamond")
        })
        .unwrap();
        with_mint_total(&mut mint, |t| {
            total_add_u8(&mut t.dia_insc_push, 5, "dia_insc_push")
        })
        .unwrap();
        let read = mint.read().get_mint_total().unwrap();
        assert_eq!(read.minted_diamond.uint(), 3);
        assert_eq!(read.dia_insc_push.uint(), 5);

        let mut nine = Uint8::from(9);
        assert!(total_add_u8(&mut nine, u64::MAX, "x").is_err());
        assert!(total_sub_u8(&mut nine, 10, "x").is_err());
        let mut twelve = Uint12::from_checked(12).unwrap();
        assert!(total_add_u12(&mut twelve, u128::MAX, "x").is_err());
        assert!(total_sub_u12(&mut twelve, 13, "x").is_err());
    }
}
