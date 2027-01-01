use sys::Ret;

use crate::types::address::Address;
use crate::types::amount::Amount;
use crate::types::asset::{AssetAmt, AssetAmtW1};
use crate::types::diamond::DiamondNumberAuto;
use crate::types::satoshi::SatoshiAuto;
use crate::Fold64;
use crate::{Decode, Encode, Reader};

pub const BALANCE_ASSET_MAX: usize = 20;

#[derive(Debug, Clone, Default, PartialEq, Eq, field::FieldCodec)]
#[field_codec(json_only, check = Balance::checked)]
pub struct Balance {
    pub hacash: Amount,
    pub satoshi: SatoshiAuto,
    pub diamond: DiamondNumberAuto,
    pub assets: AssetAmtW1,
}

impl Encode for Balance {
    fn size(&self) -> usize {
        self.hacash.size() + self.satoshi.size() + self.diamond.size() + self.assets.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.hacash.encode_to(out);
        self.satoshi.encode_to(out);
        self.diamond.encode_to(out);
        self.assets.encode_to(out);
    }
}

impl<C: Copy> Decode<C> for Balance {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Self::check_hac_amount(&self.hacash)
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let hacash: Amount = r.read()?;
        Self::check_hac_amount(&hacash)?;
        // Canonical zero SAT, zero diamonds and an empty asset list. An
        // embedded balance with trailing fields still uses the normal reader.
        if buf[r.used()..] == [0, 0, 0] {
            return Ok((Self::hac(hacash), buf.len()));
        }
        let satoshi: SatoshiAuto = r.read()?;
        let diamond: DiamondNumberAuto = r.read()?;
        let assets: AssetAmtW1 = r.read()?;
        // AssetAmt::decode checked every item. Finish decoding the whole
        // list before reporting any count or duplicate error.
        Self::check_asset_list(&assets, |_| Ok(()))?;
        Ok((
            Self {
                hacash,
                satoshi,
                diamond,
                assets,
            },
            r.used(),
        ))
    }
}

impl Balance {
    /// Amounts are signed, but an account cannot hold negative HAC.
    pub fn check_hac_amount(hacash: &Amount) -> Ret<()> {
        if hacash.is_negative() {
            return errf!("balance hacash cannot be negative");
        }
        Ok(())
    }

    pub(crate) fn check_assets(assets: &AssetAmtW1) -> Ret<()> {
        Self::check_asset_list(assets, |item| item.clone().checked().map(|_| ()))
    }

    fn check_asset_list(assets: &AssetAmtW1, check_item: impl Fn(&AssetAmt) -> Ret<()>) -> Ret<()> {
        if assets.length() > BALANCE_ASSET_MAX {
            return errf!(
                "balance asset item quantity cannot exceed {}",
                BALANCE_ASSET_MAX
            );
        }
        // At most 20 entries. Reuse the preceding slice as the seen list.
        let items = assets.as_list();
        for (i, asset) in items.iter().enumerate() {
            check_item(asset)?;
            if items[..i].iter().any(|prior| prior.serial == asset.serial) {
                return errf!("balance asset serial {} duplicated", asset.serial);
            }
        }
        Ok(())
    }

    pub fn checked(self) -> Ret<Self> {
        Self::check_hac_amount(&self.hacash)?;
        Self::check_assets(&self.assets).map(|()| self)
    }

    pub fn hac(amt: Amount) -> Self {
        Self {
            hacash: amt,
            ..Default::default()
        }
    }

    pub fn asset(&self, serial: Fold64) -> Option<AssetAmt> {
        self.assets.0.iter().find(|a| a.serial == serial).cloned()
    }

    pub fn asset_must(&self, serial: Fold64) -> Ret<AssetAmt> {
        match self.asset(serial) {
            Some(v) => Ok(v),
            None => AssetAmt::from_serial(serial),
        }
    }

    pub fn asset_set(&mut self, amt: AssetAmt) -> Ret<()> {
        let amt = if amt.amount.is_zero() {
            amt
        } else {
            amt.checked()?
        };
        for i in 0..self.assets.0.len() {
            if self.assets.0[i].serial == amt.serial {
                if amt.amount.is_zero() {
                    self.assets.0.remove(i);
                } else {
                    self.assets.0[i] = amt;
                }
                return Ok(());
            }
        }
        if !amt.amount.is_zero() {
            if self.assets.0.len() >= BALANCE_ASSET_MAX {
                return errf!(
                    "balance asset item quantity cannot exceed {}",
                    BALANCE_ASSET_MAX
                );
            }
            self.assets.push(amt)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct AddrHac {
    pub address: Address,
    pub amount: Amount,
}

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct HacSat {
    pub amount: Amount,
    pub satoshi: SatoshiAuto,
}

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct AddrHacSat {
    pub address: Address,
    pub hacsat: HacSat,
}

#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct AddrBalance {
    pub address: Address,
    pub balance: Balance,
}
