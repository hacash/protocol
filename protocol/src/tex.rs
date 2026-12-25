//! TexCellExecute (kind 22), TexCellRepeat (kind 23) and the TEX cell
//! codecs, ported from old protocol/src/codec/action/tex.rs +
//! exec/action/tex.rs + exec/tex.rs onto the new surface.
//!
//! Wire and authorization are complete: the 36-cell enum, the bundle sign
//! digest `sha3(addr ‖ cells)` (shared by 22 and 23, so a maker-signed
//! kind-22 bundle wraps into a repeat verbatim), the decode-level repeat
//! rules (times ≥ 2, no named-diamond cells), the runtime per-action caps
//! and the `repeat_expand()` §8.8 reader.
//!
//! Execute (feature `execute`): the bundle signature verifies through
//! [`Ledger::check_bundle_sign`], the directed-get form guard pins every
//! `Directed*Get` source to the transaction main, and the cells whose state
//! lives on the LANDED ledger surface run fully (HAC pay/get/directed cells
//! over the [`base::corestate::CoreStateRead`], HAC/HACD-count condition cells, height and
//! chain-id condition cells). The cells whose state lives in the batch-4
//! store tables (satoshi, named diamonds, assets, projected counters) are
//! `C7-DEFER(store table)` at their match arm with the old behavior noted.

use base::action::RepeatShape;
#[cfg(test)]
use base::ActScope;
use field::Address;
use field::{
    AddrOrPtr, AssetAmt, BlockHeight, Decode, DiamondNameListMax200, Encode, Fold64, ListW1,
    Reader, Sign, Uint2, Uint4,
};
use sys::{codes, Ret};

use crate::params::ProtocolParams;

#[cfg(feature = "execute")]
use base::action::{ActOut, ActionExec};
#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use sys::Rerr;

/// One TEX settlement or condition cell (public so trusted wallet/test
/// tooling can assemble a signed `TexCellExecute` without relying on
/// wire-format internals). Wire: one variant id byte + the fields.
#[derive(Debug, Clone)]
pub enum TexCell {
    /// Pay HAC into the TEX escrow.
    ZhuPay { haczhu: Fold64 },
    /// Get HAC from the TEX escrow.
    ZhuGet { haczhu: Fold64 },
    /// Pay SAT into the TEX escrow.
    SatPay { satnum: Fold64 },
    /// Get SAT from the TEX escrow.
    SatGet { satnum: Fold64 },
    /// Commit named diamonds for settlement delivery.
    DiaPay { diamonds: DiamondNameListMax200 },
    /// Get diamonds from the TEX escrow (count).
    DiaGet { dianum: u32 },
    /// Pay asset atoms into the TEX escrow.
    AssetPay { asset: AssetAmt },
    /// Get asset atoms from the TEX escrow.
    AssetGet { asset: AssetAmt },
    /// Require HAC balance at most `haczhu`.
    CondZhuAtMost { haczhu: Fold64 },
    /// Require HAC balance at least `haczhu`.
    CondZhuAtLeast { haczhu: Fold64 },
    /// Require HAC balance equal to `haczhu`.
    CondZhuEq { haczhu: Fold64 },
    /// Require SAT balance at most `satoshi`.
    CondSatAtMost { satoshi: Fold64 },
    /// Require SAT balance at least `satoshi`.
    CondSatAtLeast { satoshi: Fold64 },
    /// Require SAT balance equal to `satoshi`.
    CondSatEq { satoshi: Fold64 },
    /// Require actual HACD count at most `diamond`.
    CondDiaActualAtMost { diamond: Fold64 },
    /// Require actual HACD count at least `diamond`.
    CondDiaActualAtLeast { diamond: Fold64 },
    /// Require actual HACD count equal to `diamond`.
    CondDiaActualEq { diamond: Fold64 },
    /// Require Asset #`serial` balance at most `amount`.
    CondAssetAtMost { asset: AssetAmt },
    /// Require Asset #`serial` balance at least `amount`.
    CondAssetAtLeast { asset: AssetAmt },
    /// Require Asset #`serial` balance equal to `amount`.
    CondAssetEq { asset: AssetAmt },
    /// Require block height at most `height`.
    CondHeightAtMost { height: BlockHeight },
    /// Require block height at least `height`.
    CondHeightAtLeast { height: BlockHeight },
    /// Require chain id equal to `chainid`.
    CondChainIdEq { chainid: Uint4 },
    /// Require projected HACD count at most `diamond`.
    CondDiaProjectedAtMost { diamond: Fold64 },
    /// Require projected HACD count at least `diamond`.
    CondDiaProjectedAtLeast { diamond: Fold64 },
    /// Require projected HACD count equal to `diamond`.
    CondDiaProjectedEq { diamond: Fold64 },
    /// Pay HAC directly to `to`.
    DirectedZhuPay { to: AddrOrPtr, haczhu: Fold64 },
    /// Take HAC directly from `from` (must be the tx main).
    DirectedZhuGet { from: AddrOrPtr, haczhu: Fold64 },
    /// Pay SAT directly to `to`.
    DirectedSatPay { to: AddrOrPtr, satnum: Fold64 },
    /// Take SAT directly from `from` (must be the tx main).
    DirectedSatGet { from: AddrOrPtr, satnum: Fold64 },
    /// Pay named diamonds directly to `to`.
    DirectedDiaPay {
        to: AddrOrPtr,
        diamonds: DiamondNameListMax200,
    },
    /// Take named diamonds directly from `from` (must be the tx main).
    DirectedDiaGet {
        from: AddrOrPtr,
        diamonds: DiamondNameListMax200,
    },
    /// Pay asset atoms directly to `to`.
    DirectedAssetPay { to: AddrOrPtr, asset: AssetAmt },
    /// Take asset atoms directly from `from` (must be the tx main).
    DirectedAssetGet { from: AddrOrPtr, asset: AssetAmt },
}

impl TexCell {
    /// The variant wire id (old `define_tex_cells!` ids, consensus bytes).
    pub fn cell_id(&self) -> u8 {
        match self {
            TexCell::ZhuPay { .. } => 1,
            TexCell::ZhuGet { .. } => 2,
            TexCell::SatPay { .. } => 3,
            TexCell::SatGet { .. } => 4,
            TexCell::DiaPay { .. } => 5,
            TexCell::DiaGet { .. } => 6,
            TexCell::AssetPay { .. } => 7,
            TexCell::AssetGet { .. } => 8,
            TexCell::CondZhuAtMost { .. } => 11,
            TexCell::CondZhuAtLeast { .. } => 12,
            TexCell::CondZhuEq { .. } => 13,
            TexCell::CondSatAtMost { .. } => 14,
            TexCell::CondSatAtLeast { .. } => 15,
            TexCell::CondSatEq { .. } => 16,
            TexCell::CondDiaActualAtMost { .. } => 17,
            TexCell::CondDiaActualAtLeast { .. } => 18,
            TexCell::CondDiaActualEq { .. } => 19,
            TexCell::CondAssetAtMost { .. } => 20,
            TexCell::CondAssetAtLeast { .. } => 21,
            TexCell::CondAssetEq { .. } => 22,
            TexCell::CondHeightAtMost { .. } => 23,
            TexCell::CondHeightAtLeast { .. } => 24,
            TexCell::CondChainIdEq { .. } => 25,
            TexCell::CondDiaProjectedAtMost { .. } => 26,
            TexCell::CondDiaProjectedAtLeast { .. } => 27,
            TexCell::CondDiaProjectedEq { .. } => 28,
            TexCell::DirectedZhuPay { .. } => 29,
            TexCell::DirectedZhuGet { .. } => 30,
            TexCell::DirectedSatPay { .. } => 31,
            TexCell::DirectedSatGet { .. } => 32,
            TexCell::DirectedDiaPay { .. } => 33,
            TexCell::DirectedDiaGet { .. } => 34,
            TexCell::DirectedAssetPay { .. } => 35,
            TexCell::DirectedAssetGet { .. } => 36,
        }
    }

    /// Whether the cell moves asset atoms (the kind-22 `extra9` tier).
    pub fn is_asset_transfer(&self) -> bool {
        matches!(
            self,
            TexCell::AssetPay { .. }
                | TexCell::AssetGet { .. }
                | TexCell::DirectedAssetPay { .. }
                | TexCell::DirectedAssetGet { .. }
        )
    }

    /// Named-diamond cells cannot repeat (decode rule: with `times ≥ 2` a
    /// second iteration can never succeed).
    pub fn is_named_diamond(&self) -> bool {
        matches!(
            self,
            TexCell::DiaPay { .. }
                | TexCell::DirectedDiaPay { .. }
                | TexCell::DirectedDiaGet { .. }
        )
    }

    /// Per-cell one-line behavior rendering (old `TexCell::describe`).
    pub fn describe(&self) -> String {
        let hac = |zhu: &Fold64| field::Amount::zhu(zhu.uint()).to_hac_string();
        match self {
            TexCell::ZhuPay { haczhu } => format!("pay {} HAC into TEX escrow", hac(haczhu)),
            TexCell::ZhuGet { haczhu } => format!("get {} HAC from TEX escrow", hac(haczhu)),
            TexCell::SatPay { satnum } => format!("pay {} SAT into TEX escrow", satnum.uint()),
            TexCell::SatGet { satnum } => format!("get {} SAT from TEX escrow", satnum.uint()),
            TexCell::DiaPay { diamonds } => {
                format!("commit HACD ({}) for settlement delivery", diamonds.splitstr())
            }
            TexCell::DiaGet { dianum } => format!("get {} HACD from TEX escrow", dianum),
            TexCell::AssetPay { asset } => format!(
                "pay {} atoms of Asset #{} into TEX escrow",
                asset.amount.uint(),
                asset.serial.uint()
            ),
            TexCell::AssetGet { asset } => format!(
                "get {} atoms of Asset #{} from TEX escrow",
                asset.amount.uint(),
                asset.serial.uint()
            ),
            TexCell::CondZhuAtMost { haczhu } => {
                format!("require HAC balance at most {} HAC", hac(haczhu))
            }
            TexCell::CondZhuAtLeast { haczhu } => {
                format!("require HAC balance at least {} HAC", hac(haczhu))
            }
            TexCell::CondZhuEq { haczhu } => format!("require HAC balance equal to {} HAC", hac(haczhu)),
            TexCell::CondSatAtMost { satoshi } => format!("require SAT balance at most {}", satoshi.uint()),
            TexCell::CondSatAtLeast { satoshi } => format!("require SAT balance at least {}", satoshi.uint()),
            TexCell::CondSatEq { satoshi } => format!("require SAT balance equal to {}", satoshi.uint()),
            TexCell::CondDiaActualAtMost { diamond } => {
                format!("require actual HACD count at most {}", diamond.uint())
            }
            TexCell::CondDiaActualAtLeast { diamond } => {
                format!("require actual HACD count at least {}", diamond.uint())
            }
            TexCell::CondDiaActualEq { diamond } => {
                format!("require actual HACD count equal to {}", diamond.uint())
            }
            TexCell::CondDiaProjectedAtMost { diamond } => {
                format!("require projected HACD count at most {}", diamond.uint())
            }
            TexCell::CondDiaProjectedAtLeast { diamond } => {
                format!("require projected HACD count at least {}", diamond.uint())
            }
            TexCell::CondDiaProjectedEq { diamond } => {
                format!("require projected HACD count equal to {}", diamond.uint())
            }
            TexCell::CondAssetAtMost { asset } => format!(
                "require Asset #{} balance at most {} atoms",
                asset.serial.uint(),
                asset.amount.uint()
            ),
            TexCell::CondAssetAtLeast { asset } => format!(
                "require Asset #{} balance at least {} atoms",
                asset.serial.uint(),
                asset.amount.uint()
            ),
            TexCell::CondAssetEq { asset } => format!(
                "require Asset #{} balance equal to {} atoms",
                asset.serial.uint(),
                asset.amount.uint()
            ),
            TexCell::CondHeightAtMost { height } => {
                format!("require block height at most {}", height.uint())
            }
            TexCell::CondHeightAtLeast { height } => {
                format!("require block height at least {}", height.uint())
            }
            TexCell::CondChainIdEq { chainid } => {
                format!("require chain ID equal to {}", chainid.uint())
            }
            TexCell::DirectedZhuPay { to, haczhu } => format!(
                "pay {} HAC directly to {}",
                hac(haczhu),
                crate::transfer::addr_or_ptr_readable(to)
            ),
            TexCell::DirectedZhuGet { from, haczhu } => format!(
                "take {} HAC directly from {} (the source must be a transaction signer)",
                hac(haczhu),
                crate::transfer::addr_or_ptr_readable(from)
            ),
            TexCell::DirectedSatPay { to, satnum } => format!(
                "pay {} SAT directly to {}",
                satnum.uint(),
                crate::transfer::addr_or_ptr_readable(to)
            ),
            TexCell::DirectedSatGet { from, satnum } => format!(
                "take {} SAT directly from {} (the source must be a transaction signer)",
                satnum.uint(),
                crate::transfer::addr_or_ptr_readable(from)
            ),
            TexCell::DirectedDiaPay { to, diamonds } => format!(
                "pay HACD ({}) directly to {}",
                diamonds.splitstr(),
                crate::transfer::addr_or_ptr_readable(to)
            ),
            TexCell::DirectedDiaGet { from, diamonds } => format!(
                "take HACD ({}) directly from {} (the source must be a transaction signer)",
                diamonds.splitstr(),
                crate::transfer::addr_or_ptr_readable(from)
            ),
            TexCell::DirectedAssetPay { to, asset } => format!(
                "pay {} atoms of Asset #{} directly to {}",
                asset.amount.uint(),
                asset.serial.uint(),
                crate::transfer::addr_or_ptr_readable(to)
            ),
            TexCell::DirectedAssetGet { from, asset } => format!(
                "take {} atoms of Asset #{} directly from {} (the source must be a transaction signer)",
                asset.amount.uint(),
                asset.serial.uint(),
                crate::transfer::addr_or_ptr_readable(from)
            ),
        }
    }
}

impl Default for TexCell {
    fn default() -> Self {
        TexCell::ZhuPay {
            haczhu: Fold64::from(0).unwrap(),
        }
    }
}

impl Encode for TexCell {
    fn size(&self) -> usize {
        1 + match self {
            TexCell::ZhuPay { haczhu }
            | TexCell::ZhuGet { haczhu }
            | TexCell::SatPay { satnum: haczhu }
            | TexCell::SatGet { satnum: haczhu }
            | TexCell::CondZhuAtMost { haczhu }
            | TexCell::CondZhuAtLeast { haczhu }
            | TexCell::CondZhuEq { haczhu }
            | TexCell::CondSatAtMost { satoshi: haczhu }
            | TexCell::CondSatAtLeast { satoshi: haczhu }
            | TexCell::CondSatEq { satoshi: haczhu }
            | TexCell::CondDiaActualAtMost { diamond: haczhu }
            | TexCell::CondDiaActualAtLeast { diamond: haczhu }
            | TexCell::CondDiaActualEq { diamond: haczhu }
            | TexCell::CondDiaProjectedAtMost { diamond: haczhu }
            | TexCell::CondDiaProjectedAtLeast { diamond: haczhu }
            | TexCell::CondDiaProjectedEq { diamond: haczhu } => haczhu.size(),
            TexCell::DiaPay { diamonds } => diamonds.size(),
            TexCell::DirectedDiaPay { to, diamonds }
            | TexCell::DirectedDiaGet { from: to, diamonds } => to.size() + diamonds.size(),
            TexCell::DiaGet { dianum: _ } => field::Uint3::SIZE,
            TexCell::AssetPay { asset }
            | TexCell::AssetGet { asset }
            | TexCell::CondAssetAtMost { asset }
            | TexCell::CondAssetAtLeast { asset }
            | TexCell::CondAssetEq { asset } => asset.size(),
            TexCell::DirectedAssetPay { to, asset }
            | TexCell::DirectedAssetGet { from: to, asset } => to.size() + asset.size(),
            TexCell::CondHeightAtMost { height } | TexCell::CondHeightAtLeast { height } => {
                height.size()
            }
            TexCell::CondChainIdEq { chainid } => chainid.size(),
            TexCell::DirectedZhuPay { to, haczhu }
            | TexCell::DirectedZhuGet { from: to, haczhu }
            | TexCell::DirectedSatPay { to, satnum: haczhu }
            | TexCell::DirectedSatGet {
                from: to,
                satnum: haczhu,
            } => to.size() + haczhu.size(),
        }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.cell_id());
        match self {
            TexCell::ZhuPay { haczhu }
            | TexCell::ZhuGet { haczhu }
            | TexCell::SatPay { satnum: haczhu }
            | TexCell::SatGet { satnum: haczhu }
            | TexCell::CondZhuAtMost { haczhu }
            | TexCell::CondZhuAtLeast { haczhu }
            | TexCell::CondZhuEq { haczhu }
            | TexCell::CondSatAtMost { satoshi: haczhu }
            | TexCell::CondSatAtLeast { satoshi: haczhu }
            | TexCell::CondSatEq { satoshi: haczhu }
            | TexCell::CondDiaActualAtMost { diamond: haczhu }
            | TexCell::CondDiaActualAtLeast { diamond: haczhu }
            | TexCell::CondDiaActualEq { diamond: haczhu }
            | TexCell::CondDiaProjectedAtMost { diamond: haczhu }
            | TexCell::CondDiaProjectedAtLeast { diamond: haczhu }
            | TexCell::CondDiaProjectedEq { diamond: haczhu } => haczhu.encode_to(out),
            TexCell::DiaPay { diamonds } => diamonds.encode_to(out),
            TexCell::DirectedDiaPay { to, diamonds }
            | TexCell::DirectedDiaGet { from: to, diamonds } => {
                to.encode_to(out);
                diamonds.encode_to(out);
            }
            TexCell::DiaGet { dianum } => field::Uint3::from(*dianum).encode_to(out),
            TexCell::AssetPay { asset }
            | TexCell::AssetGet { asset }
            | TexCell::CondAssetAtMost { asset }
            | TexCell::CondAssetAtLeast { asset }
            | TexCell::CondAssetEq { asset } => asset.encode_to(out),
            TexCell::DirectedAssetPay { to, asset }
            | TexCell::DirectedAssetGet { from: to, asset } => {
                to.encode_to(out);
                asset.encode_to(out);
            }
            TexCell::CondHeightAtMost { height } | TexCell::CondHeightAtLeast { height } => {
                height.encode_to(out)
            }
            TexCell::CondChainIdEq { chainid } => chainid.encode_to(out),
            TexCell::DirectedZhuPay { to, haczhu }
            | TexCell::DirectedZhuGet { from: to, haczhu }
            | TexCell::DirectedSatPay { to, satnum: haczhu }
            | TexCell::DirectedSatGet {
                from: to,
                satnum: haczhu,
            } => {
                to.encode_to(out);
                haczhu.encode_to(out);
            }
        }
    }
}

impl Decode for TexCell {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf);
        let cid = r.read_bytes(1)?[0];
        let value = match cid {
            1 => TexCell::ZhuPay { haczhu: r.read()? },
            2 => TexCell::ZhuGet { haczhu: r.read()? },
            3 => TexCell::SatPay { satnum: r.read()? },
            4 => TexCell::SatGet { satnum: r.read()? },
            5 => TexCell::DiaPay {
                diamonds: r.read()?,
            },
            6 => TexCell::DiaGet {
                dianum: r.read::<field::Uint3>()?.uint() as u32,
            },
            7 => TexCell::AssetPay { asset: r.read()? },
            8 => TexCell::AssetGet { asset: r.read()? },
            11 => TexCell::CondZhuAtMost { haczhu: r.read()? },
            12 => TexCell::CondZhuAtLeast { haczhu: r.read()? },
            13 => TexCell::CondZhuEq { haczhu: r.read()? },
            14 => TexCell::CondSatAtMost { satoshi: r.read()? },
            15 => TexCell::CondSatAtLeast { satoshi: r.read()? },
            16 => TexCell::CondSatEq { satoshi: r.read()? },
            17 => TexCell::CondDiaActualAtMost { diamond: r.read()? },
            18 => TexCell::CondDiaActualAtLeast { diamond: r.read()? },
            19 => TexCell::CondDiaActualEq { diamond: r.read()? },
            20 => TexCell::CondAssetAtMost { asset: r.read()? },
            21 => TexCell::CondAssetAtLeast { asset: r.read()? },
            22 => TexCell::CondAssetEq { asset: r.read()? },
            23 => TexCell::CondHeightAtMost { height: r.read()? },
            24 => TexCell::CondHeightAtLeast { height: r.read()? },
            25 => TexCell::CondChainIdEq { chainid: r.read()? },
            26 => TexCell::CondDiaProjectedAtMost { diamond: r.read()? },
            27 => TexCell::CondDiaProjectedAtLeast { diamond: r.read()? },
            28 => TexCell::CondDiaProjectedEq { diamond: r.read()? },
            29 => TexCell::DirectedZhuPay {
                to: r.read()?,
                haczhu: r.read()?,
            },
            30 => TexCell::DirectedZhuGet {
                from: r.read()?,
                haczhu: r.read()?,
            },
            31 => TexCell::DirectedSatPay {
                to: r.read()?,
                satnum: r.read()?,
            },
            32 => TexCell::DirectedSatGet {
                from: r.read()?,
                satnum: r.read()?,
            },
            33 => TexCell::DirectedDiaPay {
                to: r.read()?,
                diamonds: r.read()?,
            },
            34 => TexCell::DirectedDiaGet {
                from: r.read()?,
                diamonds: r.read()?,
            },
            35 => TexCell::DirectedAssetPay {
                to: r.read()?,
                asset: r.read()?,
            },
            36 => TexCell::DirectedAssetGet {
                from: r.read()?,
                asset: r.read()?,
            },
            id => return Err(sys::errf!("cannot find tex cell id '{}'", id)),
        };
        Ok((value, r.used()))
    }
}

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

impl field::ToJSON for TexCell {
    fn to_json_fmt(&self, fmt: &field::JSONFormater) -> String {
        let mut json = format!("{{\"cellid\":{}", self.cell_id());
        macro_rules! push {
            ($name:literal, $v:expr) => {{
                let v = $v;
                json.push_str(&format!(",\"{}\":", $name));
                json.push_str(&field::ToJSON::to_json_fmt(&v, fmt));
            }};
        }
        macro_rules! push_raw {
            ($name:literal, $raw:expr) => {{
                json.push_str(&format!(",\"{}\":{}", $name, $raw));
            }};
        }
        match self {
            TexCell::ZhuPay { haczhu } => push!("haczhu", *haczhu),
            TexCell::ZhuGet { haczhu } => push!("haczhu", *haczhu),
            TexCell::SatPay { satnum } => push!("satnum", *satnum),
            TexCell::SatGet { satnum } => push!("satnum", *satnum),
            TexCell::DiaPay { diamonds } => push!("diamonds", diamonds.clone()),
            TexCell::DiaGet { dianum } => push_raw!("dianum", dianum),
            TexCell::AssetPay { asset } => push!("asset", asset.clone()),
            TexCell::AssetGet { asset } => push!("asset", asset.clone()),
            TexCell::CondZhuAtMost { haczhu } => push!("haczhu", *haczhu),
            TexCell::CondZhuAtLeast { haczhu } => push!("haczhu", *haczhu),
            TexCell::CondZhuEq { haczhu } => push!("haczhu", *haczhu),
            TexCell::CondSatAtMost { satoshi } => push!("satoshi", *satoshi),
            TexCell::CondSatAtLeast { satoshi } => push!("satoshi", *satoshi),
            TexCell::CondSatEq { satoshi } => push!("satoshi", *satoshi),
            TexCell::CondDiaActualAtMost { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaActualAtLeast { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaActualEq { diamond } => push!("diamond", *diamond),
            TexCell::CondAssetAtMost { asset } => push!("asset", asset.clone()),
            TexCell::CondAssetAtLeast { asset } => push!("asset", asset.clone()),
            TexCell::CondAssetEq { asset } => push!("asset", asset.clone()),
            TexCell::CondHeightAtMost { height } => push!("height", *height),
            TexCell::CondHeightAtLeast { height } => push!("height", *height),
            TexCell::CondChainIdEq { chainid } => push!("chainid", *chainid),
            TexCell::CondDiaProjectedAtMost { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaProjectedAtLeast { diamond } => push!("diamond", *diamond),
            TexCell::CondDiaProjectedEq { diamond } => push!("diamond", *diamond),
            TexCell::DirectedZhuPay { to, haczhu } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("haczhu", *haczhu);
            }
            TexCell::DirectedZhuGet { from, haczhu } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("haczhu", *haczhu);
            }
            TexCell::DirectedSatPay { to, satnum } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("satnum", *satnum);
            }
            TexCell::DirectedSatGet { from, satnum } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("satnum", *satnum);
            }
            TexCell::DirectedDiaPay { to, diamonds } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("diamonds", diamonds.clone());
            }
            TexCell::DirectedDiaGet { from, diamonds } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("diamonds", diamonds.clone());
            }
            TexCell::DirectedAssetPay { to, asset } => {
                push_raw!("to", to.to_json_fmt(fmt));
                push!("asset", asset.clone());
            }
            TexCell::DirectedAssetGet { from, asset } => {
                push_raw!("from", from.to_json_fmt(fmt));
                push!("asset", asset.clone());
            }
        }
        json.push('}');
        json
    }
}

impl field::FromJSON for TexCell {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        let entries = field::json_object_entries(json)?;
        let mut cellid: Option<u8> = None;
        let mut haczhu: Option<Fold64> = None;
        let mut satnum: Option<Fold64> = None;
        let mut satoshi: Option<Fold64> = None;
        let mut diamond: Option<Fold64> = None;
        let mut diamonds: Option<DiamondNameListMax200> = None;
        let mut dianum: Option<u32> = None;
        let mut asset: Option<AssetAmt> = None;
        let mut height: Option<BlockHeight> = None;
        let mut chainid: Option<Uint4> = None;
        let mut to: Option<AddrOrPtr> = None;
        let mut from: Option<AddrOrPtr> = None;
        for (key, value) in entries {
            macro_rules! load {
                ($slot:ident, $raw:expr, $ty:ty) => {{
                    let mut v = <$ty as ::core::default::Default>::default();
                    <$ty as field::FromJSON>::from_json(&mut v, $raw)?;
                    $slot = ::core::option::Option::Some(v);
                }};
            }
            match key {
                "cellid" => {
                    let raw = field::json_expect_uint_text(value)?;
                    cellid = Some(raw.parse::<u8>().map_err(|_| {
                        sys::errc(codes::INVALID_FORMAT, "TexCell cellid out of range")
                    })?);
                }
                "dianum" => {
                    let raw = field::json_expect_uint_text(value)?;
                    dianum = Some(raw.parse::<u32>().map_err(|_| {
                        sys::errc(codes::INVALID_FORMAT, "TexCell dianum out of range")
                    })?);
                }
                "haczhu" => load!(haczhu, value, Fold64),
                "satnum" => load!(satnum, value, Fold64),
                "satoshi" => load!(satoshi, value, Fold64),
                "diamond" => load!(diamond, value, Fold64),
                "diamonds" => load!(diamonds, value, DiamondNameListMax200),
                "asset" => load!(asset, value, AssetAmt),
                "height" => load!(height, value, BlockHeight),
                "chainid" => load!(chainid, value, Uint4),
                "to" => load!(to, value, AddrOrPtr),
                "from" => load!(from, value, AddrOrPtr),
                other => {
                    return Err(sys::errc(
                        codes::INVALID_FORMAT,
                        format!("TEX cell JSON field {} is unknown", other),
                    ))
                }
            }
        }
        let cellid = cellid
            .ok_or_else(|| sys::errc(codes::INVALID_FORMAT, "TEX cell JSON missing cellid"))?;
        macro_rules! need {
            ($slot:expr, $name:literal) => {
                $slot.ok_or_else(|| {
                    sys::errc(
                        codes::INVALID_FORMAT,
                        format!("TEX cell {} JSON missing {}", cellid, $name),
                    )
                })?
            };
        }
        *self = match cellid {
            1 => TexCell::ZhuPay {
                haczhu: need!(haczhu, "haczhu"),
            },
            2 => TexCell::ZhuGet {
                haczhu: need!(haczhu, "haczhu"),
            },
            3 => TexCell::SatPay {
                satnum: need!(satnum, "satnum"),
            },
            4 => TexCell::SatGet {
                satnum: need!(satnum, "satnum"),
            },
            5 => TexCell::DiaPay {
                diamonds: need!(diamonds, "diamonds"),
            },
            6 => TexCell::DiaGet {
                dianum: need!(dianum, "dianum"),
            },
            7 => TexCell::AssetPay {
                asset: need!(asset, "asset"),
            },
            8 => TexCell::AssetGet {
                asset: need!(asset, "asset"),
            },
            11 => TexCell::CondZhuAtMost {
                haczhu: need!(haczhu, "haczhu"),
            },
            12 => TexCell::CondZhuAtLeast {
                haczhu: need!(haczhu, "haczhu"),
            },
            13 => TexCell::CondZhuEq {
                haczhu: need!(haczhu, "haczhu"),
            },
            14 => TexCell::CondSatAtMost {
                satoshi: need!(satoshi, "satoshi"),
            },
            15 => TexCell::CondSatAtLeast {
                satoshi: need!(satoshi, "satoshi"),
            },
            16 => TexCell::CondSatEq {
                satoshi: need!(satoshi, "satoshi"),
            },
            17 => TexCell::CondDiaActualAtMost {
                diamond: need!(diamond, "diamond"),
            },
            18 => TexCell::CondDiaActualAtLeast {
                diamond: need!(diamond, "diamond"),
            },
            19 => TexCell::CondDiaActualEq {
                diamond: need!(diamond, "diamond"),
            },
            20 => TexCell::CondAssetAtMost {
                asset: need!(asset, "asset"),
            },
            21 => TexCell::CondAssetAtLeast {
                asset: need!(asset, "asset"),
            },
            22 => TexCell::CondAssetEq {
                asset: need!(asset, "asset"),
            },
            23 => TexCell::CondHeightAtMost {
                height: need!(height, "height"),
            },
            24 => TexCell::CondHeightAtLeast {
                height: need!(height, "height"),
            },
            25 => TexCell::CondChainIdEq {
                chainid: need!(chainid, "chainid"),
            },
            26 => TexCell::CondDiaProjectedAtMost {
                diamond: need!(diamond, "diamond"),
            },
            27 => TexCell::CondDiaProjectedAtLeast {
                diamond: need!(diamond, "diamond"),
            },
            28 => TexCell::CondDiaProjectedEq {
                diamond: need!(diamond, "diamond"),
            },
            29 => TexCell::DirectedZhuPay {
                to: need!(to, "to"),
                haczhu: need!(haczhu, "haczhu"),
            },
            30 => TexCell::DirectedZhuGet {
                from: need!(from, "from"),
                haczhu: need!(haczhu, "haczhu"),
            },
            31 => TexCell::DirectedSatPay {
                to: need!(to, "to"),
                satnum: need!(satnum, "satnum"),
            },
            32 => TexCell::DirectedSatGet {
                from: need!(from, "from"),
                satnum: need!(satnum, "satnum"),
            },
            33 => TexCell::DirectedDiaPay {
                to: need!(to, "to"),
                diamonds: need!(diamonds, "diamonds"),
            },
            34 => TexCell::DirectedDiaGet {
                from: need!(from, "from"),
                diamonds: need!(diamonds, "diamonds"),
            },
            35 => TexCell::DirectedAssetPay {
                to: need!(to, "to"),
                asset: need!(asset, "asset"),
            },
            36 => TexCell::DirectedAssetGet {
                from: need!(from, "from"),
                asset: need!(asset, "asset"),
            },
            id => {
                return Err(sys::errc(
                    codes::INVALID_FORMAT,
                    format!("cannot find tex cell id '{}'", id),
                ))
            }
        };
        Ok(())
    }
}

// --- decode-level rules -----------------------------------------------------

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

// --- execute (feature `execute`) --------------------------------------------

#[cfg(feature = "execute")]
pub(crate) mod exec {
    use super::*;

    use crate::transfer::diamonds_transfer;
    use base::action::{ExecFrom, TransferAsset};
    use base::receipt::{EventData, TexValue};
    use base::corestate::{
        asset_add, asset_sub, check_diamonds_ownership, hac_add, hac_sub, sat_add, sat_sub,
        CoreState,
    };
    use base::ledger::TexTable;
    use base::tex_ledger::TexLedger;
    use base::tx_view::ExecMode;

    use field::{Amount, DiamondName, Satoshi};

    /// Escrow zhu cap of one coin cell (old `TexCell::execute` zhu guard).
    const CELL_ZHU_MAX: u64 = 10_000_000_000_000_000;

    /// Read the composite balance of `addr` (old
    /// `CoreState::wrap(ctx.layer()).balance(..)`).
    fn balance_of(ctx: &mut dyn Ledger, addr: &Address) -> Ret<field::Balance> {
        let state = CoreState::wrap(ctx.layer());
        Ok(state.balance(addr)?.unwrap_or_default())
    }

    /// HACD count the bundle authorizer is *projected* to hold after the
    /// pending deferred clearing in this transaction settles: the settled
    /// `Balance.diamond` count minus the names this authorizer committed
    /// with `DiaPay`, plus the counts it is due through `DiaGet` (old
    /// `projected_diamond_count`). Computed on demand, never written.
    fn projected_diamond_count(actual_count: u64, tex: &TexLedger, taradr: &Address) -> Ret<i128> {
        let actual = actual_count as i128;
        let pay_pending = tex.dia_pay_pending.get(taradr).copied().unwrap_or(0);
        let get_pending = tex.dia_get_pending.get(taradr).copied().unwrap_or(0);
        let Some(projected) = actual
            .checked_sub(pay_pending as i128)
            .and_then(|value| value.checked_add(get_pending as i128))
        else {
            return Err(sys::errf!("tex projected diamond count overflow"));
        };
        Ok(projected)
    }

    /// Directed cells move value outside the TEX escrow, so the endpoint
    /// they name must be an ordinary user address (old
    /// `check_direct_endpoint`).
    fn check_direct_endpoint(taradr: &Address, addr: &Address) -> Rerr {
        if *addr == *taradr {
            return Err(sys::errf!(
                "directed cell endpoint cannot be the authorizer itself: {}",
                addr.to_readable()
            ));
        }
        if let Err(e) = addr.must_privkey() {
            return Err(sys::errf!(
                "direct cell endpoint must be a privkey user address: {}",
                e.msg
            ));
        }
        if *addr == crate::params::SETTLEMENT_ADDR {
            return Err(sys::errf!(
                "direct cell cannot involve the tex settlement address {}",
                addr.to_readable()
            ));
        }
        if addr.is_privkey_unknown() {
            return Err(sys::errf!(
                "direct cell cannot involve system address {} (privkey unknown)",
                addr.to_readable()
            ));
        }
        Ok(())
    }

    /// A directed PAY recipient must be pinned by the authorizer's
    /// signature: the transaction main (`Ptr(0)`) or an explicit static
    /// address (old `check_direct_pay_form`).
    fn check_direct_pay_form(to: &AddrOrPtr) -> Rerr {
        match to {
            AddrOrPtr::Addr(_) | AddrOrPtr::Ptr(0) => Ok(()),
            AddrOrPtr::Ptr(_) => Err(sys::errf!(
                "direct pay target must be the transaction main (ptr 0) or an explicit static address, not a free pointer"
            )),
        }
    }

    /// A directed get source must be the transaction main (`Ptr(0)`) (old
    /// `check_direct_get_form`).
    fn check_direct_get_form(from: &AddrOrPtr) -> Rerr {
        match from {
            AddrOrPtr::Ptr(0) => Ok(()),
            _ => Err(sys::errf!(
                "direct get source must be the transaction main (ptr 0)"
            )),
        }
    }

    /// The asset-serial existence check, memoized per transaction (old
    /// `tex_check_asset_serial`). The memo, the state read and the mark run
    /// in disjoint borrows.
    fn tex_check_asset_serial(ctx: &mut dyn Ledger, serial: Fold64) -> Rerr {
        if serial.is_zero() {
            return Err(sys::errf!("tex asset serial cannot be zero"));
        }
        let checked = {
            let table = ctx.tex_ledger_mut_top()?;
            table.tex.asset_is_checked(serial.uint())
        };
        if checked {
            return Ok(());
        }
        let exist = {
            let state = CoreState::wrap(ctx.layer());
            state.asset(&serial)?.is_some()
        };
        if !exist {
            return Err(sys::errf!("tex asset <{}> does not exist", serial.uint()));
        }
        ctx.tex_ledger_mut_top()?
            .tex
            .mark_asset_checked(serial.uint());
        Ok(())
    }

    /// Execute one cell against the composite ledger + the tx-scoped escrow
    /// ledger (old `TexCell::execute`; the deferred match arms are gone —
    /// every cell applies). `taradr` is the bundle authorizer.
    fn apply_cell(
        cell: &TexCell,
        taradr: &Address,
        ctx: &mut dyn Ledger,
        direct: &mut Option<(Address, Address)>,
    ) -> Ret<()> {
        /// State-half + escrow-half sequencing helper: the state op runs
        /// with the layer borrow, then `f` books the escrow counter.
        fn coin(
            ctx: &mut dyn Ledger,
            hac: Option<(&Address, bool, u64)>,
            sat: Option<(&Address, bool, u64)>,
            book: impl FnOnce(&mut TexTable) -> Ret<()>,
        ) -> Ret<()> {
            if let Some((addr, is_add, zhu)) = hac {
                let amt = field::Amount::zhu(zhu);
                if is_add {
                    hac_add(ctx.layer(), addr, &amt)?;
                } else {
                    hac_sub(ctx.layer(), addr, &amt)?;
                }
            }
            if let Some((addr, is_add, n)) = sat {
                let s = field::Satoshi::from(n);
                if is_add {
                    sat_add(ctx.layer(), addr, &s)?;
                } else {
                    sat_sub(ctx.layer(), addr, &s)?;
                }
            }
            book(ctx.tex_ledger_mut_top()?)
        }

        match cell {
            TexCell::ZhuPay { haczhu } => {
                let zhu = haczhu.uint();
                if zhu > CELL_ZHU_MAX {
                    return Err(sys::errf!("cell zhu too large"));
                }
                coin(ctx, Some((taradr, false, zhu)), None, |t| {
                    let Some(res) = t.tex.zhu.checked_add(zhu as i64) else {
                        return Err(sys::errf!("cell state coin zhu overflow"));
                    };
                    t.tex.zhu = res;
                    Ok(())
                })
            }
            TexCell::ZhuGet { haczhu } => {
                let zhu = haczhu.uint();
                if zhu > CELL_ZHU_MAX {
                    return Err(sys::errf!("cell zhu too large"));
                }
                coin(ctx, Some((taradr, true, zhu)), None, |t| {
                    let Some(res) = t.tex.zhu.checked_sub(zhu as i64) else {
                        return Err(sys::errf!("cell state coin zhu overflow"));
                    };
                    t.tex.zhu = res;
                    Ok(())
                })
            }
            TexCell::SatPay { satnum } => {
                let n = satnum.uint();
                if n > i64::MAX as u64 {
                    return Err(sys::errf!("cell sat too large"));
                }
                coin(ctx, None, Some((taradr, false, n)), |t| {
                    let Some(res) = t.tex.sat.checked_add(n as i64) else {
                        return Err(sys::errf!("cell state coin sat overflow"));
                    };
                    t.tex.sat = res;
                    Ok(())
                })
            }
            TexCell::SatGet { satnum } => {
                let n = satnum.uint();
                if n > i64::MAX as u64 {
                    return Err(sys::errf!("cell sat too large"));
                }
                coin(ctx, None, Some((taradr, true, n)), |t| {
                    let Some(res) = t.tex.sat.checked_sub(n as i64) else {
                        return Err(sys::errf!("cell state coin sat overflow"));
                    };
                    t.tex.sat = res;
                    Ok(())
                })
            }
            TexCell::DiaPay { diamonds } => {
                // Deferred clearing: nothing moves here. The authorizer must
                // currently own every named diamond (check-only ownership
                // query on the layer), then the booking joins the FIFO
                // pay-records; settlement delivers the diamonds.
                let params = protocol_params_of(ctx)?;
                let max = params.tex_diamond_pay_max as usize;
                check_diamonds_ownership(ctx.layer(), taradr, diamonds)?;
                let table = ctx.tex_ledger_mut_top()?;
                table.tex.ensure_open()?;
                base::tex_ledger::book_diamond_pay(&mut table.tex, taradr, diamonds, max)
            }
            TexCell::DiaGet { dianum } => {
                if *dianum == 0 {
                    return Err(sys::errf!("cell diamond get: number cannot be zero"));
                }
                let params = protocol_params_of(ctx)?;
                let table = ctx.tex_ledger_mut_top()?;
                table.tex.ensure_open()?;
                table.tex.record_diamond_get(
                    *taradr,
                    *dianum as usize,
                    params.tex_diamond_get_max as usize,
                    params.tex_diamond_get_max_per_tx as usize,
                )
            }
            TexCell::AssetPay { asset } => {
                tex_check_asset_serial(ctx, asset.serial)?;
                asset_sub(ctx.layer(), taradr, asset)?;
                let table = ctx.tex_ledger_mut_top()?;
                table.tex.ensure_open()?;
                table.tex.record_asset_pay(asset)
            }
            TexCell::AssetGet { asset } => {
                tex_check_asset_serial(ctx, asset.serial)?;
                asset_add(ctx.layer(), taradr, asset)?;
                let table = ctx.tex_ledger_mut_top()?;
                table.tex.ensure_open()?;
                table.tex.record_asset_get(*taradr, asset)
            }
            TexCell::DirectedZhuPay { to, haczhu } => {
                check_direct_pay_form(to)?;
                let target = ctx.resolve(to)?;
                check_direct_endpoint(taradr, &target)?;
                *direct = Some((*taradr, target));
                let zhu = haczhu.uint();
                if zhu > CELL_ZHU_MAX {
                    return Err(sys::errf!("cell zhu too large"));
                }
                let amt = field::Amount::zhu(zhu);
                hac_sub(ctx.layer(), taradr, &amt)?;
                hac_add(ctx.layer(), &target, &amt)?;
                Ok(())
            }
            TexCell::DirectedZhuGet { from, haczhu } => {
                check_direct_get_form(from)?;
                let source = ctx.resolve(from)?;
                check_direct_endpoint(taradr, &source)?;
                *direct = Some((source, *taradr));
                let zhu = haczhu.uint();
                if zhu > CELL_ZHU_MAX {
                    return Err(sys::errf!("cell zhu too large"));
                }
                let amt = field::Amount::zhu(zhu);
                hac_sub(ctx.layer(), &source, &amt)?;
                hac_add(ctx.layer(), taradr, &amt)?;
                Ok(())
            }
            TexCell::DirectedSatPay { to, satnum } => {
                check_direct_pay_form(to)?;
                let target = ctx.resolve(to)?;
                check_direct_endpoint(taradr, &target)?;
                *direct = Some((*taradr, target));
                let sat = field::Satoshi::from(satnum.uint());
                sat_sub(ctx.layer(), taradr, &sat)?;
                sat_add(ctx.layer(), &target, &sat)?;
                Ok(())
            }
            TexCell::DirectedSatGet { from, satnum } => {
                check_direct_get_form(from)?;
                let source = ctx.resolve(from)?;
                check_direct_endpoint(taradr, &source)?;
                *direct = Some((source, *taradr));
                let sat = field::Satoshi::from(satnum.uint());
                sat_sub(ctx.layer(), &source, &sat)?;
                sat_add(ctx.layer(), taradr, &sat)?;
                Ok(())
            }
            TexCell::DirectedDiaPay { to, diamonds } => {
                check_direct_pay_form(to)?;
                let target = ctx.resolve(to)?;
                check_direct_endpoint(taradr, &target)?;
                *direct = Some((*taradr, target));
                diamonds_transfer(ctx, taradr, &target, diamonds)?;
                Ok(())
            }
            TexCell::DirectedDiaGet { from, diamonds } => {
                check_direct_get_form(from)?;
                let source = ctx.resolve(from)?;
                check_direct_endpoint(taradr, &source)?;
                *direct = Some((source, *taradr));
                diamonds_transfer(ctx, &source, taradr, diamonds)?;
                Ok(())
            }
            TexCell::DirectedAssetPay { to, asset } => {
                check_direct_pay_form(to)?;
                let target = ctx.resolve(to)?;
                check_direct_endpoint(taradr, &target)?;
                *direct = Some((*taradr, target));
                tex_check_asset_serial(ctx, asset.serial)?;
                asset_sub(ctx.layer(), taradr, asset)?;
                asset_add(ctx.layer(), &target, asset)?;
                Ok(())
            }
            TexCell::DirectedAssetGet { from, asset } => {
                check_direct_get_form(from)?;
                let source = ctx.resolve(from)?;
                check_direct_endpoint(taradr, &source)?;
                *direct = Some((source, *taradr));
                tex_check_asset_serial(ctx, asset.serial)?;
                asset_sub(ctx.layer(), &source, asset)?;
                asset_add(ctx.layer(), taradr, asset)?;
                Ok(())
            }
            TexCell::CondZhuAtMost { haczhu } => {
                let bls = balance_of(ctx, taradr)?;
                if field::Amount::zhu(haczhu.uint()) >= bls.hacash {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition zhu check failed"))
                }
            }
            TexCell::CondZhuAtLeast { haczhu } => {
                let bls = balance_of(ctx, taradr)?;
                if field::Amount::zhu(haczhu.uint()) <= bls.hacash {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition zhu check failed"))
                }
            }
            TexCell::CondZhuEq { haczhu } => {
                let bls = balance_of(ctx, taradr)?;
                if field::Amount::zhu(haczhu.uint()) == bls.hacash {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition zhu check failed"))
                }
            }
            TexCell::CondSatAtMost { satoshi } => {
                let sat = balance_of(ctx, taradr)?.satoshi.uint();
                if satoshi.uint() >= sat {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition sat check failed"))
                }
            }
            TexCell::CondSatAtLeast { satoshi } => {
                let sat = balance_of(ctx, taradr)?.satoshi.uint();
                if satoshi.uint() <= sat {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition sat check failed"))
                }
            }
            TexCell::CondSatEq { satoshi } => {
                let sat = balance_of(ctx, taradr)?.satoshi.uint();
                if satoshi.uint() == sat {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition sat check failed"))
                }
            }
            TexCell::CondDiaActualAtMost { diamond } => {
                let dia = balance_of(ctx, taradr)?.diamond.uint();
                if diamond.uint() >= dia {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition actual dia check failed"))
                }
            }
            TexCell::CondDiaActualAtLeast { diamond } => {
                let dia = balance_of(ctx, taradr)?.diamond.uint();
                if diamond.uint() <= dia {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition actual dia check failed"))
                }
            }
            TexCell::CondDiaActualEq { diamond } => {
                let dia = balance_of(ctx, taradr)?.diamond.uint();
                if diamond.uint() == dia {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition actual dia check failed"))
                }
            }
            TexCell::CondDiaProjectedAtMost { diamond } => {
                let actual = balance_of(ctx, taradr)?.diamond.uint();
                let table = ctx.tex_ledger_mut_top()?;
                let dia = projected_diamond_count(actual, &table.tex, taradr)?;
                if diamond.uint() as i128 >= dia {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition projected dia check failed"))
                }
            }
            TexCell::CondDiaProjectedAtLeast { diamond } => {
                let actual = balance_of(ctx, taradr)?.diamond.uint();
                let table = ctx.tex_ledger_mut_top()?;
                let dia = projected_diamond_count(actual, &table.tex, taradr)?;
                if diamond.uint() as i128 <= dia {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition projected dia check failed"))
                }
            }
            TexCell::CondDiaProjectedEq { diamond } => {
                let actual = balance_of(ctx, taradr)?.diamond.uint();
                let table = ctx.tex_ledger_mut_top()?;
                let dia = projected_diamond_count(actual, &table.tex, taradr)?;
                if diamond.uint() as i128 == dia {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition projected dia check failed"))
                }
            }
            TexCell::CondAssetAtMost { asset } => {
                tex_check_asset_serial(ctx, asset.serial)?;
                let bls = balance_of(ctx, taradr)?;
                let ast = bls.asset_must(asset.serial)?;
                if asset.amount.uint() >= ast.amount.uint() {
                    Ok(())
                } else {
                    Err(sys::errf!(
                        "cell condition asset <{}> check failed",
                        asset.serial.uint()
                    ))
                }
            }
            TexCell::CondAssetAtLeast { asset } => {
                tex_check_asset_serial(ctx, asset.serial)?;
                let bls = balance_of(ctx, taradr)?;
                let ast = bls.asset_must(asset.serial)?;
                if asset.amount.uint() <= ast.amount.uint() {
                    Ok(())
                } else {
                    Err(sys::errf!(
                        "cell condition asset <{}> check failed",
                        asset.serial.uint()
                    ))
                }
            }
            TexCell::CondAssetEq { asset } => {
                tex_check_asset_serial(ctx, asset.serial)?;
                let bls = balance_of(ctx, taradr)?;
                let ast = bls.asset_must(asset.serial)?;
                if asset.amount.uint() == ast.amount.uint() {
                    Ok(())
                } else {
                    Err(sys::errf!(
                        "cell condition asset <{}> check failed",
                        asset.serial.uint()
                    ))
                }
            }
            TexCell::CondHeightAtMost { height } => {
                if height.uint() >= ctx.env().height {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition check failed"))
                }
            }
            TexCell::CondHeightAtLeast { height } => {
                if height.uint() <= ctx.env().height {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition check failed"))
                }
            }
            TexCell::CondChainIdEq { chainid } => {
                if ctx.env().chain_id == chainid.uint() {
                    Ok(())
                } else {
                    Err(sys::errf!("cell condition chain id check failed"))
                }
            }
        }
    }

    /// Read the protocol params section off a ledger (never a default).
    fn protocol_params_of(ctx: &dyn Ledger) -> Ret<std::sync::Arc<crate::params::ProtocolParams>> {
        ctx.params().get_shared::<crate::params::ProtocolParams>()
    }

    /// `DiaGet` draws down the diamonds `DiaPay` recorded in the same
    /// segment, and the per-tx cap is a cumulative scan inside `TexLedger`
    /// that a repeat's `times × Σ dianum` can blow past mid-loop. Precheck
    /// the per-action share up front (old `check_repeat_dia_get_budget`).
    pub(crate) fn check_repeat_dia_get_budget(
        action: &TexCellRepeat,
        params: &crate::params::ProtocolParams,
    ) -> Rerr {
        let mut want: u64 = 0;
        for cell in action.cells.as_list() {
            if let TexCell::DiaGet { dianum } = cell {
                want = want.saturating_add(*dianum as u64);
            }
        }
        if want == 0 {
            return Ok(());
        }
        let total = want.saturating_mul(action.times.uint() as u64);
        if total > params.tex_diamond_get_max_per_tx as u64 {
            return Err(sys::errf!(
                "TexCellRepeat DiaGet total {} exceeds per-tx cap {}",
                total,
                params.tex_diamond_get_max_per_tx
            ));
        }
        Ok(())
    }

    /// Record successful movements from the exact endpoints resolved during execution.
    fn record_cell(
        ctx: &mut dyn Ledger,
        cell: &TexCell,
        owner: Address,
        kind: u16,
        repeat: u32,
        index: u32,
        direct: Option<(Address, Address)>,
    ) {
        use TransferAsset::{Asset, Diamond, Hac, Sat};
        let collect = ctx.receipt_features() & base::receipt::TEX != 0;
        let burn = ctx.receipt_features() & base::receipt::BURN != 0;
        if let Some((from, to)) = direct {
            if !collect && !(burn && to == base::BLACKHOLE_ADDR) {
                return;
            }
            let asset = match cell {
                TexCell::DirectedZhuPay { haczhu, .. } | TexCell::DirectedZhuGet { haczhu, .. } => Hac(Amount::zhu(haczhu.uint())),
                TexCell::DirectedSatPay { satnum, .. } | TexCell::DirectedSatGet { satnum, .. } => Sat(Satoshi::from(satnum.uint())),
                TexCell::DirectedDiaPay { diamonds, .. } | TexCell::DirectedDiaGet { diamonds, .. } => Diamond(diamonds.clone()),
                TexCell::DirectedAssetPay { asset, .. } | TexCell::DirectedAssetGet { asset, .. } => Asset(asset.clone()),
                _ => return,
            };
            if burn && to == base::BLACKHOLE_ADDR {
                ctx.record_event(EventData::Burn { owner: from, asset: asset.clone(), kind });
            }
            if collect {
                ctx.record_event(EventData::TexDirected { kind, repeat, cell: index, from, to, asset });
            }
            return;
        }
        if !collect && !(burn && owner == base::BLACKHOLE_ADDR) {
            return;
        }
        let (pay, value) = match cell {
            TexCell::ZhuPay { haczhu } => (true, TexValue::Asset(Hac(Amount::zhu(haczhu.uint())))),
            TexCell::ZhuGet { haczhu } => (false, TexValue::Asset(Hac(Amount::zhu(haczhu.uint())))),
            TexCell::SatPay { satnum } => (true, TexValue::Asset(Sat(Satoshi::from(satnum.uint())))),
            TexCell::SatGet { satnum } => (false, TexValue::Asset(Sat(Satoshi::from(satnum.uint())))),
            TexCell::DiaPay { diamonds } => (true, TexValue::Asset(Diamond(diamonds.clone()))),
            TexCell::DiaGet { dianum } => (false, TexValue::DiamondCount(*dianum)),
            TexCell::AssetPay { asset } => (true, TexValue::Asset(Asset(asset.clone()))),
            TexCell::AssetGet { asset } => (false, TexValue::Asset(Asset(asset.clone()))),
            _ => return,
        };
        // Diamond escrow gets only book a count. Named ownership transfers
        // execute later and explicitly reject unknown-privkey recipients.
        if burn && !pay && owner == base::BLACKHOLE_ADDR {
            if let TexValue::Asset(asset) = &value {
                ctx.record_event(EventData::Burn { owner, asset: asset.clone(), kind });
            }
        }
        if collect {
            ctx.record_event(EventData::TexEscrow { kind, repeat, cell: index, owner, pay, value });
        }
    }

    /// Shared execute body of kind 22 and kind 23: bundle-signature
    /// verification, the directed-get form guard, then the per-cell applies
    /// (repeated `times` times for kind 23). Kind 23 pre-charges its gas
    /// here (old `TexCellRepeat::execute`); the ActOut gas the caller
    /// settles is `act_size` (0 for the pre-paying repeat).
    pub(crate) fn execute_bundle(
        addr: &Address,
        cells: &[TexCell],
        sign: &Sign,
        times: u64,
        act_size: usize,
        ctx: &mut dyn Ledger,
    ) -> Ret<ActOut> {
        let digest = tex_bundle_sign_stuff(addr, cells);
        ctx.check_bundle_sign(&digest, addr, sign)?;
        // The escrow ledger must still be open (no Dia* after settlement).
        ctx.tex_ledger_mut_top()?.tex.ensure_open()?;
        let collect = ctx.receipt_features() & (base::receipt::TEX | base::receipt::BURN) != 0;
        let kind = if times == 1 { TexCellExecute::KIND } else { TexCellRepeat::KIND };
        for repeat in 0..times {
            for (index, cell) in cells.iter().enumerate() {
                let mut direct = None;
                apply_cell(cell, addr, ctx, &mut direct)?;
                if collect {
                    record_cell(ctx, cell, *addr, kind, repeat as u32, index as u32, direct);
                }
            }
        }
        Ok(ActOut {
            // Spec §8.4: TexCellRepeat returns gas 0 (pre-charged); kind 22
            // settles like any top action, so its caller multiplies by the
            // extra9 tier — the ActOut carries the encoded size.
            gas: act_size as u32,
            ret: Vec::new(),
            hooks: base::action::HookList::empty(),
        })
    }

    impl ActionExec for TexCellExecute {
        fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
            if ctx.exec_from() != ExecFrom::Top {
                return Err(sys::errf!(
                    "TexCellExecute can only run in TOP context, got {}",
                    ctx.exec_from()
                ));
            }
            self.addr.must_privkey()?;
            execute_bundle(
                &self.addr,
                self.cells.as_list(),
                &self.sign,
                1,
                field::Encode::size(self),
                ctx,
            )
        }
    }

    impl ActionExec for TexCellRepeat {
        fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
            let height = ctx.env().height;
            let params = protocol_params_of(ctx)?;
            if !params.tex_repeat_enabled_at(height) {
                return Err(sys::errf!(
                    "TexCellRepeat not enabled at height {height} (refused on [{}, {}))",
                    params.tex_repeat_disabled_from_height,
                    params.tex_repeat_disabled_until_height
                ));
            }
            if ctx.exec_from() != ExecFrom::Top {
                return Err(sys::errf!(
                    "TexCellRepeat can only run in TOP context, got {}",
                    ctx.exec_from()
                ));
            }
            let content_ok = self.addr.must_privkey();
            content_ok?;
            validate_repeat_bundle(self)?;
            check_repeat_action_caps(&params, self)?;
            check_repeat_dia_get_budget(self, &params)?;
            // Gas (F = kind + addr + sign = 120B, P = cells.size()): asset
            // cells keep the 9× asset tax — `9F + times × 9P`; non-asset
            // cells bill only the extra repetitions, `(times − 1) × P`.
            // Charging up front means an underfunded budget fails before
            // any cell runs (old `TexCellRepeat::execute`).
            let envelope = (field::Uint2::from(TexCellRepeat::KIND).size()
                + self.addr.size()
                + self.sign.size()) as i64;
            let payload = self.cells.size() as i64;
            let times = self.times.uint() as i64;
            let gas = if self.cells.as_list().iter().any(|c| c.is_asset_transfer()) {
                9 * envelope + times * 9 * payload
            } else {
                (times - 1) * payload
            };
            ctx.gas().charge(gas)?;
            execute_bundle(
                &self.addr,
                self.cells.as_list(),
                &self.sign,
                self.times.uint() as u64,
                0,
                ctx,
            )
        }
    }

    /// Close the TEX segment (old `exec/tex.rs::do_settlement`): settlement
    /// checks (residuals must cancel), then FIFO delivery of the committed
    /// diamonds from each payer to its `diatrs` recipients. Top-only, once
    /// per transaction. Lives here (not in exec.rs) because it drives the
    /// typed escrow ledger + the diamonds_transfer apply path.
    pub(crate) fn do_settlement(session: &mut base::exec_session::ExecSession<'_, '_>) -> Rerr {
        if session.ledger().exec_from() != ExecFrom::Top {
            return Err(sys::errf!("do_settlement only allowed in TOP context"));
        }
        let fast_sync = session.ledger().env().mode == ExecMode::Sync;
        let mut diamond_trs: Vec<(Address, Address, DiamondNameListMax200)> = Vec::new();
        {
            let table = session.ledger_mut().tex_ledger_mut_top()?;
            if table.tex.settled {
                return Err(sys::errf!(
                    "tex settlement can only run once per transaction"
                ));
            }
            // The residual checks are strict-execution only; fast sync
            // trusts the PoW chain (the block was checked when first
            // executed). The diamond delivery runs in EVERY mode.
            if !fast_sync {
                if table.tex.zhu != 0 || table.tex.sat != 0 || table.tex.dia != 0 {
                    return Err(sys::errf!("coin settlement check failed"));
                }
                // Asset residuals must cancel per serial. A BTreeMap keeps
                // the failure report deterministic (the old map iteration
                // picked an arbitrary offending serial).
                let mut assets = std::collections::BTreeMap::<u64, i128>::new();
                for entry in &table.tex.entries {
                    let next = assets
                        .entry(entry.asset_serial)
                        .or_insert(0)
                        .checked_add(entry.delta);
                    match next {
                        Some(v) => *assets.get_mut(&entry.asset_serial).unwrap() = v,
                        None => {
                            return Err(sys::errf!(
                                "asset <{}> settlement overflow",
                                entry.asset_serial
                            ))
                        }
                    }
                }
                for (serial, delta) in &assets {
                    if *delta != 0 {
                        return Err(sys::errf!("asset <{}> settlement check failed", serial));
                    }
                }
            }
            // Deferred clearing: the pay-records never moved, so hand them
            // out now, FIFO, to the `diatrs` recipients (old
            // `take_head_diamonds` grouping).
            let mut pays = std::mem::take(&mut table.tex.diamonds);
            table.tex.dia_recorded.clear();
            for (addr, count) in &table.tex.diatrs {
                let segments = take_head_diamonds(&mut pays, *count)?;
                for (payer, dialist) in segments {
                    diamond_trs.push((payer, *addr, dialist));
                }
            }
            if !fast_sync && !pays.is_empty() {
                return Err(sys::errf!("diamonds settlement check failed"));
            }
            table.tex.diamonds = pays;
        }
        for (payer, addr, dialist) in diamond_trs {
            if payer == addr {
                // Self-delivery: the diamonds already sit with the
                // recipient, so there is nothing to move — but the payer
                // must still own them, keeping every mid-tx movement on the
                // revert path (old do_settlement self branch).
                check_diamonds_ownership(session.ledger_mut().layer(), &payer, &dialist)?;
            } else {
                diamonds_transfer(session.ledger_mut(), &payer, &addr, &dialist)?;
            }
            if session.ledger().receipt_features() & base::receipt::TEX != 0 {
                session.ledger_mut().record_event(EventData::TexDelivery {
                    from: payer,
                    to: addr,
                    asset: TransferAsset::Diamond(dialist),
                });
            }
        }
        session
            .ledger_mut()
            .tex_ledger_mut_top()?
            .tex
            .close_segment();
        Ok(())
    }

    /// Take the next `count` FIFO pay-records for one `diatrs` entry and
    /// group them into per-payer segments in pay order (old
    /// `take_head_diamonds`).
    fn take_head_diamonds(
        pays: &mut Vec<(Address, DiamondName)>,
        count: usize,
    ) -> sys::Ret<Vec<(Address, DiamondNameListMax200)>> {
        if count == 0 {
            return Err(sys::errf!("diamond get count cannot be zero"));
        }
        if pays.len() < count {
            return Err(sys::errf!("diamonds settlement check failed"));
        }
        let mut segments: Vec<(Address, Vec<DiamondName>)> = Vec::new();
        for (payer, name) in pays.drain(..count) {
            match segments.last_mut() {
                Some((p, names)) if *p == payer => names.push(name),
                _ => segments.push((payer, vec![name])),
            }
        }
        segments
            .into_iter()
            .map(|(payer, names)| {
                let list = DiamondNameListMax200::from(names)?;
                list.check()?;
                Ok((payer, list))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::ActionConf as _;

    fn sample_sign() -> Sign {
        Sign {
            publickey: field::Fixed::from([0x02u8; 33]),
            signature: field::Fixed::from([0xabu8; 64]),
        }
    }

    fn zhu_pay(v: u64) -> TexCell {
        TexCell::ZhuPay {
            haczhu: Fold64::from(v).unwrap(),
        }
    }

    fn exec_action() -> TexCellExecute {
        TexCellExecute {
            addr: Address::default(),
            cells: ListW1::from(vec![zhu_pay(1)]).unwrap(),
            sign: sample_sign(),
        }
    }

    fn repeat(times: u16, cells: Vec<TexCell>) -> TexCellRepeat {
        TexCellRepeat {
            times: Uint2::from(times),
            addr: Address::default(),
            cells: ListW1::from(cells).unwrap(),
            sign: sample_sign(),
        }
    }

    /// Wire roundtrips keep the kind prefix, the maker-byte layout
    /// (`times` is an operator prefix before the maker bytes) and the
    /// signature trailer (old tests).
    #[test]
    fn tex_wire_roundtrips() {
        let action = exec_action();
        assert_eq!(TexCellExecute::KIND, 22);
        assert_eq!(action.size(), action.encode().len());
        let wire = action.encode();
        let (decoded, used) = TexCellExecute::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.encode(), wire);
        assert_eq!(TexCellExecute::SCOPE, ActScope::TOP);
        assert_eq!(TexCellExecute::MIN_TX_TYPE, 3);

        let rep = repeat(100, vec![zhu_pay(1), zhu_pay(2)]);
        assert_eq!(TexCellRepeat::KIND, 23);
        let wire = rep.encode();
        assert_eq!(wire[0], 0);
        assert_eq!(wire[1], 23);
        assert_eq!(&wire[2..4], &[0, 100]);
        let (decoded, used) = TexCellRepeat::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.encode(), wire);
    }

    /// Directed diamond/asset cells carry the endpoint before the payload
    /// (encode, size and tx hash must include it).
    #[test]
    fn directed_dia_and_asset_cells_roundtrip_with_endpoint() {
        let diamond = DiamondNameListMax200::from_readable("WTYUIA").unwrap();
        let asset = field::AssetAmt {
            serial: Fold64::from(77).unwrap(),
            amount: Fold64::from(5).unwrap(),
        };
        let cases = vec![
            TexCell::DirectedDiaPay {
                to: AddrOrPtr::from_ptr(0),
                diamonds: diamond.clone(),
            },
            TexCell::DirectedDiaGet {
                from: AddrOrPtr::from_ptr(1),
                diamonds: diamond.clone(),
            },
            TexCell::DirectedAssetPay {
                to: AddrOrPtr::from_ptr(2),
                asset: asset.clone(),
            },
            TexCell::DirectedAssetGet {
                from: AddrOrPtr::Addr(Address::from([0u8; 21])),
                asset: asset.clone(),
            },
        ];
        for cell in cases {
            let wire = cell.encode();
            assert_eq!(wire.len(), cell.size(), "size mismatch for {cell:?}");
            assert_eq!(wire[0], cell.cell_id());
            let (decoded, used) = TexCell::decode(&wire).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(decoded.cell_id(), cell.cell_id());
            assert_eq!(decoded.encode(), wire);
        }
        let ptr0 = TexCell::DirectedDiaPay {
            to: AddrOrPtr::from_ptr(0),
            diamonds: DiamondNameListMax200::from_readable("WTYUIA").unwrap(),
        }
        .encode();
        assert_eq!(ptr0[0], 33);
        assert_eq!(ptr0[1], 0x14, "Ptr(0) is marker base 20 + index 0");
    }

    /// Decode-level repeat rules: times 0/1 refused, named diamonds
    /// refused, Uint2-range times decode (the ceilings are runtime).
    #[test]
    fn repeat_decode_rules() {
        let wire = repeat(0, vec![zhu_pay(1)]).encode();
        let e = TexCellRepeat::decode(&wire).unwrap_err();
        assert!(e.msg.contains("must be at least 2"), "{e}");
        let wire = repeat(1, vec![zhu_pay(1)]).encode();
        assert!(TexCellRepeat::decode(&wire).is_err());
        for times in [2u16, 200, 201, 65_535] {
            let wire = repeat(times, vec![zhu_pay(1)]).encode();
            let (decoded, used) = TexCellRepeat::decode(&wire).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(decoded.times_count(), times);
        }
        // Named diamonds cannot repeat.
        let dia = TexCell::DiaPay {
            diamonds: DiamondNameListMax200::from_readable("WTYUIA").unwrap(),
        };
        let wire = repeat(2, vec![dia]).encode();
        let e = TexCellRepeat::decode(&wire).unwrap_err();
        assert!(e.msg.contains("cannot repeat"), "{e}");
    }

    /// Runtime caps (old `check_repeat_action_caps` + tx-level sums live in
    /// exec.rs tests): per-action times ceiling and expanded-cell ceiling.
    #[test]
    fn repeat_runtime_caps() {
        let params = ProtocolParams::default();
        let err = check_repeat_action_caps(&params, &repeat(201, vec![zhu_pay(1)])).unwrap_err();
        assert!(err.msg.contains("exceeds max 200"), "{err}");
        check_repeat_action_caps(&params, &repeat(200, vec![zhu_pay(1)])).unwrap();
        let err = check_repeat_action_caps(&params, &repeat(171, (0..6).map(zhu_pay).collect()))
            .unwrap_err();
        assert!(err.msg.contains("exceeding max 1024"), "{err}");
        check_repeat_action_caps(&params, &repeat(170, (0..6).map(zhu_pay).collect())).unwrap();

        let roomy = ProtocolParams {
            tex_repeat_times_max: 500,
            tex_repeat_cells_max: 4096,
            ..ProtocolParams::default()
        };
        check_repeat_action_caps(&roomy, &repeat(201, vec![zhu_pay(1)])).unwrap();
        assert!(check_repeat_action_caps(&roomy, &repeat(501, vec![zhu_pay(1)])).is_err());
    }

    /// from_signed keeps the maker signature valid (digest excludes kind
    /// and times) and re-runs the floor plus the ceilings.
    #[test]
    fn from_signed_keeps_maker_signature() {
        let account = sys::Account::create_by_password("repeat wrapper").unwrap();
        let addr = Address::from(*account.address());
        let bundle =
            TexCellExecute::create_signed(addr, vec![zhu_pay(1_000_000)], &account).unwrap();
        let rep = TexCellRepeat::from_signed(&bundle, 100).unwrap();
        assert_eq!(rep.sign_hash(), bundle.sign_hash());
        assert!(sys::Account::verify_signature(
            rep.sign_hash().as_array(),
            bundle.sign.publickey.as_array(),
            bundle.sign.signature.as_array(),
        ));
        assert!(TexCellRepeat::from_signed(&bundle, 201).is_err());
        assert!(TexCellRepeat::from_signed(&bundle, 1).is_err());
        TexCellRepeat::from_signed(&bundle, 2).unwrap();
    }

    /// repeat_expand (§8.8 reader) exposes the precheck shape.
    #[test]
    fn repeat_expand_shape() {
        let rep = repeat(50, vec![zhu_pay(1), zhu_pay(2)]);
        let shape = rep.repeat_expand().unwrap();
        assert_eq!(
            shape,
            RepeatShape {
                repeats: 50,
                cells: 2
            }
        );
        assert!(exec_action().repeat_expand().is_none());
        assert!(!rep.extra9(), "plain zhu cells are not extra9");
        assert!(rep.req_sign(&[]).unwrap().is_empty());

        let asset_cell = TexCell::AssetPay {
            asset: AssetAmt {
                serial: Fold64::from(11).unwrap(),
                amount: Fold64::from(5).unwrap(),
            },
        };
        let with_asset = repeat(2, vec![asset_cell]);
        assert!(with_asset.extra9(), "asset cells ride the extra9 tier");
    }

    /// Cell ids keep the legacy numbering (17/18/19 actual, 26/27/28
    /// projected — old drift test).
    #[test]
    fn legacy_and_projected_cell_ids() {
        let cases = [
            (
                TexCell::CondDiaActualAtMost {
                    diamond: Fold64::from(7).unwrap(),
                },
                17u8,
            ),
            (
                TexCell::CondDiaActualAtLeast {
                    diamond: Fold64::from(8).unwrap(),
                },
                18,
            ),
            (
                TexCell::CondDiaActualEq {
                    diamond: Fold64::from(9).unwrap(),
                },
                19,
            ),
            (
                TexCell::CondDiaProjectedAtMost {
                    diamond: Fold64::from(10).unwrap(),
                },
                26,
            ),
            (
                TexCell::CondDiaProjectedAtLeast {
                    diamond: Fold64::from(11).unwrap(),
                },
                27,
            ),
            (
                TexCell::CondDiaProjectedEq {
                    diamond: Fold64::from(12).unwrap(),
                },
                28,
            ),
        ];
        for (cell, id) in cases {
            assert_eq!(cell.cell_id(), id);
            let wire = cell.encode();
            let (back, used) = TexCell::decode(&wire).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(back.encode(), wire);
        }
        // Unknown id refused.
        let mut unknown = zhu_pay(1).encode();
        unknown[0] = 99;
        assert!(TexCell::decode(&unknown).is_err());
    }
}

/// Execution legs (feature `execute`): the 36-cell port over the composite
/// ledger + the typed escrow ledger, and the FIFO settlement.
#[cfg(all(test, feature = "execute"))]
mod exec_tests {
    use super::*;
    use base::context::TestContext;
    use base::corestate::{
        asset_add, hac_add, hacd_add, sat_add, CoreState, DIAMOND_STATUS_NORMAL,
    };
    use base::upgrade::UpgradeFlags;
    use field::{BlockHeight, DiamondName, DiamondSto, Fold64, Inscripts};

    fn privkey(n: u8) -> Address {
        let mut b = [0u8; 21];
        b[0] = Address::VERSION_PRIVAKEY;
        b[1] = n;
        Address::from(b)
    }

    fn hacd_name(i: usize) -> DiamondName {
        const ALPHA: &[u8; 16] = b"WTYUIAHXVMEKBSZN";
        let mut raw = [b'W'; 6];
        let mut n = i;
        for slot in (0..6).rev() {
            raw[slot] = ALPHA[n % 16];
            n /= 16;
        }
        DiamondName::from(raw)
    }

    fn ctx_with(main: &Address, fund: u64) -> TestContext<'static> {
        let mut ctx = TestContext::new();
        let mut table = base::params::ParamTable::new();
        table.put(ProtocolParams::default()).unwrap();
        ctx.params = table;
        // Mainnet flags: the diamond-form mask is bit 0 (params value 1).
        ctx.env.flags = UpgradeFlags(1);
        ctx.env.height = 1;
        ctx.env.tx.main = *main;
        if fund > 0 {
            hac_add(ctx.layer(), main, &field::Amount::zhu(fund)).unwrap();
        }
        ctx
    }

    fn balance(ctx: &mut TestContext<'static>, addr: &Address) -> field::Balance {
        CoreState::wrap(ctx.layer())
            .balance(addr)
            .unwrap()
            .unwrap_or_default()
    }

    fn zhu(v: u64) -> TexCell {
        TexCell::ZhuPay {
            haczhu: Fold64::from(v).unwrap(),
        }
    }

    fn run_bundle(
        ctx: &mut TestContext<'static>,
        cells: Vec<TexCell>,
        signer: &sys::Account,
    ) -> Ret<ActOut> {
        let addr = Address::from(*signer.address());
        let action = TexCellExecute::create_signed(addr, cells, signer).unwrap();
        action.execute(ctx)
    }

    /// ZhuPay/ZhuGet escrow through the composite record: the coins VANISH
    /// into the escrow (nothing ever sits on the settlement address) and a
    /// cancelling pair leaves the segment settleable.
    #[test]
    fn escrow_zhu_cells_vanish_and_settle() {
        let main = privkey(1);
        let maker = sys::Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let maker_addr = Address::from(*maker.address());
        let mut ctx = ctx_with(&main, 0);
        hac_add(ctx.layer(), &maker_addr, &field::Amount::zhu(10)).unwrap();

        run_bundle(
            &mut ctx,
            vec![
                zhu(4),
                TexCell::ZhuGet {
                    haczhu: Fold64::from(4).unwrap(),
                },
            ],
            &maker,
        )
        .unwrap();
        assert_eq!(
            balance(&mut ctx, &maker_addr).hacash,
            field::Amount::zhu(10)
        );
        assert_eq!(
            balance(&mut ctx, &crate::params::SETTLEMENT_ADDR).hacash,
            field::Amount::zero()
        );

        // An uncancelled residual fails the settlement check.
        run_bundle(&mut ctx, vec![zhu(3)], &maker).unwrap();
        assert_eq!(balance(&mut ctx, &maker_addr).hacash, field::Amount::zhu(7));
        let table = ctx.tex_ledger_mut_top().unwrap();
        assert_eq!(table.tex.zhu, 3);
        let _ = table;

        // Overspend: the escrow debit reverts the whole bundle.
        let e = run_bundle(&mut ctx, vec![zhu(100)], &maker).unwrap_err();
        assert!(e.msg.contains("insufficient"), "{}", e.msg);
    }

    /// Sat escrow cells mirror zhu over the satoshi segment.
    #[test]
    fn escrow_sat_cells() {
        let main = privkey(1);
        let maker = sys::Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let maker_addr = Address::from(*maker.address());
        let mut ctx = ctx_with(&main, 0);
        sat_add(ctx.layer(), &maker_addr, &field::Satoshi::from(10)).unwrap();

        let cells = vec![
            TexCell::SatPay {
                satnum: Fold64::from(4).unwrap(),
            },
            TexCell::SatGet {
                satnum: Fold64::from(4).unwrap(),
            },
        ];
        run_bundle(&mut ctx, cells, &maker).unwrap();
        assert_eq!(balance(&mut ctx, &maker_addr).satoshi.uint(), 10);
    }

    /// Directed cells: pay pins the target by the authorizer's signature
    /// (main ptr 0 or static), get pins the source to the tx main; the
    /// endpoint guard rejects the settlement address, unknown-privkey
    /// system addresses, the authorizer itself, and non-privkey versions.
    #[test]
    fn directed_cells_move_and_guard() {
        let main = privkey(1);
        let maker = sys::Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let maker_addr = Address::from(*maker.address());
        let peer = privkey(4);
        let mut ctx = ctx_with(&main, 0);
        hac_add(ctx.layer(), &maker_addr, &field::Amount::zhu(100)).unwrap();

        // Static target: maker pays the peer.
        run_bundle(
            &mut ctx,
            vec![TexCell::DirectedZhuPay {
                to: AddrOrPtr::Addr(peer),
                haczhu: Fold64::from(30).unwrap(),
            }],
            &maker,
        )
        .unwrap();
        assert_eq!(balance(&mut ctx, &peer).hacash, field::Amount::zhu(30));
        assert_eq!(
            balance(&mut ctx, &maker_addr).hacash,
            field::Amount::zhu(70)
        );

        // A free pointer target is rejected (the executor could redirect).
        let e = run_bundle(
            &mut ctx,
            vec![TexCell::DirectedZhuPay {
                to: AddrOrPtr::from_ptr(1),
                haczhu: Fold64::from(1).unwrap(),
            }],
            &maker,
        )
        .unwrap_err();
        assert!(e.msg.contains("not a free pointer"), "{}", e.msg);

        // The settlement address and the blackhole are refused endpoints.
        for system in [crate::params::SETTLEMENT_ADDR, Address::from([0u8; 21])] {
            let e = run_bundle(
                &mut ctx,
                vec![TexCell::DirectedZhuPay {
                    to: AddrOrPtr::Addr(system),
                    haczhu: Fold64::from(1).unwrap(),
                }],
                &maker,
            )
            .unwrap_err();
            assert!(
                e.msg.contains("settlement address") || e.msg.contains("system address"),
                "{}",
                e.msg
            );
        }

        // A directed GET source must be the tx main (Ptr 0): a static
        // bystander or another pointer is refused before any move.
        for from in [AddrOrPtr::Addr(peer), AddrOrPtr::from_ptr(1)] {
            let e = run_bundle(
                &mut ctx,
                vec![TexCell::DirectedZhuGet {
                    from,
                    haczhu: Fold64::from(1).unwrap(),
                }],
                &maker,
            )
            .unwrap_err();
            assert!(e.msg.contains("must be the transaction main"), "{}", e.msg);
        }

        // Ptr(0) sources the tx main: the main pays the maker 5.
        hac_add(ctx.layer(), &main, &field::Amount::zhu(20)).unwrap();
        ctx.env.tx.addrs = vec![main];
        run_bundle(
            &mut ctx,
            vec![TexCell::DirectedZhuGet {
                from: AddrOrPtr::Ptr(0),
                haczhu: Fold64::from(5).unwrap(),
            }],
            &maker,
        )
        .unwrap();
        assert_eq!(balance(&mut ctx, &main).hacash, field::Amount::zhu(15));
        assert_eq!(
            balance(&mut ctx, &maker_addr).hacash,
            field::Amount::zhu(75)
        );
    }

    /// Condition cells: zhu/sat/dia actual + projected counters, asset
    /// conditions with the serial check, height and chain.
    #[test]
    fn condition_cells() {
        let main = privkey(1);
        let maker = sys::Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let maker_addr = Address::from(*maker.address());
        let mut ctx = ctx_with(&main, 0);
        hac_add(ctx.layer(), &maker_addr, &field::Amount::zhu(10)).unwrap();
        sat_add(ctx.layer(), &maker_addr, &field::Satoshi::from(7)).unwrap();
        hacd_add(ctx.layer(), &maker_addr, &field::DiamondNumber::from(2)).unwrap();
        // An asset record so the serial check passes.
        {
            let mut state = CoreState::wrap(ctx.layer());
            state.asset_set(
                &Fold64::from(11).unwrap(),
                &field::AssetSmelt {
                    serial: Fold64::from(11).unwrap(),
                    supply: Fold64::from(1_000_000).unwrap(),
                    decimal: field::Uint1::from(8),
                    issuer: maker_addr,
                    ticket: field::BytesW1::default(),
                    name: field::BytesW1::default(),
                },
            );
        }
        asset_add(
            ctx.layer(),
            &maker_addr,
            &field::AssetAmt {
                serial: Fold64::from(11).unwrap(),
                amount: Fold64::from(5).unwrap(),
            },
        )
        .unwrap();

        let cond = |cell: TexCell, ctx: &mut TestContext<'static>| -> Ret<ActOut> {
            run_bundle(ctx, vec![cell], &maker)
        };
        cond(
            TexCell::CondZhuAtLeast {
                haczhu: Fold64::from(10).unwrap(),
            },
            &mut ctx,
        )
        .unwrap();
        let e = cond(
            TexCell::CondZhuAtLeast {
                haczhu: Fold64::from(11).unwrap(),
            },
            &mut ctx,
        )
        .unwrap_err();
        assert!(
            e.msg.contains("cell condition zhu check failed"),
            "{}",
            e.msg
        );
        cond(
            TexCell::CondSatEq {
                satoshi: Fold64::from(7).unwrap(),
            },
            &mut ctx,
        )
        .unwrap();
        let e = cond(
            TexCell::CondSatEq {
                satoshi: Fold64::from(8).unwrap(),
            },
            &mut ctx,
        )
        .unwrap_err();
        assert!(
            e.msg.contains("cell condition sat check failed"),
            "{}",
            e.msg
        );
        cond(
            TexCell::CondDiaActualEq {
                diamond: Fold64::from(2).unwrap(),
            },
            &mut ctx,
        )
        .unwrap();
        let e = cond(
            TexCell::CondDiaActualEq {
                diamond: Fold64::from(3).unwrap(),
            },
            &mut ctx,
        )
        .unwrap_err();
        assert!(e.msg.contains("actual dia check failed"), "{}", e.msg);
        // Projected == actual with no pending records.
        cond(
            TexCell::CondDiaProjectedEq {
                diamond: Fold64::from(2).unwrap(),
            },
            &mut ctx,
        )
        .unwrap();
        // Asset conditions run the serial check first.
        let e = cond(
            TexCell::CondAssetAtLeast {
                asset: field::AssetAmt {
                    serial: Fold64::from(99).unwrap(),
                    amount: Fold64::from(1).unwrap(),
                },
            },
            &mut ctx,
        )
        .unwrap_err();
        assert!(e.msg.contains("does not exist"), "{}", e.msg);
        cond(
            TexCell::CondAssetEq {
                asset: field::AssetAmt {
                    serial: Fold64::from(11).unwrap(),
                    amount: Fold64::from(5).unwrap(),
                },
            },
            &mut ctx,
        )
        .unwrap();
        // Height + chain (env height is 1).
        cond(
            TexCell::CondHeightAtLeast {
                height: BlockHeight::from(1),
            },
            &mut ctx,
        )
        .unwrap();
        let e = cond(
            TexCell::CondHeightAtMost {
                height: BlockHeight::from(0),
            },
            &mut ctx,
        )
        .unwrap_err();
        assert_eq!(e.msg, "cell condition check failed");
        cond(
            TexCell::CondHeightAtMost {
                height: BlockHeight::from(1),
            },
            &mut ctx,
        )
        .unwrap();
        ctx.env.chain_id = 1;
        cond(
            TexCell::CondChainIdEq {
                chainid: field::Uint4::from(1),
            },
            &mut ctx,
        )
        .unwrap();
        let e = cond(
            TexCell::CondChainIdEq {
                chainid: field::Uint4::from(2),
            },
            &mut ctx,
        )
        .unwrap_err();
        assert_eq!(e.msg, "cell condition chain id check failed");
    }

    /// DiaPay/DiaGet + settlement: the FIFO delivery hands each recorded
    /// name from its ORIGINAL payer to the DiaGet recipients; the dia
    /// counter and the diamond counts settle in the same pass.
    #[test]
    fn dia_segment_settles_fifo() {
        let main = privkey(1);
        let maker = sys::Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let maker_addr = Address::from(*maker.address());
        let taker = sys::Account::create_by_secret_key_value([8u8; 32]).unwrap();
        let taker_addr = Address::from(*taker.address());
        let pay_names = vec![hacd_name(1), hacd_name(2)];
        let mut ctx = ctx_with(&main, 0);
        for name in &pay_names {
            let mut state = CoreState::wrap(ctx.layer());
            state.diamond_set(
                name,
                &DiamondSto {
                    status: DIAMOND_STATUS_NORMAL,
                    address: maker_addr,
                    prev_engraved_height: BlockHeight::from(0),
                    inscripts: Inscripts::default(),
                },
            );
        }
        hacd_add(ctx.layer(), &maker_addr, &field::DiamondNumber::from(2)).unwrap();
        let mut owned = field::DiamondOwnedForm::default();
        for name in &pay_names {
            owned.push_one(name).unwrap();
        }
        CoreState::wrap(ctx.layer()).diamond_owned_set(&maker_addr, &owned);

        // The maker commits 2 names; the taker's bundle gets them via DiaGet.
        let maker_cells = vec![TexCell::DiaPay {
            diamonds: DiamondNameListMax200::from(pay_names.clone()).unwrap(),
        }];
        let action = TexCellExecute::create_signed(maker_addr, maker_cells, &maker).unwrap();
        action.execute(&mut ctx).unwrap();
        assert_eq!(ctx.tex_ledger_mut_top().unwrap().tex.dia, 2);

        let taker_cells = vec![TexCell::DiaGet { dianum: 2 }];
        let action = TexCellExecute::create_signed(taker_addr, taker_cells, &taker).unwrap();
        action.execute(&mut ctx).unwrap();

        // Settlement: delivery runs Top-only; run it through the session.
        ctx.in_session(|s| crate::tex::exec::do_settlement(s))
            .unwrap();
        let state = CoreState::wrap(ctx.layer());
        for name in &pay_names {
            assert_eq!(state.diamond(name).unwrap().unwrap().address, taker_addr);
        }
        assert_eq!(
            state.balance(&maker_addr).unwrap().unwrap().diamond.uint(),
            0
        );
        assert_eq!(
            state.balance(&taker_addr).unwrap().unwrap().diamond.uint(),
            2
        );
        // The owned lists moved with the form flag on.
        assert!(state.diamond_owned(&maker_addr).unwrap().is_none());
        assert_eq!(
            state
                .diamond_owned(&taker_addr)
                .unwrap()
                .unwrap()
                .names
                .as_ref()
                .len(),
            2 * DiamondName::SIZE
        );
        drop(state);
        // The segment is closed: another settlement is refused.
        let e = ctx
            .in_session(|s| crate::tex::exec::do_settlement(s))
            .unwrap_err();
        assert!(e.msg.contains("only run once"), "{}", e.msg);
    }

    /// Kind-23 pre-charges its gas ((times−1)×payload for non-asset cells)
    /// and refuses the disable window from the caller-passed params.
    #[test]
    fn kind23_gas_and_window() {
        let main = privkey(1);
        let maker = sys::Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let maker_addr = Address::from(*maker.address());
        let mut ctx = ctx_with(&main, 0);
        hac_add(ctx.layer(), &maker_addr, &field::Amount::zhu(10)).unwrap();
        ctx.gas = base::tx_view::GasMeter::unstarted();
        ctx.gas().initialize(10_000).unwrap();

        let cells = vec![zhu(1)];
        let rep = TexCellRepeat {
            times: field::Uint2::from(2),
            addr: maker_addr,
            cells: ListW1::from(cells.clone()).unwrap(),
            sign: {
                let h = tex_bundle_sign_stuff(&maker_addr, &cells);
                field::Sign::create_by(&maker, &h)
            },
        };
        // The payload is the ENCODED LIST size (count byte + cells), the
        // same figure the exec formula reads (old `self.cells.size()`).
        let payload = ListW1::from(cells.clone()).unwrap().size() as i64;
        let expect_gas = (2 - 1) * payload;
        rep.execute(&mut ctx).unwrap();
        assert_eq!(ctx.gas.used(), expect_gas, "repeat bills the extra payload");
        // Two iterations actually ran: escrow residual = 2 zhu.
        assert_eq!(ctx.tex_ledger_mut_top().unwrap().tex.zhu, 2);

        // The window refusal reads the params section.
        ctx.env.height = 800_000;
        let e = rep.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("refused on [800000, 802500)"), "{}", e.msg);
    }

    /// Asset escrow cells check the serial (zero/unknown refused) and book
    /// signed entries; an uncancelled asset residual fails settlement.
    #[test]
    fn asset_cells_check_serial_and_settle() {
        let main = privkey(1);
        let maker = sys::Account::create_by_secret_key_value([9u8; 32]).unwrap();
        let maker_addr = Address::from(*maker.address());
        let mut ctx = ctx_with(&main, 0);
        hac_add(ctx.layer(), &maker_addr, &field::Amount::zhu(1)).unwrap();
        asset_add(
            ctx.layer(),
            &maker_addr,
            &field::AssetAmt {
                serial: Fold64::from(11).unwrap(),
                amount: Fold64::from(9).unwrap(),
            },
        )
        .unwrap();
        {
            let mut state = CoreState::wrap(ctx.layer());
            state.asset_set(
                &Fold64::from(11).unwrap(),
                &field::AssetSmelt {
                    serial: Fold64::from(11).unwrap(),
                    supply: Fold64::from(1_000_000).unwrap(),
                    decimal: field::Uint1::from(8),
                    issuer: maker_addr,
                    ticket: field::BytesW1::default(),
                    name: field::BytesW1::default(),
                },
            );
        }

        // Unknown serial refused before any move.
        let e = run_bundle(
            &mut ctx,
            vec![TexCell::AssetPay {
                asset: field::AssetAmt {
                    serial: Fold64::from(99).unwrap(),
                    amount: Fold64::from(1).unwrap(),
                },
            }],
            &maker,
        )
        .unwrap_err();
        assert!(e.msg.contains("does not exist"), "{}", e.msg);

        // Pay 3 then get 3: the residual cancels and settlement passes.
        run_bundle(
            &mut ctx,
            vec![
                TexCell::AssetPay {
                    asset: field::AssetAmt {
                        serial: Fold64::from(11).unwrap(),
                        amount: Fold64::from(3).unwrap(),
                    },
                },
                TexCell::AssetGet {
                    asset: field::AssetAmt {
                        serial: Fold64::from(11).unwrap(),
                        amount: Fold64::from(3).unwrap(),
                    },
                },
            ],
            &maker,
        )
        .unwrap();
        ctx.in_session(|s| crate::tex::exec::do_settlement(s))
            .unwrap();
        assert_eq!(
            balance(&mut ctx, &maker_addr)
                .asset(Fold64::from(11).unwrap())
                .unwrap()
                .amount
                .uint(),
            9
        );

        // A one-sided pay leaves a residual: the settlement refuses. A
        // fresh context — after a settlement the ledger is CLOSED and no
        // further bundle may run in the same transaction (old ensure_open).
        let mut ctx = ctx_with(&main, 0);
        hac_add(ctx.layer(), &maker_addr, &field::Amount::zhu(1)).unwrap();
        asset_add(
            ctx.layer(),
            &maker_addr,
            &field::AssetAmt {
                serial: Fold64::from(11).unwrap(),
                amount: Fold64::from(9).unwrap(),
            },
        )
        .unwrap();
        {
            let mut state = CoreState::wrap(ctx.layer());
            state.asset_set(
                &Fold64::from(11).unwrap(),
                &field::AssetSmelt {
                    serial: Fold64::from(11).unwrap(),
                    supply: Fold64::from(1_000_000).unwrap(),
                    decimal: field::Uint1::from(8),
                    issuer: maker_addr,
                    ticket: field::BytesW1::default(),
                    name: field::BytesW1::default(),
                },
            );
        }
        run_bundle(
            &mut ctx,
            vec![TexCell::AssetPay {
                asset: field::AssetAmt {
                    serial: Fold64::from(11).unwrap(),
                    amount: Fold64::from(1).unwrap(),
                },
            }],
            &maker,
        )
        .unwrap();
        let e = ctx
            .in_session(|s| crate::tex::exec::do_settlement(s))
            .unwrap_err();
        assert_eq!(e.msg, "asset <11> settlement check failed");
    }
}
