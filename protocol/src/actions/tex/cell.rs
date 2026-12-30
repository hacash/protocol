//! The cell catalog. IDs are part of the consensus wire format.

use field::{AddrOrPtr, AssetAmt, BlockHeight, DiamondNameListMax200, Fold64, Uint4};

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
    /// Require exactly `haczhu` zhu by numeric value, regardless of the
    /// balance's decimal encoding. Any fractional zhu counts toward the comparison.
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
