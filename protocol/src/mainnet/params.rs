use field::{Decode, Encode};
use sys::Ret;

use base::params::ParamSection;

/// Upgrade-flags bit that turns ON the diamond owned-form records
/// (`0x10 ‖ address` table, old `diamond_form_flag`).
///
/// The chain sets bit 1 in its height-dependent upgrade flags.
pub const UPGRADE_DIAMOND_FORM: u8 = 1;

/// HACD inscription rules (section `"mint.inscription_rules"`; old
/// `hacash_params::MintRules.inscription`). All exec-side windows in one
/// caller-passed record — the exec path never falls back to mainnet
/// values (spec §8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InscriptionRules {
    /// Blocks that must pass between two engravings of one diamond.
    pub cooldown_blocks: u64,
    /// Engraved types at or below this must carry readable text only.
    pub readable_type_max: u8,
    /// Longest engraved content accepted.
    pub content_max_bytes: usize,
    /// Maximum inscriptions per diamond.
    pub max_per_diamond: usize,
    /// Appends below this index are free.
    pub append_free_max: usize,
    /// Appends below this index pay the 2x tier.
    pub append_tier1_max: usize,
    /// Appends below this index pay the 5x tier; the rest pay 10x.
    pub append_tier2_max: usize,
}

impl InscriptionRules {
    /// Cost of appending to a diamond with `current` inscriptions and the
    /// given average bid burn (old `InscriptionRules::append_cost`; the
    /// fee unit is 246, i.e. the old `Amount::coin(mei, 246)` shape).
    pub fn append_cost(&self, current: usize, average_bid_burn_mei: u16) -> field::Amount {
        let multiplier = if current < self.append_free_max {
            0
        } else if current < self.append_tier1_max {
            2
        } else if current < self.append_tier2_max {
            5
        } else {
            10
        };
        field::Amount::coin(average_bid_burn_mei as u64 * multiplier, 246)
    }

    /// Cost of replacing one inscription (old `edit_cost`).
    pub fn edit_cost(&self, average_bid_burn_mei: u16) -> field::Amount {
        field::Amount::coin(average_bid_burn_mei as u64, 246)
    }

    /// Cost of deleting one inscription (old `drop_cost`).
    pub fn drop_cost(&self, average_bid_burn_mei: u16) -> field::Amount {
        field::Amount::coin(average_bid_burn_mei as u64 * 2, 246)
    }
}

impl Encode for InscriptionRules {
    fn size(&self) -> usize {
        field::Uint8::SIZE
            + field::Uint1::SIZE
            + field::Uint2::SIZE
            + field::Uint2::SIZE
            + field::Uint2::SIZE
            + field::Uint2::SIZE
            + field::Uint2::SIZE
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        field::Uint8::from(self.cooldown_blocks).encode_to(out);
        field::Uint1::from(self.readable_type_max).encode_to(out);
        field::Uint2::from(self.content_max_bytes as u16).encode_to(out);
        field::Uint2::from(self.max_per_diamond as u16).encode_to(out);
        field::Uint2::from(self.append_free_max as u16).encode_to(out);
        field::Uint2::from(self.append_tier1_max as u16).encode_to(out);
        field::Uint2::from(self.append_tier2_max as u16).encode_to(out);
    }
}

impl Decode for InscriptionRules {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = field::Reader::new(buf);
        let cooldown_blocks: field::Uint8 = r.read()?;
        let readable_type_max: field::Uint1 = r.read()?;
        let content_max_bytes: field::Uint2 = r.read()?;
        let max_per_diamond: field::Uint2 = r.read()?;
        let append_free_max: field::Uint2 = r.read()?;
        let append_tier1_max: field::Uint2 = r.read()?;
        let append_tier2_max: field::Uint2 = r.read()?;
        Ok((
            Self {
                cooldown_blocks: cooldown_blocks.uint(),
                readable_type_max: readable_type_max.uint(),
                content_max_bytes: content_max_bytes.uint() as usize,
                max_per_diamond: max_per_diamond.uint() as usize,
                append_free_max: append_free_max.uint() as usize,
                append_tier1_max: append_tier1_max.uint() as usize,
                append_tier2_max: append_tier2_max.uint() as usize,
            },
            r.used(),
        ))
    }
}

impl ParamSection for InscriptionRules {
    const SECTION_NAME: &'static str = "mint.inscription_rules";
}

/// Mainnet inscription rules (old hacash-params `mint_rules.inscription`).
pub const MAINNET_INSCRIPTION_RULES: InscriptionRules = InscriptionRules {
    cooldown_blocks: 200,
    content_max_bytes: crate::mainnet::consts::INSCRIPTION_CONTENT_MAX_BYTES,
    readable_type_max: crate::mainnet::consts::INSCRIPTION_READABLE_TYPE_MAX,
    max_per_diamond: crate::mainnet::consts::INSCRIPTION_MAX_PER_DIAMOND,
    append_free_max: 10,
    append_tier1_max: 40,
    append_tier2_max: 100,
};

/// HACD mint windows used by the diamond-mint execution body (section
/// `"mint.diamond_rules"`; old `hacash_params::MintRules.diamond` minus the
/// two numbers that are WIRE rules and therefore live as consts:
/// `HACD_CUSTOM_MESSAGE_AFTER` and `HACD_BURN_AFTER`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiamondMintRules {
    /// Numbers at or below this carry the fixed average bid burn of 10.
    pub average_bid_burn_after: u32,
    /// Numbers at or below this derive the life gene from the hash alone.
    pub visual_gene_block_hash_after: u32,
    /// Numbers above this ALSO mix the tx bid fee into the life gene.
    pub visual_gene_bid_fee_after: u32,
}

impl Encode for DiamondMintRules {
    fn size(&self) -> usize {
        field::Uint4::SIZE * 3
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        field::Uint4::from(self.average_bid_burn_after).encode_to(out);
        field::Uint4::from(self.visual_gene_block_hash_after).encode_to(out);
        field::Uint4::from(self.visual_gene_bid_fee_after).encode_to(out);
    }
}

impl Decode for DiamondMintRules {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = field::Reader::new(buf);
        let average_bid_burn_after: field::Uint4 = r.read()?;
        let visual_gene_block_hash_after: field::Uint4 = r.read()?;
        let visual_gene_bid_fee_after: field::Uint4 = r.read()?;
        Ok((
            Self {
                average_bid_burn_after: average_bid_burn_after.uint(),
                visual_gene_block_hash_after: visual_gene_block_hash_after.uint(),
                visual_gene_bid_fee_after: visual_gene_bid_fee_after.uint(),
            },
            r.used(),
        ))
    }
}

impl ParamSection for DiamondMintRules {
    const SECTION_NAME: &'static str = "mint.diamond_rules";
}

/// Mainnet diamond-mint windows (old hacash-params `mint_rules.diamond`;
/// the two wire-rule windows are `consts::HACD_CUSTOM_MESSAGE_AFTER` /
/// `consts::HACD_BURN_AFTER`).
pub const MAINNET_DIAMOND_MINT_RULES: DiamondMintRules = DiamondMintRules {
    average_bid_burn_after: 40_000,
    visual_gene_block_hash_after: 40_000,
    visual_gene_bid_fee_after: 41_000,
};

/// Asset-issuance windows for the ACTIVE chain (section
/// `"mint.asset_rules"`; old `check_alive_blk_hei` selected the mainnet or
/// non-mainnet pair from the chain id — in the new world the chain composes
/// the pair that matches its own id when building the table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetRules {
    /// First height that may carry an `AssetCreate`.
    pub alive_height: u64,
    /// Lowest registerable serial; the per-height serial cap is
    /// `serial <= min_serial + (height - alive_height)`.
    pub min_serial: u64,
}

impl Encode for AssetRules {
    fn size(&self) -> usize {
        field::Uint8::SIZE * 2
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        field::Uint8::from(self.alive_height).encode_to(out);
        field::Uint8::from(self.min_serial).encode_to(out);
    }
}

impl Decode for AssetRules {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = field::Reader::new(buf);
        let alive_height: field::Uint8 = r.read()?;
        let min_serial: field::Uint8 = r.read()?;
        Ok((
            Self { alive_height: alive_height.uint(), min_serial: min_serial.uint() },
            r.used(),
        ))
    }
}

impl ParamSection for AssetRules {
    const SECTION_NAME: &'static str = "mint.asset_rules";
}

/// Mainnet asset windows (old `mint_rules.asset_alive_height` /
/// `asset_mainnet_min_serial`).
pub const MAINNET_ASSET_RULES: AssetRules = AssetRules {
    alive_height: 765_432,
    min_serial: 1025,
};

