//! The protocol parameter section has a fixed field order on disk.

use super::ProtocolParams;

use base::params::ParamSection;

use field::{Decode, Encode, Reader, Uint1, Uint2, Uint4, Uint8};
use sys::{codes, errc, Ret};

impl ParamSection for ProtocolParams {
    const SECTION_NAME: &'static str = "protocol.params";
}

// Wire format: max_tx_size u64 | max_fee u64 |
// tx_actions_max u32 | ast_tree_depth_max u32 |
// max_type3_signers u32 | tex_repeat_times_max u16 | tex_repeat_cells_max
// u32 | tex_repeat_cells_max_per_tx u32 | ast_snapshot_try_gas i64 |
// type1_deprecated_after_height u64 | fee_size_limit_after_height u64 |
// max_fee_size_after_limit_height u32 | tex_repeat_disabled_from_height
// u64 | tex_repeat_disabled_until_height u64 | 256 × u32 budget table |
// tx_gas_budget_cap_byte u8 | initial_fee_purity_floor u64 |
// reductions (u32 count, then (u64, u64) pairs). Fixed field order, no
// optional fields: the image is canonical (param table canonical rule).
//
// All integers are fixed big-endian widths (u8/u16/u32/u64) through the
// ported `field` fixed-width codecs (and `field::Reader` on decode).

impl Encode for ProtocolParams {
    fn size(&self) -> usize {
        Uint8::SIZE // max_tx_size
            + Uint8::SIZE // max_fee
            + Uint4::SIZE // tx_actions_max
            + Uint4::SIZE // ast_tree_depth_max
            + Uint4::SIZE // max_type3_signers
            + Uint2::SIZE // tex_repeat_times_max
            + Uint4::SIZE // tex_repeat_cells_max
            + Uint4::SIZE // tex_repeat_cells_max_per_tx
            + Uint8::SIZE // ast_snapshot_try_gas
            + Uint8::SIZE // type1_deprecated_after_height
            + Uint8::SIZE // fee_size_limit_after_height
            + Uint4::SIZE // max_fee_size_after_limit_height
            + Uint8::SIZE // tex_repeat_disabled_from_height
            + Uint8::SIZE // tex_repeat_disabled_until_height
            + self.gas_budget_lookup.len() * Uint4::SIZE
            + Uint1::SIZE // tx_gas_budget_cap_byte
            + Uint8::SIZE // initial_fee_purity_floor
            + Uint4::SIZE // reduction count
            + self.fee_purity_reductions.len() * (Uint8::SIZE * 2)
            + Uint8::SIZE // diamond_form_flag
            + Uint4::SIZE // tex_diamond_pay_max
            + Uint4::SIZE // tex_diamond_get_max
            + Uint4::SIZE // tex_diamond_get_max_per_tx
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint8::from(self.max_tx_size).encode_to(out);
        Uint8::from(self.max_fee).encode_to(out);
        Uint4::from(self.tx_actions_max).encode_to(out);
        Uint4::from(self.ast_tree_depth_max).encode_to(out);
        Uint4::from(self.max_type3_signers).encode_to(out);
        Uint2::from(self.tex_repeat_times_max).encode_to(out);
        Uint4::from(self.tex_repeat_cells_max).encode_to(out);
        Uint4::from(self.tex_repeat_cells_max_per_tx).encode_to(out);
        Uint8::from(self.ast_snapshot_try_gas as u64).encode_to(out);
        Uint8::from(self.type1_deprecated_after_height).encode_to(out);
        Uint8::from(self.fee_size_limit_after_height).encode_to(out);
        Uint4::from(self.max_fee_size_after_limit_height).encode_to(out);
        Uint8::from(self.tex_repeat_disabled_from_height).encode_to(out);
        Uint8::from(self.tex_repeat_disabled_until_height).encode_to(out);
        for v in &self.gas_budget_lookup {
            Uint4::from(*v).encode_to(out);
        }
        Uint1::from(self.tx_gas_budget_cap_byte).encode_to(out);
        Uint8::from(self.initial_fee_purity_floor).encode_to(out);
        Uint4::from(self.fee_purity_reductions.len() as u32).encode_to(out);
        for (h, f) in &self.fee_purity_reductions {
            Uint8::from(*h).encode_to(out);
            Uint8::from(*f).encode_to(out);
        }
        // E-T3 append-only tail: diamond-form flag + TEX diamond caps.
        Uint8::from(self.diamond_form_flag).encode_to(out);
        Uint4::from(self.tex_diamond_pay_max).encode_to(out);
        Uint4::from(self.tex_diamond_get_max).encode_to(out);
        Uint4::from(self.tex_diamond_get_max_per_tx).encode_to(out);
    }
}

impl<C: Copy> Decode<C> for ProtocolParams {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let max_tx_size: Uint8 = r.read()?;
        let max_fee: Uint8 = r.read()?;
        let tx_actions_max: Uint4 = r.read()?;
        let ast_tree_depth_max: Uint4 = r.read()?;
        let max_type3_signers: Uint4 = r.read()?;
        let tex_repeat_times_max: Uint2 = r.read()?;
        let tex_repeat_cells_max: Uint4 = r.read()?;
        let tex_repeat_cells_max_per_tx: Uint4 = r.read()?;
        let ast_snapshot_try_gas: Uint8 = r.read()?;
        let type1_deprecated_after_height: Uint8 = r.read()?;
        let fee_size_limit_after_height: Uint8 = r.read()?;
        let max_fee_size_after_limit_height: Uint4 = r.read()?;
        let tex_repeat_disabled_from_height: Uint8 = r.read()?;
        let tex_repeat_disabled_until_height: Uint8 = r.read()?;
        let mut gas_budget_lookup = [0u32; 256];
        for slot in gas_budget_lookup.iter_mut() {
            let v: Uint4 = r.read()?;
            *slot = v.uint();
        }
        let tx_gas_budget_cap_byte: Uint1 = r.read()?;
        let initial_fee_purity_floor: Uint8 = r.read()?;
        let reduction_count: Uint4 = r.read()?;
        let reduction_count = reduction_count.uint() as usize;
        if reduction_count > 4096 {
            return Err(errc(
                codes::INVALID_FORMAT,
                "protocol params fee purity reduction schedule is unreasonably long",
            ));
        }
        let mut fee_purity_reductions = Vec::with_capacity(reduction_count);
        for _ in 0..reduction_count {
            let h: Uint8 = r.read()?;
            let f: Uint8 = r.read()?;
            fee_purity_reductions.push((h.uint(), f.uint()));
        }
        // E-T3 append-only tail.
        let diamond_form_flag: Uint8 = r.read()?;
        let tex_diamond_pay_max: Uint4 = r.read()?;
        let tex_diamond_get_max: Uint4 = r.read()?;
        let tex_diamond_get_max_per_tx: Uint4 = r.read()?;
        Ok((
            ProtocolParams {
                max_tx_size: max_tx_size.uint(),
                max_fee: max_fee.uint(),
                tx_actions_max: tx_actions_max.uint(),
                ast_tree_depth_max: ast_tree_depth_max.uint(),
                max_type3_signers: max_type3_signers.uint(),
                tex_repeat_times_max: tex_repeat_times_max.uint(),
                tex_repeat_cells_max: tex_repeat_cells_max.uint(),
                tex_repeat_cells_max_per_tx: tex_repeat_cells_max_per_tx.uint(),
                ast_snapshot_try_gas: ast_snapshot_try_gas.uint() as i64,
                type1_deprecated_after_height: type1_deprecated_after_height.uint(),
                fee_size_limit_after_height: fee_size_limit_after_height.uint(),
                max_fee_size_after_limit_height: max_fee_size_after_limit_height.uint(),
                tex_repeat_disabled_from_height: tex_repeat_disabled_from_height.uint(),
                tex_repeat_disabled_until_height: tex_repeat_disabled_until_height.uint(),
                gas_budget_lookup,
                tx_gas_budget_cap_byte: tx_gas_budget_cap_byte.uint(),
                initial_fee_purity_floor: initial_fee_purity_floor.uint(),
                fee_purity_reductions,
                diamond_form_flag: diamond_form_flag.uint(),
                tex_diamond_pay_max: tex_diamond_pay_max.uint(),
                tex_diamond_get_max: tex_diamond_get_max.uint(),
                tex_diamond_get_max_per_tx: tex_diamond_get_max_per_tx.uint(),
            },
            r.used(),
        ))
    }
}
