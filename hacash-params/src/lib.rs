#![forbid(unsafe_code)]

//! hacash-params: mainnet parameter VALUES only (CORE-TYPES wave, L5).
//!
//! This crate owns no logic and no defaults: it builds the "table A"
//! parameter profile (`protocol.params`, `mint.reward`) that chains assemble
//! into a caller-passed `base::params::ParamTable` (D12 — parameters are
//! data, never a fallback profile). It exists so the same-process multi-chain
//! test can hold two tables with different fee caps side by side; every other
//! crate builds its own values inline and does NOT depend on this crate
//! (dependency rules, contract section 14: no implicit default parameter
//! profiles).
//!
//! The values port the old standard-network profile
//! (`hacash-params/src/lib.rs` `MAINNET_PARAMS` in the read-only reference
//! tree) into the new `protocol::ProtocolParams` / `protocol::params::RewardTable`
//! sections. Fields whose mainnet value is not derivable from the old
//! profile carry a comment naming the source used instead.

use base::params::ParamTable;
use protocol::params::RewardTable;
pub use protocol::mainnet::params::{MAINNET_ASSET_RULES, MAINNET_DIAMOND_MINT_RULES, MAINNET_INSCRIPTION_RULES};
use protocol::ProtocolParams;

// --- CT0 inline parameter set (orchestrator contract, D12 values) ----------

/// Top-level action count cap (old `MAINNET_PARAMS.protocol.tx_actions_max`).
pub const TX_ACTIONS_MAX: u32 = 200;
/// AST tree depth cap (old `MAINNET_PARAMS.protocol.ast_tree_depth_max`).
pub const AST_TREE_DEPTH_MAX: u32 = 6;
/// Type-3 deterministic signer set cap (old `max_type3_signers`).
pub const MAX_TYPE3_SIGNERS: u32 = 200;
/// Per-action `TexCellRepeat` times ceiling (old `tex_repeat_times_max`).
pub const TEX_REPEAT_TIMES_MAX: u16 = 200;
/// Per-action expanded `times x cells` ceiling (old `tex_repeat_cells_max`).
pub const TEX_REPEAT_CELLS_MAX: u32 = 1024;
/// Tx-wide `times x cells` ceiling over repeat actions only
/// (old `tex_repeat_cells_max_per_tx`).
pub const TEX_REPEAT_CELLS_MAX_PER_TX: u32 = 1024;
/// Gas charged before every AST child run (old `ast_snapshot_try_gas`).
pub const AST_SNAPSHOT_TRY_GAS: i64 = 40;
/// Type-1 transactions are rejected above this height
/// (old `MAINNET_PARAMS.protocol.type1_deprecated_after_height`).
pub const TYPE1_DEPRECATED_AFTER_HEIGHT: u64 = 33_033;
/// Height at which a HAC self-transfer starts requiring a positive amount
/// and sufficient balance (old `base/src/ledger/operate.rs` self-transfer rule).
pub const HAC_SELF_TRANSFER_BALANCE_CHECK_FROM: u64 = 200_000;
/// `TexCellRepeat` refusal window `[from, until)` (old
/// `base/runtime/upgrade.rs` `TEX_REPEAT_DISABLE_{FROM,UNTIL}_HEIGHT`,
/// `[800_000, 802_500)` — E-T3 corrected the profile to the old constant).
pub const TEX_REPEAT_DISABLED_WINDOW: [u64; 2] = [800_000, 802_500];
/// Fitsh opcode refusal window `[from, until)` (old
/// `FITSH_OPCODES_DISABLE_{FROM,UNTIL}_HEIGHT`).
pub const FITSH_OPCODES_DISABLED_WINDOW: [u64; 2] = [800_000, 802_500];

/// Consensus-flag mask that enables named-diamond owned-list maintenance
/// (old `MAINNET_PARAMS.protocol.diamond_form_flag`).
pub const DIAMOND_FORM_FLAG: u64 = 1;
/// Upper bound of the diamonds one `DiaPay` may commit (old
/// `tex_diamond_pay_max`).
pub const TEX_DIAMOND_PAY_MAX: u32 = 60_000;
/// Upper bound of one `DiaGet` cell (old `tex_diamond_get_max`).
pub const TEX_DIAMOND_GET_MAX: u32 = 200;
/// Upper bound of the sum of every `DiaGet` in one transaction (old
/// `tex_diamond_get_max_per_tx`).
pub const TEX_DIAMOND_GET_MAX_PER_TX: u32 = 10_000;

// --- remaining mainnet protocol values (old MAINNET_PARAMS.protocol) --------

/// Maximum encoded transaction size. Source: old `MAINNET_PARAMS.mint
/// .max_tx_size` (16 KiB); the old `protocol` section carried no tx-size
/// field, and the new `ProtocolParams` default uses the same 16 KiB.
pub const MAX_TX_SIZE: u64 = 16 * 1024;
/// Maximum offered fee in zhu. Source: the old `MAINNET_PARAMS.protocol` section has
/// no fee-cap field; `protocol::ProtocolParams::default()` carries the
/// uncapped mainnet value `u64::MAX`.
pub const MAX_FEE: u64 = u64::MAX;
/// Fee encoding size limit activation height (old
/// `MAINNET_PARAMS.protocol.fee_size_limit_after_height`).
pub const FEE_SIZE_LIMIT_AFTER_HEIGHT: u64 = 200_000;
/// Fee byte cap active above [`FEE_SIZE_LIMIT_AFTER_HEIGHT`] (old
/// `MAINNET_PARAMS.protocol.max_fee_size_after_limit_height`).
pub const MAX_FEE_SIZE_AFTER_LIMIT_HEIGHT: u32 = 6;
/// `gas_max` byte whose budget row is the maximal fundable budget (old
/// `MAINNET_PARAMS.protocol.tx_gas_budget_cap_byte`).
pub const TX_GAS_BUDGET_CAP_BYTE: u8 = 99;
/// Fee purity floor in the chain pricing unit (old
/// `MAINNET_PARAMS.protocol.vm.initial_fee_purity_floor`,
/// 5 x 10^10 u232 = legacy 50,000 u238/byte).
pub const INITIAL_FEE_PURITY_FLOOR: u64 = 50_000_000_000;
/// Gas budget lookup table (old `GAS_BUDGET_LOOKUP_1P07_FROM_138`,
/// re-exported from `protocol` so the profile and the inline protocol default
/// share one table).
pub const GAS_BUDGET_LOOKUP_1P07_FROM_138: [u32; 256] = protocol::GAS_BUDGET_LOOKUP_1P07_FROM_138;

// --- HACD diamond mainnet rule gates (C8-DEFER resolution, values side) -----

/// Height/number gate above which `HacdMint` carries the custom-message hash
/// on the wire (old `MAINNET_PARAMS.mint_rules.diamond.custom_message_after`
/// = 20_000; the wire rule reads `number > gate`).
///
/// Mirrors `protocol::mainnet::consts::HACD_CUSTOM_MESSAGE_AFTER`, which carries the
/// same mainnet value.
pub const MAINNET_HACD_CUSTOM_MESSAGE_AFTER: u32 = protocol::mainnet::consts::HACD_CUSTOM_MESSAGE_AFTER;
/// Number gate above which a HACD mint settles at the live 90% burn tier
/// (old `MAINNET_PARAMS.mint_rules.diamond.burn_90_percent_after` = 30_000;
/// the `extra9` gate reads `number > gate`).
///
/// Mirrors `protocol::mainnet::consts::HACD_BURN_AFTER`, which carries the same
/// mainnet value.
pub const MAINNET_HACD_BURN_90_PERCENT_AFTER: u32 = protocol::mainnet::consts::HACD_BURN_AFTER;

// --- block reward schedule (old hacash-params) ------------------------------

/// Blocks per block-reward schedule step (old `BLOCK_REWARD_STEP_BLOCK`).
pub const BLOCK_REWARD_STEP_BLOCKS: u64 = 100_000;

/// Old `BLOCK_REWARD_SCHEDULE`: 66 reward steps (HAC per block, the value
/// `Amount::mei` consumes). Step `i` covers `[i * 100_000, (i+1) * 100_000)`;
/// beyond the last step the old lookup falls back to 1, which equals the last
/// entry, so the last step extends to `u64::MAX` in the reward table.
pub const BLOCK_REWARD_SCHEDULE: [u8; 66] = [
    1, 1, 2, 3, 5, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1,
];

/// Mainnet protocol parameters.
pub fn protocol_params() -> ProtocolParams {
    ProtocolParams {
        max_tx_size: MAX_TX_SIZE,
        max_fee: MAX_FEE,
        tx_actions_max: TX_ACTIONS_MAX,
        ast_tree_depth_max: AST_TREE_DEPTH_MAX,
        max_type3_signers: MAX_TYPE3_SIGNERS,
        tex_repeat_times_max: TEX_REPEAT_TIMES_MAX,
        tex_repeat_cells_max: TEX_REPEAT_CELLS_MAX,
        tex_repeat_cells_max_per_tx: TEX_REPEAT_CELLS_MAX_PER_TX,
        ast_snapshot_try_gas: AST_SNAPSHOT_TRY_GAS,
        type1_deprecated_after_height: TYPE1_DEPRECATED_AFTER_HEIGHT,
        fee_size_limit_after_height: FEE_SIZE_LIMIT_AFTER_HEIGHT,
        max_fee_size_after_limit_height: MAX_FEE_SIZE_AFTER_LIMIT_HEIGHT,
        tex_repeat_disabled_from_height: TEX_REPEAT_DISABLED_WINDOW[0],
        tex_repeat_disabled_until_height: TEX_REPEAT_DISABLED_WINDOW[1],
        gas_budget_lookup: GAS_BUDGET_LOOKUP_1P07_FROM_138,
        tx_gas_budget_cap_byte: TX_GAS_BUDGET_CAP_BYTE,
        initial_fee_purity_floor: INITIAL_FEE_PURITY_FLOOR,
        fee_purity_reductions: Vec::new(),
        diamond_form_flag: DIAMOND_FORM_FLAG,
        tex_diamond_pay_max: TEX_DIAMOND_PAY_MAX,
        tex_diamond_get_max: TEX_DIAMOND_GET_MAX,
        tex_diamond_get_max_per_tx: TEX_DIAMOND_GET_MAX_PER_TX,
    }
}

/// Mainnet block-reward schedule as a `RewardTable` section (66 steps, desc
/// by `from_height`, amounts are the mei integers `Amount::mei` consumes).
pub fn reward_table() -> RewardTable {
    let mut steps = Vec::with_capacity(BLOCK_REWARD_SCHEDULE.len());
    for (idx, reward) in BLOCK_REWARD_SCHEDULE.iter().enumerate().rev() {
        steps.push((idx as u64 * BLOCK_REWARD_STEP_BLOCKS, u64::from(*reward)));
    }
    RewardTable { steps }
}

/// Assemble the full table A profile: both sections under their contract
/// section names (`protocol.params`, `mint.reward`).
///
/// The returned table is caller-passed data (D12): consumers read sections
/// with `ParamTable::get::<T>` and a missing section stays a hard error.
pub fn table_a() -> ParamTable {
    let mut table = ParamTable::new();
    put_all(&mut table, protocol_params());
    table
}

/// Table A with the `max_fee` cap replaced by `fee_cap`; every other value
/// is identical to [`table_a`]. Used to prove in one process that tx
/// construction reads parameters at runtime (D12): the same builder accepts
/// a fee under one cap and rejects it under the other.
pub fn table_a_fee_variant(fee_cap: u64) -> ParamTable {
    let mut params = protocol_params();
    params.max_fee = fee_cap;
    let mut table = ParamTable::new();
    put_all(&mut table, params);
    table
}

/// Put the two sections into a freshly created table. A fresh `ParamTable`
/// cannot hold duplicate section names, so registration cannot fail here.
fn put_all(table: &mut ParamTable, params: ProtocolParams) {
    table
        .put(params)
        .expect("fresh table: no duplicate protocol.params");
    table
        .put(reward_table())
        .expect("fresh table: no duplicate mint.reward");
}

#[cfg(test)]
mod tests {
    use super::*;
    use sys::codes;

    /// `table_a` carries the pinned CT0 inline values and the old mainnet
    /// protocol numbers under the `protocol.params` section name.
    #[test]
    fn table_a_params_are_readable() {
        let table = table_a();
        let params = table
            .get::<ProtocolParams>()
            .expect("protocol.params present");
        let want = protocol_params();
        assert_eq!(params, want);
        assert_eq!(params.max_tx_size, 16 * 1024);
        assert_eq!(params.max_fee, u64::MAX);
        assert_eq!(params.tx_actions_max, 200);
        assert_eq!(params.ast_tree_depth_max, 6);
        assert_eq!(params.max_type3_signers, 200);
        assert_eq!(params.tex_repeat_times_max, 200);
        assert_eq!(params.tex_repeat_cells_max, 1024);
        assert_eq!(params.tex_repeat_cells_max_per_tx, 1024);
        assert_eq!(params.ast_snapshot_try_gas, 40);
        assert_eq!(params.type1_deprecated_after_height, 33_033);
        assert_eq!(params.fee_size_limit_after_height, 200_000);
        assert_eq!(params.max_fee_size_after_limit_height, 6);
        assert_eq!(params.tex_repeat_disabled_from_height, 800_000);
        assert_eq!(params.tex_repeat_disabled_until_height, 802_500);
        assert_eq!(params.diamond_form_flag, 1);
        assert_eq!(params.tex_diamond_pay_max, 60_000);
        assert_eq!(params.tex_diamond_get_max, 200);
        assert_eq!(params.tex_diamond_get_max_per_tx, 10_000);
        assert_eq!(params.gas_budget_lookup, GAS_BUDGET_LOOKUP_1P07_FROM_138);
        assert_eq!(params.decode_gas_budget(99), 111_911);
        assert_eq!(params.tx_gas_budget_cap_byte, 99);
        assert_eq!(params.initial_fee_purity_floor, 50_000_000_000);
        assert!(params.fee_purity_reductions.is_empty());
    }

    /// The CT0 inline set is pinned as named consts (exact values).
    #[test]
    fn pinned_constants_match_contract() {
        assert_eq!(TX_ACTIONS_MAX, 200);
        assert_eq!(AST_TREE_DEPTH_MAX, 6);
        assert_eq!(MAX_TYPE3_SIGNERS, 200);
        assert_eq!(TEX_REPEAT_TIMES_MAX, 200);
        assert_eq!(TEX_REPEAT_CELLS_MAX_PER_TX, 1024);
        assert_eq!(AST_SNAPSHOT_TRY_GAS, 40);
        assert_eq!(TYPE1_DEPRECATED_AFTER_HEIGHT, 33_033);
        assert_eq!(TEX_REPEAT_DISABLED_WINDOW, [800_000, 802_500]);
        assert_eq!(FITSH_OPCODES_DISABLED_WINDOW, [800_000, 802_500]);
        assert_eq!(DIAMOND_FORM_FLAG, 1);
        assert_eq!(TEX_DIAMOND_PAY_MAX, 60_000);
        assert_eq!(TEX_DIAMOND_GET_MAX, 200);
        assert_eq!(TEX_DIAMOND_GET_MAX_PER_TX, 10_000);
        assert_eq!(MAINNET_HACD_CUSTOM_MESSAGE_AFTER, 20_000);
        assert_eq!(MAINNET_HACD_BURN_90_PERCENT_AFTER, 30_000);
        // TEX refusal window semantics through the protocol params helper.
        let p = protocol_params();
        assert!(p.tex_repeat_enabled_at(799_999));
        assert!(!p.tex_repeat_enabled_at(800_000));
        assert!(!p.tex_repeat_enabled_at(802_499));
        assert!(p.tex_repeat_enabled_at(802_500));
    }

    /// The reward table ports the old 66-entry schedule: step 100_000 blocks,
    /// descending from_height order, the last entry (1 HAC) extending to the
    /// top, matching the old `unwrap_or(1)` tail rule.
    #[test]
    fn reward_table_ports_the_66_step_schedule() {
        let table = reward_table();
        assert_eq!(table.steps.len(), 66);
        assert_eq!(BLOCK_REWARD_SCHEDULE.len(), 66);
        for pair in table.steps.windows(2) {
            assert!(pair[0].0 > pair[1].0, "steps sorted desc by from_height");
        }
        assert_eq!(table.steps.first().copied(), Some((6_500_000, 1)));
        assert_eq!(table.steps.last().copied(), Some((0, 1)));
        assert_eq!(table.reward_at(0).unwrap(), 1);
        assert_eq!(table.reward_at(199_999).unwrap(), 1);
        assert_eq!(table.reward_at(200_000).unwrap(), 2);
        assert_eq!(table.reward_at(300_000).unwrap(), 3);
        assert_eq!(table.reward_at(500_000).unwrap(), 8);
        assert_eq!(table.reward_at(1_600_000).unwrap(), 5);
        assert_eq!(table.reward_at(2_600_000).unwrap(), 3);
        assert_eq!(table.reward_at(3_700_000).unwrap(), 2);
        assert_eq!(table.reward_at(4_600_000).unwrap(), 1);
        assert_eq!(table.reward_at(6_500_000).unwrap(), 1);
        assert_eq!(table.reward_at(u64::MAX).unwrap(), 1);
        // Each step value agrees with the schedule index.
        for (idx, &want) in BLOCK_REWARD_SCHEDULE.iter().enumerate() {
            let from = idx as u64 * BLOCK_REWARD_STEP_BLOCKS;
            assert_eq!(table.reward_at(from).unwrap(), u64::from(want));
        }
    }

    /// Both sections decode back out of the serialized table with the right
    /// values: the whole table is chain-spec data (D12).
    #[test]
    fn encode_all_decode_all_roundtrip() {
        let table = table_a();
        assert_eq!(
            table.section_names(),
            vec!["mint.reward", "protocol.params"],
            "both sections, sorted by name"
        );

        let bytes = table.encode_all();
        let back = ParamTable::decode_all(&bytes).expect("roundtrip decode");
        assert_eq!(back.section_names(), table.section_names());

        let params = back.get::<ProtocolParams>().expect("params section");
        assert_eq!(params, protocol_params());

        let reward = back.get::<RewardTable>().expect("reward section");
        assert_eq!(reward.steps, reward_table().steps);
    }

    /// The fee variant differs from table A ONLY in `max_fee`; the same
    /// process holds both tables side by side (same-process multi-chain
    /// test path, contract section 6).
    #[test]
    fn fee_variant_overrides_only_max_fee() {
        let a = table_a().get::<ProtocolParams>().expect("table A params");
        let variant = table_a_fee_variant(777)
            .get::<ProtocolParams>()
            .expect("variant params");

        assert_eq!(variant.max_fee, 777);
        assert_ne!(
            variant.max_fee, a.max_fee,
            "the two tables differ in max_fee"
        );
        assert_eq!(variant.max_tx_size, a.max_tx_size, "tx cap unchanged");

        // The reward section is identical in both tables.
        let ra = table_a().get::<RewardTable>().expect("table A reward");
        let rv = table_a_fee_variant(777)
            .get::<RewardTable>()
            .expect("variant reward");
        assert_eq!(ra.steps, rv.steps);
    }

    /// Sections decode into the RIGHT types under the section-name-keyed
    /// table: `mint.reward` really yields a `RewardTable` (readable through
    /// its own API), not bytes guessed into another shape.
    #[test]
    fn sections_decode_into_the_right_types() {
        let table = table_a();
        let reward = table.get::<RewardTable>().expect("mint.reward present");
        assert_eq!(reward.steps.len(), 66);
        assert_eq!(reward.reward_at(0).expect("step covers height 0"), 1);
        assert_eq!(reward.reward_at(200_000).expect("second step"), 2);
    }

    /// A table without a section errors with `missing_param_section` —
    /// never a default and never a fallback (D12). Partial tables fail only
    /// for the sections they actually lack.
    #[test]
    fn missing_section_is_an_error() {
        let empty = ParamTable::new();
        let e = empty.get::<ProtocolParams>().unwrap_err();
        assert!(e.is(codes::MISSING_PARAM_SECTION), "got {:?}", e);
        assert!(empty
            .get::<RewardTable>()
            .unwrap_err()
            .is(codes::MISSING_PARAM_SECTION));

        // A table holding only the mint section does NOT fall back for the
        // absent protocol section.
        let mut mint_only = ParamTable::new();
        mint_only.put(reward_table()).expect("fresh table");
        assert!(mint_only
            .get::<ProtocolParams>()
            .unwrap_err()
            .is(codes::MISSING_PARAM_SECTION));
        assert!(
            mint_only.get::<RewardTable>().is_ok(),
            "present section still reads"
        );
    }
}
