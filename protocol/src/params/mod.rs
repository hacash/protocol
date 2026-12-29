//! Protocol limits and fee schedules. A chain installs [`ProtocolParams`]
//! in its parameter table. The executor reads that section explicitly and
//! returns `missing_param_section` if the chain has omitted it.

mod reward;

pub use reward::RewardTable;

mod codec;

use field::Amount;

use sys::Ret;

/// TEX settlement address (system address, no known private key); a protocol
/// constant kept here (not gated `execute`) so non-exec codecs can read it.
pub const SETTLEMENT_ADDR: field::Address = field::Address::from([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
]);

/// Chain pricing unit of the fee purity (u232 per billing byte). Old
/// `base::FEE_PRICING_UNIT`.
pub const FEE_PRICING_UNIT: u8 = field::UNIT_SHUO;

/// Gas settlement unit (u238). Pricing may be finer; every HAC amount written
/// to a balance by the settle path ceils to this unit.
pub const GAS_SETTLEMENT_UNIT: u8 = field::UNIT_238;

/// `10^(GAS_SETTLEMENT_UNIT - FEE_PRICING_UNIT)` = 1_000_000: one u238 equals
/// one million u232.
pub const SETTLEMENT_SCALE: u128 = 10u128.pow((GAS_SETTLEMENT_UNIT - FEE_PRICING_UNIT) as u32);

/// Gas budget vocabulary of the standard network: `gas_max` byte → budget
/// units (1.07 schedule, active from height 138). Old
/// `hacash_params::GAS_BUDGET_LOOKUP_1P07_FROM_138`.
pub const GAS_BUDGET_LOOKUP_1P07_FROM_138: [u32; 256] = [
    0, 147, 157, 169, 180, 193, 207, 221, 237, 253, 271, 290, 310, 332, 355, 380, 407, 435, 466,
    499, 534, 571, 611, 654, 699, 748, 801, 857, 917, 981, 1050, 1124, 1202, 1286, 1376, 1473,
    1576, 1686, 1804, 1931, 2066, 2211, 2365, 2531, 2708, 2898, 3101, 3318, 3550, 3799, 4065, 4349,
    4654, 4979, 5328, 5701, 6100, 6527, 6984, 7473, 7996, 8556, 9155, 9796, 10481, 11215, 12000,
    12840, 13739, 14701, 15730, 16831, 18009, 19270, 20619, 22062, 23607, 25259, 27027, 28919,
    30944, 33110, 35428, 37908, 40561, 43401, 46439, 49689, 53168, 56889, 60872, 65133, 69692,
    74571, 79791, 85376, 91352, 97747, 104589, 111911, 119744, 128126, 137095, 146692, 156961,
    167948, 179704, 192284, 205743, 220146, 235556, 252045, 269688, 288566, 308766, 330379, 353506,
    378251, 404729, 433060, 463374, 495811, 530517, 567654, 607389, 649907, 695400, 744078, 796164,
    851895, 911528, 975335, 1043608, 1116661, 1194827, 1278465, 1367958, 1463715, 1566175, 1675807,
    1793114, 1918632, 2052936, 2196642, 2350407, 2514935, 2690980, 2879349, 3080904, 3296567,
    3527327, 3774240, 4038436, 4321127, 4623606, 4947258, 5293566, 5664116, 6060604, 6484847,
    6938786, 7424501, 7944216, 8500311, 9095333, 9732006, 10413247, 11142174, 11922126, 12756675,
    13649643, 14605118, 15627476, 16721399, 17891897, 19144330, 20484433, 21918343, 23452627,
    25094311, 26850913, 28730477, 30741611, 32893523, 35196070, 37659795, 40295981, 43116699,
    46134868, 49364309, 52819811, 56517198, 60473402, 64706540, 69235998, 74082517, 79268294,
    84817074, 90754270, 97107068, 103904563, 111177883, 118960335, 127287558, 136197687, 145731525,
    155932732, 166848023, 178527385, 191024302, 204396003, 218703723, 234012984, 250393893,
    267921466, 286675968, 306743286, 328215316, 351190388, 375773715, 402077876, 430223327,
    460338960, 492562687, 527042075, 563935020, 603410472, 645649205, 690844649, 739203775,
    790948039, 846314402, 905556410, 968945359, 1036771534, 1109345541, 1186999729, 1270089710,
    1358995990, 1454125710, 1555914509, 1664828525, 1781366522, 1906062178, 2039486531, 2182250588,
    2335008129, 2498458698, 2673350807, 2860485364, 3060719339, 3274969693, 3504217571, 3749512802,
    4011978698, 4292817207,
];

/// Fee-purity floor schedule: `(activation_height, floor_u232)`, applied in
/// order, a later entry lowers the floor. Empty on the standard network.
pub const FEE_PURITY_REDUCTIONS: &[(u64, u64)] = &[];

/// Fee purity floor selected by the consensus schedule at `height` (u232 per
/// billing byte). Old `base::fee_purity_floor_at`.
pub fn fee_purity_floor_at(initial: u64, reductions: &[(u64, u64)], height: u64) -> u64 {
    let mut floor = initial;
    for &(activation, next) in reductions {
        if height >= activation && next < floor {
            floor = next;
        }
    }
    floor
}

/// Protocol execution limits and schedules. Each VM owns its execution
/// and code verification settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolParams {
    /// Encoded transaction size limit mirrored from MintParams (zero is unlimited).
    pub max_tx_size: u64,
    /// Maximum offered fee in zhu. `u64::MAX` disables the fee cap.
    pub max_fee: u64,
    /// Top-level action count cap (spec §8.6 step 1).
    pub tx_actions_max: u32,
    /// AST tree depth cap: the sum of container `depth_inc` along any root
    /// path (spec §4.4).
    pub ast_tree_depth_max: u32,
    /// Type-3 deterministic signer set cap (spec §8.6 step 1).
    pub max_type3_signers: u32,
    /// Per-action `TexCellRepeat` times ceiling (runtime check; decode is
    /// parameter-free).
    pub tex_repeat_times_max: u16,
    /// Per-action expanded `times × cells` ceiling.
    pub tex_repeat_cells_max: u32,
    /// Tx-wide `Σ times × cells` ceiling over repeat actions ONLY (kind 22
    /// cells are not counted; historical safety, old exec/tx.rs:13-21).
    pub tex_repeat_cells_max_per_tx: u32,
    /// Gas charged before every AST child run (spec §8.5).
    pub ast_snapshot_try_gas: i64,
    /// Last height that accepts type-1 transactions. Zero disables type 1.
    pub type1_deprecated_after_height: u64,
    /// Above this height the fee encoding may not exceed
    /// `max_fee_size_after_limit_height` bytes (old facts.rs).
    pub fee_size_limit_after_height: u64,
    /// The fee byte cap active above `fee_size_limit_after_height`.
    pub max_fee_size_after_limit_height: u32,
    /// `TexCellRepeat` (kind 23) is refused on `[from, until)` (old
    /// `base::tex_repeat_enabled_at`). Heights below `from` stay open.
    pub tex_repeat_disabled_from_height: u64,
    /// Upper bound (exclusive) of the refusal window.
    pub tex_repeat_disabled_until_height: u64,
    /// `gas_max` byte → budget units table (bytecode vocabulary).
    pub gas_budget_lookup: [u32; 256],
    /// Byte whose table row is the maximal fundable budget (99 on mainnet).
    pub tx_gas_budget_cap_byte: u8,
    /// Fee purity floor in the chain pricing unit (u232 per billing byte);
    /// 5×10¹⁰ ≡ the legacy 50,000 u238/byte on mainnet.
    pub initial_fee_purity_floor: u64,
    /// Height-gated floor reductions (same unit).
    pub fee_purity_reductions: Vec<(u64, u64)>,
    /// Consensus-flag MASK that enables named-diamond owned-list maintenance
    /// (old `hacash_params::ProtocolParams::diamond_form_flag`, mainnet 1 =
    /// bit 0). Diamond transfers consult `env.flags.0 & mask != 0`.
    pub diamond_form_flag: u64,
    /// Upper bound of the diamonds one `DiaPay` may commit (old
    /// `tex_diamond_pay_max`).
    pub tex_diamond_pay_max: u32,
    /// Upper bound of one `DiaGet` cell (old `tex_diamond_get_max`).
    pub tex_diamond_get_max: u32,
    /// Upper bound of the sum of every `DiaGet` in one transaction (old
    /// `tex_diamond_get_max_per_tx`).
    pub tex_diamond_get_max_per_tx: u32,
}

/// The standard-network inline values (old `hacash_params::MAINNET_PARAMS
/// .protocol`). Tests and dev chains may clone-and-tweak; consensus always
/// reads the caller-passed table (D12).
impl ProtocolParams {
    /// Decode the gas budget of a `gas_max` byte (old
    /// `ProtocolParams::decode_gas_budget`).
    pub fn decode_gas_budget(&self, byte: u8) -> i64 {
        self.gas_budget_lookup[byte as usize] as i64
    }

    /// The budget of the cap byte (old `tx_gas_budget_cap_byte` reads).
    pub fn cap_gas_budget(&self) -> i64 {
        self.decode_gas_budget(self.tx_gas_budget_cap_byte)
    }

    /// Effective type-3 budget, capped by both the byte and its decoded budget.
    pub fn effective_tx_gas_budget(&self, byte: u8) -> i64 {
        let byte = byte.min(self.tx_gas_budget_cap_byte);
        if byte == 0 {
            return 0;
        }
        self.decode_gas_budget(byte).min(self.cap_gas_budget())
    }

    /// True when kind-23 repeats are enabled at `height` (old
    /// `base::tex_repeat_enabled_at`): refused exactly on
    /// `[tex_repeat_disabled_from_height, tex_repeat_disabled_until_height)`.
    pub fn tex_repeat_enabled_at(&self, height: u64) -> bool {
        !(height >= self.tex_repeat_disabled_from_height
            && height < self.tex_repeat_disabled_until_height)
    }

    /// Fee purity floor at `height` (u232 per billing byte).
    pub fn floor_fee_purity_at(&self, height: u64) -> u64 {
        fee_purity_floor_at(
            self.initial_fee_purity_floor,
            &self.fee_purity_reductions,
            height,
        )
    }
}

/// Compatibility defaults for existing callers and protocol fixtures. These
/// values predate the chain profiles. In particular the type-1 cutoff is zero.
/// Production chains supply their own parameters through the parameter table.
/// A missing table section must still fail instead of falling back to Default.
impl Default for ProtocolParams {
    fn default() -> Self {
        ProtocolParams {
            max_tx_size: 16 * 1024,
            max_fee: u64::MAX,
            tx_actions_max: 200,
            ast_tree_depth_max: 6,
            max_type3_signers: 200,
            tex_repeat_times_max: 200,
            tex_repeat_cells_max: 1024,
            tex_repeat_cells_max_per_tx: 1024,
            ast_snapshot_try_gas: 40,
            type1_deprecated_after_height: 0,
            fee_size_limit_after_height: 200_000,
            max_fee_size_after_limit_height: 6,
            tex_repeat_disabled_from_height: 800_000,
            tex_repeat_disabled_until_height: 802_500,
            gas_budget_lookup: GAS_BUDGET_LOOKUP_1P07_FROM_138,
            tx_gas_budget_cap_byte: 99,
            initial_fee_purity_floor: 50_000_000_000,
            fee_purity_reductions: Vec::new(),
            diamond_form_flag: 1,
            tex_diamond_pay_max: 60_000,
            tex_diamond_get_max: 200,
            tex_diamond_get_max_per_tx: 10_000,
        }
    }
}

/// Ceil `cost × purity_fee / (purity_size × SETTLEMENT_SCALE)` into the gas
/// settlement unit (u238). Old `TxGasMeter::calc_burn_amount` core: pricing
/// stays in u232; a single division is exact because
/// `ceil(ceil(x)/m) == ceil(x/m)`.
pub fn calc_burn_amount_238(cost: i64, purity_fee: i128, purity_size: i128) -> Ret<Amount> {
    if cost <= 0 {
        return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas cost invalid"));
    }
    if purity_size <= 0 || purity_fee <= 0 {
        return Err(sys::Error::fault("tx gas price invalid"));
    }
    let num = (cost as i128)
        .checked_mul(purity_fee)
        .ok_or_else(|| sys::Error::fault("gas burn overflow"))?;
    let den = purity_size
        .checked_mul(SETTLEMENT_SCALE as i128)
        .ok_or_else(|| sys::Error::fault("gas burn overflow"))?;
    let burn_238 = num
        .checked_add(den - 1)
        .ok_or_else(|| sys::Error::fault("gas burn overflow"))?
        / den;
    if burn_238 <= 0 {
        return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas burn underflow"));
    }
    if burn_238 > u64::MAX as i128 {
        return Err(sys::Error::fault("gas burn overflow"));
    }
    Ok(Amount::unit238(burn_238 as u64))
}
