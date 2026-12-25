//! Mainnet contract VM request payloads and storage-fee accounting.
//! The transient state keys match the original block discount accounting.

use crate::params::{ParamSection, ParamTable};
use crate::state::{StateLayer, StateRead};
use crate::tx_view::TxView;
use field::{Amount, Address, Cursor, Decode, Encode, Uint12, Uint1, Uint8, UNIT_238};
use sys::{codes, errc, Error, Rerr, Ret};

/// Transient block-overlay key holding `B_start` (old
/// `BLOCK_BUDGET_START_KEY`; never persisted, deleted at settlement).
pub const BLOCK_BUDGET_START_KEY: &[u8] = b"_contract_storage_budget_start";
/// Transient block-overlay key holding `D` (old `BLOCK_BUDGET_USED_KEY`).
pub const BLOCK_BUDGET_USED_KEY: &[u8] = b"_contract_storage_budget_used";

/// Caller-passed discount parameters (the decoded `contract_storage_fee`
/// param section: the values mainnet registers from the old
/// hacash-params profile). An empty schedule disables the mechanism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractDiscountEnv {
    /// `T`: target fill period in blocks (mainnet v1: 1000).
    pub target_capacity_blocks: u64,
    /// `N`: linear curve steps (mainnet v1: 1000).
    pub curve_steps: u64,
    /// `P_min`: discount floor in periods (mainnet v1: 10).
    pub period_floor: u64,
    /// `K_max`: per-block cap on discount-consumed billed bytes (mainnet
    /// v1: 16384).
    pub max_block_discount_bytes: u64,
}

/// Caller-passed contract storage fee environment for one deploy/update
/// (old `services.vm_params()` slice the exec path actually reads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractStorageFeeEnv {
    /// `P_max` — the full price in periods (old
    /// `contract_store_perm_periods`, mainnet 10_000).
    pub perm_periods_max: u64,
    /// Fee purity floor at the executing height (u232 per billing byte;
    /// mainnet 5×10¹⁰).
    pub fee_purity_floor: u64,
    /// `Some` = the discount mechanism is ACTIVE (non-empty schedule);
    /// `None` = the legacy fixed-price rule.
    pub discount: Option<ContractDiscountEnv>,
}

impl ContractStorageFeeEnv {
    /// Read the fee purity and storage discount profiles for this entry.
    pub fn from_view(view: &dyn TxView) -> Ret<(Self, u64)> {
        let height = view.env().height;
        let purity = view.params().get_shared::<VmFeePurityParams>()?.floor_at(height);
        let storage = view.params().get_shared::<ContractStorageFeeParams>()?;
        let mut env = storage.to_env(height);
        env.fee_purity_floor = purity;
        Ok((env, storage.active_rate(height).unwrap_or(0)))
    }

    /// The mechanism is active iff the discount parameters are present.
    pub fn is_active(&self) -> bool {
        self.discount.is_some()
    }
}

/// The block-level snapshot every contract storage fee in the block reads
/// (old section 4.2): `B_start` frozen at block start, `D` aggregated
/// through tx-layer commits, `K = min(B_start, K_max)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractStorageBlockSnapshot {
    pub remaining_start: u128,
    pub used_discount: u128,
    pub capacity: u128,
    pub quota: u128,
}

impl ContractStorageBlockSnapshot {
    /// Quota still grantable in this block: `K - D`.
    pub fn remaining_quota(&self) -> u128 {
        self.quota.saturating_sub(self.used_discount)
    }
}

fn capacity_for_rate(target_capacity_blocks: u64, rate: u64) -> u128 {
    u128::from(rate) * u128::from(target_capacity_blocks)
}

fn discount_quota(remaining_bytes: u128, max_block_discount_bytes: u64) -> u128 {
    remaining_bytes.min(u128::from(max_block_discount_bytes))
}

/// Derived capacity ceiling `C = T × R` (old `capacity_at`; `R` is the
/// active schedule rate the caller resolved).
pub fn discount_capacity(env: &ContractDiscountEnv, rate: u64) -> Ret<u128> {
    Ok(capacity_for_rate(env.target_capacity_blocks, rate))
}

fn calculate_discount_periods(
    curve_steps: u64,
    period_floor: u64,
    remaining_bytes: u128,
    capacity_bytes: u128,
    max_periods: u64,
) -> Ret<u64> {
    if capacity_bytes == 0 {
        return Err(errc(codes::INVALID_FORMAT, "contract storage capacity is zero"));
    }
    let used = capacity_bytes.saturating_sub(remaining_bytes);
    let steps = u128::from(curve_steps);
    let step = if used == 0 {
        1
    } else {
        let numer = used.checked_mul(steps).ok_or_else(|| {
            errc(codes::INVALID_FORMAT, "contract storage price curve overflow")
        })?;
        numer.div_ceil(capacity_bytes).min(steps)
    };
    let periods = u128::from(period_floor) * step;
    if periods > u128::from(max_periods) {
        return Err(errc(
            codes::INVALID_FORMAT,
            format!(
                "contract storage curve exceeds full price: periods {periods} > P_max {max_periods}"
            ),
        ));
    }
    Ok(periods as u64)
}

/// Linear integer price curve (old section 3.3).
/// `used = C - B; step = clamp(ceil(N × used / C), 1, N); periods = P_min × step`.
pub fn discount_periods(
    env: &ContractDiscountEnv,
    remaining_bytes: u128,
    capacity_bytes: u128,
    max_periods: u64,
) -> Ret<u64> {
    calculate_discount_periods(
        env.curve_steps,
        env.period_floor,
        remaining_bytes,
        capacity_bytes,
        max_periods,
    )
}

/// Minimum on-chain `protocol_cost` for `charge_bytes` stored `periods`
/// times (old `calc_contract_protocol_cost_min_with_periods`): pricing in
/// u232 then ceiled to the u238 settlement unit.
pub fn contract_protocol_cost_min(
    fee_purity: u64,
    charge_bytes: usize,
    periods: u64,
) -> Ret<Amount> {
    if charge_bytes == 0 {
        return Ok(Amount::zero());
    }
    let periods = periods as u128;
    let purity = fee_purity as u128;
    if periods == 0 || purity == 0 {
        return Err(errc(
            codes::INVALID_FORMAT,
            format!(
                "contract protocol fee calculate failed: periods={} fee_purity={}",
                periods, purity
            ),
        ));
    }
    let bytes = charge_bytes as u128;
    let need = purity
        .checked_mul(bytes)
        .ok_or_else(|| errc(codes::INVALID_FORMAT, "contract protocol fee overflow (purity*bytes)"))?
        .checked_mul(periods)
        .ok_or_else(|| {
            errc(codes::INVALID_FORMAT, "contract protocol fee overflow (*periods)")
        })?;
    // Ceil to the gas settlement unit (u238): one u238 = 10^6 u232.
    const SCALE: u128 = 1_000_000;
    let units = need.div_ceil(SCALE);
    Ok(Amount::coin_u128(units, UNIT_238))
}

fn read_u128_transient(read: &dyn StateRead, key: &[u8]) -> Ret<Option<u128>> {
    match read.get(key)? {
        None => Ok(None),
        Some(raw) => {
            let (v, used) = Uint12::decode(&raw).map_err(|e| {
                errc(
                    codes::STATE_DECODE_FAILED,
                    format!(
                        "transient budget key {} failed decode: {}",
                        String::from_utf8_lossy(key),
                        e.msg
                    ),
                )
            })?;
            if used != raw.len() {
                return Err(errc(
                    codes::STATE_DECODE_FAILED,
                    "transient budget value has trailing bytes",
                ));
            }
            Ok(Some(v.uint()))
        }
    }
}

fn write_u128_transient(layer: &mut dyn StateLayer, key: &[u8], value: u128) -> Ret<()> {
    let encoded = Uint12::from_checked(value).ok_or_else(|| {
        errc(
            codes::STATE_DECODE_FAILED,
            format!("transient value {value} overflows Uint12"),
        )
    })?;
    layer.set(key, encoded.encode());
    Ok(())
}

/// Read the live block snapshot from the current execution layer (old
/// `read_block_contract_storage_snapshot`). `rate` is the active schedule
/// rate at the executing height. A missing transient snapshot while active
/// is a fatal lifecycle error (the engine installs the keys at block start).
pub fn read_block_contract_storage_snapshot(
    read: &dyn StateRead,
    env: &ContractStorageFeeEnv,
    discount: &ContractDiscountEnv,
    rate: u64,
) -> Ret<Option<ContractStorageBlockSnapshot>> {
    if !env.is_active() {
        return Ok(None);
    }
    let capacity = discount_capacity(discount, rate)?;
    let start = read_u128_transient(read, BLOCK_BUDGET_START_KEY)?.ok_or_else(|| {
        errc(codes::STATE_DECODE_FAILED, "block budget snapshot missing while active")
    })?;
    let quota = discount_quota(start, discount.max_block_discount_bytes);
    if start > capacity {
        return Err(errc(
            codes::STATE_DECODE_FAILED,
            format!("block budget start {start} exceeds capacity {capacity}"),
        ));
    }
    let used = read_u128_transient(read, BLOCK_BUDGET_USED_KEY)?.ok_or_else(|| {
        errc(codes::STATE_DECODE_FAILED, "block budget used key missing while active")
    })?;
    if used > quota {
        return Err(errc(
            codes::STATE_DECODE_FAILED,
            format!("block discount usage {used} exceeds quota {quota}"),
        ));
    }
    Ok(Some(ContractStorageBlockSnapshot {
        remaining_start: start,
        used_discount: used,
        capacity,
        quota,
    }))
}

/// Consume `charge_bytes` of block discount quota for one whole
/// transaction (old section 4.3 step 4, all-or-nothing; the write lands on
/// the calling tx layer so a tx rollback removes it).
pub fn consume_block_contract_storage_discount(
    layer: &mut dyn StateLayer,
    snapshot: &ContractStorageBlockSnapshot,
    charge_bytes: usize,
) -> Ret<()> {
    let charge = charge_bytes as u128;
    let remaining_quota = snapshot.remaining_quota();
    if charge > remaining_quota {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "contract storage discount quota exhausted: tx needs {charge} bytes, block has {remaining_quota} left (quota {}, used {})",
                snapshot.quota, snapshot.used_discount
            ),
        ));
    }
    let used = snapshot
        .used_discount
        .checked_add(charge)
        .ok_or_else(|| errc(codes::STATE_DECODE_FAILED, "block discount usage overflow"))?;
    write_u128_transient(layer, BLOCK_BUDGET_USED_KEY, used)
}

/// Deploy fee-charge overhead (old `CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES`,
/// 64): the deploy fee boundary bills `contract.size() + this` bytes.
pub const CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES: usize = 64;

// ---------------------------------------------------------------------------
// The legs seam
// ---------------------------------------------------------------------------

/// Deploy leg payload (old `ContractDeploy` execute inputs).
#[derive(Clone, Debug)]
pub struct ContractDeployLeg {
    /// Contract address to install at (old
    /// `ContractAddress::calculate(main, nonce)`, derived by the caller).
    pub address: Address,
    pub protocol_cost: Amount,
    pub nonce: field::Uint4,
    pub construct_argv: Vec<u8>,
    pub contract: vmwire::rt::ContractSto,
}

/// Update leg payload (old `ContractUpdate` execute inputs).
#[derive(Clone, Debug)]
pub struct ContractUpdateLeg {
    pub protocol_cost: Amount,
    /// The CONTRACT address (old `ContractAddress::from_addr`).
    pub address: Address,
    pub edit: vmwire::rt::ContractEdit,
}

/// Main-call leg payload (old `ContractMainCall` execute inputs).
#[derive(Clone, Debug)]
pub struct ContractMainCallLeg {
    /// The raw `codeconf` byte (validated by the leg).
    pub codeconf: u8,
    pub codes: Vec<u8>,
}

/// P2SH prove leg payload (old `P2SHScriptProve` execute inputs).
#[derive(Clone, Debug)]
pub struct P2shProveLeg {
    pub argvkey: Vec<u8>,
    pub adrlibs: vmwire::rt::ContractAddrListW1,
    pub codeconf: u8,
    pub lockbox: Vec<u8>,
    pub merkels: vmwire::rt::MerkelStuffs,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disc() -> ContractDiscountEnv {
        ContractDiscountEnv {
            target_capacity_blocks: 1_000,
            curve_steps: 1_000,
            period_floor: 10,
            max_block_discount_bytes: 16 * 1024,
        }
    }

    #[test]
    fn storage_fee_wire_and_schedule_boundaries() {
        const RAW: &[u8] = &[
            1, // version
            0, 0, 0, 0, 0, 0, 3, 232, // target capacity blocks
            0, 0, 0, 0, 0, 0, 3, 232, // curve steps
            0, 0, 0, 0, 0, 0, 0, 10, // period floor
            0, 0, 0, 0, 0, 0, 64, 0, // block discount quota
            0, 0, 0, 0, 0, 0, 39, 16, // full price
            0, 0, 0, 2, // entries
            0, 0, 0, 0, 0, 0, 3, 232, // first height (1000)
            0, 0, 0, 0, 0, 0, 0, 5, // first rate
            0, 0, 0, 0, 0, 0, 7, 208, // second height (2000)
            0, 0, 0, 0, 0, 0, 0, 9, // second rate
        ];
        let (params, consumed) = ContractStorageFeeParams::decode(RAW).unwrap();
        assert_eq!(consumed, RAW.len());
        assert_eq!(params.encode(), RAW);
        assert!(params.validate().is_ok());
        assert!(ContractStorageFeeParams::decode(&RAW[..RAW.len() - 1])
            .unwrap_err()
            .is(codes::INVALID_FORMAT));
        for (height, rate) in [(0, 5), (999, 5), (1000, 5), (1999, 5), (2000, 9), (2001, 9)] {
            assert!(params.is_active_at(height));
            assert_eq!(params.active_rate(height), Some(rate));
            assert_eq!(params.capacity_at(height).unwrap(), u128::from(rate) * 1000);
            assert_eq!(params.to_env(height).discount, Some(disc()));
        }
    }

    #[test]
    fn discount_curve_rejects_invalid_capacity_overflow_and_price() {
        let env = disc();
        for (remaining, capacity, max_periods, message) in [
            (0, 0, 10_000, "capacity is zero"),
            (0, u128::MAX, 10_000, "price curve overflow"),
            (0, 1_000, 100, "curve exceeds full price"),
        ] {
            let error = discount_periods(&env, remaining, capacity, max_periods).unwrap_err();
            assert!(error.is(codes::INVALID_FORMAT));
            assert!(error.msg.contains(message));
        }
        assert_eq!(
            capacity_for_rate(u64::MAX, u64::MAX),
            u128::from(u64::MAX).pow(2)
        );
    }

    /// The §3.4 fee vector: a 10,000-byte deploy at the 5×10¹⁰ u232/byte
    /// floor prices at the design-note HAC values across the period rows.
    #[test]
    fn ten_kb_fee_vector_matches_design_notes() {
        let purity = 50_000_000_000u64;
        let table: [(u64, u128); 5] = [
            (10, 5_000_000_000_000_000),
            (1_000, 500_000_000_000_000_000),
            (5_000, 2_500_000_000_000_000_000),
            (9_000, 4_500_000_000_000_000_000),
            (10_000, 5_000_000_000_000_000_000),
        ];
        for (periods, expected_u232) in table {
            let min = contract_protocol_cost_min(purity, 10_000, periods).unwrap();
            // The Amount is in u238 units; one u238 = 10^6 u232 and the
            // table rows are exact multiples.
            assert_eq!(
                min.to_unit_u128_exact(field::UNIT_SHUO).unwrap(),
                expected_u232,
                "10 KB fee vector at periods {periods}"
            );
        }
        let disc = contract_protocol_cost_min(purity, 10_000, 10)
            .unwrap()
            .to_unit_u128_exact(field::UNIT_SHUO)
            .unwrap();
        let full = contract_protocol_cost_min(purity, 10_000, 10_000)
            .unwrap()
            .to_unit_u128_exact(field::UNIT_SHUO)
            .unwrap();
        assert_eq!(disc * 1000, full);
    }

    /// The curve: an empty bucket is the floor (10 periods); a full bucket
    /// is P_max; the steps are linear.
    #[test]
    fn discount_curve_steps() {
        let env = disc();
        let capacity = discount_capacity(&env, 1_000).unwrap();
        assert_eq!(capacity, 1_000_000);
        assert_eq!(discount_periods(&env, capacity, capacity, 10_000).unwrap(), 10);
        assert_eq!(discount_periods(&env, 0, capacity, 10_000).unwrap(), 10_000);
        // Half-used: ceil(1000 × 500000 / 1000000) = 500 steps → 5000.
        assert_eq!(
            discount_periods(&env, capacity / 2, capacity, 10_000).unwrap(),
            5_000
        );
        // Over the ceiling refuses.
        assert!(discount_periods(&env, 0, capacity, 9_999).is_err());
    }

    /// Snapshot read/consume: quota = min(B_start, K_max), consumption
    /// accumulates, over-quota refuses without writing.
    /// A minimal writable layer for the tests (MemState is read-only).
    struct TestLayer {
        map: std::collections::HashMap<Vec<u8>, Vec<u8>>,
    }

    impl TestLayer {
        fn new() -> Self {
            TestLayer {
                map: std::collections::HashMap::new(),
            }
        }
    }

    impl crate::state::StateRead for TestLayer {
        fn get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
            Ok(self.map.get(key).cloned())
        }
    }

    impl crate::state::StateLayer for TestLayer {
        fn set(&mut self, key: &[u8], val: Vec<u8>) {
            self.map.insert(key.to_vec(), val);
        }
        fn del(&mut self, key: &[u8]) {
            self.map.remove(key);
        }
    }

    #[test]
    fn snapshot_read_and_consume() {
        let env = ContractStorageFeeEnv {
            perm_periods_max: 10_000,
            fee_purity_floor: 50_000_000_000,
            discount: Some(disc()),
        };
        let mut layer = TestLayer::new();
        write_u128_transient(&mut layer, BLOCK_BUDGET_START_KEY, 20_000).unwrap();
        write_u128_transient(&mut layer, BLOCK_BUDGET_USED_KEY, 0).unwrap();
        let snap = read_block_contract_storage_snapshot(&layer, &env, &disc(), 1_000)
            .unwrap()
            .unwrap();
        assert_eq!(snap.quota, 16_384, "quota clamps to K_max");
        assert_eq!(snap.remaining_quota(), 16_384);
        consume_block_contract_storage_discount(&mut layer, &snap, 100).unwrap();
        let snap2 = read_block_contract_storage_snapshot(&layer, &env, &disc(), 1_000)
            .unwrap()
            .unwrap();
        assert_eq!(snap2.used_discount, 100);
        assert_eq!(snap2.remaining_quota(), 16_284);
        // Over-quota refuses and writes nothing.
        assert!(consume_block_contract_storage_discount(&mut layer, &snap2, 100_000).is_err());
        let snap3 = read_block_contract_storage_snapshot(&layer, &env, &disc(), 1_000)
            .unwrap()
            .unwrap();
        assert_eq!(snap3.used_discount, 100);
        // Inactive env reads None.
        let mut off = env.clone();
        off.discount = None;
        assert!(read_block_contract_storage_snapshot(&layer, &off, &disc(), 1_000)
            .unwrap()
            .is_none());
    }

    #[test]
    fn missing_or_invalid_active_budget_is_fatal() {
        let discount = disc();
        let env = ContractStorageFeeEnv {
            perm_periods_max: 10_000,
            fee_purity_floor: 50_000_000_000,
            discount: Some(discount.clone()),
        };
        let assert_fatal = |layer: &TestLayer, diagnostic: &str| {
            let err = read_block_contract_storage_snapshot(layer, &env, &discount, 1_000)
                .unwrap_err();
            assert!(err.is_fatal(), "{err:?}");
            assert!(err.msg.contains(diagnostic), "{err:?}");
        };
        let mut layer = TestLayer::new();
        assert_fatal(&layer, "snapshot missing");

        layer.set(BLOCK_BUDGET_START_KEY, vec![0]);
        assert_fatal(&layer, "failed decode");

        write_u128_transient(&mut layer, BLOCK_BUDGET_START_KEY, 1_000_001).unwrap();
        assert_fatal(&layer, "exceeds capacity");

        write_u128_transient(&mut layer, BLOCK_BUDGET_START_KEY, 1_000).unwrap();
        assert_fatal(&layer, "used key missing");

        write_u128_transient(&mut layer, BLOCK_BUDGET_USED_KEY, 1_001).unwrap();
        assert_fatal(&layer, "exceeds quota");
    }
}

// ---------------------------------------------------------------------------
// The kit parameter sections the action bodies read (E-T5b)
// ---------------------------------------------------------------------------

/// Rule identifier of the linear limited-capacity storage discount curve.
pub const CONTRACT_STORAGE_RULE_V1: u8 = 1;

/// Optional per-operation storage fee allowances, in bytes.
/// Wire format: two big-endian u64 values, deploy followed by update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContractStorageFreeBytes {
    pub deploy: u64,
    pub update: u64,
}

impl ParamSection for ContractStorageFreeBytes {
    const SECTION_NAME: &'static str = "contract_storage_free_bytes";
}

impl Encode for ContractStorageFreeBytes {
    fn size(&self) -> usize {
        2 * Uint8::SIZE
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint8::from(self.deploy).encode_to(out);
        Uint8::from(self.update).encode_to(out);
    }
}

impl Decode for ContractStorageFreeBytes {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut cursor = Cursor::new(buf);
        let deploy: Uint8 = cursor.read()?;
        let update: Uint8 = cursor.read()?;
        Ok((
            Self {
                deploy: deploy.uint(),
                update: update.uint(),
            },
            cursor.used(),
        ))
    }
}

#[derive(Clone, Copy)]
pub enum ContractStorageOperation {
    Deploy,
    Update,
}

impl ContractStorageFreeBytes {
    pub fn read(params: &ParamTable) -> Ret<Self> {
        if params.has(Self::SECTION_NAME) {
            Ok(*params.get_shared::<Self>()?)
        } else {
            Ok(Self::default())
        }
    }

    pub fn billed_bytes(self, operation: ContractStorageOperation, raw_bytes: usize) -> usize {
        let free = match operation {
            ContractStorageOperation::Deploy => self.deploy,
            ContractStorageOperation::Update => self.update,
        };
        raw_bytes.saturating_sub(usize::try_from(free).unwrap_or(usize::MAX))
    }
}

/// The `contract_storage_fee` param section shared by execution and fee quoting.
/// `[rule_version u8][5×u64 BE: T, N, P_min, K_max, P_max][u32 BE count][count × (u64 BE, u64 BE)]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractStorageFeeParams {
    /// Curve/rule version identifier; only v1 exists.
    pub rule_version: u8,
    /// `T`: target fill period in blocks (mainnet v1: 1000).
    pub target_capacity_blocks: u64,
    /// `N`: linear curve steps (mainnet v1: 1000).
    pub curve_steps: u64,
    /// `P_min`: discount floor in periods (mainnet v1: 10).
    pub period_floor: u64,
    /// `K_max`: per-block cap on discount-consumed billed bytes (mainnet v1:
    /// 16384).
    pub max_block_discount_bytes: u64,
    /// `P_max`: full price in periods (mainnet v1: 10000).
    pub store_perm_periods_max: u64,
    /// Append-only `(activation_height, R)` supplement schedule; an EMPTY
    /// schedule disables the mechanism (legacy fixed-price rule).
    pub supplement_schedule: Vec<(u64, u64)>,
}

impl crate::params::ParamSection for ContractStorageFeeParams {
    const SECTION_NAME: &'static str = Self::SECTION;
}

impl Encode for ContractStorageFeeParams {
    fn size(&self) -> usize {
        1 + 5 * 8 + 4 + self.supplement_schedule.len() * 16
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint1::from(self.rule_version).encode_to(out);
        for v in [
            self.target_capacity_blocks,
            self.curve_steps,
            self.period_floor,
            self.max_block_discount_bytes,
            self.store_perm_periods_max,
        ] {
            Uint8::from(v).encode_to(out);
        }
        out.extend_from_slice(&(self.supplement_schedule.len() as u32).to_be_bytes());
        for (h, r) in &self.supplement_schedule {
            Uint8::from(*h).encode_to(out);
            Uint8::from(*r).encode_to(out);
        }
    }
}

impl Decode for ContractStorageFeeParams {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Cursor::new(buf);
        let rule_version: field::Uint1 = r.read()?;
        let mut words = [0u64; 5];
        for slot in words.iter_mut() {
            let v: field::Uint8 = r.read()?;
            *slot = v.uint();
        }
        if r.remaining() < 4 {
            return Err(errc(codes::INVALID_FORMAT, "storage fee schedule length truncated"));
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&buf[r.used()..r.used() + 4]);
        r.skip(4)?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > r.remaining() / (2 * Uint8::SIZE) {
            return Err(errc(codes::INVALID_FORMAT, "storage fee schedule entries truncated"));
        }
        let mut schedule = Vec::with_capacity(len);
        for _ in 0..len {
            let h: field::Uint8 = r.read()?;
            let rate: field::Uint8 = r.read()?;
            schedule.push((h.uint(), rate.uint()));
        }
        Ok((
            ContractStorageFeeParams {
                rule_version: rule_version.uint(),
                target_capacity_blocks: words[0],
                curve_steps: words[1],
                period_floor: words[2],
                max_block_discount_bytes: words[3],
                store_perm_periods_max: words[4],
                supplement_schedule: schedule,
            },
            r.used(),
        ))
    }
}

impl ContractStorageFeeParams {
    /// The section name inside the kit parameter table.
    pub const SECTION: &'static str = "contract_storage_fee";

    /// Disabled profile: empty schedule (the legacy fixed-price rule).
    pub fn disabled() -> Self {
        Self {
            rule_version: CONTRACT_STORAGE_RULE_V1,
            target_capacity_blocks: 0,
            curve_steps: 0,
            period_floor: 0,
            max_block_discount_bytes: 0,
            store_perm_periods_max: 10_000,
            supplement_schedule: Vec::new(),
        }
    }

    /// Whether the discount rules apply at all (empty schedule = disabled).
    pub fn is_disabled(&self) -> bool {
        self.supplement_schedule.is_empty()
    }

    /// An enabled schedule is active from genesis.
    pub fn is_active_at(&self, _height: u64) -> bool {
        !self.is_disabled()
    }

    /// Active `(height, R)` schedule entry at `height`: the latest entry at
    /// or before `height`, else the first entry.
    pub fn active_entry(&self, height: u64) -> Option<(u64, u64)> {
        if self.is_disabled() {
            return None;
        }
        self.supplement_schedule
            .iter()
            .rev()
            .find(|(h, _)| *h <= height)
            .copied()
            .or_else(|| self.supplement_schedule.first().copied())
    }

    /// The active per-block supplement rate `R` (the legs' `schedule_rate`).
    pub fn active_rate(&self, height: u64) -> Option<u64> {
        self.active_entry(height).map(|(_, r)| r)
    }

    /// Derived capacity ceiling `C = T × R` at `height` (checked).
    pub fn capacity_at(&self, height: u64) -> Ret<u128> {
        let Some((_, rate)) = self.active_entry(height) else {
            return Err(Error::fault(format!(
                "contract storage fee schedule has no active entry at height {height}"
            )));
        };
        Ok(capacity_for_rate(self.target_capacity_blocks, rate))
    }

    /// Block-level discount quota `K = min(B_start, K_max)`.
    pub fn block_quota(&self, remaining_bytes: u128) -> u128 {
        discount_quota(remaining_bytes, self.max_block_discount_bytes)
    }

    /// Linear integer discount price in storage periods.
    pub fn discount_periods(
        &self,
        remaining_bytes: u128,
        capacity_bytes: u128,
        max_periods: u64,
    ) -> Ret<u64> {
        calculate_discount_periods(
            self.curve_steps,
            self.period_floor,
            remaining_bytes,
            capacity_bytes,
            max_periods,
        )
        .map_err(|error| Error::fault(error.msg))
    }

    /// Consensus validation of the profile (old section 8.A2): v1 freezes
    /// the curve at 1000 steps of 10 periods and requires
    /// `period_floor × curve_steps == P_max`.
    pub fn validate(&self) -> Rerr {
        if self.is_disabled() {
            if self.store_perm_periods_max == 0 {
                return Err(sys::errf!("fixed contract storage periods must be positive"));
            }
            return Ok(());
        }
        if self.rule_version != CONTRACT_STORAGE_RULE_V1 {
            return Err(sys::errf!(
                "unsupported contract storage rule version {}",
                self.rule_version
            ));
        }
        if self.curve_steps != 1000 || self.period_floor != 10 {
            return Err(sys::errf!(
                "contract storage rule v1 requires curve_steps=1000 and period_floor=10, got {}/{}",
                self.curve_steps,
                self.period_floor
            ));
        }
        if self.period_floor.checked_mul(self.curve_steps) != Some(self.store_perm_periods_max) {
            return Err(sys::errf!(
                "contract storage period_floor {} × curve_steps {} must equal P_max {}",
                self.period_floor,
                self.curve_steps,
                self.store_perm_periods_max
            ));
        }
        if self.target_capacity_blocks == 0 {
            return Err(sys::errf!("contract storage capacity is zero"));
        }
        for &(height, rate) in &self.supplement_schedule {
            if rate == 0 {
                return Err(sys::errf!("contract storage supplement rate must be positive at height {height}"));
            }
            if Uint12::from_checked(capacity_for_rate(self.target_capacity_blocks, rate)).is_none() {
                return Err(sys::errf!("contract storage capacity overflows Uint12 at height {height}"));
            }
        }
        for pair in self.supplement_schedule.windows(2) {
            let (height, rate) = pair[0];
            let (next_height, next_rate) = pair[1];
            if next_height <= height {
                return Err(sys::errf!("contract storage activation heights must be strictly increasing"));
            }
            if next_rate < rate {
                return Err(sys::errf!("contract storage supplement rate decreases at height {next_height}"));
            }
        }
        Ok(())
    }

    /// The legs fee environment at `height`: the discount face when the
    /// schedule is enabled (always the engine's active-from-genesis rule),
    /// `P_max` as the full price.
    pub fn to_env(&self, height: u64) -> ContractStorageFeeEnv {
        ContractStorageFeeEnv {
            perm_periods_max: self.store_perm_periods_max,
            fee_purity_floor: 0, // overlaid by the purity section caller-side
            discount: if self.is_active_at(height) {
                Some(ContractDiscountEnv {
                    target_capacity_blocks: self.target_capacity_blocks,
                    curve_steps: self.curve_steps,
                    period_floor: self.period_floor,
                    max_block_discount_bytes: self.max_block_discount_bytes,
                })
            } else {
                None
            },
        }
    }
}

/// The `vm_fee_purity` param section (old `VmExecutionParams` fee purity
/// floor profile): `[initial u64 BE][u32 BE count][count × (activation u64 BE, next u64 BE)]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmFeePurityParams {
    /// The chain pricing unit (u232 per billing byte) floor at genesis
    /// (mainnet 5×10¹⁰).
    pub initial_floor: u64,
    /// Height-gated floor reductions; a reduction applies from
    /// `activation` and only ever lowers the floor.
    pub reductions: Vec<(u64, u64)>,
}

impl crate::params::ParamSection for VmFeePurityParams {
    const SECTION_NAME: &'static str = "vm_fee_purity";
}

impl Encode for VmFeePurityParams {
    fn size(&self) -> usize {
        8 + 4 + self.reductions.len() * 16
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint8::from(self.initial_floor).encode_to(out);
        out.extend_from_slice(&(self.reductions.len() as u32).to_be_bytes());
        for (a, n) in &self.reductions {
            Uint8::from(*a).encode_to(out);
            Uint8::from(*n).encode_to(out);
        }
    }
}

impl Decode for VmFeePurityParams {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Cursor::new(buf);
        let initial: field::Uint8 = r.read()?;
        if r.remaining() < 4 {
            return Err(errc(codes::INVALID_FORMAT, "fee purity schedule length truncated"));
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&buf[r.used()..r.used() + 4]);
        r.skip(4)?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        let mut reductions = Vec::with_capacity(len);
        for _ in 0..len {
            let a: field::Uint8 = r.read()?;
            let n: field::Uint8 = r.read()?;
            reductions.push((a.uint(), n.uint()));
        }
        Ok((
            VmFeePurityParams {
                initial_floor: initial.uint(),
                reductions,
            },
            r.used(),
        ))
    }
}

impl VmFeePurityParams {
    /// Old `fee_purity_floor_at`: the genesis floor lowered by every
    /// reduction active at `height` (a reduction applies only when it is
    /// strictly lower).
    pub fn floor_at(&self, height: u64) -> u64 {
        let mut floor = self.initial_floor;
        for &(activation, next) in &self.reductions {
            if height >= activation && next < floor {
                floor = next;
            }
        }
        floor
    }
}
