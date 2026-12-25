//! Parameter sections owned by the sample mint (contract 5): the reward
//! table. It lives in the caller-passed parameter table (D12) — a missing
//! section is always `missing_param_section`, never a default profile.

use field::{Decode, Encode};
use sys::{codes, errc, Ret};

use base::params::ParamSection;

/// Block reward schedule as `(from_height, amount)` steps, sorted DESC by
/// `from_height` (section `"mint.reward"` — the same section the sample
/// coinbase reads, D12). Amounts are mei integers; the coinbase converts
/// through `Amount::mei`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RewardTable {
    /// Steps sorted desc by `from_height`; the first step with
    /// `from_height <= height` covers the height.
    pub steps: Vec<(u64, u64)>,
}

impl RewardTable {
    /// The reward covering `height`: first step (desc order) with
    /// `from_height <= height`; no covering step is a `not_found` error.
    pub fn reward_at(&self, height: u64) -> Ret<u64> {
        self.steps
            .iter()
            .find(|(from, _)| *from <= height)
            .map(|(_, amount)| *amount)
            .ok_or_else(|| {
                errc(
                    codes::NOT_FOUND,
                    format!("reward table covers no step at or below height {}", height),
                )
            })
    }
}

impl Encode for RewardTable {
    fn size(&self) -> usize {
        // u16 count + 16 bytes per (from_height, amount) step.
        2 + self.steps.len() * 16
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        field::Uint2::from_usize(self.steps.len())
            .expect("reward step count fits u16")
            .encode_to(out);
        for (from, amount) in &self.steps {
            field::Uint8::from(*from).encode_to(out);
            field::Uint8::from(*amount).encode_to(out);
        }
    }
}

impl Decode for RewardTable {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = field::Reader::new(buf);
        let count: field::Uint2 = r.read()?;
        let mut steps = Vec::with_capacity(count.uint() as usize);
        for _ in 0..count.uint() {
            let from: field::Uint8 = r.read()?;
            let amount: field::Uint8 = r.read()?;
            steps.push((from.uint(), amount.uint()));
        }
        Ok((RewardTable { steps }, r.used()))
    }
}

impl ParamSection for RewardTable {
    const SECTION_NAME: &'static str = "mint.reward";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lookup walks the desc-sorted steps; every height maps to the reward
    /// of the newest step at or below it.
    #[test]
    fn reward_table_steps_lookup() {
        let table =
            RewardTable { steps: vec![(1000, 25), (500, 50), (0, 100)] };
        assert_eq!(table.reward_at(0).unwrap(), 100);
        assert_eq!(table.reward_at(499).unwrap(), 100);
        assert_eq!(table.reward_at(500).unwrap(), 50);
        assert_eq!(table.reward_at(999).unwrap(), 50);
        assert_eq!(table.reward_at(1000).unwrap(), 25);
        assert_eq!(table.reward_at(u64::MAX).unwrap(), 25);
    }

    /// A height below every step is a `not_found` error — no default reward
    /// (D12: values come from the table or nowhere).
    #[test]
    fn reward_table_missing_coverage_is_not_found() {
        let table = RewardTable { steps: vec![(100, 7)] };
        let e = table.reward_at(99).unwrap_err();
        assert!(e.is(codes::NOT_FOUND), "got {:?}", e);

        let empty = RewardTable::default();
        let e = empty.reward_at(0).unwrap_err();
        assert!(e.is(codes::NOT_FOUND));
    }

    /// The reward section roundtrips through the parameter table and keeps
    /// its stable name; the field-codec image roundtrips byte-exactly.
    #[test]
    fn section_roundtrips_in_param_table() {
        use base::params::ParamTable;

        let mut table = ParamTable::new();
        table.put(RewardTable { steps: vec![(10, 5), (0, 9)] }).unwrap();
        assert_eq!(table.get::<RewardTable>().unwrap().reward_at(10).unwrap(), 5);
        assert_eq!(RewardTable::SECTION_NAME, "mint.reward");

        let table = RewardTable { steps: vec![(10, 5), (0, 9)] };
        let bytes = Encode::encode(&table);
        assert_eq!(table.size(), bytes.len());
        let (back, used) = RewardTable::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, table);
    }
}
