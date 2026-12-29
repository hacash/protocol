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

impl<C: Copy> Decode<C> for RewardTable {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = field::Reader::new(buf, ());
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
