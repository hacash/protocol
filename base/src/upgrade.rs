//! Chains compute active upgrade flags per height and inject them into the environment.

use field::{Decode, Encode, Reader, Uint1, Uint4, Uint8};
use sys::{codes, errc, Ret};

/// Protocol feature switches for one block height.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpgradeFlags(pub u64);

impl UpgradeFlags {
    /// Is bit `bit` set?
    pub fn has(&self, bit: u8) -> bool {
        bit < 64 && (self.0 >> bit) & 1 == 1
    }

    /// Copy with bit `bit` set (bits >= 64 are ignored: the skeleton has no
    /// such switches).
    pub fn with(&self, bit: u8) -> Self {
        if bit < 64 {
            UpgradeFlags(self.0 | (1u64 << bit))
        } else {
            *self
        }
    }

    /// Copy with bit `bit` cleared (bits >= 64 are ignored).
    pub fn without(&self, bit: u8) -> Self {
        if bit < 64 {
            UpgradeFlags(self.0 & !(1u64 << bit))
        } else {
            *self
        }
    }
}

/// One disable window: the flag is OFF on heights `[from_height,
/// until_height)`; `until_height == None` disables it forever from
/// `from_height` on. Outside the window the flag is ON (default: every
/// switch is on unless a window covers the height).
///
/// Wire format (hand-written, byte-identical to the old transitional
/// encoding): `flag_bit u8 | from_height u64 BE | until_height tag u8
/// [u64 BE when tag == 1]`. `field` has no blanket `Option<T>` codec, so the
/// tag and fixed-width integers are written explicitly through `field`'s
/// fixed-width types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeWindow {
    /// Switch bit this window disables.
    pub flag_bit: u8,
    /// First disabled height (inclusive).
    pub from_height: u64,
    /// First re-enabled height (exclusive); `None` = disabled forever.
    pub until_height: Option<u64>,
}

impl Encode for UpgradeWindow {
    fn size(&self) -> usize {
        Uint1::SIZE
            + Uint8::SIZE
            + match self.until_height {
                Some(_) => Uint1::SIZE + Uint8::SIZE,
                None => Uint1::SIZE,
            }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint1::from(self.flag_bit).encode_to(out);
        Uint8::from(self.from_height).encode_to(out);
        match self.until_height {
            None => Uint1::from(0u8).encode_to(out),
            Some(until) => {
                Uint1::from(1u8).encode_to(out);
                Uint8::from(until).encode_to(out);
            }
        }
    }
}

impl<C: Copy> Decode<C> for UpgradeWindow {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let flag_bit: Uint1 = r.read()?;
        let from_height: Uint8 = r.read()?;
        let tag: Uint1 = r.read()?;
        let until_height = match tag.uint() {
            0 => None,
            1 => {
                let until: Uint8 = r.read()?;
                Some(until.uint())
            }
            tag => {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    format!("bad option tag {}", tag),
                ))
            }
        };
        Ok((
            UpgradeWindow {
                flag_bit: flag_bit.uint(),
                from_height: from_height.uint(),
                until_height,
            },
            r.used(),
        ))
    }
}

/// The full schedule of disable windows (contract 3.8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradeSchedule {
    /// Disable windows, unordered (order is irrelevant to `flags_at`).
    pub windows: Vec<UpgradeWindow>,
}

impl UpgradeSchedule {
    /// Compute the active flag set at `height`: every bit starts ON and is
    /// cleared by each window covering the height (`from` inclusive,
    /// `until` exclusive).
    pub fn flags_at(&self, height: u64) -> UpgradeFlags {
        let mut flags = UpgradeFlags(u64::MAX);
        for w in &self.windows {
            let in_window =
                height >= w.from_height && w.until_height.map_or(true, |until| height < until);
            if in_window {
                flags = flags.without(w.flag_bit);
            }
        }
        flags
    }
}

/// Wire format (same fixed-width layout as the old transitional encoding):
/// `u32 BE count | each window`.
impl Encode for UpgradeSchedule {
    fn size(&self) -> usize {
        Uint4::SIZE + self.windows.iter().map(|w| w.size()).sum::<usize>()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint4::from(self.windows.len() as u32).encode_to(out);
        for w in &self.windows {
            w.encode_to(out);
        }
    }
}

impl<C: Copy> Decode<C> for UpgradeSchedule {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let count: Uint4 = r.read()?;
        let mut windows = Vec::with_capacity((count.uint() as usize).min(1024));
        for _ in 0..count.uint() {
            windows.push(r.read()?);
        }
        Ok((UpgradeSchedule { windows }, r.used()))
    }
}
