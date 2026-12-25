//! Upgrade flags and schedules (contract 3.8). Chains compute the flag set
//! per height and inject it into the VM; the VM never compares heights (it
//! only answers "is bit X on?").

use field::{Decode, Encode, Reader, Uint1, Uint4, Uint8};
use sys::{codes, errc, Ret};

/// Bitset of protocol feature switches for one height (D-injection: the
/// chain computes it, the VM consumes it).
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

/// Fitsh HVM opcodes ITEMSET / BUFSET / ITEMCAT. ON outside the mainnet
/// disable window `[800_000, 802_500)`; the chain clears the bit inside
/// that window. The VM only tests this injected bit (never the height).
pub const UPGRADE_FITSH_OPCODES: u8 = 2;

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

impl Decode for UpgradeWindow {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf);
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

impl Decode for UpgradeSchedule {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf);
        let count: Uint4 = r.read()?;
        let mut windows = Vec::with_capacity((count.uint() as usize).min(1024));
        for _ in 0..count.uint() {
            windows.push(r.read()?);
        }
        Ok((UpgradeSchedule { windows }, r.used()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Boundaries: `from` inclusive, `until` exclusive.
    #[test]
    fn flags_at_boundaries() {
        let sched = UpgradeSchedule {
            windows: vec![UpgradeWindow {
                flag_bit: 0,
                from_height: 10,
                until_height: Some(20),
            }],
        };
        assert!(
            sched.flags_at(9).has(0),
            "before the window: on"
        );
        assert!(
            !sched.flags_at(10).has(0),
            "from is inclusive: off"
        );
        assert!(
            !sched.flags_at(19).has(0),
            "inside the window: off"
        );
        assert!(
            sched.flags_at(20).has(0),
            "until is exclusive: on again"
        );
    }

    /// `until = None` disables forever from `from` on.
    #[test]
    fn flags_at_open_ended() {
        let sched = UpgradeSchedule {
            windows: vec![UpgradeWindow {
                flag_bit: 3,
                from_height: 5,
                until_height: None,
            }],
        };
        assert!(sched.flags_at(4).has(3));
        assert!(!sched.flags_at(5).has(3));
        assert!(!sched.flags_at(u64::MAX).has(3));
    }

    /// Multiple windows compose; unrelated bits are untouched; out-of-range
    /// bits are safe no-ops.
    #[test]
    fn flags_compose_and_bit_helpers() {
        let sched = UpgradeSchedule {
            windows: vec![
                UpgradeWindow {
                    flag_bit: 0,
                    from_height: 10,
                    until_height: Some(20),
                },
                UpgradeWindow {
                    flag_bit: 1,
                    from_height: 15,
                    until_height: Some(25),
                },
            ],
        };
        let f = sched.flags_at(16);
        assert!(!f.has(0) && !f.has(1));
        let f = sched.flags_at(22);
        assert!(f.has(0) && !f.has(1));
        let f = sched.flags_at(30);
        assert!(f.has(0) && f.has(1));

        let base = UpgradeFlags(0);
        let f = base.with(0).with(5);
        assert!(f.has(0) && f.has(5) && !f.has(1));
        let f = f.without(0);
        assert!(!f.has(0) && f.has(5));
        assert!(!base.has(200));
        assert_eq!(base.with(200), base, "bits >= 64 are ignored");
    }

    fn decode_exact<T: Decode>(bytes: &[u8]) -> Ret<T> {
        let (v, used) = T::decode(bytes)?;
        if used != bytes.len() {
            return Err(errc(codes::INVALID_FORMAT, "trailing bytes after value"));
        }
        Ok(v)
    }

    /// Hand-written wire format roundtrips and produces the stable byte
    /// layout: `flag_bit u8 | from_height u64 BE | tag [u64 BE]`.
    #[test]
    fn wire_roundtrip() {
        let w = UpgradeWindow {
            flag_bit: 2,
            from_height: 100,
            until_height: Some(200),
        };
        let bytes = w.encode();
        assert_eq!(bytes.len(), 1 + 8 + 1 + 8);
        assert_eq!(decode_exact::<UpgradeWindow>(&bytes).unwrap(), w);
        assert_eq!(w.size(), bytes.len());
        let w = UpgradeWindow {
            flag_bit: 2,
            from_height: 100,
            until_height: None,
        };
        let bytes = w.encode();
        assert_eq!(bytes.len(), 1 + 8 + 1);
        assert_eq!(decode_exact::<UpgradeWindow>(&bytes).unwrap(), w);
        assert_eq!(w.size(), bytes.len());

        let s = UpgradeSchedule {
            windows: vec![
                UpgradeWindow {
                    flag_bit: 0,
                    from_height: 1,
                    until_height: Some(2),
                },
                UpgradeWindow {
                    flag_bit: 3,
                    from_height: 4,
                    until_height: None,
                },
            ],
        };
        let bytes = s.encode();
        assert_eq!(bytes.len(), 4 + (1 + 8 + 1 + 8) + (1 + 8 + 1));
        assert_eq!(s.size(), bytes.len());
        assert_eq!(decode_exact::<UpgradeSchedule>(&bytes).unwrap(), s);
        assert!(
            decode_exact::<UpgradeSchedule>(&[0u8; 3]).is_err(),
            "truncated input fails"
        );
    }
}
