//! Block header (spec §6/§7.3): the mainnet-intro widths, encoded and
//! decoded in field order so a re-encoded intro equals the original
//! bytes (all fields carry range checks through their fixed-width
//! codecs, so the block hash never depends on the read buffer).

use field::{Decode, Encode, Hash, Reader, Timestamp, Uint1};
use sys::{codes, errc, Ret};

/// Fixed intro size: 1 + 5 + 5 + 32 + 32 + 4 + 4 + 4 + 2 = 89 bytes.
pub const BLOCK_INTRO_SIZE: usize = 89;

/// The only legal wire version of the intro (spec §6: `version != 1`
/// is rejected on decode; blocks always encode version 1).
pub const BLOCK_VERSION: u8 = 1;

/// Block header with mainnet wire widths (spec §6). `nonce` and
/// `difficulty` are plain u32 fields: PoW consensus reads them, every
/// other consensus ignores them. `witness_stage` is never interpreted
/// and is written back verbatim (mainnet blocks carry `[0, 0]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Wire version; always [`BLOCK_VERSION`].
    pub version: u8,
    /// Block height. Wire: `Uint5` (5-byte big-endian).
    pub height: u64,
    /// Producer-chosen timestamp, validated by consensus only.
    /// Wire: `Uint5`.
    pub timestamp: Timestamp,
    /// Hash of the parent block.
    pub prev_hash: Hash,
    /// Merkle root over the tx `hash()` leaves (spec §7.4).
    pub mrkl_root: Hash,
    /// Transaction count carried by the block. Wire: `Uint4`.
    pub tx_count: u32,
    /// Opaque consensus slot (PoW nonce). Wire: `Uint4`.
    pub nonce: u32,
    /// Opaque consensus slot (PoW difficulty). Wire: `Uint4`.
    pub difficulty: u32,
    /// Two reserved bytes; decoded and written back verbatim (spec §6).
    pub witness_stage: [u8; 2],
}

impl Default for BlockHeader {
    fn default() -> Self {
        BlockHeader {
            version: BLOCK_VERSION,
            height: 0,
            timestamp: Timestamp::default(),
            prev_hash: Hash::default(),
            mrkl_root: Hash::default(),
            tx_count: 0,
            nonce: 0,
            difficulty: 0,
            witness_stage: [0, 0],
        }
    }
}

impl BlockHeader {
    /// Intro header size (89).
    pub const INTRO_SIZE: usize = BLOCK_INTRO_SIZE;

    /// Encode the 89-byte fixed intro image in field order (spec §7.3).
    pub fn encode_intro(&self) -> [u8; BLOCK_INTRO_SIZE] {
        let mut out = Vec::with_capacity(BLOCK_INTRO_SIZE);
        self.encode_intro_to(&mut out);
        out.try_into().expect("intro encode is exactly 89 bytes")
    }

    /// Append the intro image to `out`.
    pub fn encode_intro_to(&self, out: &mut Vec<u8>) {
        Uint1::from(self.version).encode_to(out);
        Uint5Wire(self.height).encode_to(out);
        self.timestamp.encode_to(out);
        self.prev_hash.encode_to(out);
        self.mrkl_root.encode_to(out);
        Uint4Wire(self.tx_count).encode_to(out);
        Uint4Wire(self.nonce).encode_to(out);
        Uint4Wire(self.difficulty).encode_to(out);
        Fixed2Wire(self.witness_stage).encode_to(out);
    }

    /// Read the intro fields from the front of `buf`. `version != 1`
    /// is rejected; a short buffer is an `invalid_format` error.
    /// Returns the header and the consumed length (always 89).
    pub fn read_intro(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let version: Uint1 = r.read()?;
        let version = version.uint();
        if version != BLOCK_VERSION {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("block version {} not supported", version),
            ));
        }
        let height = Uint5Wire::read(&mut r)?;
        let timestamp: Timestamp = r.read()?;
        let prev_hash: Hash = r.read()?;
        let mrkl_root: Hash = r.read()?;
        let tx_count = Uint4Wire::read(&mut r)?;
        let nonce = Uint4Wire::read(&mut r)?;
        let difficulty = Uint4Wire::read(&mut r)?;
        let witness_stage = Fixed2Wire::read(&mut r)?;
        let header = BlockHeader {
            version,
            height,
            timestamp,
            prev_hash,
            mrkl_root,
            tx_count,
            nonce,
            difficulty,
            witness_stage,
        };
        Ok((header, r.used()))
    }

    /// Decode an intro from exactly 89 bytes (single-intro form; any
    /// trailing or missing byte is an error, matching the old
    /// `BlockV1::decode_intro`).
    pub fn decode_intro(buf: &[u8]) -> Ret<Self> {
        field::decode_exact(buf, (), |used, total| {
            errc(
                codes::INVALID_FORMAT,
                format!(
                    "block intro length mismatch: consumed {used} but payload length is {total}"
                ),
            )
        })
    }
}

impl Encode for BlockHeader {
    fn size(&self) -> usize {
        BLOCK_INTRO_SIZE
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.encode_intro_to(out);
    }
}

impl<C: Copy> Decode<C> for BlockHeader {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        Self::read_intro(buf)
    }
}

/// u64 written as a 5-byte big-endian `Uint5` (range-checked on decode:
/// a value above `2^40 - 1` never round-trips, spec §7.3).
struct Uint5Wire(u64);

impl Uint5Wire {
    fn read(r: &mut Reader<'_, ()>) -> Ret<u64> {
        let raw: field::Uint5 = r.read()?;
        Ok(raw.uint())
    }
}

impl Encode for Uint5Wire {
    fn size(&self) -> usize {
        5
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        field::Uint5::from(self.0).encode_to(out);
    }
}

/// u32 written as a 4-byte big-endian `Uint4`.
struct Uint4Wire(u32);

impl Uint4Wire {
    fn read(r: &mut Reader<'_, ()>) -> Ret<u32> {
        let raw: field::Uint4 = r.read()?;
        Ok(raw.uint())
    }
}

impl Encode for Uint4Wire {
    fn size(&self) -> usize {
        4
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        field::Uint4::from(self.0).encode_to(out);
    }
}

/// `[u8; 2]` written verbatim (`Fixed2`, the old `witness_stage`).
struct Fixed2Wire([u8; 2]);

impl Fixed2Wire {
    fn read(r: &mut Reader<'_, ()>) -> Ret<[u8; 2]> {
        let raw: field::Fixed2 = r.read()?;
        Ok(raw.into_array())
    }
}

impl Encode for Fixed2Wire {
    fn size(&self) -> usize {
        2
    }
    fn encode_to(&self, out: &mut Vec<u8>) {
        field::Fixed2::from(self.0).encode_to(out);
    }
}
