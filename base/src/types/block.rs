//! Block layer (spec §6/§9.1): the typed block, the prefix/exact
//! decode pair and the assembling builder.

use field::{Decode, Hash, Reader, Timestamp, Uint4};
use sys::{codes, errc, errf, Bytes, Rerr, Ret};

use super::{merkle::root_from_leaves, BlockHeader, BlockRef, Transaction, TxRef, TxSign};
use crate::{ActionConf, BlockHashFn};

/// A full block (spec §6): header plus the typed transaction refs.
/// The wire image is `intro || tx bytes` with each transaction
/// self-delimiting from its `ty` byte (spec §9.2 invariant).
#[derive(Clone)]
pub struct Block<A, T0> {
    /// Header fields (intro).
    pub header: BlockHeader,
    /// Transactions in block order; tx 0 of a real block is the
    /// `Prelude`, checked by consensus (spec §8.7).
    pub txs: Vec<TxRef<A, T0>>,
}

impl<A, T0> std::fmt::Debug for Block<A, T0> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Block")
            .field("header", &self.header)
            .field("tx_count", &self.txs.len())
            .finish()
    }
}

impl<A, T0> Default for Block<A, T0> {
    fn default() -> Self {
        Block {
            header: BlockHeader::default(),
            txs: Vec::new(),
        }
    }
}

impl<A, T0> Block<A, T0> {
    /// Empty block under `header`.
    pub fn new(header: BlockHeader) -> Self {
        Block {
            header,
            txs: Vec::new(),
        }
    }

    /// Total byte length of the sealed tx images (assembly helper).
    pub fn tx_bytes_len(&self) -> usize {
        self.txs.iter().map(|t| t.wire_slice().len()).sum()
    }

    /// Fee-inclusive transaction hashes in block order (merkle leaves, spec §7.4).
    pub fn tx_hashes(&self) -> Vec<Hash> {
        self.txs.iter().map(|t| t.hash()).collect()
    }
}

impl<A: ActionConf, T0: TxSign> crate::types::BlockView for Block<A, T0> {
    fn header(&self) -> &BlockHeader {
        &self.header
    }
    fn tx_hashes(&self) -> Vec<Hash> {
        Block::tx_hashes(self)
    }
}

impl<A: ActionConf, T0: TxSign> Block<A, T0> {
    /// Single-block decode: intro followed by exactly `tx_count`
    /// self-delimiting transactions; any trailing byte is an error
    /// (spec §6). Batch inputs use [`decode_block_prefix`].
    pub fn decode_exact(
        buf: &[u8],
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<BlockRef<A, T0>> {
        BlockRef::decode_exact(buf, hasher, ctx)
    }
}

/// Prefix decode of one block (spec §9.1): intro, then `tx_count`
/// transactions, each self-delimiting from its `ty` byte (no length
/// prefix — the consumed length is what splits a batch). Returns the
/// block and the number of bytes consumed. The block hash is NOT
/// computed here: it is sealed at [`BlockRef`] construction with the
/// chain-provided hasher (spec §7.3).
pub fn decode_block_prefix<A: ActionConf, T0: TxSign>(
    buf: &[u8],
    ctx: chain_policy::DecodeContext,
) -> Ret<(Block<A, T0>, usize)> {
    decode_with(buf, ctx, false, |used| {
        Bytes::from_vec(buf[..used].to_vec())
    })
    .map(|(block, _, used)| (block, used))
}

pub(super) fn decode_with<A: ActionConf, T0: TxSign>(
    buf: &[u8],
    ctx: chain_policy::DecodeContext,
    exact: bool,
    original: impl FnOnce(usize) -> Bytes,
) -> Ret<(Block<A, T0>, Bytes, usize)> {
    let (header, intro_used) = BlockHeader::read_intro(buf)?;
    let mut r = Reader::new(buf, ctx);
    r.skip(intro_used)?;

    // Do not preallocate from the untrusted wire count (old comment
    // stands): a malformed u32::MAX count fails during bounded
    // decoding, not at allocation.
    let mut raw = Vec::new();
    for _ in 0..header.tx_count {
        let start = r.used();
        let tx = r.read_with(|rest| Transaction::<A, T0>::decode(rest, ctx))?;
        let used = r.used() - start;
        // Only shrink the initial reservation for short, nonempty bodies.
        if raw.is_empty() && header.tx_count <= 3 {
            raw.reserve_exact(header.tx_count as usize);
        }
        raw.push((tx, start, used));
    }
    let consumed = r.used();

    if exact && consumed != buf.len() {
        return Err(errc(
            codes::INVALID_FORMAT,
            format!(
                "trailing bytes after block: consumed {consumed} of {}",
                buf.len()
            ),
        ));
    }
    let block_bytes = original(consumed);
    let txs = raw
        .into_iter()
        .map(|(tx, start, used)| {
            TxRef::from_decoded(tx, block_bytes.slice(start, used), ctx.address_policy)
        })
        .collect();

    Ok((Block { header, txs }, block_bytes, consumed))
}

/// Block builder (spec §9.1/§9.4): the only mutation path. Mining
/// touches the header (nonce) without tx bytes; a coinbase change
/// replaces tx 0 and recomputes the root through the merkle helpers.
pub struct BlockBuilder<A, T0> {
    header: BlockHeader,
    txs: Vec<TxRef<A, T0>>,
}

impl<A, T0> BlockBuilder<A, T0> {
    /// Start from a header (fields editable below).
    pub fn new(header: BlockHeader) -> Self {
        BlockBuilder {
            header,
            txs: Vec::new(),
        }
    }

    pub fn set_height(&mut self, height: u64) -> &mut Self {
        self.header.height = height;
        self
    }

    pub fn set_timestamp(&mut self, ts: u64) -> &mut Self {
        self.header.timestamp = Timestamp::from(ts);
        self
    }

    pub fn set_prev_hash(&mut self, h: Hash) -> &mut Self {
        self.header.prev_hash = h;
        self
    }

    pub fn set_mrklroot(&mut self, root: Hash) -> &mut Self {
        self.header.mrkl_root = root;
        self
    }

    pub fn set_nonce(&mut self, nonce: u32) -> &mut Self {
        self.header.nonce = nonce;
        self
    }

    pub fn set_difficulty(&mut self, difficulty: u32) -> &mut Self {
        self.header.difficulty = difficulty;
        self
    }

    pub fn set_witness_stage(&mut self, stage: [u8; 2]) -> &mut Self {
        self.header.witness_stage = stage;
        self
    }

    /// Push a transaction; the header count is kept in sync (old
    /// `push_transaction` + `sync_transaction_count`).
    pub fn push_transaction(&mut self, tx: TxRef<A, T0>) -> Rerr {
        Uint4::from_usize(self.txs.len() + 1)?;
        self.txs.push(tx);
        self.header.tx_count = self.txs.len() as u32;
        Ok(())
    }

    /// Replace a transaction and recompute the merkle root (old
    /// `replace_transaction`).
    pub fn replace_transaction(&mut self, idx: usize, tx: TxRef<A, T0>) -> Rerr {
        if idx >= self.txs.len() {
            return Err(errf!("transaction index {} out of range", idx));
        }
        self.txs[idx] = tx;
        self.update_mrklroot();
        Ok(())
    }

    /// Recompute the merkle root over the tx leaves in block order
    /// (spec §7.4; old `update_mrklroot`).
    pub fn update_mrklroot(&mut self) {
        let hashes = self.txs.iter().map(|t| t.hash()).collect::<Vec<_>>();
        self.header.mrkl_root = root_from_leaves(hashes);
    }

    /// Take the built block without sealing.
    pub fn build(self) -> Block<A, T0> {
        Block {
            header: self.header,
            txs: self.txs,
        }
    }
}

impl<A: ActionConf, T0: TxSign> BlockBuilder<A, T0> {
    /// Seal: assemble the bytes as `intro || each tx's bytes` once
    /// and hash the intro with the chain hasher (spec §9.1 path 2).
    /// Recheck every transaction under the receiving chain's policy.
    pub fn finalize(
        self,
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<BlockRef<A, T0>> {
        BlockRef::from_block(self.build(), hasher, ctx)
    }
}
