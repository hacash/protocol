//! Seal block bytes and cached hashes and expose immutable shared handles.

use super::{BlockPkgView, BlockView};
use field::Hash;
use std::sync::Arc;
use sys::{Bytes, Ret};

use crate::types::{Block, BlockHeader, TxSign, BLOCK_INTRO_SIZE};
use crate::{ActionConf, BlockHashFn};

/// Sealed block package (spec §9): the typed block, its hash and its
/// bytes (`intro || tx bytes`, spec §9.2 invariant).
pub struct BlockPkg<A, T0> {
    block: Block<A, T0>,
    hash: Hash,
    bytes: Bytes,
}

impl<A, T0> BlockPkg<A, T0> {
    /// The typed block.
    pub fn block(&self) -> &Block<A, T0> {
        &self.block
    }
    /// Block hash (`hasher(height, intro)`).
    pub fn hash(&self) -> Hash {
        self.hash
    }
    /// Sealed wire bytes.
    pub fn bytes(&self) -> Bytes {
        self.bytes.clone()
    }
}

impl<A: ActionConf, T0: TxSign> BlockPkg<A, T0> {
    /// Seal an assembled block: bytes = intro || each tx's bytes
    /// (assembled once), hash = hasher(height, intro) (spec §9.1
    /// construction path 2).
    pub fn from_block(
        block: Block<A, T0>,
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<Self> {
        // A sealed transaction may have been received from another chain.
        for tx in &block.txs {
            tx.validate_for(ctx)?;
        }
        let mut bytes = Vec::with_capacity(BLOCK_INTRO_SIZE + block.tx_bytes_len());
        block.header.encode_intro_to(&mut bytes);
        for tx in &block.txs {
            bytes.extend_from_slice(tx.wire_slice());
        }
        let hash = hasher(block.header.height, &bytes[..BLOCK_INTRO_SIZE]);
        Ok(BlockPkg {
            block,
            hash,
            bytes: Bytes::from_vec(bytes),
        })
    }

    /// Only called after decoding this exact byte range. Every intro field
    /// is fixed-width and round-trips verbatim, including the witness stage.
    fn from_decoded(block: Block<A, T0>, bytes: Bytes, hasher: BlockHashFn) -> Self {
        let hash = hasher(block.header.height, &bytes[..BLOCK_INTRO_SIZE]);
        BlockPkg { block, hash, bytes }
    }
}

impl<A: ActionConf, T0: TxSign> BlockView for BlockPkg<A, T0> {
    fn header(&self) -> &BlockHeader {
        &self.block.header
    }
    fn tx_hashes(&self) -> Vec<Hash> {
        self.block.tx_hashes()
    }
}

impl<A: ActionConf, T0: TxSign> BlockPkgView for BlockPkg<A, T0> {
    fn hash(&self) -> Hash {
        BlockPkg::hash(self)
    }
    fn bytes(&self) -> Bytes {
        BlockPkg::bytes(self)
    }
}

/// Shared immutable block handle (spec §9).
pub struct BlockRef<A, T0>(Arc<BlockPkg<A, T0>>);

impl<A, T0> Clone for BlockRef<A, T0> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<A, T0> BlockRef<A, T0> {
    /// The typed block.
    pub fn block(&self) -> &Block<A, T0> {
        self.0.block()
    }
    /// Block hash.
    pub fn hash(&self) -> Hash {
        self.0.hash()
    }
    /// Sealed wire bytes.
    pub fn bytes(&self) -> Bytes {
        self.0.bytes()
    }
    /// The inner pkg.
    pub fn pkg(&self) -> &Arc<BlockPkg<A, T0>> {
        &self.0
    }
}

impl<A: ActionConf, T0: TxSign> BlockRef<A, T0> {
    /// Prefix decode (spec §9.1 construction path 1): decode one
    /// block from the front of `buf` and return it with the consumed
    /// length. Batch callers split on the length; a caller that
    /// requires a single block checks `consumed == buf.len()`
    /// (or uses [`BlockRef::decode_exact`]).
    pub fn decode(
        buf: &[u8],
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<(Self, usize)> {
        Self::decode_with(buf, hasher, ctx, false, |used| {
            Bytes::from_vec(buf[..used].to_vec())
        })
    }

    /// Single-block decode: the whole buffer must be consumed.
    pub fn decode_exact(
        buf: &[u8],
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<Self> {
        Self::decode_with(buf, hasher, ctx, true, |used| {
            Bytes::from_vec(buf[..used].to_vec())
        })
        .map(|(block, _)| block)
    }

    /// Decode one block while sharing its input buffer with its transactions.
    pub fn decode_owned(
        bytes: Bytes,
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<(Self, usize)> {
        Self::decode_with(&bytes, hasher, ctx, false, |used| bytes.slice(0, used))
    }

    /// Decode exactly one block while retaining its original input buffer.
    pub fn decode_exact_owned(
        bytes: Bytes,
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<Self> {
        Self::decode_with(&bytes, hasher, ctx, true, |_| bytes.clone()).map(|(block, _)| block)
    }

    fn decode_with(
        buf: &[u8],
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
        exact: bool,
        original: impl FnOnce(usize) -> Bytes,
    ) -> Ret<(Self, usize)> {
        let (block, bytes, used) = crate::types::block::decode_with(buf, ctx, exact, original)?;
        Ok((
            Self(Arc::new(BlockPkg::from_decoded(block, bytes, hasher))),
            used,
        ))
    }

    /// Seal an assembled block (builder finalize target).
    pub fn from_block(
        block: Block<A, T0>,
        hasher: BlockHashFn,
        ctx: chain_policy::DecodeContext,
    ) -> Ret<Self> {
        Ok(Self(Arc::new(BlockPkg::from_block(block, hasher, ctx)?)))
    }

    /// Erased pkg view for dyn consumers (state chunks, consensus).
    pub fn as_view(&self) -> Arc<dyn BlockPkgView>
    where
        A: 'static,
        T0: 'static,
    {
        Arc::clone(&self.0) as Arc<dyn BlockPkgView>
    }
}

impl<A: ActionConf, T0: TxSign> BlockView for BlockRef<A, T0> {
    fn header(&self) -> &BlockHeader {
        BlockView::header(&*self.0)
    }
    fn tx_hashes(&self) -> Vec<Hash> {
        self.0.tx_hashes()
    }
}

impl<A: ActionConf, T0: TxSign> BlockPkgView for BlockRef<A, T0> {
    fn hash(&self) -> Hash {
        BlockRef::hash(self)
    }
    fn bytes(&self) -> Bytes {
        BlockRef::bytes(self)
    }
}
