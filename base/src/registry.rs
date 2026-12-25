use field::Hash;

/// Hash a serialized block header at the given height.
pub type BlockHashFn = fn(u64, &[u8]) -> Hash;

/// Deterministic block hasher for tests and development chains.
pub fn sys_block_hasher(_height: u64, intro: &[u8]) -> Hash {
    Hash::from(sys::calculate_hash(intro))
}
