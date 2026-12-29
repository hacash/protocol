//! Merkle root math (spec §7.4): leaves are the tx `hash()`
//! values in block order; each layer merges pairwise with
//! sha3-256(left || right), an odd tail merges with itself, and the
//! empty list is the zero hash. Ported from old codec/block.rs:277-331.

use field::Hash;

fn merge_pair(left: &Hash, right: &Hash) -> Hash {
    let mut pair = [0; 2 * Hash::SIZE];
    pair[..Hash::SIZE].copy_from_slice(left.as_ref());
    pair[Hash::SIZE..].copy_from_slice(right.as_ref());
    Hash::from(sys::calculate_hash(pair))
}

/// The parent at i overwrites an already consumed leaf. An odd tail
/// uses its own hash for the missing right child.
fn merge_layer(layer: &mut Vec<Hash>) {
    let parents = layer.len().div_ceil(2);
    for i in 0..parents {
        let left = &layer[2 * i];
        let right = layer.get(2 * i + 1).unwrap_or(left);
        layer[i] = merge_pair(left, right);
    }
    layer.truncate(parents);
}

pub(super) fn root_from_leaves(mut layer: Vec<Hash>) -> Hash {
    while layer.len() > 1 {
        merge_layer(&mut layer);
    }
    layer.first().copied().unwrap_or_default()
}

/// Merkle root of the leaf list; empty list is the zero hash.
pub fn calculate_mrklroot(list: &[Hash]) -> Hash {
    match list {
        [] => Hash::default(),
        [only] => *only,
        [left, right] => merge_pair(left, right),
        _ => root_from_leaves(list.to_vec()),
    }
}

/// Mining helper (old `calculate_mrkl_prelude_modify`): the sibling
/// hashes that sit right of the prelude (coinbase) leaf at every merge
/// layer. Empty when the block holds a single transaction.
pub fn calculate_mrkl_prelude_modify(list: &[Hash]) -> Vec<Hash> {
    assert!(!list.is_empty(), "merkle prelude list is empty");
    if list.len() == 1 {
        return Vec::new();
    }
    if list.len() == 2 {
        return vec![list[1]];
    }
    let depth = list.len().next_power_of_two().ilog2() as usize;
    let mut out = Vec::with_capacity(depth);
    let mut layer = list.to_vec();
    while layer.len() > 2 {
        out.push(layer[1]);
        merge_layer(&mut layer);
    }
    out.push(layer[1]);
    out
}

/// Mining helper (old `calculate_mrkl_prelude_update`): folds the new
/// coinbase hash through the modify list to get the updated root
/// without re-hashing every leaf.
pub fn calculate_mrkl_prelude_update(cbhx: Hash, list: &[Hash]) -> Hash {
    list.iter()
        .fold(cbhx, |root, sibling| merge_pair(&root, sibling))
}

/// Siblings from the leaf to the root, using fee-inclusive transaction hashes
/// in block order. An unpaired tail includes its own hash as the sibling.
pub fn transaction_path(leaves: &[Hash], mut index: usize) -> Option<Vec<Hash>> {
    if index >= leaves.len() {
        return None;
    }
    let mut layer = leaves.to_vec();
    let mut path = Vec::new();
    while layer.len() > 1 {
        path.push(layer.get(index ^ 1).copied().unwrap_or(layer[index]));
        merge_layer(&mut layer);
        index /= 2;
    }
    Some(path)
}

/// Verify against the root and transaction count from a trusted block header.
/// Reject malformed depths and noncanonical siblings at unpaired tails.
pub fn verify_transaction_path(
    mut leaf: Hash,
    mut index: usize,
    mut count: usize,
    path: &[Hash],
    root: &Hash,
) -> bool {
    if index >= count {
        return false;
    }
    for sibling in path {
        if count <= 1 {
            return false;
        }
        leaf = if index % 2 == 1 {
            merge_pair(sibling, &leaf)
        } else {
            if index + 1 == count && sibling != &leaf {
                return false;
            }
            merge_pair(&leaf, sibling)
        };
        index /= 2;
        count = count.div_ceil(2);
    }
    count == 1 && &leaf == root
}
