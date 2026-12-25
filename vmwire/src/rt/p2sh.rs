//! P2SH lock-script hashing + merkle proof wire, ported from
//! `old/vm/src/action/p2sh.rs`. The proof path IS consensus wire (the
//! `P2SHScriptProve` payload) and the scriptmh address derivation is
//! consensus math: leaf `sha3("p2sh_leaf_" || libs || codeconf || lockbox)`,
//! branch `sha3("p2sh_branch_" || left || right)` (`posi == 0` puts the
//! sibling on the LEFT), address = `VERSION_SCRIPTMH(ripemd160(root))`.

use field::{Address, Encode, Hash, ListW1, Reader, Uint1};
use ripemd::{Digest, Ripemd160};
use sys::Ret;

use super::code::CodeConf;
use super::contract::ContractAddrListW1;


/// One Merkle proof step: sibling hash + left/right position (old
/// `PosiHash`). `posi == 0` -> sibling on the LEFT, `posi == 1` -> sibling
/// on the RIGHT.
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct PosiHash {
    pub posi: Uint1,
    pub hash: Hash,
}

/// Merkle proof path (old `MerkelStuffs`).
pub type MerkelStuffs = ListW1<PosiHash>;

/// Result of `scriptmh` derivation (old `ScriptmhCalc`).
#[derive(Debug, Clone)]
pub struct ScriptmhCalc {
    /// Final `SCRIPTMH` address.
    pub address: Address,
    /// `ripemd160(root_sha3)` that becomes the address payload (20 bytes).
    pub payload20: [u8; 20],
    /// SHA3-256 chain: `[0]` is the leaf hash, `.last()` is the root hash.
    pub sha3_path: Vec<Hash>,
}

pub(crate) fn p2sh_sha3(data: impl AsRef<[u8]>) -> [u8; 32] {
    sys::calculate_hash(data.as_ref())
}

pub(crate) fn p2sh_ripemd160(data: impl AsRef<[u8]>) -> [u8; 20] {
    let mut hasher = Ripemd160::new();
    hasher.update(data.as_ref());
    hasher.finalize().into()
}

/// Construct a scriptmh-version address carrying the given 20-byte payload
/// (old `create_scriptmh_addr`).
pub fn create_scriptmh_addr(payload20: [u8; 20]) -> Address {
    let mut raw = [0u8; Address::SIZE];
    raw[0] = Address::VERSION_SCRIPTMH;
    raw[1..].copy_from_slice(&payload20);
    Address::from(raw)
}

/// Compute the `SCRIPTMH` address from the lib list, `codeconf`, lockbox
/// and Merkle proof (old `P2SHScriptProve::calc_scriptmh_from_lockbox`);
/// all hashed raw (`codeconf` one byte, lockbox/siblings without length
/// prefixes).
pub fn calc_scriptmh_from_lockbox(
    adrlibs: &ContractAddrListW1,
    codeconf: CodeConf,
    lockbox: &[u8],
    merkels: &MerkelStuffs,
) -> Ret<ScriptmhCalc> {
    let mut h = Hash::from(p2sh_sha3(
        [
            "p2sh_leaf_".as_bytes().to_vec(),
            adrlibs.encode(),
            vec![codeconf.raw()],
            lockbox.to_vec(),
        ]
        .concat(),
    ));
    let mut path = vec![h];
    for step in merkels.as_list().iter() {
        let posi = step.posi.uint();
        if posi > 1 {
            return Err(sys::errf!(
                "p2sh Merkle position {} invalid, must be 0 or 1",
                posi
            ));
        }
        let ch = h;
        if step.hash == ch {
            return Err(sys::errf!("p2sh Merkle self pair is not allowed"));
        }
        // left or right: posi==0 means sibling on the left, posi==1 means
        // sibling on the right.
        let pair: [Hash; 2] = if posi == 0 {
            [step.hash, ch]
        } else {
            [ch, step.hash]
        };
        let mut buf: Vec<u8> = "p2sh_branch_".as_bytes().to_vec();
        for a in pair.iter() {
            buf.extend_from_slice(a.as_bytes());
        }
        h = Hash::from(p2sh_sha3(buf));
        path.push(h);
    }
    let payload20 = p2sh_ripemd160(h.as_bytes());
    Ok(ScriptmhCalc {
        address: create_scriptmh_addr(payload20),
        payload20,
        sha3_path: path,
    })
}

/// Parse the raw `state_addr || libs || lockbox` stuff (old
/// `P2shEntryPayload::parse` / `machine::transfer::parse_p2sh_code_stuff`).
pub fn parse_p2sh_entry_payload(payload: &[u8]) -> Ret<(Address, Vec<Address>, Vec<u8>)> {
    let mut r = Reader::new(payload);
    let state_addr: Address = r.read()?;
    if !state_addr.is_scriptmh() {
        return Err(sys::errf!(
            "address {} is not scriptmh type",
            state_addr.to_readable()
        ));
    }
    let libs: ContractAddrListW1 = r.read()?;
    let codes = payload[r.used()..].to_vec();
    Ok((state_addr, libs.as_list().iter().map(|a| a.to_addr()).collect(), codes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use field::Decode as _;
    use field::Fixed4;

    fn libs_of(addrs: &[Address]) -> ContractAddrListW1 {
        ContractAddrListW1::from(
            addrs
                .iter()
                .map(|a| super::super::value::ContractAddress::from_addr(*a).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    fn caddr(n: u8) -> Address {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        for b in raw[1..].iter_mut() {
            *b = n;
        }
        Address::from(raw)
    }

    /// PosiHash is 33 raw bytes: u8 posi + 32-byte hash (the old pin).
    #[test]
    fn posi_hash_wire_is_33_bytes() {
        let step = PosiHash {
            posi: Uint1::from(1),
            hash: Hash::from([7u8; 32]),
        };
        let bytes = step.encode();
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes[0], 1);
        let (back, used) = PosiHash::decode(&bytes).unwrap();
        assert_eq!(used, 33);
        assert_eq!(back, step);
    }

    /// The derivation is deterministic and the root ends in a SCRIPTMH
    /// address; a proof step flips with `posi` (both orders derive the same
    /// root when mirrored).
    #[test]
    fn scriptmh_derivation_shape() {
        let libs = libs_of(&[caddr(1), caddr(2)]);
        let codeconf = CodeConf::from_type(super::super::code::CodeType::Bytecode);
        let lockbox = [0xefu8; 4];
        let leaf = Hash::from(p2sh_sha3(
            [
                "p2sh_leaf_".as_bytes().to_vec(),
                libs.encode(),
                vec![codeconf.raw()],
                lockbox.to_vec(),
            ]
            .concat(),
        ));
        let sibling = Hash::from(p2sh_sha3(b"sibling"));
        let proof_right = MerkelStuffs::from(vec![PosiHash {
            posi: Uint1::from(1),
            hash: sibling,
        }])
        .unwrap();
        let a = calc_scriptmh_from_lockbox(&libs, codeconf, &lockbox, &proof_right).unwrap();
        assert!(a.address.is_scriptmh());
        assert_eq!(a.sha3_path.len(), 2);
        assert_eq!(a.sha3_path[0], leaf);
        // posi == 0 mirrors the pair; the root changes.
        let proof_left = MerkelStuffs::from(vec![PosiHash {
            posi: Uint1::from(0),
            hash: sibling,
        }])
        .unwrap();
        let b = calc_scriptmh_from_lockbox(&libs, codeconf, &lockbox, &proof_left).unwrap();
        assert_ne!(a.address, b.address);
        // posi > 1 rejects; self pair rejects.
        let bad = MerkelStuffs::from(vec![PosiHash {
            posi: Uint1::from(2),
            hash: sibling,
        }])
        .unwrap();
        assert!(calc_scriptmh_from_lockbox(&libs, codeconf, &lockbox, &bad).is_err());
        let self_pair = MerkelStuffs::from(vec![PosiHash {
            posi: Uint1::from(1),
            hash: leaf,
        }])
        .unwrap();
        assert!(calc_scriptmh_from_lockbox(&libs, codeconf, &lockbox, &self_pair).is_err());
        // The zero-value Fixed4 etc. stay unused here; sanity on the helper.
        let _ = Fixed4::default();
    }

    /// The entry payload parse: scriptmh context + self-describing lib list
    /// + the rest as the lockbox.
    #[test]
    fn entry_payload_parse() {
        let libs = libs_of(&[caddr(3)]);
        let mut payload = create_scriptmh_addr([9u8; 20]).encode();
        payload.extend(libs.encode());
        payload.extend_from_slice(&[0xef]);
        let (addr, libs_back, codes) = parse_p2sh_entry_payload(&payload).unwrap();
        assert!(addr.is_scriptmh());
        assert_eq!(libs_back.len(), 1);
        assert_eq!(codes, vec![0xef]);
        // A non-scriptmh context rejects.
        let mut bad = caddr(4).encode();
        bad.extend(libs.encode());
        assert!(parse_p2sh_entry_payload(&bad).is_err());
    }
}
