//! `HacdMint` (kind 4) — CORE-TYPES port of old mint-core/src/action/diamond.rs.
//!
//! Wire: `kind(u16 BE) ‖ HacdMintData`, where `HacdMintData` is
//! `diamond(DiamondName) ‖ number(DiamondNumber) ‖ prev_hash(Hash) ‖
//! nonce(Fixed8) ‖ address(Address) ‖ [custom_message(Hash)]`. The
//! trailing `custom_message` is present on the wire iff
//! `number > HACD_CUSTOM_MESSAGE_AFTER` (the old `custom_message_present`
//! gate); the macro writes the kind prefix — the struct carries no kind
//! field, which re-produces the old byte image exactly.
//!
//! Execution lives in `fullnodenext/mint` (cross-layer `fn` arm; D6).
//! This crate has no x16rs and no diamond-execution body.

use field::{Address, Decode, DiamondName, DiamondNumber, Encode, FieldCodec, Fixed8, Hash, Reader};
use sys::Ret;

use crate::mainnet::consts::{HACD_CUSTOM_MESSAGE_AFTER};

/// Payload of a diamond mint. `custom_message` is number-gated: when the
/// wire omits it the value reads as the zero hash (old
/// `HacdMintData::decode`), so consumers never see `Option`.
///
/// Wire codecs are HAND-WRITTEN (the `json_only` FieldCodec mode keeps
/// them so, exactly like the old implementation): the conditional
/// `custom_message` tail is not expressible by the derived codec.
#[derive(Debug, Clone, PartialEq, Eq, FieldCodec)]
#[field_codec(json_only, optional custom_message when has_custom_message)]
#[derive(Default)]
pub struct HacdMintData {
    /// Six-byte diamond name. Charset is checked at execution, not here.
    pub diamond: DiamondName,
    /// Mint order number.
    pub number: DiamondNumber,
    /// Previous diamond's life hash.
    pub prev_hash: Hash,
    /// Mining nonce (8 bytes).
    pub nonce: Fixed8,
    /// Reward address of the mint.
    pub address: Address,
    /// Custom message hash; present on the wire only above the gate.
    pub custom_message: Hash,
}

impl HacdMintData {
    fn has_custom_message(&self) -> bool {
        custom_message_present(self.number)
    }
}

impl Encode for HacdMintData {
    fn size(&self) -> usize {
        self.diamond.size()
            + Encode::size(&self.number)
            + Encode::size(&self.prev_hash)
            + self.nonce.size()
            + Encode::size(&self.address)
            + if custom_message_present(self.number) {
                Encode::size(&self.custom_message)
            } else {
                0
            }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.diamond.encode_to(out);
        self.number.encode_to(out);
        self.prev_hash.encode_to(out);
        out.extend_from_slice(self.nonce.as_array());
        self.address.encode_to(out);
        if custom_message_present(self.number) {
            self.custom_message.encode_to(out);
        }
    }
}

impl Decode for HacdMintData {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf);
        let diamond: DiamondName = r.read()?;
        let number: DiamondNumber = r.read()?;
        let prev_hash: Hash = r.read()?;
        let raw_nonce = r.read_bytes(Fixed8::SIZE)?;
        let nonce = Fixed8::from(raw_nonce.try_into().expect("Fixed8 slice length checked"));
        let address: Address = r.read()?;
        let custom_message = if custom_message_present(number) {
            r.read()?
        } else {
            Hash::default()
        };
        Ok((
            Self {
                diamond,
                number,
                prev_hash,
                nonce,
                address,
                custom_message,
            },
            r.used(),
        ))
    }
}

/// The wire-presence rule of `custom_message` (old `custom_message_present`).
pub fn custom_message_present(number: DiamondNumber) -> bool {
    number.uint() > HACD_CUSTOM_MESSAGE_AFTER
}

/// Mint one diamond (kind 4, `TOP_ONLY`, tx type 2 minimum). `extra9`:
/// numbers above [`HACD_BURN_AFTER`] settle at gas x 9 (old consensus
/// `burn_90_percent_after` gate — see the const's mainnet-value note).
#[action_derive::action(
    kind = 4,
    tx_min = 2,
    scope = TOP_ONLY,
    name = "hacd_mint",
    ctor = none,
    extra9 = |this: &HacdMint| this.d.number.uint() > crate::mainnet::consts::HACD_BURN_AFTER,
    description = |this: &HacdMint| -> String {
        let mut desc = format!(
            "Mint HACD {} number {} to {}",
            this.d.diamond.to_readable(),
            this.d.number.uint(),
            this.d.address.to_readable()
        );
        if custom_message_present(this.d.number) {
            desc.push_str(&format!(
                " with custom message hash {}",
                field::descfmt::hex_preview(this.d.custom_message.as_bytes(), 32)
            ));
        }
        desc
    },
)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HacdMint {
    /// The mint payload (old `d` field; the old leading `kind: Uint2` is
    /// the action layer's wire prefix now).
    #[action_json("mint")]
    pub d: HacdMintData,
}

impl HacdMint {
    /// Mint `diamond` number `number` with the rest of the payload zeroed
    /// (old `HacdMint::with`).
    pub fn with(diamond: DiamondName, number: DiamondNumber) -> Self {
        Self {
            d: HacdMintData {
                diamond,
                number,
                ..Default::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::ActionDescribe as _;
    use crate::mainnet::consts::HACD_BURN_AFTER;
    use field::{Decode, Encode};

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = 1;
        bytes[20] = n;
        Address::from(bytes)
    }

    fn sample(number: u32, message: Hash) -> HacdMint {
        let mut mint = HacdMint::with(DiamondName::from_readable("WTYUIA").unwrap(), DiamondNumber::from(number));
        mint.d.prev_hash = Hash::from([1u8; 32]);
        mint.d.nonce = Fixed8::from([2u8; 8]);
        mint.d.address = addr(3);
        mint.d.custom_message = message;
        mint
    }

    /// The custom-message gate: numbers at/below the boundary omit the
    /// hash on the wire and decode as zero; numbers above carry it and
    /// re-encode byte-identically. Boundary exercised at the exact const.
    #[test]
    fn hacd_mint_wire_roundtrip_gates_custom_message() {
        let below = sample(HACD_CUSTOM_MESSAGE_AFTER, Hash::from([9u8; 32]));
        assert_eq!(Encode::size(&below), below.encode().len());
        let wire = below.encode();
        assert_eq!(&wire[..2], &[0u8, 4], "u16 BE kind prefix");
        let (decoded, used) = HacdMint::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.d.custom_message, Hash::default(), "below gate: zero message");
        assert_eq!(decoded.encode(), wire, "re-encode drops the omitted field");

        let above = sample(HACD_CUSTOM_MESSAGE_AFTER + 1, Hash::from([9u8; 32]));
        assert_eq!(Encode::size(&above), above.encode().len());
        let wire = above.encode();
        let (decoded, used) = HacdMint::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(decoded.encode(), wire);
        assert_eq!(decoded.d.custom_message, Hash::from([9u8; 32]));

        // A SET message below the gate is dropped by the wire image —
        // consistent with the old encoder (the field is simply absent).
        let dropped = sample(1, Hash::from([5u8; 32]));
        assert!(!dropped.encode().windows(32).any(|w| w == [5u8; 32]));
    }

    /// Wrong kind rejected; trailing bytes stay unconsumed (spec 9.1 puts
    /// the exact-consume rule at the tx/Ref layer).
    #[test]
    fn hacd_mint_decode_validates() {
        let mut wire = sample(HACD_CUSTOM_MESSAGE_AFTER + 1, Hash::from([9u8; 32])).encode();
        wire[1] = 1;
        assert!(HacdMint::decode(&wire).is_err());

        let mut extra = sample(1, Hash::default()).encode();
        extra.push(0);
        let (_, used) = HacdMint::decode(&extra).unwrap();
        assert_eq!(used, extra.len() - 1);
    }

    /// extra9 gate: at/below [`HACD_BURN_AFTER`] no, above yes.
    #[test]
    fn hacd_mint_extra9_gate() {
        let extra9 = |m: &HacdMint| <HacdMint as base::ActionConf>::extra9(m);
        assert!(!extra9(&sample(HACD_BURN_AFTER, Hash::default())));
        assert!(!extra9(&sample(HACD_BURN_AFTER.saturating_sub(1), Hash::default())));
        assert!(extra9(&sample(HACD_BURN_AFTER + 1, Hash::default())));
    }

    /// JSON: `{"kind":4,"mint":{...}}`; kind by number or NAME; the nested
    /// data object carries `custom_message` only above the gate; the
    /// from_json(to_json(x)) roundtrip restores the same value.
    #[test]
    fn hacd_mint_json_roundtrip() {
        // Below the gate the message is NOT part of the value image, so
        // roundtrip below uses a zero message (a set message would be
        // dropped exactly like the wire drops it).
        for (number, message) in [
            (HACD_CUSTOM_MESSAGE_AFTER, Hash::default()),
            (HACD_CUSTOM_MESSAGE_AFTER + 1, Hash::from([7u8; 32])),
        ] {
            let act = sample(number, message);
            let json = {
                let mut out = field::Json::new();
                base::ActionDescribe::to_json(&act, &mut out);
                out.into_string()
            };
            let back = HacdMint::from_json(&json, 0).unwrap();
            assert_eq!(back, act, "number {number}");
            let named = json.replacen("\"kind\":4", "\"kind\":\"hacd_mint\"", 1);
            assert_eq!(HacdMint::from_json(&named, 0).unwrap(), act);
            if custom_message_present(DiamondNumber::from(number)) {
                assert!(json.contains("custom_message"), "above gate JSON: {json}");
            } else {
                assert!(!json.contains("custom_message"), "below gate JSON: {json}");
            }
        }
    }

    /// Description mentions the diamond and (above the gate) the message.
    #[test]
    fn hacd_mint_description() {
        let below = sample(HACD_CUSTOM_MESSAGE_AFTER, Hash::from([9u8; 32]));
        let d = below.description();
        assert!(d.starts_with("Mint HACD WTYUIA number"), "got {d}");
        assert!(!d.contains("custom message hash"));
        let above = sample(HACD_CUSTOM_MESSAGE_AFTER + 1, Hash::from([9u8; 32]));
        assert!(above.description().contains("with custom message hash"));
    }
}
