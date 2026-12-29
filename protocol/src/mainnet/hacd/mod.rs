//! Diamond minting (kind 4). The action prefix precedes the name, number,
//! previous hash, nonce and address. The final message hash is present only
//! when the number exceeds `HACD_CUSTOM_MESSAGE_AFTER`.
//!
//! The mainnet action set binds execution in `fullnodenext/mainnet/src/hacd.rs`.

use field::{
    Address, Decode, DiamondName, DiamondNumber, Encode, FieldCodec, Fixed8, Hash, Reader,
};
use sys::Ret;

use crate::mainnet::consts::HACD_CUSTOM_MESSAGE_AFTER;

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

impl Decode<chain_policy::DecodeContext<'_>> for HacdMintData {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.address.validate(ctx)
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ctx);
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
/// numbers above `HACD_BURN_AFTER` settle at gas x 9 (old consensus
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
