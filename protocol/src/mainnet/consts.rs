/// Wire kind of `HacdMint`. Mainnet executes it in `fullnodenext/mainnet/src/hacd.rs`.
pub const KIND_HACD_MINT: u16 = 4;

/// Live kind of `AssetCreate`.
pub const KIND_ASSET_CREATE: u16 = 16;

/// Fullnode kind of `ChannelOpen`.
pub const KIND_CHANNEL_OPEN: u16 = 2;

/// Fullnode kind of `ChannelClose`.
pub const KIND_CHANNEL_CLOSE: u16 = 3;

/// Kinds of the HACD inscription actions (old mint-core inscription.rs).
pub const KIND_HACD_INSC_PUSH: u16 = 32;
/// Kind of [`crate::mainnet::inscription::HacdInscClean`].
pub const KIND_HACD_INSC_CLEAN: u16 = 33;
/// Kind of [`crate::mainnet::inscription::HacdInscEdit`].
pub const KIND_HACD_INSC_EDIT: u16 = 34;
/// Kind of [`crate::mainnet::inscription::HacdInscMove`].
pub const KIND_HACD_INSC_MOVE: u16 = 35;
/// Kind of [`crate::mainnet::inscription::HacdInscDrop`].
pub const KIND_HACD_INSC_DROP: u16 = 36;

/// `custom_message` is present on the wire only when `number` is greater.
///
/// Mainnet value (old hacash-params `mint_rules.diamond.custom_message_after`
/// = 20_000, mirrored by `hacash_params::MAINNET_HACD_CUSTOM_MESSAGE_AFTER`).
/// The boundary is a WIRE rule, so a mainnet decode depends on it exactly.
pub const HACD_CUSTOM_MESSAGE_AFTER: u32 = 20_000;

/// Numbers above this settle at gas x 9 (`extra9`), old mainnet
/// `mint_rules.diamond.burn_90_percent_after` = 30_000 (mirrored by
/// `hacash_params::MAINNET_HACD_BURN_90_PERCENT_AFTER`).
pub const HACD_BURN_AFTER: u32 = 30_000;

/// Mainnet inscription content limit (old `mint_rules.inscription`).
pub const INSCRIPTION_CONTENT_MAX_BYTES: usize = 64;
/// Engraved types at or below this must carry readable text only.
pub const INSCRIPTION_READABLE_TYPE_MAX: u8 = 100;
/// Maximum inscriptions per diamond (also the build-time index bound).
pub const INSCRIPTION_MAX_PER_DIAMOND: usize = 200;
