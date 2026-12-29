//! Publish transaction messages and blobs for sibling actions.

use field::{BytesW1, BytesW2};

/// Attach a message payload (kind 0x0401). Sibling syscalls read the bytes
/// through [`base::ActionConf::message_bytes`].
#[action_derive::action(
    kind = 0x0401,
    tx_min = 2,
    scope = GUARD,
    name = "Message",
    message_bytes = self::message_content,
)]
pub struct Message {
    /// Payload bytes (u8-length-prefixed).
    pub data: BytesW1,
}

/// Attach a blob payload (kind 0x0402). Sibling syscalls read the bytes
/// through [`base::ActionConf::blob_bytes`].
#[action_derive::action(
    kind = 0x0402,
    tx_min = 2,
    scope = GUARD,
    name = "Blob",
    blob_bytes = self::blob_content,
)]
pub struct Blob {
    /// Payload bytes (u16-length-prefixed).
    pub data: BytesW2,
}

/// §8.8 reader of the `Message` payload.
pub fn message_content(action: &Message) -> Option<&[u8]> {
    Some(action.data.as_ref())
}

/// §8.8 reader of the `Blob` payload.
pub fn blob_content(action: &Blob) -> Option<&[u8]> {
    Some(action.data.as_ref())
}
