//! Field wire shape — authoritative `FieldWire` enum mapping each field type to its
//! binary layout, consumed by the SDK codegen. Pure static data, never executes.

mod builtin;
mod traits;
pub use traits::{ActionSchemaProvider, FieldWireShape, StructSchemaProvider, WireElementName};

/// Wire shape of a field (authoritative description of its binary layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldWire {
    /// Fixed-size big-endian unsigned integer: 2/4/5 bytes (`U8` is the 1-byte case).
    U2,
    U4,
    U5,
    /// Arbitrary fixed-size byte block (Fixed2/Fixed3/Fixed4/Fixed16/Fixed10...).
    Fixed(u8),
    /// `unit u8 + dist i8 + big-endian mantissa (<=127B)`.
    Amount,
    /// Amount that preserves its original wire bytes.
    WireAmount,
    /// `version u8 + hash 20`.
    Address,
    /// `first < 240` is an address (21B), otherwise a 1-byte pointer marker.
    AddrOrPtr,
    /// A single address (21B) or a `W1 count + 21n` list.
    AddrOrList,
    /// `W1 length prefix + data`.
    BytesW1,
    /// `W2 length prefix + data`.
    BytesW2,
    /// `W4 length prefix + data`.
    BytesW4,
    /// 8-byte big-endian.
    Satoshi,
    /// Fold64 variable-length compression.
    Fold64,
    /// 5-byte big-endian (`Timestamp(Uint5)`).
    Timestamp,
    /// 7 bytes.
    DiamondName,
    /// 3 bytes (`DiamondNumber`).
    DiamondNumber,
    /// `W1 count + 7n`.
    DiamondNameList,
    /// `serial Fold64 + amount Fold64`.
    AssetAmt,
    /// `W1 count + AssetAmt`.
    AssetAmtW1,
    /// `W1 count + Uint4`.
    ChainIDList,
    /// `W2 count + 97n` (`ListW2<Sign>` of `{publickey, signature}` objects).
    SignW2,
    /// `1-byte count + elements`; the element name resolves to a nested struct
    /// (`StructSchema`) or a built-in leaf (`builtin_leaf_wire`).
    ListW1(&'static str),
    /// `2-byte count + elements`.
    ListW2(&'static str),
    /// Nested named struct (fields described by that struct's schema).
    Struct(&'static str),
    /// `U2 count + recursive actions` (dynamic dispatch, `ActionListW2`).
    ActionList,
    /// `Uint1` count + recursive actions (dynamic dispatch, `ActionListW1`, e.g.
    /// `AstSelect.actions`).
    ActionListW1,
    /// 1-byte unsigned integer (`Uint1`). JS tag `u8` (bit width, not byte count).
    U8,
    /// 1-byte 0/1 boolean. JSON is `true`/`false`; binary is still byte 0/1.
    Bool,
}

impl FieldWire {
    /// Canonical tag used by generated JavaScript metadata.
    pub fn js_wire_tag(self) -> String {
        match self {
            Self::U8 => "u8".to_owned(),
            Self::U2 => "u16".to_owned(),
            Self::U4 => "u32".to_owned(),
            Self::U5 => "u40".to_owned(),
            Self::Bool => "bool".to_owned(),
            Self::Fixed(n) => format!("fixed:{n}"),
            Self::Amount => "amount".to_owned(),
            Self::WireAmount => "wire_amount".to_owned(),
            Self::Address => "address".to_owned(),
            Self::AddrOrPtr => "addr_or_ptr".to_owned(),
            Self::AddrOrList => "addr_or_list".to_owned(),
            Self::BytesW1 => "bytes_w1".to_owned(),
            Self::BytesW2 => "bytes_w2".to_owned(),
            Self::BytesW4 => "bytes_w4".to_owned(),
            Self::Satoshi => "satoshi".to_owned(),
            Self::Fold64 => "fold64".to_owned(),
            Self::Timestamp => "timestamp".to_owned(),
            Self::DiamondName => "diamond_name".to_owned(),
            Self::DiamondNumber => "diamond_number".to_owned(),
            Self::DiamondNameList => "diamond_name_list".to_owned(),
            Self::AssetAmt => "asset_amt".to_owned(),
            Self::AssetAmtW1 => "asset_amt_w1".to_owned(),
            Self::ChainIDList => "chain_id_list".to_owned(),
            Self::SignW2 => "sign_w2".to_owned(),
            Self::ListW1(name) => format!("list_w1:{name}"),
            Self::ListW2(name) => format!("list_w2:{name}"),
            Self::Struct(name) => format!("struct:{name}"),
            Self::ActionList => "action_list".to_owned(),
            Self::ActionListW1 => "action_list_w1".to_owned(),
        }
    }

    /// Generated JavaScript handler for non-parameterized wire tags.
    pub const fn js_handler(self) -> Option<&'static str> {
        Some(match self {
            Self::U8 => "raw_u8",
            Self::U2 => "raw_u16",
            Self::U4 => "raw_u32",
            Self::Bool => "bool",
            Self::U5
            | Self::Amount
            | Self::WireAmount
            | Self::Address
            | Self::AddrOrPtr
            | Self::AddrOrList
            | Self::Satoshi
            | Self::Fold64
            | Self::Timestamp
            | Self::DiamondNumber => "decimal_str",
            Self::BytesW1
            | Self::BytesW2
            | Self::BytesW4
            | Self::DiamondName
            | Self::AssetAmtW1 => "hex_w2",
            Self::AssetAmt => "asset_amt",
            Self::DiamondNameList | Self::ChainIDList => "hex_list",
            Self::ActionList => "action_list",
            Self::ActionListW1 => "action_list_w1",
            Self::Fixed(_) | Self::ListW1(_) | Self::ListW2(_) | Self::Struct(_) | Self::SignW2 => {
                return None;
            }
        })
    }
}

/// Schema description of a single action/struct field. `optional` marks explicit
/// transport presence (W2 prefix, 0 = absent); native wire shape carries no presence marker — the owning codec decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSchema {
    pub name: &'static str,
    pub wire: FieldWire,
    pub optional: bool,
}

impl FieldSchema {
    pub const fn new(name: &'static str, wire: FieldWire) -> Self {
        Self {
            name,
            wire,
            optional: false,
        }
    }

    /// Optional field (explicit transport presence, see the struct doc).
    pub const fn optional(name: &'static str, wire: FieldWire) -> Self {
        Self {
            name,
            wire,
            optional: true,
        }
    }

    pub const fn with_optional(name: &'static str, wire: FieldWire, optional: bool) -> Self {
        Self {
            name,
            wire,
            optional,
        }
    }
}

/// Complete wire schema of an action (or nested struct). `audit_class`, `blob`
/// and `has_code` are static review facts from the definition site, hashed into
/// `schema_set_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditClass {
    Full,
    Structured,
    Branching,
    Opaque,
}

impl AuditClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Structured => "structured",
            Self::Branching => "branching",
            Self::Opaque => "opaque",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ActionSchema {
    pub kind: u16,
    pub name: &'static str,
    pub fields: &'static [FieldSchema],
    pub audit_class: AuditClass,
    pub blob: bool,
    /// The action carries executable VM code (`contract_main_call` /
    /// `contract_deploy` / `contract_update` / `p2sh`); the SDK surfaces its
    /// metadata in `ActionDesc.code` and feeds `vm.code` for decompilation.
    pub has_code: bool,
}

/// Wire schema of a nested struct (not an action, no kind).
#[derive(Debug, Clone, Copy)]
pub struct StructSchema {
    pub name: &'static str,
    pub fields: &'static [FieldSchema],
}
