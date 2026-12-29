//! Interfaces used by generated and hand-written schemas.

use super::{ActionSchema, FieldWire, StructSchema};

/// Field type -> wire shape. The `ActionCodec` derive builds schemas from
/// `#ty::WIRE`; types without an impl fail to compile (no silent fallback).
pub trait FieldWireShape {
    const WIRE: FieldWire;
}

/// List element name: generic wire shape for `ListW1<T>`/`ListW2<T>` (`ListW1(T::NAME)`).
/// Only element types needing the generic `ListW1/ListW2(name)` shape implement this trait.
pub trait WireElementName {
    const NAME: &'static str;
}

/// Type-level schema provider: implemented automatically by the `ActionCodec`
/// derive, explicitly by hand-written codecs.
pub trait ActionSchemaProvider {
    const ACTION_SCHEMA: ActionSchema;
}

/// Schema provider for nested structs (`FieldCodec` derive, plus handwritten
/// composites such as `FuncArgvTypes`).
pub trait StructSchemaProvider {
    const STRUCT_SCHEMA: StructSchema;
}
