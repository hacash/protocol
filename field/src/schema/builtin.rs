//! Binary layouts and list element names for the built-in fields.

use super::{FieldWire, FieldWireShape, WireElementName};

use crate::{
    AddrOrList, AddrOrPtr, Address, Amount, AssetAmt, Bool, BytesW1, BytesW2, BytesW4, DiamondName,
    DiamondNameListMax200, DiamondNameListMax60000, DiamondNumber, DiamondNumberAuto, Fixed,
    Fold64, ListW1, ListW2, SatoshiAuto, Timestamp, Uint1, Uint2, Uint4, Uint5, Uint8, WireAmount,
};

impl<T: WireElementName> FieldWireShape for ListW1<T> {
    const WIRE: FieldWire = FieldWire::ListW1(T::NAME);
}
impl<T: WireElementName> FieldWireShape for ListW2<T> {
    const WIRE: FieldWire = FieldWire::ListW2(T::NAME);
}

impl FieldWireShape for Uint1 {
    const WIRE: FieldWire = FieldWire::U8;
}
impl FieldWireShape for Uint2 {
    const WIRE: FieldWire = FieldWire::U2;
}
impl FieldWireShape for Uint4 {
    const WIRE: FieldWire = FieldWire::U4;
}
impl FieldWireShape for Uint5 {
    const WIRE: FieldWire = FieldWire::U5;
}
impl FieldWireShape for Uint8 {
    // `Uint8` is an 8-byte big-endian integer (`fixed_uint!(Uint8, u64, 8)`, aliased `Satoshi`),
    // not 1 byte; `FieldWire::U8` (1 byte) corresponds only to `Uint1` (legacy wire_expr had it wrong).
    const WIRE: FieldWire = FieldWire::Satoshi;
}

impl<const N: usize> FieldWireShape for Fixed<N> {
    const WIRE: FieldWire = FieldWire::Fixed(N as u8);
}

impl FieldWireShape for Amount {
    const WIRE: FieldWire = FieldWire::Amount;
}
impl FieldWireShape for WireAmount {
    const WIRE: FieldWire = FieldWire::WireAmount;
}
impl FieldWireShape for Address {
    const WIRE: FieldWire = FieldWire::Address;
}
impl FieldWireShape for AddrOrPtr {
    const WIRE: FieldWire = FieldWire::AddrOrPtr;
}
impl FieldWireShape for AddrOrList {
    const WIRE: FieldWire = FieldWire::AddrOrList;
}
impl FieldWireShape for BytesW1 {
    const WIRE: FieldWire = FieldWire::BytesW1;
}
impl FieldWireShape for BytesW2 {
    const WIRE: FieldWire = FieldWire::BytesW2;
}
impl FieldWireShape for BytesW4 {
    const WIRE: FieldWire = FieldWire::BytesW4;
}
impl FieldWireShape for Fold64 {
    const WIRE: FieldWire = FieldWire::Fold64;
}
impl FieldWireShape for Timestamp {
    const WIRE: FieldWire = FieldWire::Timestamp;
}
impl FieldWireShape for Bool {
    const WIRE: FieldWire = FieldWire::Bool;
}
impl FieldWireShape for DiamondName {
    const WIRE: FieldWire = FieldWire::DiamondName;
}
impl FieldWireShape for DiamondNumber {
    const WIRE: FieldWire = FieldWire::DiamondNumber;
}
impl FieldWireShape for SatoshiAuto {
    const WIRE: FieldWire = FieldWire::Fold64;
}
impl FieldWireShape for DiamondNumberAuto {
    const WIRE: FieldWire = FieldWire::Fold64;
}
// Diamond name lists are dedicated wrapper types (not generic `ListW1<T>`),
// keeping the generic `ListW1/ListW2("DiamondName")` wire shape.
impl FieldWireShape for DiamondNameListMax200 {
    const WIRE: FieldWire = FieldWire::ListW1("DiamondName");
}
impl FieldWireShape for DiamondNameListMax60000 {
    const WIRE: FieldWire = FieldWire::ListW2("DiamondName");
}
impl FieldWireShape for AssetAmt {
    const WIRE: FieldWire = FieldWire::AssetAmt;
}

// ---- List element names (the `ListW1/ListW2<T>` generic shape resolves element wires here) ----

impl WireElementName for AssetAmt {
    const NAME: &'static str = "AssetAmt";
}
impl WireElementName for Fold64 {
    const NAME: &'static str = "Fold64";
}
impl WireElementName for Uint4 {
    const NAME: &'static str = "Uint4";
}
impl WireElementName for AddrOrPtr {
    const NAME: &'static str = "AddrOrPtr";
}
impl WireElementName for Address {
    const NAME: &'static str = "Address";
}
