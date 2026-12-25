//! The old-VM value model, ported from `old/vm/src/value/` (item, field,
//! type, compo, tuple, mod). Serialization is byte-exact with the old
//! storage `Value` codec (`old/vm/src/value/field.rs`): tag byte =
//! `ValueTy` discriminant, fixed-width BE scalars, u16-length-prefixed
//! bytes, embedded address. Tuple/Compo/Handle are runtime-only faces and
//! never serialize (the old codec panics on them; this port returns a
//! `CompoToSerialize` error instead so consensus code cannot panic).
//!
//! Sharing semantics (reference behavior of old `Rc<RefCell<_>>` compo) is
//! kept with `Arc<Mutex<_>>` so `Value` stays `Send` (the machine is a
//! `Send` port object). Mutation through one alias is visible through all
//! of them, exactly like the old VM.

use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use field::{Address, Decode, Encode};
use ripemd::{Digest, Ripemd160};
use sys::{codes, errc, Ret};

use super::error::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, VmrtErr, VmrtRes};

/// Old-VM value type discriminants (`old/vm/src/value/type.rs`).
#[repr(u8)]
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
pub enum ValueTy {
    #[default]
    Nil = 0,
    Bool = 1,
    U8 = 2,
    U16 = 3,
    U32 = 4,
    U64 = 5,
    U128 = 6,
    Bytes = 8,
    Address = 9,
    Tuple = 13,
    Compo = 14,
    Handle = 15,
}

impl ValueTy {
    /// Wire discriminant -> type. Same table as old `ValueTy::build`.
    pub fn build(t: u8) -> Ret<Self> {
        Ok(match t {
            0 => ValueTy::Nil,
            1 => ValueTy::Bool,
            2 => ValueTy::U8,
            3 => ValueTy::U16,
            4 => ValueTy::U32,
            5 => ValueTy::U64,
            6 => ValueTy::U128,
            8 => ValueTy::Bytes,
            9 => ValueTy::Address,
            13 => ValueTy::Tuple,
            14 => ValueTy::Compo,
            15 => ValueTy::Handle,
            _ => return Err(errc(codes::INVALID_FORMAT, "unknown type")),
        })
    }

    /// Old `ValueTy::name`: canonical lowercase type spelling used by
    /// diagnostics and struct-schema errors.
    pub fn name(self) -> &'static str {
        match self {
            ValueTy::Nil => "nil",
            ValueTy::Bool => "bool",
            ValueTy::U8 => "u8",
            ValueTy::U16 => "u16",
            ValueTy::U32 => "u32",
            ValueTy::U64 => "u64",
            ValueTy::U128 => "u128",
            ValueTy::Bytes => "bytes",
            ValueTy::Address => "address",
            ValueTy::Tuple => "tuple",
            ValueTy::Compo => "compo",
            ValueTy::Handle => "handle",
        }
    }

    pub fn is_uint(self) -> bool {
        matches!(self, ValueTy::U8 | ValueTy::U16 | ValueTy::U32 | ValueTy::U64 | ValueTy::U128)
    }

    pub fn uint_bits(self) -> Option<u16> {
        match self {
            ValueTy::U8 => Some(8),
            ValueTy::U16 => Some(16),
            ValueTy::U32 => Some(32),
            ValueTy::U64 => Some(64),
            ValueTy::U128 => Some(128),
            _ => None,
        }
    }
}

/// `TIS` immediate parse (old `parse_value_ty_param`).
pub fn parse_value_ty_param(raw: u8) -> VmrtRes<ValueTy> {
    ValueTy::build(raw).map_err(|e| ItrErr::new(ItrErrCode::InstParamsErr, &e.msg))
}

/// `CTO` immediate parse (old `parse_cto_target_ty_param`).
pub fn parse_cto_target_ty_param(raw: u8) -> VmrtRes<ValueTy> {
    let ty = parse_value_ty_param(raw)?;
    match ty {
        ValueTy::Bool
        | ValueTy::U8
        | ValueTy::U16
        | ValueTy::U32
        | ValueTy::U64
        | ValueTy::U128
        | ValueTy::Bytes
        | ValueTy::Address => Ok(ty),
        _ => itr_err_code!(ItrErrCode::InstParamsErr),
    }
}

/// Canonical bool byte: `0` -> false, `1` -> true, anything else invalid
/// (old `decode_canonical_bool_byte`).
pub fn decode_canonical_bool_byte(byte: u8) -> Option<bool> {
    match byte {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Canonical bool byte encoding (old `encode_canonical_bool_byte`).
pub fn encode_canonical_bool_byte(value: bool) -> u8 {
    if value {
        1
    } else {
        0
    }
}

/// Old `trim_leading_zero_bytes`.
pub fn trim_leading_zero_bytes(buf: &[u8]) -> &[u8] {
    let first_nz = buf.iter().position(|b| *b != 0).unwrap_or(buf.len());
    &buf[first_nz..]
}

/// Canonical map-key bytes for a uint scalar: leading zero bytes trimmed,
/// zero maps to `[0x00]` (old `uint_key_bytes`).
pub fn uint_key_bytes(n: u128) -> Vec<u8> {
    let be = n.to_be_bytes();
    let trimmed = trim_leading_zero_bytes(&be);
    if trimmed.is_empty() {
        vec![0u8]
    } else {
        trimmed.to_vec()
    }
}

/// Immutable shared tuple payload (old `Rc<[Value]>`, `Send` face).
#[derive(Default, Debug, Clone, PartialEq)]
pub struct TupleItem {
    items: Arc<[Value]>,
}

impl TupleItem {
    pub fn new(items: Vec<Value>) -> VmrtRes<Self> {
        if items.is_empty() {
            return itr_err_code!(ItrErrCode::CompoPackError);
        }
        Ok(Self {
            items: Arc::from(items.into_boxed_slice()),
        })
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Old `ptr_eq`: Arc identity (the gas fast path of the compare fee).
    pub fn ptr_eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.items, &other.items)
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn as_slice(&self) -> &[Value] {
        &self.items
    }

    pub fn to_vec(&self) -> Vec<Value> {
        self.items.to_vec()
    }

    /// Value-by-value content equality (old `TupleItem::content_eq`).
    pub fn content_eq(&self, other: &TupleItem) -> VmrtRes<bool> {
        if self.len() != other.len() {
            return Ok(false);
        }
        for (l, r) in self.as_slice().iter().zip(other.as_slice().iter()) {
            if !value_content_eq(l, r)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn val_size(&self) -> usize {
        let mut sum = 0usize;
        for item in self.items.iter() {
            sum = sum.saturating_add(item.val_size());
            if sum == usize::MAX {
                break;
            }
        }
        sum
    }
}

impl fmt::Display for TupleItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.items.iter().map(Value::render).collect();
        f.write_str(&format!("({})", parts.join(",")))
    }
}

/// Mutable shared compo payload: list or `BTreeMap` keyed by raw key bytes
/// (deterministic iteration order — KEYS/VALUES/ITEMCAT are consensus
/// visible). `Arc<Mutex<_>>` keeps old `Rc<RefCell<_>>` reference sharing
/// while staying `Send`.
#[derive(Debug, Default)]
pub struct CompoInner {
    list: Option<VecDeque<Value>>,
    map: Option<BTreeMap<Vec<u8>, Value>>,
}

impl CompoInner {
    fn as_list(&self) -> VmrtRes<&VecDeque<Value>> {
        self.list
            .as_ref()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }

    fn as_list_mut(&mut self) -> VmrtRes<&mut VecDeque<Value>> {
        self.list
            .as_mut()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }

    fn as_map(&self) -> VmrtRes<&BTreeMap<Vec<u8>, Value>> {
        self.map
            .as_ref()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }

    fn as_map_mut(&mut self) -> VmrtRes<&mut BTreeMap<Vec<u8>, Value>> {
        self.map
            .as_mut()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }
}

/// Shared compo handle (old `CompoItem(Rc<RefCell<Compo>>)`).
#[derive(Debug, Clone, Default)]
pub struct CompoItem {
    inner: Arc<Mutex<CompoInner>>,
}

impl PartialEq for CompoItem {
    fn eq(&self, other: &Self) -> bool {
        // Old semantics: Rust `==` is NOT contract-visible comparison for
        // compo values (use `value_content_eq`).
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for CompoItem {}

impl CompoItem {
    pub fn new_list() -> Self {
        CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: Some(VecDeque::new()),
                map: None,
            })),
        }
    }

    pub fn new_map() -> Self {
        CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: None,
                map: Some(BTreeMap::new()),
            })),
        }
    }

    pub fn from_list(items: Vec<Value>) -> VmrtRes<Self> {
        Self::from_list_with_limit(items, super::cap::SpaceCap::DEFAULT_COMPO_LEN_MAX)
    }

    pub fn from_list_with_limit(items: Vec<Value>, limit: usize) -> VmrtRes<Self> {
        if items.len() > limit {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        Ok(CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: Some(items.into()),
                map: None,
            })),
        })
    }

    pub fn from_map(map: BTreeMap<Vec<u8>, Value>) -> VmrtRes<Self> {
        Self::from_map_with_limit(map, super::cap::SpaceCap::DEFAULT_COMPO_LEN_MAX)
    }

    pub fn from_map_with_limit(map: BTreeMap<Vec<u8>, Value>, limit: usize) -> VmrtRes<Self> {
        if map.len() > limit {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        Ok(CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: None,
                map: Some(map),
            })),
        })
    }

    pub fn is_list(&self) -> bool {
        self.inner.lock().map(|g| g.list.is_some()).unwrap_or(false)
    }

    pub fn is_map(&self) -> bool {
        self.inner.lock().map(|g| g.map.is_some()).unwrap_or(false)
    }

    pub fn len(&self) -> VmrtRes<usize> {
        let g = self.inner.lock().map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        Ok(if let Some(l) = &g.list {
            l.len()
        } else {
            g.as_map()?.len()
        })
    }

    pub fn with_list<R>(&self, f: impl FnOnce(&VecDeque<Value>) -> VmrtRes<R>) -> VmrtRes<R> {
        let g = self.inner.lock().map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_list()?)
    }

    pub fn with_map<R>(&self, f: impl FnOnce(&BTreeMap<Vec<u8>, Value>) -> VmrtRes<R>) -> VmrtRes<R> {
        let g = self.inner.lock().map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_map()?)
    }

    pub fn with_list_mut<R>(
        &self,
        f: impl FnOnce(&mut VecDeque<Value>) -> VmrtRes<R>,
    ) -> VmrtRes<R> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_list_mut()?)
    }

    pub fn with_map_mut<R>(
        &self,
        f: impl FnOnce(&mut BTreeMap<Vec<u8>, Value>) -> VmrtRes<R>,
    ) -> VmrtRes<R> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_map_mut()?)
    }

    /// Deep copy (old `Compo::clone_deep` face used by the CLONE opcode).
    pub fn clone_deep(&self) -> VmrtRes<CompoItem> {
        self.clone_deep_with_limit(super::cap::SpaceCap::DEFAULT_COMPO_LEN_MAX)
    }

    pub fn clone_deep_with_limit(&self, limit: usize) -> VmrtRes<CompoItem> {
        let g = self.inner.lock().map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        if let Some(l) = &g.list {
            CompoItem::from_list_with_limit(l.iter().cloned().collect(), limit)
        } else {
            CompoItem::from_map_with_limit(g.as_map()?.clone(), limit)
        }
    }

    /// Content equality (old `Compo::content_eq` face).
    pub fn content_eq(&self, other: &CompoItem) -> VmrtRes<bool> {
        let a = self.inner.lock().map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        let b = other
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        if let (Some(la), Some(lb)) = (&a.list, &b.list) {
            if la.len() != lb.len() {
                return Ok(false);
            }
            for (l, r) in la.iter().zip(lb.iter()) {
                if !value_content_eq(l, r)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        if let (Some(ma), Some(mb)) = (&a.map, &b.map) {
            if ma.len() != mb.len() {
                return Ok(false);
            }
            for (k, v) in ma.iter() {
                match mb.get(k) {
                    Some(v2) => {
                        if !value_content_eq(v, v2)? {
                            return Ok(false);
                        }
                    }
                    None => return Ok(false),
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn val_size(&self) -> VmrtRes<usize> {
        let g = self.inner.lock().map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        if let Some(l) = &g.list {
            let mut sum = 0usize;
            for v in l.iter() {
                sum = sum.saturating_add(v.val_size());
                if sum == usize::MAX {
                    break;
                }
            }
            Ok(sum)
        } else {
            let mut sum = 0usize;
            for (k, v) in g.as_map()?.iter() {
                sum = sum.saturating_add(k.len());
                if sum == usize::MAX {
                    break;
                }
                sum = sum.saturating_add(v.val_size());
                if sum == usize::MAX {
                    break;
                }
            }
            Ok(sum)
        }
    }
}

impl fmt::Display for CompoItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.inner.lock();
        let Ok(g) = g else {
            return f.write_str("compo(<poisoned>)");
        };
        if let Some(l) = &g.list {
            let parts: Vec<String> = l.iter().map(Value::render).collect();
            f.write_str(&format!("[{}]", parts.join(",")))
        } else if let Some(m) = &g.map {
            let parts: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("0x{}:{}", sys::ToHex::to_hex(k.as_slice()), v.render()))
                .collect();
            f.write_str(&format!("{{{}}}", parts.join(",")))
        } else {
            f.write_str("compo(?)")
        }
    }
}

/// Intent handle payload (old `value/handle.rs` `IntentId`): the id is the
/// `IntentRuntime` slot carried inside a `Value::Handle` returned by
/// `intent_new` / `intent_new_flat_kv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentId(pub usize);

/// Runtime reference handle (old `HandleItem(Rc<dyn Any>)`). `Arc` keeps the
/// old pointer-identity equality while remaining `Send + Sync` for the
/// machine port.
#[derive(Clone)]
pub struct HandleItem(Arc<dyn Any + Send + Sync>);

impl HandleItem {
    pub fn new<T: Any + Send + Sync>(value: T) -> Self {
        Self(Arc::new(value))
    }

    pub fn is<T: Any + Send + Sync>(&self) -> bool {
        self.0.is::<T>()
    }

    pub fn downcast_ref<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.0.downcast_ref::<T>()
    }

    pub fn downcast<T: Any + Send + Sync>(self) -> Result<Arc<T>, Self> {
        self.0.downcast::<T>().map_err(Self)
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for HandleItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Handle(..)")
    }
}

impl PartialEq for HandleItem {
    fn eq(&self, other: &Self) -> bool {
        // Intentionally pointer identity (old handle equality law): handles
        // are runtime references, not comparable content values.
        self.ptr_eq(other)
    }
}

impl Eq for HandleItem {}

/// The old-VM value. `Handle` carries runtime handles (intent ids) and
/// never serializes to storage.
#[derive(Default, Debug, Clone, PartialEq)]
pub enum Value {
    #[default]
    Nil,
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    Bytes(Vec<u8>),
    Address(Address),
    Tuple(TupleItem),
    Compo(CompoItem),
    Handle(HandleItem),
}

use Value::*;

// `Eq` marker: `==` is reflexive (scalars by content; compo faces by
// identity, the old `Rc`-equality law). VM semantic equality is
// [`Value::content_eq`], not this trait.
impl Eq for Value {}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl Value {
    /// Rendered text (old `Display`).
    pub fn render(&self) -> String {
        match self {
            Nil => "nil".to_owned(),
            Bool(true) => "true".to_owned(),
            Bool(false) => "false".to_owned(),
            U8(n) => format!("{n}u8"),
            U16(n) => format!("{n}u16"),
            U32(n) => format!("{n}u32"),
            U64(n) => format!("{n}u64"),
            U128(n) => format!("{n}u128"),
            Bytes(b) => match bytes_try_to_readable_string(b) {
                Some(s) => format!("\"{s}\""),
                None => format!("0x{}", sys::ToHex::to_hex(b.as_slice())),
            },
            Address(a) => a.to_readable(),
            Tuple(a) => format!("{a}"),
            Compo(a) => format!("compo({}){}", a.len().unwrap_or(0), a),
            Handle(..) => "handle".to_owned(),
        }
    }

    pub fn ty(&self) -> ValueTy {
        match self {
            Nil => ValueTy::Nil,
            Bool(..) => ValueTy::Bool,
            U8(..) => ValueTy::U8,
            U16(..) => ValueTy::U16,
            U32(..) => ValueTy::U32,
            U64(..) => ValueTy::U64,
            U128(..) => ValueTy::U128,
            Bytes(..) => ValueTy::Bytes,
            Address(..) => ValueTy::Address,
            Tuple(..) => ValueTy::Tuple,
            Compo(..) => ValueTy::Compo,
            Handle(..) => ValueTy::Handle,
        }
    }

    pub fn ty_num(&self) -> u8 {
        self.ty() as u8
    }

    pub fn is_nil(&self) -> bool {
        matches!(self, Nil)
    }

    pub fn is_uint(&self) -> bool {
        self.ty().is_uint()
    }

    pub fn is_bytes(&self) -> bool {
        matches!(self, Bytes(..))
    }

    pub fn bytes(b: Vec<u8>) -> Self {
        Bytes(b)
    }

    /// Wrap a runtime handle payload (old `Value::handle`).
    pub fn handle<T: Any + Send + Sync>(value: T) -> Self {
        Value::Handle(HandleItem::new(value))
    }

    /// Borrow the handle payload, if this is a handle value (old
    /// `Value::match_handle`).
    pub fn match_handle(&self) -> Option<&HandleItem> {
        match self {
            Value::Handle(handle) => Some(handle),
            _ => None,
        }
    }

    /// Representation bytes for field serialization (fixed-width uint BE);
    /// `None` for containers (old `scalar_bytes`).
    pub fn scalar_bytes(&self) -> Option<Vec<u8>> {
        match self {
            Nil => Some(vec![]),
            Bool(n) => Some(vec![encode_canonical_bool_byte(*n)]),
            U8(n) => Some(n.to_be_bytes().into()),
            U16(n) => Some(n.to_be_bytes().into()),
            U32(n) => Some(n.to_be_bytes().into()),
            U64(n) => Some(n.to_be_bytes().into()),
            U128(n) => Some(n.to_be_bytes().into()),
            Bytes(buf) => Some(buf.clone()),
            Address(a) => Some(a.encode()),
            _ => None,
        }
    }

    /// Runtime value byte size (old `val_size`).
    pub fn val_size(&self) -> usize {
        match self {
            Nil => 0,
            Bool(..) => 1,
            U8(..) => 1,
            U16(..) => 2,
            U32(..) => 4,
            U64(..) => 8,
            U128(..) => 16,
            Bytes(b) => b.len(),
            Address(..) => Address::SIZE,
            Tuple(a) => a.val_size(),
            Compo(c) => c.val_size().unwrap_or(0),
            Handle(..) => super::REF_DUP_SIZE,
        }
    }

    /// Duplication accounting size (containers count as one reference,
    /// old `dup_size`).
    pub fn dup_size(&self) -> usize {
        match self {
            Tuple(..) | Compo(..) | Handle(..) => super::REF_DUP_SIZE,
            other => other.val_size(),
        }
    }

    /// Storage-admissible scalar size or `ItemNoSize` for containers
    /// (old `can_get_size`).
    pub fn can_get_size(&self) -> VmrtRes<u16> {
        if let Tuple(..) | Compo(..) | Handle(..) = self {
            return itr_err_code!(ItrErrCode::ItemNoSize);
        }
        let n = self.val_size();
        if n >= u16::MAX as usize {
            return itr_err_code!(ItrErrCode::OutOfValueSize);
        }
        Ok(n as u16)
    }

    fn uint_u128_opt(&self) -> Option<u128> {
        match self {
            U8(n) => Some(*n as u128),
            U16(n) => Some(*n as u128),
            U32(n) => Some(*n as u128),
            U64(n) => Some(*n as u128),
            U128(n) => Some(*n),
            _ => None,
        }
    }

    fn extract_uint_cast<T: TryFrom<u128>>(&self, ty: &str) -> VmrtRes<T> {
        let Some(un) = self.uint_u128_opt() else {
            return itr_err_fmt!(
                ItrErrCode::CastParamFail,
                "cannot cast type {:?} to {}",
                self.render(),
                ty
            );
        };
        T::try_from(un).map_err(|_| {
            ItrErr::new(
                ItrErrCode::CastParamFail,
                &format!("cannot cast param {} to {}", un, ty),
            )
        })
    }

    pub fn extract_u8(&self) -> VmrtRes<u8> {
        self.extract_uint_cast("u8")
    }

    pub fn extract_u16(&self) -> VmrtRes<u16> {
        self.extract_uint_cast("u16")
    }

    pub fn extract_u32(&self) -> VmrtRes<u32> {
        self.extract_uint_cast("u32")
    }

    pub fn extract_u64(&self) -> VmrtRes<u64> {
        self.extract_uint_cast("u64")
    }

    /// Strict u128 extractor: only uint variants (old `extract_u128`).
    pub fn extract_u128(&self) -> VmrtRes<u128> {
        self.extract_uint_cast("u128")
    }

    /// Runtime truthiness (old `extract_bool`): uints by value, bool by
    /// itself, nil false, bytes/address any non-zero byte.
    pub fn extract_bool(&self) -> VmrtRes<bool> {
        if let Some(n) = self.uint_u128_opt() {
            return Ok(n != 0);
        }
        match self {
            Bool(b) => Ok(*b),
            Nil => Ok(false),
            Bytes(b) => Ok(b.iter().any(|x| *x != 0)),
            Address(a) => Ok(a.as_bytes().iter().any(|x| *x != 0)),
            _ => itr_err_fmt!(
                ItrErrCode::CastFail,
                "cannot cast {:?} to bool",
                self.ty()
            ),
        }
    }

    /// Build a typed value from raw payload bytes (old `type_from`), used by
    /// `CTO` and the bool storage decode path.
    pub fn type_from(ty: ValueTy, stuff: Vec<u8>) -> VmrtRes<Self> {
        macro_rules! cast_err {
            () => {
                itr_err_fmt!(
                    ItrErrCode::CastParamFail,
                    "cannot cast 0x{} to type id {:?}",
                    sys::ToHex::to_hex(stuff.as_slice()),
                    ty
                )
            };
        }
        macro_rules! uint {
            ($ty:ty, $n:expr) => {{
                let mut out = [0u8; $n];
                out.copy_from_slice(&stuff[..$n]);
                <$ty>::from_be_bytes(out)
            }};
        }
        let vlen = stuff.len();
        macro_rules! ensure_len {
            ($l:expr) => {
                if vlen != $l {
                    return cast_err!();
                }
            };
        }
        match ty {
            ValueTy::Nil => {
                ensure_len!(0);
                Ok(Nil)
            }
            ValueTy::Bool => {
                ensure_len!(1);
                match decode_canonical_bool_byte(stuff[0]) {
                    Some(b) => Ok(Bool(b)),
                    None => cast_err!(),
                }
            }
            ValueTy::U8 => {
                ensure_len!(1);
                Ok(U8(stuff[0]))
            }
            ValueTy::U16 => {
                ensure_len!(2);
                Ok(U16(uint!(u16, 2)))
            }
            ValueTy::U32 => {
                ensure_len!(4);
                Ok(U32(uint!(u32, 4)))
            }
            ValueTy::U64 => {
                ensure_len!(8);
                Ok(U64(uint!(u64, 8)))
            }
            ValueTy::U128 => {
                ensure_len!(16);
                Ok(U128(uint!(u128, 16)))
            }
            ValueTy::Bytes => Ok(Bytes(stuff)),
            ValueTy::Address => {
                let (a, _used) = Address::decode(&stuff).map_err(|_| ItrErr::code(ItrErrCode::CastParamFail))?;
                Ok(Address(a))
            }
            _ => itr_err_fmt!(ItrErrCode::CastParamFail, "cannot cast to container type {:?}", ty),
        }
    }

    /// Derive map key bytes from a value (old `extract_key_bytes`): uint
    /// keys use the minimal big-endian trimmed bytes (equal uints share one
    /// slot); `Bytes`/`Address` use raw bytes. Bool, Nil, empty bytes and
    /// containers are rejected.
    pub fn extract_key_bytes(&self) -> VmrtRes<Vec<u8>> {
        self.extract_key_bytes_with_error_code(ItrErrCode::CastBeKeyFail)
    }

    /// Key bytes with the caller-directed error code (old
    /// `extract_key_bytes_with_error_code`).
    pub fn extract_key_bytes_with_error_code(&self, ec: ItrErrCode) -> VmrtRes<Vec<u8>> {
        match self {
            Bool(..) => itr_err_code!(ec),
            Nil => itr_err_code!(ec),
            U8(..) | U16(..) | U32(..) | U64(..) | U128(..) => {
                Ok(uint_key_bytes(self.extract_u128()?))
            }
            _ => {
                let key = self.extract_bytes_with_error_code(ec)?;
                if key.is_empty() {
                    return itr_err_code!(ec);
                }
                Ok(key)
            }
        }
    }

    /// VM semantic equality (old `value_content_eq`).
    pub fn content_eq(&self, other: &Value) -> VmrtRes<bool> {
        value_content_eq(self, other)
    }

    /// Pack call arguments the old way: 0 items -> Nil, 1 item -> the item
    /// itself, n items -> a tuple (old `pack_call_args` / `pack_tuple`).
    pub fn pack_call_args(items: Vec<Value>) -> VmrtRes<Self> {
        match items.len() {
            0 => Ok(Nil),
            1 => Ok(items.into_iter().next().unwrap()),
            _ => Ok(Tuple(TupleItem::new(items)?)),
        }
    }

    /***************** value/canbe.rs port *****************/

    /// Storage-admissible size check (old `valid`).
    pub fn valid_with_cap(&self, cap: &super::cap::SpaceCap) -> VmrtRes<Self> {
        match self.can_get_size() {
            Ok(n) => {
                if n as usize > cap.value_size {
                    itr_err_code!(ItrErrCode::OutOfValueSize)
                } else {
                    Ok(self.clone())
                }
            }
            Err(ItrErr(ItrErrCode::ItemNoSize, _)) => Ok(self.clone()),
            Err(e) => Err(e),
        }
    }

    /// Byte-length face of the value (old `extract_bytes_len_with_error_code`).
    pub fn extract_bytes_len_with_error_code(&self, ec: ItrErrCode) -> VmrtRes<usize> {
        match self {
            Bool(..) | U8(..) => Ok(1),
            U16(..) => Ok(2),
            U32(..) => Ok(4),
            U64(..) => Ok(8),
            U128(..) => Ok(16),
            Bytes(b) => Ok(b.len()),
            Address(..) => Ok(Address::SIZE),
            _ => itr_err_code!(ec),
        }
    }

    /// Runtime byte normalization; `Nil` rejected (old
    /// `extract_bytes_with_error_code`).
    pub fn extract_bytes_with_error_code(&self, ec: ItrErrCode) -> VmrtRes<Vec<u8>> {
        if matches!(self, Nil) {
            return itr_err_code!(ec);
        }
        match self.scalar_bytes() {
            Some(bytes) => Ok(bytes),
            None => itr_err_code!(ec),
        }
    }

    /// Byte view of the value (old `extract_bytes`).
    pub fn extract_bytes(&self) -> VmrtRes<Vec<u8>> {
        self.extract_bytes_with_error_code(ItrErrCode::CastBeBytesFail)
    }

    /// Materialize call-data bytes (old `extract_call_data`): Nil -> empty,
    /// one-layer Compo list is deferred CAT, Tuple/Handle/Map/nested is a
    /// directed reject.
    pub fn extract_call_data(&self, cap: &super::cap::SpaceCap) -> VmrtRes<Vec<u8>> {
        let ec = ItrErrCode::CastBeCallDataFail;
        match self {
            Nil => Ok(vec![]),
            Compo(c) => {
                let mut chunks = Vec::new();
                let is_list = c.with_list(|l| {
                    for item in l.iter() {
                        chunks.push(item.extract_bytes_with_error_code(ec)?);
                    }
                    Ok(())
                });
                if is_list.is_err() {
                    return itr_err_code!(ec);
                }
                let mut out = Vec::new();
                for chunk in chunks {
                    if out.len().saturating_add(chunk.len()) > cap.call_data_size {
                        return itr_err_code!(ItrErrCode::OutOfValueSize);
                    }
                    out.extend_from_slice(&chunk);
                }
                Ok(out)
            }
            _ => {
                let bytes = self.extract_bytes_with_error_code(ec)?;
                if bytes.len() > cap.call_data_size {
                    return itr_err_code!(ItrErrCode::OutOfValueSize);
                }
                Ok(bytes)
            }
        }
    }

    fn is_scalar_value(&self) -> bool {
        matches!(
            self,
            Nil | Bool(..) | U8(..) | U16(..) | U32(..) | U64(..) | U128(..) | Bytes(..)
                | Address(..)
        )
    }

    fn check_scalar_as(&self, ec: ItrErrCode) -> VmrtErr {
        if self.is_scalar_value() {
            Ok(())
        } else {
            itr_err_code!(ec)
        }
    }

    fn check_func_tuple_item(&self, ec: ItrErrCode) -> VmrtErr {
        match self {
            Tuple(..) => itr_err_code!(ec),
            Compo(..) | Handle(..) => Ok(()),
            _ => self.check_scalar_as(ec),
        }
    }

    fn check_func_boundary(&self, ec: ItrErrCode) -> VmrtErr {
        match self {
            Tuple(tuple) => {
                for item in tuple.as_slice() {
                    item.check_func_tuple_item(ec)?;
                }
                Ok(())
            }
            Compo(..) | Handle(..) => Ok(()),
            _ => self.check_scalar_as(ec),
        }
    }

    fn check_vm_boundary_compo(compo: &CompoItem, ec: ItrErrCode) -> VmrtErr {
        let list = compo.with_list(|l| {
            for item in l.iter() {
                item.check_scalar_as(ec)?;
            }
            Ok(())
        });
        if list.is_ok() {
            return Ok(());
        }
        compo.with_map(|m| {
            for value in m.values() {
                value.check_scalar_as(ec)?;
            }
            Ok(())
        })
    }

    fn check_vm_tuple_item(value: &Value, ec: ItrErrCode) -> VmrtErr {
        match value {
            Tuple(..) => itr_err_code!(ec),
            Compo(compo) => Self::check_vm_boundary_compo(compo, ec),
            _ => value.check_scalar_as(ec),
        }
    }

    fn check_vm_boundary(&self, ec: ItrErrCode) -> VmrtErr {
        match self {
            Tuple(tuple) => {
                for item in tuple.as_slice() {
                    Self::check_vm_tuple_item(item, ec)?;
                }
                Ok(())
            }
            Compo(compo) => Self::check_vm_boundary_compo(compo, ec),
            _ => self.check_scalar_as(ec),
        }
    }

    /// Non-nil scalar admission (old `check_non_nil_scalar`).
    pub fn check_non_nil_scalar(&self, nil_ec: ItrErrCode) -> VmrtErr {
        if matches!(self, Nil) {
            return itr_err_code!(nil_ec);
        }
        self.check_scalar_as(ItrErrCode::CastBeValueFail)
    }

    /// Scalar admission (old `check_scalar`).
    pub fn check_scalar(&self) -> VmrtErr {
        self.check_scalar_as(ItrErrCode::CastBeValueFail)
    }

    /// Tuple-item admission (old `check_tuple_item`).
    pub fn check_tuple_item(&self) -> VmrtErr {
        match self {
            Tuple(..) => itr_err_code!(ItrErrCode::CastBeValueFail),
            Compo(..) | Handle(..) => Ok(()),
            _ => self.check_scalar_as(ItrErrCode::CastBeValueFail),
        }
    }

    /// Boundary value cap walk (old `check_boundary_value_cap`).
    pub fn check_boundary_value_cap(&self, cap: &super::cap::SpaceCap) -> VmrtErr {
        match self {
            Tuple(tuple) => {
                for item in tuple.as_slice() {
                    item.check_boundary_value_cap(cap)?;
                }
                Ok(())
            }
            Compo(compo) => {
                let list = compo.with_list(|l| {
                    for item in l.iter() {
                        item.check_boundary_value_cap(cap)?;
                    }
                    Ok(())
                });
                if list.is_ok() {
                    return Ok(());
                }
                compo.with_map(|m| {
                    for (key, value) in m.iter() {
                        if key.len() > cap.value_size {
                            return itr_err_code!(ItrErrCode::OutOfValueSize);
                        }
                        value.check_boundary_value_cap(cap)?;
                    }
                    Ok(())
                })
            }
            _ => {
                self.valid_with_cap(cap)?;
                Ok(())
            }
        }
    }

    /// Function argv boundary (old `check_func_argv`).
    pub fn check_func_argv(&self) -> VmrtErr {
        self.check_func_boundary(ItrErrCode::CastBeFnArgvFail)?;
        if let Tuple(tuple) = self {
            if tuple.len() > super::MAX_FUNC_PARAM_LEN {
                return itr_err_fmt!(
                    ItrErrCode::CastBeFnArgvFail,
                    "func argv length cannot more than {}",
                    super::MAX_FUNC_PARAM_LEN
                );
            }
        }
        Ok(())
    }

    /// Function return boundary (old `check_func_retv`).
    pub fn check_func_retv(&self) -> VmrtErr {
        self.check_func_boundary(ItrErrCode::CastBeFnRetvFail)
    }

    /// VM-boundary argv (old `check_vm_boundary_argv`).
    pub fn check_vm_boundary_argv(&self) -> VmrtErr {
        self.check_vm_boundary(ItrErrCode::CastBeFnArgvFail)?;
        if let Tuple(tuple) = self {
            if tuple.len() > super::MAX_FUNC_PARAM_LEN {
                return itr_err_fmt!(
                    ItrErrCode::CastBeFnArgvFail,
                    "func argv length cannot more than {}",
                    super::MAX_FUNC_PARAM_LEN
                );
            }
        }
        Ok(())
    }

    /// VM-boundary return (old `check_vm_boundary_retv`).
    pub fn check_vm_boundary_retv(&self) -> VmrtErr {
        match self {
            Value::Handle(..) => itr_err_fmt!(
                ItrErrCode::CastBeFnRetvFail,
                "return type Handle is not supported"
            ),
            _ => self.check_vm_boundary(ItrErrCode::CastBeFnRetvFail),
        }
    }

    /// Container length caps (old `check_container_cap`).
    pub fn check_container_cap(&self, cap: &super::cap::SpaceCap) -> VmrtErr {
        match self {
            Tuple(tuple) => {
                if tuple.len() > cap.tuple_length {
                    return itr_err_code!(ItrErrCode::OutOfCompoLen);
                }
                for item in tuple.as_slice() {
                    item.check_container_cap(cap)?;
                }
                Ok(())
            }
            Compo(compo) => {
                if compo.len()? > cap.compo_length {
                    return itr_err_code!(ItrErrCode::OutOfCompoLen);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /***************** value/cast.rs port *****************/

    fn cast_uint_name(bits: u16) -> &'static str {
        match bits {
            8 => "U8",
            16 => "U16",
            32 => "U32",
            64 => "U64",
            128 => "U128",
            _ => "UINT",
        }
    }

    fn bytes_to_uint_width(buf: &[u8], bits: u16) -> VmrtRes<Value> {
        match bits {
            8 => Ok(U8(u8::from_be_bytes(
                fit_be_bytes::<1>(buf).ok_or_else(|| {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()).render(),
                            Self::cast_uint_name(bits)
                        ),
                    )
                })?,
            ))),
            16 => Ok(U16(u16::from_be_bytes(
                fit_be_bytes::<2>(buf).ok_or_else(|| {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()).render(),
                            Self::cast_uint_name(bits)
                        ),
                    )
                })?,
            ))),
            32 => Ok(U32(u32::from_be_bytes(
                fit_be_bytes::<4>(buf).ok_or_else(|| {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()).render(),
                            Self::cast_uint_name(bits)
                        ),
                    )
                })?,
            ))),
            64 => Ok(U64(u64::from_be_bytes(
                fit_be_bytes::<8>(buf).ok_or_else(|| {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()).render(),
                            Self::cast_uint_name(bits)
                        ),
                    )
                })?,
            ))),
            128 => Ok(U128(u128::from_be_bytes(
                fit_be_bytes::<16>(buf).ok_or_else(|| {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()).render(),
                            Self::cast_uint_name(bits)
                        ),
                    )
                })?,
            ))),
            _ => itr_err_code!(ItrErrCode::CastFail),
        }
    }

    fn to_u128_relaxed(&self) -> VmrtRes<u128> {
        if let Some(n) = self.uint_u128_opt() {
            return Ok(n);
        }
        match self {
            Nil => Ok(0),
            Bool(b) => Ok(if *b { 1 } else { 0 }),
            Bytes(buf) => {
                let raw = trim_leading_zero_bytes(buf);
                match fit_be_bytes::<16>(raw) {
                    Some(out) => Ok(u128::from_be_bytes(out)),
                    None => itr_err_fmt!(
                        ItrErrCode::CastFail,
                        "cannot cast 0x{} to u128",
                        sys::ToHex::to_hex(buf.as_slice())
                    ),
                }
            }
            Address(a) => {
                let raw = trim_leading_zero_bytes(a.as_bytes());
                match fit_be_bytes::<16>(raw) {
                    Some(out) => Ok(u128::from_be_bytes(out)),
                    None => itr_err_code!(ItrErrCode::CastFail),
                }
            }
            _ => itr_err_fmt!(
                ItrErrCode::CastFail,
                "cannot cast {} to u128",
                self.render()
            ),
        }
    }

    pub fn to_uint_value(&self) -> VmrtRes<Value> {
        if self.ty().is_uint() {
            return Ok(self.clone());
        }
        itr_err_fmt!(ItrErrCode::CastFail, "cannot cast {} to uint", self.render())
    }

    fn cast_to_uint_width(&mut self, bits: u16) -> VmrtErr {
        if !matches!(bits, 8 | 16 | 32 | 64 | 128) {
            return itr_err_code!(ItrErrCode::CastFail);
        }
        let name = Self::cast_uint_name_of(bits);
        if let Bytes(buf) = self {
            *self = Self::bytes_to_uint_width(buf, bits)?;
            return Ok(());
        }
        let v = self.to_u128_relaxed().map_err(|_| {
            ItrErr::new(
                ItrErrCode::CastFail,
                &format!("cannot cast {} to {}", self.render(), name),
            )
        })?;
        let width_err = || {
            ItrErr::new(
                ItrErrCode::CastFail,
                &format!("cannot cast {} to {}", self.render(), name),
            )
        };
        *self = match bits {
            8 => U8(u8::try_from(v).map_err(|_| width_err())?),
            16 => U16(u16::try_from(v).map_err(|_| width_err())?),
            32 => U32(u32::try_from(v).map_err(|_| width_err())?),
            64 => U64(u64::try_from(v).map_err(|_| width_err())?),
            128 => U128(v),
            _ => return itr_err_code!(ItrErrCode::CastFail),
        };
        Ok(())
    }

    fn cast_uint_name_of(bits: u16) -> &'static str {
        match bits {
            8 => "U8",
            16 => "U16",
            32 => "U32",
            64 => "U64",
            128 => "U128",
            _ => "UINT",
        }
    }

    fn same_width_err(values: &[&Value]) -> ItrErr {
        ItrErr::new(
            ItrErrCode::CastFail,
            &format!(
                "cannot do arithmetic cast between {}",
                values
                    .iter()
                    .map(|v| v.render())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    }

    /// Widen two operands to the wider width (old `cast_same_uint_width2`).
    pub fn cast_same_uint_width2(x: &mut Value, y: &mut Value) -> VmrtErr {
        let (Some(lb), Some(rb)) = (x.ty().uint_bits(), y.ty().uint_bits()) else {
            return Err(Self::same_width_err(&[x, y]));
        };
        let tb = lb.max(rb);
        if lb < tb {
            x.cast_to_uint_width(tb)?;
        }
        if rb < tb {
            y.cast_to_uint_width(tb)?;
        }
        Ok(())
    }

    /// Widen three operands (old `cast_same_uint_width3`).
    pub fn cast_same_uint_width3(x: &mut Value, y: &mut Value, z: &mut Value) -> VmrtErr {
        let (Some(xb), Some(yb), Some(zb)) =
            (x.ty().uint_bits(), y.ty().uint_bits(), z.ty().uint_bits())
        else {
            return Err(Self::same_width_err(&[x, y, z]));
        };
        let tb = xb.max(yb).max(zb);
        if xb < tb {
            x.cast_to_uint_width(tb)?;
        }
        if yb < tb {
            y.cast_to_uint_width(tb)?;
        }
        if zb < tb {
            z.cast_to_uint_width(tb)?;
        }
        Ok(())
    }

    /// Arithmetic operand normalization (old `arithmetic_args2`).
    pub fn arithmetic_args2(x: &Value, y: &Value) -> VmrtRes<(Value, Value)> {
        let mut lx = x.to_uint_value()?;
        let mut ry = y.to_uint_value()?;
        Self::cast_same_uint_width2(&mut lx, &mut ry)?;
        Ok((lx, ry))
    }

    /// Same-width normalization over four operands (old
    /// `cast_same_uint_width4`).
    pub fn cast_same_uint_width4(w: &mut Value, x: &mut Value, y: &mut Value, z: &mut Value) -> VmrtErr {
        let (Some(wb), Some(xb), Some(yb), Some(zb)) = (
            w.ty().uint_bits(),
            x.ty().uint_bits(),
            y.ty().uint_bits(),
            z.ty().uint_bits(),
        ) else {
            return Err(Self::same_width_err(&[w, x, y, z]));
        };
        let tb = wb.max(xb).max(yb).max(zb);
        if wb < tb {
            w.cast_to_uint_width(tb)?;
        }
        if xb < tb {
            x.cast_to_uint_width(tb)?;
        }
        if yb < tb {
            y.cast_to_uint_width(tb)?;
        }
        if zb < tb {
            z.cast_to_uint_width(tb)?;
        }
        Ok(())
    }

    /// Arithmetic operand normalization over four operands (old
    /// `arithmetic_args4`).
    pub fn arithmetic_args4(
        w: &Value,
        x: &Value,
        y: &Value,
        z: &Value,
    ) -> VmrtRes<(Value, Value, Value, Value)> {
        let mut lw = w.to_uint_value()?;
        let mut lx = x.to_uint_value()?;
        let mut my = y.to_uint_value()?;
        let mut rz = z.to_uint_value()?;
        Self::cast_same_uint_width4(&mut lw, &mut lx, &mut my, &mut rz)?;
        Ok((lw, lx, my, rz))
    }

    /// Arithmetic operand normalization (old `arithmetic_args3`).
    pub fn arithmetic_args3(
        x: &Value,
        y: &Value,
        z: &Value,
    ) -> VmrtRes<(Value, Value, Value)> {
        let mut lx = x.to_uint_value()?;
        let mut my = y.to_uint_value()?;
        let mut rz = z.to_uint_value()?;
        Self::cast_same_uint_width3(&mut lx, &mut my, &mut rz)?;
        Ok((lx, my, rz))
    }

    /// Bool coercion (old `cast_bool`).
    pub fn cast_bool(&mut self) -> VmrtErr {
        *self = Bool(self.extract_bool()?);
        Ok(())
    }

    /// Bool negation (old `cast_bool_not`).
    pub fn cast_bool_not(&mut self) -> VmrtErr {
        self.cast_bool()?;
        if let Bool(b) = self {
            *b = !*b;
        }
        Ok(())
    }

    /// Widening/narrowing uint cast (old `cast_to_uint_width` public face).
    pub fn cast_width(&mut self, bits: u16) -> VmrtErr {
        self.cast_to_uint_width(bits)
    }

    /// Bytes normalization (old `cast_bytes`).
    pub fn cast_bytes(&mut self) -> VmrtErr {
        if matches!(self, Bytes(..)) {
            return Ok(());
        }
        *self = Bytes(self.extract_bytes_with_error_code(ItrErrCode::CastFail)?);
        Ok(())
    }

    /// Address normalization (old `cast_addr`).
    pub fn cast_addr(&mut self) -> VmrtErr {
        if matches!(self, Address(..)) {
            return Ok(());
        }
        self.cast_bytes()?;
        let Bytes(buf) = self else {
            return itr_err_code!(ItrErrCode::CastFail);
        };
        if buf.len() != Address::SIZE {
            return itr_err_fmt!(
                ItrErrCode::CastFail,
                "address bytes length {} invalid, expected {}",
                buf.len(),
                Address::SIZE
            );
        }
        let adr = Address::decode(buf)
            .map_err(|_| ItrErr::code(ItrErrCode::CastFail))?
            .0;
        *self = Address(adr);
        Ok(())
    }

    fn cast_to_ty(&mut self, ty: ValueTy) -> VmrtErr {
        match ty {
            ValueTy::Bool => self.cast_bool(),
            ValueTy::U8 => self.cast_to_uint_width(8),
            ValueTy::U16 => self.cast_to_uint_width(16),
            ValueTy::U32 => self.cast_to_uint_width(32),
            ValueTy::U64 => self.cast_to_uint_width(64),
            ValueTy::U128 => self.cast_to_uint_width(128),
            ValueTy::Bytes => self.cast_bytes(),
            ValueTy::Address => self.cast_addr(),
            _ => itr_err_code!(ItrErrCode::CastFail),
        }
    }

    /// `CTO` cast by raw type id (old `cast_to`).
    pub fn cast_to(&mut self, ty: u8) -> VmrtErr {
        let ty = ValueTy::build(ty).map_err(|_| ItrErr::code(ItrErrCode::CastFail))?;
        self.cast_to_ty(ty)
    }

    fn fn_boundary_type_fail(expect: ValueTy, actual: ValueTy) -> ItrErr {
        ItrErr::new(
            ItrErrCode::CallArgvTypeFail,
            &format!("expected {:?} but got {:?}", expect, actual),
        )
    }

    fn map_boundary_cast_error(expect: ValueTy, actual: ValueTy, err: ItrErr) -> ItrErr {
        let ItrErr(_, msg) = err;
        if msg.is_empty() {
            Self::fn_boundary_type_fail(expect, actual)
        } else {
            ItrErr::new(ItrErrCode::CallArgvTypeFail, &msg)
        }
    }

    /// Call-boundary implicit coercion (old `cast_param`): same type ok,
    /// uint->uint widening, Address<->21-byte Bytes both ways.
    pub fn cast_param(&mut self, ty: ValueTy) -> VmrtErr {
        let actual = self.ty();
        if ty == actual {
            return Ok(());
        }
        if ty.is_uint() && actual.is_uint() {
            return self
                .cast_to_ty(ty)
                .map_err(|err| Self::map_boundary_cast_error(ty, actual, err));
        }
        if (ty == ValueTy::Address && actual == ValueTy::Bytes)
            || (ty == ValueTy::Bytes && actual == ValueTy::Address)
        {
            return self
                .cast_to_ty(ty)
                .map_err(|err| Self::map_boundary_cast_error(ty, actual, err));
        }
        Err(Self::fn_boundary_type_fail(ty, actual))
    }

    /// Non-mutating param check (old `check_param_type`).
    pub fn check_param_type(&self, ty: ValueTy) -> VmrtErr {
        let mut tmp = self.clone();
        tmp.cast_param(ty)
    }
}

/// VM semantic equality (old `value_content_eq`).
pub fn value_content_eq(lhs: &Value, rhs: &Value) -> VmrtRes<bool> {
    if lhs.is_uint() && rhs.is_uint() {
        return Ok(lhs.extract_u128()? == rhs.extract_u128()?);
    }
    if let (Bytes(l), Address(r)) | (Address(r), Bytes(l)) = (lhs, rhs) {
        if l.len() == Address::SIZE {
            return Ok(l.as_slice() == r.as_bytes());
        }
    }
    if lhs.ty() != rhs.ty() {
        return itr_err_fmt!(
            ItrErrCode::Arithmetic,
            "cannot compare different types {} and {}",
            lhs.render(),
            rhs.render()
        );
    }
    match (lhs, rhs) {
        (Nil, Nil) => Ok(true),
        (Bool(l), Bool(r)) => Ok(l == r),
        (Bytes(l), Bytes(r)) => Ok(l == r),
        (Address(l), Address(r)) => Ok(l == r),
        (Tuple(l), Tuple(r)) => l.content_eq(r),
        (Compo(l), Compo(r)) => CompoItem::content_eq(l, r),
        (Handle(..), Handle(..)) => {
            itr_err_fmt!(ItrErrCode::Arithmetic, "cannot compare {:?} and {:?}", lhs, rhs)
        }
        (U8(l), U8(r)) => Ok(l == r),
        (U16(l), U16(r)) => Ok(l == r),
        (U32(l), U32(r)) => Ok(l == r),
        (U64(l), U64(r)) => Ok(l == r),
        (U128(l), U128(r)) => Ok(l == r),
        _ => itr_err_fmt!(
            ItrErrCode::Arithmetic,
            "cannot compare {} and {}",
            lhs.render(),
            rhs.render()
        ),
    }
}

/// Old `bytes_try_to_readable_string`: printable ASCII (no quote/backslash)
/// renders as text; otherwise `None`.
pub fn bytes_try_to_readable_string(b: &[u8]) -> Option<String> {
    if b.is_empty() {
        return Some(String::new());
    }
    let mut out = String::with_capacity(b.len());
    for &c in b {
        if (0x20..0x7f).contains(&c) && c != b'"' && c != b'\\' {
            out.push(c as char);
        } else {
            return None;
        }
    }
    Some(out)
}

/// Old `fit_be_bytes`: right-align `buf` into an N-byte big-endian word,
/// rejecting non-zero overflow bytes.
pub fn fit_be_bytes<const N: usize>(buf: &[u8]) -> Option<[u8; N]> {
    if buf.len() <= N {
        let mut out = [0u8; N];
        out[N - buf.len()..].copy_from_slice(buf);
        return Some(out);
    }
    let cut = buf.len() - N;
    if buf[..cut].iter().any(|b| *b != 0) {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&buf[cut..]);
    Some(out)
}

impl ValueTy {
    /// Allowed as a function parameter (old `check_func_argv_type`).
    pub fn check_func_argv_type(self) -> VmrtErr {
        match self {
            ValueTy::Nil | ValueTy::Tuple => itr_err_fmt!(
                ItrErrCode::CastBeFnArgvFail,
                "Value Type {:?} cannot be func argv",
                self
            ),
            _ => Ok(()),
        }
    }

    /// Allowed as a function return value (old `check_func_retv_type`).
    pub fn check_func_retv_type(self) -> VmrtErr {
        match self {
            ValueTy::Nil => itr_err_fmt!(
                ItrErrCode::CastBeFnRetvFail,
                "Value Type {:?} cannot be func retval",
                self
            ),
            _ => Ok(()),
        }
    }
}

/// Raw-key storage key container (old `ValueKey`): opaque bytes, decode
/// consumes the whole buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueKey {
    bytes: Vec<u8>,
}

impl ValueKey {
    pub fn from(bytes: Vec<u8>) -> Self {
        ValueKey { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Decode for ValueKey {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let used = buf.len();
        Ok((ValueKey { bytes: buf.to_vec() }, used))
    }
}

impl Encode for ValueKey {
    fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.bytes);
    }

    fn size(&self) -> usize {
        self.bytes.len()
    }
}

/// Contract address: the CONTRACT-version address wrapping a ripemd160
/// digest. `calculate` is the deploy address derivation
/// (old `ContractAddress::calculate`).
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContractAddress {
    addr: Address,
}

impl ContractAddress {
    pub const WIDTH: usize = Address::SIZE;

    pub fn calculate(addr: &Address, nonce: &field::Uint4) -> Self {
        let mut data = Vec::with_capacity(Encode::size(addr) + Encode::size(nonce));
        addr.encode_to(&mut data);
        nonce.encode_to(&mut data);
        let hash = sys::calculate_hash(data);
        let digest = Ripemd160::digest(hash);
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1..].copy_from_slice(&digest);
        Self::from_addr(Address::from(raw)).expect("constructed contract address is valid")
    }

    pub fn from_addr(addr: Address) -> Ret<Self> {
        if !addr.is_contract() {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!(
                    "address version {} is not CONTRACT",
                    addr.version()
                ),
            ));
        }
        Ok(Self { addr })
    }

    pub fn to_addr(&self) -> Address {
        self.addr
    }

    /// Version validation (old `ContractAddress::check`).
    pub fn check(&self) -> Ret<()> {
        if !self.addr.is_contract() {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("address version {} is not CONTRACT", self.addr.version()),
            ));
        }
        Ok(())
    }

    pub fn to_readable(&self) -> String {
        self.addr.to_readable()
    }
}

impl Encode for ContractAddress {
    fn size(&self) -> usize {
        Address::SIZE
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.addr.encode_to(out);
    }
}

impl Decode for ContractAddress {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let (addr, used) = Address::decode(buf)?;
        Ok((Self::from_addr(addr)?, used))
    }
}

impl std::ops::Deref for ContractAddress {
    type Target = Address;

    fn deref(&self) -> &Address {
        &self.addr
    }
}

impl field::ToJSON for ContractAddress {
    fn to_json_fmt(&self, _fmt: &field::JSONFormater) -> String {
        self.addr.to_readable()
    }
}

impl field::FromJSON for ContractAddress {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        self.addr.from_json(json)?;
        ContractAddress::from_addr(self.addr).map(|v| {
            self.addr = v.addr;
        })
    }
}

impl field::FieldWireShape for ContractAddress {
    /// Same wire shape as a plain address (`version u8 + hash 20`).
    const WIRE: field::FieldWire = field::FieldWire::Address;
}

impl field::WireElementName for ContractAddress {
    const NAME: &'static str = "ContractAddress";
}

/*************************/

// Storage codec (old/vm/src/value/field.rs), byte-exact.

impl Encode for Value {
    fn encode(&self) -> Vec<u8> {
        match self {
            // Runtime-only faces never serialize. The old codec panics
            // here; this port errors through `encode_storage` and panics
            // only on the direct-Encode path that old code also panics on.
            Tuple(..) | Handle(..) | Compo(..) => {
                panic!("Value::serialize does not support Tuple/Handle/Compo")
            }
            Bytes(buf) => {
                assert!(
                    buf.len() < u16::MAX as usize,
                    "Value::serialize bytes length {} exceeds u16 field limit",
                    buf.len()
                );
                let mut out = Vec::with_capacity(3 + buf.len());
                out.push(self.ty_num());
                out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
                out.extend_from_slice(buf);
                out
            }
            _ => {
                let buf = self
                    .scalar_bytes()
                    .expect("non-scalar values are rejected above");
                let mut out = Vec::with_capacity(1 + buf.len());
                out.push(self.ty_num());
                out.extend_from_slice(&buf);
                out
            }
        }
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }

    fn size(&self) -> usize {
        match self {
            Tuple(..) | Handle(..) | Compo(..) => {
                panic!("Value::size does not support Tuple/Handle/Compo")
            }
            Bytes(buf) => 3 + buf.len(),
            _ => 1 + self
                .scalar_bytes()
                .expect("non-scalar values are rejected above")
                .len(),
        }
    }
}

impl Value {
    /// Fallible storage encode: same bytes as `Encode::encode`, but
    /// containers return `CompoToSerialize` instead of panicking (the
    /// consensus write paths check scalar-ness first, so this never fires
    /// where old code did not panic).
    pub fn encode_storage(&self) -> VmrtRes<Vec<u8>> {
        if let Tuple(..) | Handle(..) | Compo(..) = self {
            return itr_err_code!(ItrErrCode::CompoToSerialize);
        }
        Ok(Encode::encode(self))
    }
}

impl Decode for Value {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        if buf.is_empty() {
            return Err(errc(codes::INVALID_FORMAT, "value buf too short"));
        }
        let ty = ValueTy::build(buf[0]).map_err(|e| {
            errc(codes::INVALID_FORMAT, format!("value type invalid: {}", e.msg))
        })?;
        let rest = &buf[1..];
        macro_rules! buf_to_uint {
            ($ty:ty, $buf:expr, $l:expr) => {{
                if $buf.len() < $l {
                    return Err(errc(codes::INVALID_FORMAT, "value buf too short"));
                }
                <$ty>::from_be_bytes($buf[0..$l].try_into().expect("len checked above"))
            }};
        }
        let (out, sz) = match ty {
            ValueTy::Nil => (Nil, 0usize),
            ValueTy::Bool => {
                let b = buf_to_uint!(u8, rest, 1);
                match decode_canonical_bool_byte(b) {
                    Some(b) => (Bool(b), 1usize),
                    None => {
                        return Err(errc(codes::INVALID_FORMAT, "value bool invalid"));
                    }
                }
            }
            ValueTy::U8 => (U8(buf_to_uint!(u8, rest, 1)), 1usize),
            ValueTy::U16 => (U16(buf_to_uint!(u16, rest, 2)), 2usize),
            ValueTy::U32 => (U32(buf_to_uint!(u32, rest, 4)), 4usize),
            ValueTy::U64 => (U64(buf_to_uint!(u64, rest, 8)), 8usize),
            ValueTy::U128 => (U128(buf_to_uint!(u128, rest, 16)), 16usize),
            ValueTy::Bytes => {
                let l = buf_to_uint!(u16, rest, 2) as usize;
                let body = &rest[2..];
                if body.len() < l {
                    return Err(errc(codes::INVALID_FORMAT, "value buf too short"));
                }
                (Bytes(body[0..l].to_vec()), 2 + l)
            }
            ValueTy::Address => {
                let (adr, sz) = Address::decode(rest)?;
                (Address(adr), sz)
            }
            _ => {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    "Tuple, handle, compo or slice value item cannot be parsed",
                ));
            }
        };
        Ok((out, sz + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rt::{SpaceCap, REF_DUP_SIZE};

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; Address::SIZE];
        bytes[0] = Address::VERSION_PRIVAKEY;
        bytes[1] = n;
        Address::from(bytes)
    }

    /// Storage codec round-trips and matches the old byte layout exactly.
    #[test]
    fn storage_codec_byte_layout() {
        assert_eq!(Encode::encode(&Nil), vec![0]);
        assert_eq!(Encode::encode(&Bool(true)), vec![1, 1]);
        assert_eq!(Encode::encode(&Bool(false)), vec![1, 0]);
        assert_eq!(Encode::encode(&U8(7)), vec![2, 7]);
        assert_eq!(Encode::encode(&U64(7)), vec![5, 0, 0, 0, 0, 0, 0, 0, 7]);
        let big = U128(u128::MAX);
        assert_eq!(
            Encode::encode(&big),
            {
                let mut v = vec![6u8];
                v.extend_from_slice(&u128::MAX.to_be_bytes());
                v
            }
        );
        let bs = Bytes(vec![0xde, 0xad]);
        assert_eq!(Encode::encode(&bs), vec![8, 0, 2, 0xde, 0xad]);
        let a = Address(addr(9));
        assert_eq!(Encode::encode(&a)[0], 9);

        for v in [Nil, Bool(true), U8(3), U16(300), U32(70_000), U64(7), U128(7), bs, a] {
            let (back, used) = Value::decode(&Encode::encode(&v)).unwrap();
            assert_eq!(used, Encode::size(&v));
            assert_eq!(back, v);
        }
    }

    /// Container faces never serialize.
    #[test]
    #[should_panic]
    fn tuple_serialize_panics_like_old() {
        let _ = Encode::encode(&Tuple(TupleItem::new(vec![U8(1)]).unwrap()));
    }

    /// extract_key_bytes: canonical uint keys are width-independent.
    #[test]
    fn uint_key_bytes_width_independent() {
        assert_eq!(U8(1).extract_key_bytes().unwrap(), vec![1]);
        assert_eq!(U64(1).extract_key_bytes().unwrap(), vec![1]);
        assert_eq!(U8(0).extract_key_bytes().unwrap(), vec![0]);
        assert_eq!(U64(0).extract_key_bytes().unwrap(), vec![0]);
        assert_eq!(U16(258).extract_key_bytes().unwrap(), vec![1, 2]);
    }

    /// Truthiness rules (old `extract_bool`).
    #[test]
    fn truthiness_rules() {
        assert!(Bool(true).extract_bool().unwrap());
        assert!(!Nil.extract_bool().unwrap());
        assert!(U8(2).extract_bool().unwrap());
        assert!(!U64(0).extract_bool().unwrap());
        assert!(Bytes(vec![0, 1]).extract_bool().unwrap());
        assert!(!Bytes(vec![0, 0]).extract_bool().unwrap());
        assert!(Compo(CompoItem::new_list()).extract_bool().is_err());
    }

    /// Handle runtime semantics match the old `Value::Handle` face: pointer
    /// identity equality, no scalar/storage view, allowed in function
    /// boundaries but rejected at VM call boundaries, and never comparable.
    #[test]
    fn handle_runtime_semantics() {
        let h1 = Value::handle(IntentId(1));
        let h1_alias = h1.clone();
        let h2 = Value::handle(IntentId(1));
        assert_eq!(h1, h1_alias, "same allocation compares equal");
        assert_ne!(h1, h2, "distinct allocations compare unequal");
        assert_eq!(h1.ty(), ValueTy::Handle);
        assert_eq!(h1.render(), "handle");
        assert_eq!(h1.val_size(), REF_DUP_SIZE);
        assert_eq!(h1.dup_size(), REF_DUP_SIZE);
        let err = h1.can_get_size().unwrap_err();
        assert_eq!(err.0, ItrErrCode::ItemNoSize);
        assert!(h1.valid_with_cap(&SpaceCap::new(0)).is_ok());
        assert!(h1.check_func_argv().is_ok());
        assert!(h1.check_func_retv().is_ok());
        assert!(h1.check_tuple_item().is_ok());
        assert!(h1.check_scalar().is_err());
        assert!(h1.extract_bytes().is_err());

        let err = h1.check_vm_boundary_argv().unwrap_err();
        assert_eq!(err.0, ItrErrCode::CastBeFnArgvFail);
        let err = h1.check_vm_boundary_retv().unwrap_err();
        assert_eq!(err.0, ItrErrCode::CastBeFnRetvFail);
        assert!(err.1.contains("return type Handle is not supported"));
        let err = h1.extract_call_data(&SpaceCap::new(0)).unwrap_err();
        assert_eq!(err.0, ItrErrCode::CastBeCallDataFail);
        let err = value_content_eq(&h1, &h1_alias).unwrap_err();
        assert_eq!(err.0, ItrErrCode::Arithmetic);
        let err = h1.encode_storage().unwrap_err();
        assert_eq!(err.0, ItrErrCode::CompoToSerialize);

        let handle = h1.match_handle().expect("handle face");
        assert_eq!(handle.downcast_ref::<IntentId>(), Some(&IntentId(1)));
        assert!(h1.match_handle().unwrap().downcast_ref::<u8>().is_none());
        let same = h1.match_handle().unwrap().clone();
        assert!(h1.match_handle().unwrap().ptr_eq(&same));
    }

    /// Contract address derivation is deterministic and version-tagged.
    #[test]
    fn contract_address_calculate() {
        let a = ContractAddress::calculate(&addr(1), &field::Uint4::from(1));
        let b = ContractAddress::calculate(&addr(1), &field::Uint4::from(1));
        let c = ContractAddress::calculate(&addr(2), &field::Uint4::from(1));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.to_addr().is_contract());
        let (back, used) = ContractAddress::decode(&Encode::encode(&a)).unwrap();
        assert_eq!(used, Address::SIZE);
        assert_eq!(back, a);
    }
}
