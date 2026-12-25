//! Packed NTFUNC argv accounting (old `rt/packed_argv.rs`, frozen shapes).

use crate::rt::value::Value;
use field::Address;

/// Packed NTFUNC argv payload size for `nt_bytes` (frozen). Does not use
/// `Value::val_size()`, `REF_DUP_SIZE`, or `stack_move_items`.
pub fn packed_payload_bytes(v: &Value) -> usize {
    match v {
        Value::Nil => 0,
        Value::Bool(_) | Value::U8(_) => 1,
        Value::U16(_) => 2,
        Value::U32(_) => 4,
        Value::U64(_) => 8,
        Value::U128(_) => 16,
        Value::Bytes(b) => b.len(),
        Value::Address(_) => Address::SIZE,
        Value::Tuple(t) => {
            let mut sum = 0usize;
            for item in t.as_slice() {
                sum = sum.saturating_add(packed_payload_bytes(item));
            }
            sum
        }
        Value::Compo(c) => {
            fn sum(items: impl Iterator<Item = Value>) -> usize {
                items.map(|item| packed_payload_bytes(&item)).sum()
            }
            let list = c.with_list(|l| Ok(sum(l.iter().cloned()))).unwrap_or(0);
            if list > 0 {
                return list;
            }
            let mapped = c.with_map(|m| Ok(sum(m.values().cloned()))).unwrap_or(0);
            if mapped > 0 {
                return mapped;
            }
            0
        }
        Value::Handle(_) => 0,
    }
}

/// Packed NTFUNC argv item count for `compo_items_read` (frozen).
pub fn packed_item_count(v: &Value) -> usize {
    match v {
        Value::Tuple(t) => t.len(),
        Value::Compo(c) => c.len().map(|len| if c.is_list() { len } else { 1 }).unwrap_or(1),
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rt::value::{CompoItem, TupleItem};
    use std::collections::VecDeque;

    fn list(items: Vec<Value>) -> Value {
        let c = CompoItem::new_list();
        c.with_list_mut(|l| {
            *l = VecDeque::from(items);
            Ok(())
        })
        .unwrap();
        Value::Compo(c)
    }

    #[test]
    fn packed_payload_bytes_scalars_and_patches_list() {
        assert_eq!(packed_payload_bytes(&Value::Nil), 0);
        assert_eq!(packed_payload_bytes(&Value::Bool(true)), 1);
        assert_eq!(packed_payload_bytes(&Value::U8(1)), 1);
        assert_eq!(packed_payload_bytes(&Value::U16(1)), 2);
        assert_eq!(packed_payload_bytes(&Value::U32(1)), 4);
        assert_eq!(packed_payload_bytes(&Value::U64(1)), 8);
        assert_eq!(packed_payload_bytes(&Value::U128(1)), 16);
        assert_eq!(packed_payload_bytes(&Value::bytes(vec![1, 2, 3])), 3);
        assert_eq!(
            packed_payload_bytes(&Value::Address(field::Address::from([0u8; 21]))),
            21
        );
        let argv = list(vec![Value::U8(0), Value::U8(1), Value::U8(1)]);
        assert_eq!(packed_payload_bytes(&argv), 3);
        assert_eq!(packed_item_count(&argv), 3);
        assert_eq!(packed_item_count(&Value::U8(1)), 1);
        let tup = Value::Tuple(TupleItem::new(vec![Value::U8(1), Value::U16(2)]).unwrap());
        assert_eq!(packed_payload_bytes(&tup), 3);
        assert_eq!(packed_item_count(&tup), 2);
        let nils = list(vec![Value::Nil, Value::Nil, Value::Nil]);
        assert_eq!(packed_payload_bytes(&nils), 0);
        assert_eq!(packed_item_count(&nils), 3);
    }
}
