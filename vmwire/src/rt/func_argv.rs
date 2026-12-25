//! Function parameter/output type descriptor, ported verbatim from
//! `old/vm/src/rt/func_argv.rs`. Wire layout: one `typnum` byte (high
//! nibble = output type id, low nibble = param count) followed by
//! nibble-packed param type ids (`ceil(n/2)` bytes, high nibble first).
//! This record is part of `ContractUserFunc`, so the byte layout is
//! consensus wire.

use field::{Decode, Encode, Uint1};
use sys::{codes, errc, Ret};

use super::error::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, VmrtErr, VmrtRes};
use super::value::{TupleItem, Value, ValueTy};

/// Old `MAX_FUNC_PARAM_LEN`.
pub const MAX_FUNC_PARAM_LEN: usize = 15;

#[inline]
fn bit4l(v: u8) -> u8 {
    (v >> 4) & 0x0f
}

#[inline]
fn bit4r(v: u8) -> u8 {
    v & 0x0f
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct FuncArgvTypes {
    typnum: Uint1, // [4bit: output type, 4bit: inputs num]
    define: Vec<u8>,
}

impl FuncArgvTypes {
    fn def_size(&self) -> usize {
        let n = bit4r(self.typnum.uint()) as usize;
        n.div_ceil(2)
    }

    pub fn param_count(&self) -> usize {
        bit4r(self.typnum.uint()) as usize
    }

    /// Output type check against a produced value (old `check_output`).
    pub fn check_output(&self, v: &mut Value) -> VmrtErr {
        let Some(oty) = self.output_type().map_err(|e| {
            ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1)
        })?
        else {
            return Ok(());
        };
        if let Err(e) = v.cast_param(oty) {
            return itr_err_fmt!(
                ItrErrCode::CallArgvTypeFail,
                "check output failed: {}",
                e
            );
        }
        Ok(())
    }

    /// Parameter check/coercion against the declared types (old
    /// `check_params`).
    pub fn check_params(&self, v: &mut Value) -> VmrtErr {
        let ec = ItrErrCode::CallArgvTypeFail;
        let types = self.param_types().map_err(|e| ItrErr::new(ec, &e.1))?;
        match types.as_slice() {
            [] => Ok(()),
            [ty] => v.cast_param(*ty),
            tys => {
                let Value::Tuple(tuple) = v else {
                    return itr_err_code!(ec);
                };
                let mut items = tuple.to_vec();
                if items.len() != tys.len() {
                    return itr_err_fmt!(
                        ec,
                        "param length invalid: expected {} but got {}",
                        tys.len(),
                        items.len()
                    );
                }
                for (item, ty) in items.iter_mut().zip(tys.iter().copied()) {
                    item.cast_param(ty)?;
                }
                *v = Value::Tuple(
                    TupleItem::new(items).map_err(|e| ItrErr::new(ec, &e.1))?,
                );
                Ok(())
            }
        }
    }

    /// Build from typed slots (old `from_types`).
    pub fn from_types(otp: Option<ValueTy>, tys: Vec<ValueTy>) -> VmrtRes<Self> {
        let output_ty = match otp {
            Some(o) => {
                o.check_func_retv_type()?;
                (o as u8) << 4
            }
            _ => 0,
        };
        let n = tys.len();
        if n > MAX_FUNC_PARAM_LEN {
            return itr_err_fmt!(
                ItrErrCode::CastBeFnArgvFail,
                "func types cannot exceed {}",
                MAX_FUNC_PARAM_LEN
            );
        }
        if n == 0 {
            return Ok(Self {
                typnum: Uint1::from(output_ty),
                define: vec![],
            });
        }
        let z = n.div_ceil(2);
        let mut dfs = vec![0u8; z];
        for (i, ty) in tys.into_iter().enumerate() {
            ty.check_func_argv_type()?;
            let ty = ty as u8;
            let tn = if i % 2 == 0 { ty << 4 } else { ty };
            dfs[i / 2] |= tn;
        }
        let typnum = output_ty | (n as u8);
        Ok(Self {
            typnum: Uint1::from(typnum),
            define: dfs,
        })
    }

    /// Declared output type (old `output_type`).
    pub fn output_type(&self) -> VmrtRes<Option<ValueTy>> {
        let tn = bit4l(self.typnum.uint());
        let ty = ValueTy::build(tn).map_err(|_| ItrErr::code(ItrErrCode::CallArgvTypeFail))?;
        Ok(match ty {
            ValueTy::Nil => None,
            _ => {
                ty.check_func_retv_type()?;
                Some(ty)
            }
        })
    }

    /// Declared parameter types (old `param_types`).
    pub fn param_types(&self) -> VmrtRes<Vec<ValueTy>> {
        let n = self.param_count();
        if n == 0 {
            return Ok(vec![]);
        }
        let mut tys = vec![ValueTy::Nil; n];
        let z = n.div_ceil(2);
        if z > self.define.len() {
            return itr_err_code!(ItrErrCode::ContractError);
        }
        for (i, ty) in tys.iter_mut().enumerate() {
            let tn = self.define[i / 2];
            let t = if i % 2 == 0 { bit4l(tn) } else { bit4r(tn) };
            let parsed = ValueTy::build(t).map_err(|_| ItrErr::code(ItrErrCode::CallArgvTypeFail))?;
            parsed.check_func_argv_type()?;
            *ty = parsed;
        }
        Ok(tys)
    }
}

impl Encode for FuncArgvTypes {
    fn size(&self) -> usize {
        1 + self.def_size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.typnum.encode_to(out);
        let z = self.def_size();
        let take = self.define.len().min(z);
        out.extend_from_slice(&self.define[..take]);
        if z > take {
            out.extend(std::iter::repeat_n(0u8, z - take));
        }
    }
}

impl Decode for FuncArgvTypes {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let (typnum, used) = Uint1::decode(buf)?;
        let mut out = Self {
            typnum,
            define: Vec::new(),
        };
        let z = out.def_size();
        if buf.len() < used + z {
            return Err(errc(
                codes::INVALID_FORMAT,
                "buffer too short for FuncArgvTypes",
            ));
        }
        out.define.extend_from_slice(&buf[used..used + z]);
        Ok((out, used + z))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nibble wire layout: `(u64) -> (u64, bytes)` and `(u64) -> ()` shapes.
    #[test]
    fn nibble_wire_layout() {
        let t = FuncArgvTypes::from_types(Some(ValueTy::U64), vec![ValueTy::U64, ValueTy::U128])
            .unwrap();
        // typnum: high nibble U64(5), low nibble count 2 -> 0x52; define:
        // U64(5)<<4 | U128(6) -> 0x56.
        let wire = t.encode();
        assert_eq!(wire, vec![0x52, 0x56]);

        let t = FuncArgvTypes::from_types(Some(ValueTy::U64), vec![]).unwrap();
        assert_eq!(t.encode(), vec![0x50]);

        let t = FuncArgvTypes::from_types(None, vec![ValueTy::Bytes]).unwrap();
        assert_eq!(t.encode(), vec![0x01, 0x80]);
    }

    /// Round-trips through the wire.
    #[test]
    fn decode_roundtrip() {
        for (out, params) in [
            (None, vec![]),
            (Some(ValueTy::U64), vec![]),
            (Some(ValueTy::U64), vec![ValueTy::U64]),
            (None, vec![ValueTy::Bytes, ValueTy::U8, ValueTy::U64]),
        ] {
            let t = FuncArgvTypes::from_types(out, params.clone()).unwrap();
            let wire = t.encode();
            let (back, used) = FuncArgvTypes::decode(&wire).unwrap();
            assert_eq!(used, wire.len());
            assert_eq!(back.encode(), wire);
            assert_eq!(back.output_type().unwrap(), out);
            assert_eq!(back.param_types().unwrap(), params);
        }
    }

    /// Constraint rules: Nil/Tuple params rejected, Nil output rejected,
    /// more than 15 params rejected.
    #[test]
    fn constraint_rules() {
        assert!(FuncArgvTypes::from_types(None, vec![ValueTy::Nil]).is_err());
        assert!(FuncArgvTypes::from_types(None, vec![ValueTy::Tuple]).is_err());
        assert!(FuncArgvTypes::from_types(Some(ValueTy::Nil), vec![]).is_err());
        let many: Vec<ValueTy> = (0..16).map(|_| ValueTy::U64).collect();
        assert!(FuncArgvTypes::from_types(Some(ValueTy::U64), many).is_err());
    }
}

impl field::FieldWireShape for FuncArgvTypes {
    /// Nested named struct shape.
    const WIRE: field::FieldWire = field::FieldWire::Struct("FuncArgvTypes");
}

impl field::ToJSON for FuncArgvTypes {
    fn to_json_fmt(&self, _fmt: &field::JSONFormater) -> String {
        format!("\"0x{}\"", sys::ToHex::to_hex(self.encode().as_slice()))
    }
}

impl field::FromJSON for FuncArgvTypes {
    fn from_json(&mut self, json: &str) -> Ret<()> {
        let raw = field::json_expect_quoted_decoded(json)?;
        let data = sys::bytes_from_hex(raw.as_bytes(), raw.len())?;
        let (v, _) = FuncArgvTypes::decode(&data)?;
        *self = v;
        Ok(())
    }
}
