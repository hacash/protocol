//! Bytecode verification, ported from `old/vm/src/rt/verify.rs`.
//! Execution callers can validate ACTION, ACTENV and ACTVIEW against
//! their host catalog. Wire and compiler callers validate instruction
//! shape without requiring a catalog.
//!
//! The old return value is the "instruction table" (one byte per code
//! position marking valid instruction starts); jump destinations must land
//! on those marks. Same rules here.

use super::bytecode::Bytecode;
use super::error::{itr_err_code, itr_err_fmt, ItrErrCode, VmrtRes};
use super::value::{parse_cto_target_ty_param, parse_value_ty_param};

/// Initial operand-stack shape assumed by verification (old
/// `VerifyEntryStack`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum VerifyEntryStack {
    Empty,
    Argv,
    OptionalArgv,
}

/// Native-op membership, ported from `old/vm/src/rt/native_catalog.rs`: an
/// idx is valid when the CATALOG row defines it (the E-T5 placeholder
/// windows — env 0..4 / ctl 0..2 / func 0..31 — accepted undefined idxs the
/// old chain rejects; fixed in E-T5b against the real
/// `NativeEnv` / `NativeCtl` / `NativeFunc` rows).
pub mod native_catalog {
    use super::super::native::{NativeCtl, NativeEnv, NativeFunc};

    pub fn has_env(idx: u8) -> bool {
        NativeEnv::has_idx(idx)
    }

    pub fn has_ctl(idx: u8) -> bool {
        NativeCtl::has_idx(idx)
    }

    pub fn has_func(idx: u8) -> bool {
        NativeFunc::has_idx(idx)
    }

    /// The exact defined-idx sets, exposed for tests and tools.
    pub fn env_idxs() -> Vec<u8> {
        (0..=255u8).filter(|i| NativeEnv::has_idx(*i)).collect()
    }

    pub fn ctl_idxs() -> Vec<u8> {
        (0..=255u8).filter(|i| NativeCtl::has_idx(*i)).collect()
    }

    pub fn func_idxs() -> Vec<u8> {
        (0..=255u8).filter(|i| NativeFunc::has_idx(*i)).collect()
    }
}

/// FIN sub-op membership: the FIN families carry a one-byte sub id checked
/// against the EXACT `FinSpec` table (old `verify_fin_runtime_supported`).
/// The E-T5 placeholder accepted any `sub <= 15` per family; fixed in
/// E-T5b (survey finding 3).
fn verify_fin_runtime_supported(inst: Bytecode, sub: u8) -> VmrtRes<()> {
    super::fin::verify_fin_runtime_supported(inst, sub)
}

/// Old `rt::ensure_terminal_instruction`: RET/END/ERR/ABT or a user-call
/// instruction (tail call) terminate a code stream. Shared with the IR
/// runtime-stream verification path.
pub fn ensure_terminal_instruction(cur: Bytecode) -> VmrtRes<()> {
    use Bytecode::*;
    if matches!(cur, RET | END | ERR | ABT) || cur.is_user_call_inst() {
        return Ok(());
    }
    itr_err_code!(ItrErrCode::CodeNotWithEnd)
}

/// Full verification pass. Returns the instruction-start table (one byte
/// per code position, 1 = instruction start), as the old verifier does.
pub fn verify_bytecodes_with_limits(
    codes: &[u8],
    max_push_buf_len: usize,
    entry_stack: VerifyEntryStack,
) -> VmrtRes<Vec<u8>> {
    verify_with_actions(codes, max_push_buf_len, entry_stack, &mut |_, _| Ok(()))
}

fn verify_with_actions(
    codes: &[u8],
    max_push_buf_len: usize,
    entry_stack: VerifyEntryStack,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    let cl = codes.len();
    if cl == 0 {
        return itr_err_code!(ItrErrCode::CodeEmpty);
    }
    if cl > u16::MAX as usize {
        return itr_err_fmt!(
            ItrErrCode::CodeTooLong,
            "compiled code is {} bytes, over the 65535-byte (u16) code \
             segment ceiling — split the function into smaller functions",
            cl
        );
    }
    let (instable, jumpdests) = verify_valid_instruction(codes, max_push_buf_len, check_action)?;
    verify_jump_dests(&instable, &jumpdests)?;
    verify_linear_stack_effects(codes, entry_stack)?;
    verify_literal_fin_stack_prefix(codes)?;
    Ok(instable)
}

/// The old default verify entry (max push buf 1280, optional argv).
pub fn verify_bytecodes(codes: &[u8]) -> VmrtRes<Vec<u8>> {
    const VERIFY_MAX_PUSH_BUF_LEN: usize = 1280;
    verify_bytecodes_with_limits(codes, VERIFY_MAX_PUSH_BUF_LEN, VerifyEntryStack::OptionalArgv)
}

/// Deploy/maincall path: push-buf limit follows `SpaceCap::value_size`.
pub fn verify_bytecodes_for_cap(codes: &[u8], max_push_buf_len: usize) -> VmrtRes<Vec<u8>> {
    verify_bytecodes_with_limits(codes, max_push_buf_len, VerifyEntryStack::OptionalArgv)
}

/// Verify the full instruction stream against the execution host catalog.
pub fn verify_bytecodes_for_cap_with_actions(
    codes: &[u8],
    max_push_buf_len: usize,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    verify_with_actions(codes, max_push_buf_len, VerifyEntryStack::OptionalArgv, check_action)
}

fn verify_valid_instruction(
    codes: &[u8],
    max_push_buf_len: usize,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<(Vec<u8>, Vec<isize>)> {
    use Bytecode::*;
    let cdlen = codes.len();
    let mut instable = vec![0u8; cdlen];
    let mut jumpdest = vec![];
    let mut i = 0usize;
    let mut cur = END;
    while i < cdlen {
        let inst = Bytecode::try_from_u8(codes[i])?;
        let meta = inst.metadata();
        if inst.is_ir_node() {
            return itr_err_fmt!(
                ItrErrCode::InstInvalid,
                "IR bytecode {:?} is not allowed",
                inst
            );
        }
        cur = inst;
        instable[i] = 1;
        i += 1;
        macro_rules! pu8 {
            () => {{
                if i >= cdlen {
                    return itr_err_code!(ItrErrCode::InstParamsErr);
                }
                codes[i]
            }};
        }
        macro_rules! pu16 {
            () => {{
                let r = i + 2;
                if r > cdlen {
                    return itr_err_code!(ItrErrCode::InstParamsErr);
                }
                u16::from_be_bytes(codes[i..r].try_into().expect("len checked"))
            }};
        }
        macro_rules! pi8 {
            () => {
                pu8!() as i8
            };
        }
        macro_rules! pi16 {
            () => {
                pu16!() as i16
            };
        }
        macro_rules! adddest {
            ($jt:expr) => {
                jumpdest.push($jt)
            };
        }
        match inst {
            PBUF => {
                let l = pu8!() as usize;
                if l > max_push_buf_len {
                    return itr_err_fmt!(ItrErrCode::InstParamsErr, "PBUF size {} too large", l);
                }
                i += l;
            }
            PBUFL => {
                let l = pu16!() as usize;
                if l > max_push_buf_len {
                    return itr_err_fmt!(ItrErrCode::InstParamsErr, "PBUFL size {} too large", l);
                }
                i += l;
            }
            ACTION | ACTENV | ACTVIEW => check_action(inst, pu8!())?,
            NTFUNC => {
                let idx = pu8!();
                if !native_catalog::has_func(idx) {
                    return itr_err_fmt!(
                        ItrErrCode::NativeFuncError,
                        "native func idx {} not found",
                        idx
                    );
                }
            }
            NTCTL => {
                let idx = pu8!();
                if !native_catalog::has_ctl(idx) {
                    return itr_err_fmt!(
                        ItrErrCode::NativeCtlError,
                        "native ctl idx {} not found",
                        idx
                    );
                }
            }
            NTENV => {
                let idx = pu8!();
                if !native_catalog::has_env(idx) {
                    return itr_err_fmt!(
                        ItrErrCode::NativeEnvError,
                        "native env idx {} not found",
                        idx
                    );
                }
            }
            _ if inst.is_fin_family() => {
                let sub = pu8!();
                verify_fin_runtime_supported(inst, sub)?;
            }
            CTO => {
                let _ = parse_cto_target_ty_param(pu8!())?;
            }
            TIS => {
                let _ = parse_value_ty_param(pu8!())?;
            }
            _ if inst.is_user_call_inst() => {
                let r = i + meta.param as usize;
                if r > cdlen {
                    return itr_err_code!(ItrErrCode::InstParamsErr);
                }
                let _ = super::callsite::decode_user_call_site(inst, &codes[i..r])?;
            }
            JMPL | BRL => adddest!(pu16!() as isize),
            JMPS | BRS => adddest!(i as isize + pi8!() as isize + 1),
            JMPSL | BRSL | BRSLN => adddest!(i as isize + pi16!() as isize + 2),
            _ => {}
        };
        i += meta.param as usize;
        if i > cdlen {
            return itr_err_code!(ItrErrCode::InstParamsErr);
        }
    }
    ensure_terminal_instruction(cur)?;
    Ok((instable, jumpdest))
}

fn verify_jump_dests(instable: &[u8], jumpdests: &[isize]) -> VmrtRes<()> {
    let right = instable.len() as isize - 1;
    for jp in jumpdests {
        let j = *jp;
        if j < 0 || j > right {
            return itr_err_code!(ItrErrCode::JumpOverflow);
        }
        if 0 == instable[j as usize] {
            return itr_err_code!(ItrErrCode::JumpInDataSeg);
        }
    }
    Ok(())
}

#[derive(Debug, Copy, Clone)]
struct LinearStackState {
    min_depth: i32,
    max_depth: i32,
    top_const_u16: Option<u16>,
}

impl LinearStackState {
    fn new(entry_stack: VerifyEntryStack) -> Self {
        let (min_depth, max_depth) = match entry_stack {
            VerifyEntryStack::Empty => (0, 0),
            VerifyEntryStack::Argv => (1, 1),
            VerifyEntryStack::OptionalArgv => (0, 1),
        };
        Self {
            min_depth,
            max_depth,
            top_const_u16: None,
        }
    }

    fn push_unknown(&mut self) {
        self.min_depth += 1;
        self.max_depth += 1;
        self.top_const_u16 = None;
    }

    fn push_const(&mut self, value: u16) {
        self.min_depth += 1;
        self.max_depth += 1;
        self.top_const_u16 = Some(value);
    }

    fn apply_effect(&mut self, inst: Bytecode, input: i32, output: i32) -> VmrtRes<()> {
        if self.max_depth < input {
            return Err(stack_underflow(inst, input, self.max_depth));
        }
        let surviving_min = if self.min_depth < input {
            input
        } else {
            self.min_depth
        };
        self.min_depth = surviving_min - input + output;
        self.max_depth = self.max_depth - input + output;
        self.top_const_u16 = None;
        Ok(())
    }
}

fn stack_underflow(inst: Bytecode, input: i32, available: i32) -> super::error::ItrErr {
    super::error::ItrErr::new(
        ItrErrCode::StackError,
        &format!(
            "bytecode {:?} requires {} stack values but only {} available",
            inst, input, available
        ),
    )
}

fn read_u8_param(codes: &[u8], pc: usize) -> VmrtRes<u8> {
    let Some(v) = codes.get(pc + 1).copied() else {
        return itr_err_code!(ItrErrCode::InstParamsErr);
    };
    Ok(v)
}

fn instruction_end(codes: &[u8], pc: usize, inst: Bytecode) -> VmrtRes<usize> {
    let meta = inst.metadata();
    let pend = match inst {
        Bytecode::PBUF => {
            let len = read_u8_param(codes, pc)? as usize;
            pc + 2 + len
        }
        Bytecode::PBUFL => {
            let start = pc + 1;
            let end = start + 2;
            if end > codes.len() {
                return itr_err_code!(ItrErrCode::InstParamsErr);
            }
            let len = u16::from_be_bytes(codes[start..end].try_into().expect("len checked")) as usize;
            end + len
        }
        _ => pc + 1 + meta.param as usize,
    };
    if pend > codes.len() {
        return itr_err_code!(ItrErrCode::InstParamsErr);
    }
    Ok(pend)
}

fn is_external_stack_boundary(inst: Bytecode) -> bool {
    use Bytecode::*;
    matches!(
        inst,
        ACTION
            | ACTENV
            | ACTVIEW
            | NTENV
            | NTCTL
            | NTFUNC
            | CODE_CALL
            | CALL
            | CALLEXT
            | CALLEXTVIEW
            | CALLUSEVIEW
            | CALLUSEPURE
            | CALLTHIS
            | CALLSELF
            | CALLSUPER
            | CALLSELFVIEW
            | CALLSELFPURE
    )
}

/// Conservative straight-line stack-depth verifier (old
/// `verify_linear_stack_effects`).
fn verify_linear_stack_effects(codes: &[u8], entry_stack: VerifyEntryStack) -> VmrtRes<()> {
    use Bytecode::*;
    let mut state = LinearStackState::new(entry_stack);
    let mut pc = 0usize;

    while pc < codes.len() {
        let inst = Bytecode::try_from_u8(codes[pc])?;
        let meta = inst.metadata();
        let next = instruction_end(codes, pc, inst)?;

        match inst {
            P0 => state.push_const(0),
            P1 => state.push_const(1),
            P2 => state.push_const(2),
            P3 => state.push_const(3),
            PU8 => state.push_const(read_u8_param(codes, pc)? as u16),
            PU16 => {
                let start = pc + 1;
                let end = start + 2;
                if end > codes.len() {
                    return itr_err_code!(ItrErrCode::InstParamsErr);
                }
                state.push_const(u16::from_be_bytes(
                    codes[start..end].try_into().expect("len checked"),
                ));
            }
            PBUF | PBUFL | PNIL | PNBUF | PTRUE | PFALSE | NEWLIST | NEWMAP | GET | GET0 | GET1
            | GET2 | GET3 | HREADUL | HREADU => {
                state.push_unknown();
            }
            DUP => {
                let top = state.top_const_u16;
                state.apply_effect(inst, 1, 2)?;
                state.top_const_u16 = top;
            }
            DUPN => {
                let n = read_u8_param(codes, pc)? as i32;
                if n < 2 {
                    return itr_err_fmt!(ItrErrCode::StackError, "inst dupn param must be at least 2");
                }
                let top = state.top_const_u16;
                state.apply_effect(inst, n, n * 2)?;
                state.top_const_u16 = top;
            }
            POP => state.apply_effect(inst, 1, 0)?,
            POPN => state.apply_effect(inst, read_u8_param(codes, pc)? as i32, 0)?,
            ROLL0 => state.apply_effect(inst, 1, 1)?,
            ROLL => state.apply_effect(
                inst,
                read_u8_param(codes, pc)? as i32 + 1,
                read_u8_param(codes, pc)? as i32 + 1,
            )?,
            REV => {
                let n = read_u8_param(codes, pc)? as i32;
                if n < 2 {
                    return itr_err_fmt!(
                        ItrErrCode::StackError,
                        "inst reverse param must be at least 2"
                    );
                }
                state.apply_effect(inst, n, n)?;
            }
            JOIN => {
                let n = read_u8_param(codes, pc)? as i32;
                if n < 3 {
                    return itr_err_fmt!(ItrErrCode::StackError, "inst join param must be at least 3");
                }
                state.apply_effect(inst, n, 1)?;
            }
            PACKLIST | PACKMAP | PACKTUPLE => {
                let Some(arity) = state.top_const_u16 else {
                    state.apply_effect(inst, 1, 1)?;
                    return Ok(());
                };
                if arity == 0 {
                    return itr_err_code!(ItrErrCode::CompoPackError);
                }
                state.apply_effect(inst, arity as i32 + 1, 1)?;
            }
            _ if is_external_stack_boundary(inst) || matches!(inst, JMPL | JMPS | JMPSL) => {
                return Ok(());
            }
            BRL | BRS | BRSL | BRSLN => {
                state.apply_effect(inst, 1, 0)?;
                return Ok(());
            }
            _ => {
                if meta.input == 255 || meta.output == 255 {
                    return Ok(());
                }
                state.apply_effect(inst, meta.input as i32, meta.output as i32)?;
            }
        }

        pc = next;
    }

    Ok(())
}

/// Lightweight literal FIN stack sanity check (old
/// `verify_literal_fin_stack_prefix`).
fn verify_literal_fin_stack_prefix(codes: &[u8]) -> VmrtRes<()> {
    use Bytecode::*;
    const ENTRY_STACK_ALLOWANCE: i32 = 1;
    let mut depth: i32 = ENTRY_STACK_ALLOWANCE;
    let mut i = 0usize;
    while i < codes.len() {
        let inst = Bytecode::try_from_u8(codes[i])?;
        let meta = inst.metadata();
        i += 1;

        let pend = match inst {
            PBUF => {
                if i >= codes.len() {
                    return itr_err_code!(ItrErrCode::InstParamsErr);
                }
                i + 1 + codes[i] as usize
            }
            PBUFL => {
                if i + 2 > codes.len() {
                    return itr_err_code!(ItrErrCode::InstParamsErr);
                }
                let len = u16::from_be_bytes(codes[i..i + 2].try_into().expect("len checked")) as usize;
                i + 2 + len
            }
            _ => i + meta.param as usize,
        };
        if pend > codes.len() {
            return itr_err_code!(ItrErrCode::InstParamsErr);
        }

        if matches!(
            inst,
            PU8 | PU16 | PBUF | PBUFL | P0 | P1 | P2 | P3 | PNIL | PNBUF | PTRUE | PFALSE
        ) {
            depth += 1;
            i = pend;
            continue;
        }

        if inst.is_fin_family() {
            let input = meta.input as i32;
            if depth < input {
                return Err(stack_underflow(inst, input, depth));
            }
        }
        break;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mainnet P2SH lockbox shape verifies under the ported verifier
    /// (entry stack optional argv, push buf cap 1280).
    #[test]
    fn p2sh_lockbox_verifies() {
        let codes = decode_hex("7f0107027c00070122030bba7c32a7e5001f80221500b11f3f59601a0da2e0c471e460fb03bf156f46f33709a2ebe2001c8022150039e26861b8743434b95a1af10cb7051a429a9ce73709a2eb24ee");
        let table = verify_bytecodes_with_limits(
            &codes,
            1280,
            VerifyEntryStack::OptionalArgv,
        )
        .expect("mainnet lockbox must verify");
        assert_eq!(table.len(), codes.len());
        assert_eq!(table[0], 1, "first byte is an instruction start");
    }

    #[test]
    fn verifies_host_id_after_terminal_instruction() {
        let codes = [Bytecode::END as u8, Bytecode::ACTENV as u8, 255, Bytecode::END as u8];
        assert!(verify_bytecodes(&codes).is_ok());
        let err = verify_bytecodes_for_cap_with_actions(&codes, 1280, &mut |opcode, id| {
            assert_eq!((opcode, id), (Bytecode::ACTENV, 255));
            itr_err_code!(ItrErrCode::InstParamsErr)
        }).unwrap_err();
        assert_eq!(err.0, ItrErrCode::InstParamsErr);
    }

    /// Rejections: empty code, unknown opcode, missing terminal, jump into
    /// data segment, definite stack underflow, oversized PBUF.
    #[test]
    fn reject_paths() {
        assert_eq!(verify_bytecodes(&[]).unwrap_err().0, ItrErrCode::CodeEmpty);

        // Unknown opcode.
        assert_eq!(verify_bytecodes(&[0x01]).unwrap_err().0, ItrErrCode::InstInvalid);

        // Missing terminal instruction: a lone P0 has no RET/END after it.
        assert_eq!(verify_bytecodes(&[0x24]).unwrap_err().0, ItrErrCode::CodeNotWithEnd);

        // Jump into data segment: PBUF payload byte addressed by JMPSL.
        // layout: JMPSL(+2) then PBUF carrying bytes.
        let mut codes = vec![0xe2u8, 0x00, 0x03, 0x22, 0x04, 1, 2, 3, 4, 0xee];
        assert!(verify_bytecodes(&codes).is_err());
        codes[2] = 0x00; // jump to 0
        assert!(verify_bytecodes(&codes).is_ok());

        // Definite underflow: SUB with empty entry stack.
        let sub_only = [0xb1u8, 0xee];
        let e = verify_bytecodes_with_limits(&sub_only, 1280, VerifyEntryStack::Empty).unwrap_err();
        assert_eq!(e.0, ItrErrCode::StackError);

        // Oversized PBUF over the 1280 cap.
        let mut big = vec![0x22u8, 200];
        big.extend_from_slice(&[0u8; 200]);
        big.push(0xee);
        let e = verify_bytecodes_with_limits(&big, 128, VerifyEntryStack::OptionalArgv).unwrap_err();
        assert!(matches!(e.0, ItrErrCode::InstParamsErr));
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// MAX_FUNC_PARAM_LEN stays 15 (module-level pin from the old tree).
    #[test]
    fn max_func_param_len_pinned() {
        assert_eq!(crate::rt::MAX_FUNC_PARAM_LEN, 15);
        assert_eq!(crate::rt::ValueTy::U8 as u8, 2);
    }
}
