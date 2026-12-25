//! Focused calc engine tests: container pack/decode/verify, simple echo/HALT
//! execution, gas cycle accounting and hash-builtin rejection.

use super::container::{
    CalcContainer, CALC_PROFILE_HASH, CALC_PROFILE_RV64IM, CODE_BASE,
};
use super::decode::Inst;
use super::interp::{self, CalcAbort};
use super::verify::verify_container_with_cap;
use super::{CalcAbort2, CalcFnObj, CalcHostConfig, CalcRunLimits, SpaceCap};

fn halt_empty() -> Vec<u8> {
    vec![
        0x13, 0x05, 0x00, 0x00, // addi a0, x0, 0
        0x93, 0x05, 0x00, 0x00, // addi a1, x0, 0
        0x93, 0x08, 0x00, 0x00, // addi a7, x0, 0
        0x73, 0x00, 0x00, 0x00, // ecall
    ]
}

/// lbu t0, 0(a0); sd t0, 0(a2); halt with a1 = 8.
fn echo_one_byte_kernel() -> Vec<u8> {
    let mut code = vec![
        0x83, 0x42, 0x05, 0x00, // lbu t0, 0(a0)
        0x23, 0x30, 0x56, 0x00, // sd t0, 0(a2)
    ];
    code.extend_from_slice(&[
        0x13, 0x05, 0x00, 0x00, // addi a0, x0, 0
        0x93, 0x05, 0x80, 0x00, // addi a1, x0, 8
        0x93, 0x08, 0x00, 0x00, // addi a7, x0, 0
        0x73, 0x00, 0x00, 0x00, // ecall
    ]);
    code
}

fn make(mem_kib: u32, input_max: u16, output_max: u16, code: Vec<u8>) -> CalcContainer {
    super::pack_code(
        &SpaceCap::new(0),
        CALC_PROFILE_RV64IM,
        mem_kib,
        CODE_BASE as u32,
        input_max,
        output_max,
        code,
    )
    .expect("container must pack")
}

#[test]
fn pack_decode_verify_roundtrip_and_halt() {
    let cap = SpaceCap::new(0);
    let c = make(8, 64, 64, halt_empty());
    let enc = c.encode().unwrap();

    // malformed decode rejects
    assert!(CalcContainer::decode(&enc[..19]).is_err());
    let mut bad_magic = enc.clone();
    bad_magic[0] = b'X';
    assert!(CalcContainer::decode(&bad_magic).is_err());

    let (decoded, used) = CalcContainer::decode(&enc).unwrap();
    assert_eq!(used, enc.len());
    assert_eq!(decoded, c);

    let module = verify_container_with_cap(&decoded, &cap).unwrap();
    let run = interp::run(&module, &decoded, &[], 10_000, None).unwrap();
    assert!(run.output.is_empty());
    assert_eq!(run.cycles_used, 4, "four 1-cycle instructions");
    assert!(matches!(
        module.insts[0],
        Inst::ImmAlu {
            op: super::decode::ImmAluOp::Addi,
            rd: 11,
            rs1: 10,
            imm: 0,
        }
    ));

    let obj = CalcFnObj::build(decoded, &cap, CalcHostConfig::new()).unwrap();
    let exec = obj.run(
        &[],
        CalcRunLimits {
            cycles: 10_000,
            resource: i64::MAX,
            deadline: None,
        },
    );
    assert_eq!(exec.result.unwrap(), Vec::<u8>::new());
    assert_eq!(exec.exit_code, 0);
    let setup = super::CALC_SETUP_BASE_CYCLES
        + (8 * 1024 / 1024) * super::CALC_SETUP_PER_KIB_CYCLES;
    // The HALT stub block is not executed: entry starts at the guest code.
    assert_eq!(exec.cycles_used, setup + 4);
    assert_eq!(exec.resource, 8 * super::CALC_MEM_RESOURCE_PER_KIB);
}

#[test]
fn echo_kernel_output_and_gas_cycles() {
    let cap = SpaceCap::new(0);
    let c = make(8, 128, 128, echo_one_byte_kernel());
    let module = verify_container_with_cap(&c, &cap).unwrap();
    let run = interp::run(&module, &c, b"A", 1000, None).unwrap();
    assert_eq!(run.output, vec![b'A', 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(run.cycles_used, 8, "lbu(2)+sd(2)+3 addi(3)+ecall(1)");

    let obj = CalcFnObj::build(c, &cap, CalcHostConfig::new()).unwrap();
    let exec = obj.run(
        b"A",
        CalcRunLimits {
            cycles: 10_000,
            resource: i64::MAX,
            deadline: None,
        },
    );
    assert_eq!(
        exec.result.unwrap(),
        vec![b'A', 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(exec.exit_code, 0);
    let setup = super::CALC_SETUP_BASE_CYCLES
        + (8 * 1024 / 1024) * super::CALC_SETUP_PER_KIB_CYCLES;
    assert_eq!(exec.cycles_used, setup + 8);
    assert_eq!(
        exec.resource,
        super::ceil_div(1, 16) as i64
            + super::ceil_div(8, 16) as i64
            + 8 * super::CALC_MEM_RESOURCE_PER_KIB
    );

    // A cycle budget below setup reports the attempted setup charge only.
    let short = obj.run(
        b"A",
        CalcRunLimits {
            cycles: setup - 1,
            resource: i64::MAX,
            deadline: None,
        },
    );
    assert_eq!(short.result.unwrap_err(), CalcAbort2::OutOfGas);
    assert_eq!(short.cycles_used, setup);

    // Budget covering setup but not the entry block stops before execution.
    let short = obj.run(
        b"A",
        CalcRunLimits {
            cycles: setup + 7,
            resource: i64::MAX,
            deadline: None,
        },
    );
    assert_eq!(short.result.unwrap_err(), CalcAbort2::OutOfGas);
    assert_eq!(short.cycles_used, setup);

    // Resource pre-flight uses declared input_max/output_max/mem_kib.
    let poor = obj.run(
        b"A",
        CalcRunLimits {
            cycles: 10_000,
            resource: 1 + 8 + 8 * super::CALC_MEM_RESOURCE_PER_KIB - 1,
            deadline: None,
        },
    );
    assert_eq!(poor.result.unwrap_err(), CalcAbort2::OutOfResource);
    assert_eq!(poor.cycles_used, 0);
}

#[test]
fn hash_builtin_ecall_is_rejected_in_v1() {
    let cap = SpaceCap::new(0);
    // addi a7, x0, 1 (sha2); ecall
    let mut prog = Vec::new();
    prog.extend_from_slice(&(0x13u32 | (17 << 7) | (1 << 20)).to_le_bytes());
    prog.extend_from_slice(&0x0000_0073u32.to_le_bytes());
    let c = make(8, 64, 64, prog.clone());
    let module = verify_container_with_cap(&c, &cap).unwrap();
    match interp::run(&module, &c, &[], 10_000, None) {
        Err((CalcAbort::Trap(msg), used)) => {
            assert!(msg.contains("hash builtins not declared"), "{msg}");
            assert_eq!(used, 2, "addi + ecall block charged before trap");
        }
        other => panic!("expected hash-undeclared trap, got {other:?}"),
    }

    // The HASH profile bit is not admitted by container admission/verify.
    let err = super::pack_code(
        &SpaceCap::new(0),
        CALC_PROFILE_RV64IM | CALC_PROFILE_HASH,
        8,
        CODE_BASE as u32,
        64,
        64,
        prog.clone(),
    )
    .unwrap_err();
    assert!(err.1.contains("not admitted"), "unexpected error: {err:?}");

    let hashed = CalcContainer::from_code(
        CALC_PROFILE_RV64IM | CALC_PROFILE_HASH,
        8,
        CODE_BASE as u32,
        prog,
        64,
        64,
    );
    assert!(verify_container_with_cap(&hashed, &cap).is_err());
}
