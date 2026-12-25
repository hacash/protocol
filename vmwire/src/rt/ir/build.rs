pub fn convert_ir_to_bytecode(bytes: &[u8]) -> VmrtRes<Vec<u8>> {
    // Parse as raw block content (without IRBLOCK header) Input format: [node1][node2]... (no opcode/length prefix)
    let mut seek = 0usize;
    let block = parse_ir_block(bytes, &mut seek)?;
    block.codegen()
}

pub fn verify_ir_runtime_safe_bytecodes(codes: &[u8]) -> VmrtErr {
    verify_ir_bytecode_stream(codes, /*require_terminal=*/ true)
}

pub fn convert_ir_to_runtime_bytecode(bytes: &[u8]) -> VmrtRes<Vec<u8>> {
    let codes = convert_ir_to_bytecode(bytes)?;
    verify_ir_runtime_safe_bytecodes(&codes)?;
    super::verify::verify_bytecodes(&codes)?;
    Ok(codes)
}

/// Old `runtime_irs_to_exec_bytecodes` (the old `GasExtra` argument was
/// unused: IR-format gas is charged at frame entry from the raw IR length,
/// so cached bytecode stays independent from gas policy).
pub fn runtime_irs_to_exec_bytecodes(bytes: &[u8]) -> VmrtRes<Vec<u8>> {
    convert_ir_to_runtime_bytecode(bytes)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::rt::ItrErrCode;

    const MAINNET_VECTOR: [u8; 45] = [
        127, 1, 124, 0, 20, 1, 191, 125, 179, 90, 241, 0, 6, 51, 34, 5, 4, 168, 23, 200, 0,
        51, 50, 34, 4, 5, 245, 225, 0, 41, 41, 32, 4, 106, 235, 167, 128, 50, 34, 4, 83, 115,
        101, 2, 239,
    ];
    const MAINNET_COMPILED: [u8; 42] = [
        0x7f, 0x01, 0x22, 0x05, 0x04, 0xa8, 0x17, 0xc8, 0x00, 0x33, 0x22, 0x04, 0x05, 0xf5,
        0xe1, 0x00, 0x32, 0x33, 0x29, 0x29, 0x20, 0x04, 0x6a, 0x14, 0x01, 0xbf, 0x7d, 0xb3,
        0x5a, 0x7c, 0x00, 0x80, 0x22, 0x04, 0x53, 0x73, 0x65, 0x02, 0x32, 0xa7, 0xeb, 0xef,
    ];

    /// The real mainnet ContractMainCall vector with `codeconf=1` (IRNode):
    /// parse/codegen/verify succeeds and emits the old compiler's bytes.
    #[test]
    fn mainnet_ir_maincall_vector_compiles_exactly() {
        let out = convert_ir_to_runtime_bytecode(&MAINNET_VECTOR).unwrap();
        assert_eq!(out.as_slice(), &MAINNET_COMPILED);
        // The raw compile-only path (no verify) agrees.
        let raw = convert_ir_to_bytecode(&MAINNET_VECTOR).unwrap();
        assert_eq!(raw, out);
    }

    #[test]
    fn runtime_stream_verify_error_codes() {
        // Empty runtime stream.
        assert_eq!(
            verify_ir_runtime_safe_bytecodes(&[]).unwrap_err().0,
            ItrErrCode::CodeEmpty
        );
        // Unknown opcode byte.
        let e = verify_ir_runtime_safe_bytecodes(&[0x01]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
        assert!(e.1.contains("bytecode 0x01 is invalid"), "got {}", e.1);
        // IR-only opcode leaked into a runtime stream.
        let e = verify_ir_runtime_safe_bytecodes(&[0xf2]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
        assert!(e.1.contains("leaked into runtime stream"), "got {}", e.1);
        // Absolute jumps are not allowed.
        let e = verify_ir_runtime_safe_bytecodes(&[0xe0, 0, 0]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
        assert!(e.1.contains("absolute jumps are not allowed"), "got {}", e.1);
        // PBUF payload truncation.
        let e = verify_ir_runtime_safe_bytecodes(&[0x22, 5, 1, 2]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstParamsErr);
        // PBUFL payload bounds + valid stream with payload bytes.
        let e = verify_ir_runtime_safe_bytecodes(&[0x23, 0, 2, 0xaa]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstParamsErr);
        verify_ir_runtime_safe_bytecodes(&[0x23, 0, 2, 0xaa, 0xbb, 0xef]).unwrap();
        // Terminal instruction required (P0 then END is valid; lone P0 is not).
        let e = verify_ir_runtime_safe_bytecodes(&[0x24]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::CodeNotWithEnd);
        verify_ir_runtime_safe_bytecodes(&[0x24, 0xef]).unwrap();
    }

    #[test]
    fn parser_error_codes_and_widths() {
        // Invalid opcode during parse.
        let e = convert_ir_to_bytecode(&[0x01]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
        // IRBREAK outside a while loop body.
        let e = convert_ir_to_bytecode(&[0xf7]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
        assert!(e.1.contains("while loop body"), "got {}", e.1);
        // Multi-output opcode is not an IRNode.
        let e = convert_ir_to_bytecode(&[0x41, 2]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
        // PBUFL param width and endianness round-trip.
        let out = convert_ir_to_runtime_bytecode(&[0x23, 0, 3, 1, 2, 3, 0xef]).unwrap();
        assert_eq!(out, vec![0x23, 0, 3, 1, 2, 3, 0x42, 0xef]);
        // PBUF length byte over the tail.
        let e = convert_ir_to_bytecode(&[0x22, 5, 1]).unwrap_err();
        assert_eq!(e.0, ItrErrCode::CodeOverflow);
        // Parse depth limit: 33 nested CU8 wrappers trip depth > 32.
        let mut deep = vec![0x30u8; 33];
        deep.push(0x24);
        let e = convert_ir_to_bytecode(&deep).unwrap_err();
        assert_eq!(e.0, ItrErrCode::IRNodeOverDepth);
        // Parse window ceiling (> u16::MAX bytes).
        let big = vec![0xefu8; (u16::MAX as usize) + 1];
        let e = convert_ir_to_bytecode(&big).unwrap_err();
        assert_eq!(e.0, ItrErrCode::CodeTooLong);
        assert!(e.1.contains("serialized IR block"), "got {}", e.1);
    }

    #[test]
    fn compile_and_verify_reorders_tree_and_accepts_tail_call() {
        // CU8(P0) then END: postfix tree order becomes [P0, CU8] and the
        // statement block pops the value before END.
        let raw = [0x30u8, 0x24, 0xef];
        let out = convert_ir_to_runtime_bytecode(&raw).unwrap();
        assert_eq!(out, vec![0x24, 0x30, 0x42, 0xef]);
        // A tail user-call instruction is a valid terminal instruction (old
        // `ensure_terminal_instruction`).
        verify_ir_runtime_safe_bytecodes(&[0x20, 0x00, 0x19, 1, 2, 3, 4]).unwrap();
    }
}
