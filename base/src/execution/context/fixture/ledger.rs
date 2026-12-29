//! Ledger backing the test context.

use super::*;

pub struct TestLedger {
    /// Optional transaction payloads, kept in action order.
    pub messages: Option<Vec<Vec<u8>>>,
    pub blobs: Option<Vec<Vec<u8>>>,
    /// Execution environment.
    pub env: Env,
    /// Fee purity supplied by the transaction fixture (u232 per billing byte).
    pub tx_fee_purity: u64,
    /// Parameter table (empty; put sections before executing).
    pub params: ParamTable,
    pub state: LayeredState,
    /// Logs.
    pub logs: Vec<LogEntry>,
    ast_log_lengths: Vec<usize>,
    /// Current execution origin.
    pub exec_from_state: ExecFrom,
    /// Signature of the tx under test (`None` = no signature; the toy
    /// `check_sign` accepts iff a record is present; `check_bundle_sign`
    /// verifies real ECDSA through the trait default).
    pub sign: Option<Sign>,
    /// TEX side table (Top-only scratch; see
    /// [`Ledger::tex_ledger_mut_top`]).
    pub tex: TexLedger,
}

impl TxView for TestLedger {
    fn env(&self) -> &Env {
        &self.env
    }
    fn fee_purity_checked(&self) -> Ret<u64> {
        Ok(self.tx_fee_purity)
    }
    fn params(&self) -> &ParamTable {
        &self.params
    }
    fn logs(&self) -> &[LogEntry] {
        &self.logs
    }
    fn exec_from(&self) -> ExecFrom {
        self.exec_from_state
    }
}

impl Ledger for TestLedger {
    fn sibling_messages(&self) -> Option<Vec<&[u8]>> {
        self.messages
            .as_ref()
            .map(|items| items.iter().map(Vec::as_slice).collect())
    }
    fn sibling_blobs(&self) -> Option<Vec<&[u8]>> {
        self.blobs
            .as_ref()
            .map(|items| items.iter().map(Vec::as_slice).collect())
    }
    fn layer(&mut self) -> &mut dyn StateLayer {
        &mut self.state
    }
    fn begin_ast(&mut self) -> Rerr {
        self.state.push();
        self.ast_log_lengths.push(self.logs.len());
        Ok(())
    }
    fn end_ast(&mut self, commit: bool) -> Rerr {
        let result = if commit {
            self.state.commit_top()
        } else {
            self.state.discard_top()
        };
        if let Some(len) = self.ast_log_lengths.pop() {
            if !commit || result.is_err() {
                self.logs.truncate(len);
            }
        }
        result
    }
    fn emit_log(&mut self, topic: &str, data: &[u8]) {
        self.logs.push(LogEntry {
            topic: topic.to_string(),
            data: data.to_vec(),
        });
    }
    fn set_exec_from(&mut self, f: ExecFrom) {
        self.exec_from_state = f;
    }
    /// Toy admission check: accepted iff a signature record is configured.
    /// Real verification lives in the trait-default `check_bundle_sign`.
    fn check_sign(&mut self, _addr: &Address) -> Rerr {
        if self.sign.is_some() {
            Ok(())
        } else {
            Err(errc(
                codes::LEDGER_RULE,
                "toy signature check failed: no signature configured",
            ))
        }
    }
    fn tex_ledger_mut_top(&mut self) -> Ret<&mut TexLedger> {
        if self.exec_from_state != ExecFrom::Top {
            return Err(errc(
                codes::LEDGER_RULE,
                format!(
                    "tex ledger write only allowed in TOP context, got {}",
                    self.exec_from_state
                ),
            ));
        }
        Ok(&mut self.tex)
    }
}

pub(super) fn fresh_ledger(policy: &chain_policy::ChainPolicy) -> TestLedger {
    TestLedger {
        messages: None,
        blobs: None,
        env: Env::new(policy.clone()),
        tx_fee_purity: 0,
        params: ParamTable::new(),
        state: LayeredState::new(Arc::new(MemState::new(policy.context()))),
        logs: Vec::new(),
        ast_log_lengths: Vec::new(),
        exec_from_state: ExecFrom::Top,
        sign: None,
        tex: TexLedger::default(),
    }
}
