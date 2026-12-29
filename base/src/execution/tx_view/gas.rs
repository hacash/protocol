use sys::Ret;

/// the old `TxGasMeter` state machine.
///
/// ## Split of responsibilities
///
/// The meter owns ONLY the counter state machine (`initialize` / `charge` /
/// `rebate` / `settle`, including their error strings). The ESCROW —
/// pre-debiting the max burn from the main account at type-3 initialize and
/// refunding `max_charge - used` at settle — is the protocol layer's job
/// (old `gas_initialize_on` / `gas_refund_on` in the old protocol crate's exec/gas.rs):
/// balance operations need the pricing table (`purity_fee`/`purity_size`,
/// u232) and the settlement unit (u238), which are chain parameters this
/// meter deliberately never reads. The protocol computes the max-burn
/// `Amount` from the decoded budget, drives the balances, and calls
/// [`GasMeter::initialize`] / [`GasMeter::settle`] for the counter half.
///
/// Transactions start with an uninitialized meter. Only type 3 with a
/// positive budget initializes it. Sandboxes can supply a running meter.
#[derive(Clone, Copy, Debug)]
pub struct GasMeter {
    running: bool,
    /// Set by [`Self::settle`]: the tx already burned its gas; further
    /// charges fail with "gas already settled".
    settled: bool,
    remaining: i64,
    used: i64,
    /// Returned gas. An AST revert restores this counter and leaves `used`
    /// charged (spec §8.9: charged gas is never refunded).
    rebated: i64,
}

impl GasMeter {
    /// Running meter for standalone simulations and tests.
    pub fn new(limit: i64) -> Self {
        GasMeter {
            running: true,
            settled: false,
            remaining: limit.max(0),
            used: 0,
            rebated: 0,
        }
    }

    /// Unstarted transaction meter. Positive charges fail with
    /// "gas not initialized" until [`Self::initialize`] runs.
    pub fn unstarted() -> Self {
        GasMeter {
            running: false,
            settled: false,
            remaining: 0,
            used: 0,
            rebated: 0,
        }
    }

    /// Counter half of type-3 initialization (spec §8.6 step 4). The
    /// protocol performs the balance escrow BEFORE calling this. `budget
    /// <= 0` is "gas budget invalid"; re-initializing is "gas already
    /// initialized"; after a settle it is "gas already settled".
    pub fn initialize(&mut self, budget: i64) -> sys::Rerr {
        if budget <= 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas budget invalid"));
        }
        if self.running {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas already initialized"));
        }
        if self.settled {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas already settled"));
        }
        self.running = true;
        self.remaining = budget;
        self.used = 0;
        self.rebated = 0;
        Ok(())
    }

    /// Charge `gas` (old `TxGasMeter::charge` semantics and error strings).
    /// Failed charges leave the meter untouched (an over-budget charge is
    /// rejected, not partially applied).
    pub fn charge(&mut self, gas: i64) -> sys::Rerr {
        if gas < 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas cost invalid"));
        }
        if gas == 0 {
            return Ok(());
        }
        if !self.running {
            return Err(self.not_running_error());
        }
        let next = match self.remaining.checked_sub(gas) {
            Some(n) => n,
            None => return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas has run out")),
        };
        if next < 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas has run out"));
        }
        self.remaining = next;
        self.used = self
            .used
            .checked_add(gas)
            .ok_or_else(|| sys::errc(sys::codes::OUT_OF_GAS, "gas has run out"))?;
        Ok(())
    }

    /// Record returned gas (old `TxGasMeter::rebate`). Charges already
    /// taken stay on [`Self::used`]; the rebate only shifts
    /// [`Self::used_net`].
    pub fn rebate(&mut self, gas: i64) -> sys::Rerr {
        if gas < 0 {
            return Err(sys::errc(sys::codes::OUT_OF_GAS, "gas refund invalid"));
        }
        if !self.running {
            return Err(self.not_running_error());
        }
        if gas == 0 {
            return Ok(());
        }
        self.rebated = self
            .rebated
            .checked_add(gas)
            .ok_or_else(|| sys::errc(sys::codes::OUT_OF_GAS, "gas refund overflow"))?;
        Ok(())
    }

    /// Counter half of the type-3 settle: stops the meter, marks it
    /// settled and returns `used_net()` for the protocol to convert into
    /// the u238 burn and the refund (the escrow half). Errors keep the old
    /// semantics: never running = "gas not initialized", double settle =
    /// "gas already settled".
    pub fn settle(&mut self) -> Ret<i64> {
        if !self.running {
            return Err(self.not_running_error());
        }
        self.running = false;
        self.settled = true;
        Ok(self.used_net())
    }

    /// Net usage for settlement: `used - min(rebated, used)`.
    pub fn used_net(&self) -> i64 {
        let cut = self.rebated.min(self.used);
        self.used - cut
    }

    /// Whether the meter accepts charges right now.
    pub fn running(&self) -> bool {
        self.running
    }

    /// Whether [`Self::settle`] already ran.
    pub fn settled(&self) -> bool {
        self.settled
    }

    /// Gas consumed so far (gross; rebates do not reduce this).
    pub fn used(&self) -> i64 {
        self.used
    }

    /// Budget left (0 once exhausted or before initialization).
    pub fn remaining(&self) -> i64 {
        if self.running {
            self.remaining
        } else {
            0
        }
    }

    /// Gas returned so far.
    pub fn rebated(&self) -> i64 {
        self.rebated
    }

    /// Snapshot of [`Self::rebated`] for an AST child.
    pub fn rebated_checkpoint(&self) -> i64 {
        self.rebated
    }

    /// Roll the rebate counter back. Does not refund `used`.
    pub fn restore_rebated(&mut self, snap: i64) {
        self.rebated = snap;
    }

    fn not_running_error(&self) -> sys::Error {
        if self.settled {
            sys::errc(sys::codes::OUT_OF_GAS, "gas already settled")
        } else {
            sys::errc(sys::codes::OUT_OF_GAS, "gas not initialized")
        }
    }
}
