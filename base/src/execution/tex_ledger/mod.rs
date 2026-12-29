//! The tx-scoped TEX escrow ledger, ported from the reference tree
//! (`old/base/src/ledger/tex.rs`). This is Top-only per-transaction
//! scratch: it lives on the concrete context's TEX side table, never in
//! persistent state, and is dropped with the tx context.
//!
//! Map choices: the old `HashMap`/`HashSet` members become `BTreeMap`/
//! `BTreeSet`. Only membership and by-key reads exist on them (no iteration
//! feeds results), so behavior is identical while the structures stay
//! determinism-clean.

use std::collections::{BTreeMap, BTreeSet};

use field::{Address, AssetAmt, DiamondName, DiamondNameListMax200};
use sys::{errf, Ret};

use crate::corestate::check_diamonds_ownership;
use crate::state::StateLayer;

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct TexLedger {
    pub zhu: i64,
    pub sat: i64,
    pub dia: i32,
    /// Diamond names committed by `DiaPay` cells as `(payer, name)` records in
    /// pay order. Deferred clearing moves nothing at record time; settlement
    /// delivers each name straight from its original payer.
    pub diamonds: Vec<(Address, DiamondName)>,
    /// Names already present in `diamonds`, so a duplicate `DiaPay` is rejected
    /// at record time (the physical escrow move used to reject duplicates
    /// implicitly through the ownership check). Cleared when settlement takes
    /// the records; no `DiaPay` runs after settlement.
    pub dia_recorded: BTreeSet<DiamondName>,
    pub diatrs: Vec<(Address, usize)>,
    /// Per-address pending deferred-clearing totals: names this payer committed
    /// through `DiaPay` / counts this recipient is due through `DiaGet`. Kept
    /// alongside the ordered records so projected HACD-count conditions are
    /// O(1) instead of scanning every pending record. Per-tx scratch like the
    /// rest of the ledger.
    pub dia_pay_pending: BTreeMap<Address, usize>,
    pub dia_get_pending: BTreeMap<Address, usize>,
    pub entries: Vec<TexEntry>,
    pub asset_checked: BTreeSet<u64>,
    /// Set when a segment has been settled. Scratch is cleared at the same
    /// time so another segment could start empty; this flag is what still
    /// refuses that second settlement.
    pub settled: bool,
}

/// DiaPay record-time booking (deferred clearing): the named diamonds are not
/// moved. The authorizer must currently own every one of them (check-only
/// ownership query against `layer`), a name already recorded in this
/// transaction is rejected, and on success the names join the FIFO
/// pay-records and the `dia` counter advances. Delivery happens at
/// settlement.
pub fn record_diamond_pay(
    layer: &mut dyn StateLayer,
    tex: &mut TexLedger,
    payer: &Address,
    names: &DiamondNameListMax200,
    max_diamonds: usize,
) -> Ret<()> {
    check_diamonds_ownership(layer, payer, names)?;
    book_diamond_pay(tex, payer, names, max_diamonds)
}

/// The booking half of [`record_diamond_pay`], for callers that already
/// ran the ownership query against the state layer (the TEX DiaPay cell
/// holds the layer and side-table borrows at disjoint times).
pub fn book_diamond_pay(
    tex: &mut TexLedger,
    payer: &Address,
    names: &DiamondNameListMax200,
    max_diamonds: usize,
) -> Ret<()> {
    let n = names.length() as i32;
    let Some(newdia) = tex.dia.checked_add(n) else {
        return Err(errf!("cell state diamond record overflow"));
    };
    let Some(new_len) = tex.diamonds.len().checked_add(names.length()) else {
        return Err(errf!("tex diamond pay record overflow"));
    };
    if new_len > max_diamonds {
        return Err(errf!("tex diamond pay exceeds {} diamonds", max_diamonds));
    }
    for name in names.as_list() {
        if !tex.dia_recorded.insert(*name) {
            return Err(errf!(
                "diamond {} is already recorded for settlement",
                name.to_readable()
            ));
        }
        tex.diamonds.push((*payer, *name));
    }
    tex.dia = newdia;
    // Successful record only: failed cells revert the whole transaction, but
    // the O(1) pending total must never run ahead of the ordered records.
    let pending = tex.dia_pay_pending.entry(*payer).or_insert(0);
    let Some(next) = pending.checked_add(names.length()) else {
        return Err(errf!("tex diamond pay pending overflow"));
    };
    *pending = next;
    Ok(())
}

impl TexLedger {
    pub fn record_diamond_get(
        &mut self,
        addr: Address,
        count: usize,
        max_per_cell: usize,
        max_per_tx: usize,
    ) -> Ret<()> {
        if count == 0 {
            return Err(errf!("tex diamond_get count cannot be zero"));
        }
        // One cell stays at its own cap. A second cap covers the sum of every
        // DiaGet already recorded in this transaction plus this cell.
        if count > max_per_cell {
            return Err(errf!(
                "Tex state diamond trs num cannot exceed {}",
                max_per_cell
            ));
        }
        let total = self
            .diatrs
            .iter()
            .try_fold(0usize, |acc, (_, c)| acc.checked_add(*c))
            .and_then(|acc| acc.checked_add(count));
        match total {
            Some(total) if total <= max_per_tx => {}
            _ => {
                return Err(errf!(
                    "Tex state diamond get total cannot exceed {}",
                    max_per_tx
                ))
            }
        }
        let Some(diares) = self.dia.checked_sub(count as i32) else {
            return Err(errf!("cell state diamond overflow"));
        };
        self.dia = diares;
        self.diatrs.push((addr, count));
        let pending = self.dia_get_pending.entry(addr).or_insert(0);
        let Some(next) = pending.checked_add(count) else {
            return Err(errf!("tex diamond get pending overflow"));
        };
        *pending = next;
        Ok(())
    }

    pub fn record_asset_pay(&mut self, asset: &AssetAmt) -> Ret<()> {
        self.record_asset_delta(
            Address::default(),
            asset.serial.uint(),
            asset.amount.uint() as i128,
        )
    }

    pub fn record_asset_get(&mut self, addr: Address, asset: &AssetAmt) -> Ret<()> {
        self.record_asset_delta(addr, asset.serial.uint(), -(asset.amount.uint() as i128))
    }

    pub fn record_asset_delta(&mut self, addr: Address, asset_serial: u64, delta: i128) -> Ret<()> {
        if asset_serial == 0 {
            return Err(errf!("tex asset serial cannot be zero"));
        }
        self.entries.push(TexEntry {
            addr,
            asset_serial,
            delta,
        });
        Ok(())
    }

    pub fn mark_asset_checked(&mut self, serial: u64) {
        self.asset_checked.insert(serial);
    }

    pub fn asset_is_checked(&self, serial: u64) -> bool {
        self.asset_checked.contains(&serial)
    }

    pub fn ensure_open(&self) -> Ret<()> {
        if self.settled {
            return Err(errf!("tex ledger is closed after settlement"));
        }
        Ok(())
    }

    /// Drop every per-segment record and refuse another settlement. Balances
    /// already moved stay moved; only this scratch ledger is reset.
    pub fn close_segment(&mut self) {
        *self = Self {
            settled: true,
            ..Self::default()
        };
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TexEntry {
    pub addr: Address,
    pub asset_serial: u64,
    pub delta: i128,
}
