//! Finalize the single TEX segment and deliver named diamonds FIFO.

use crate::receipt::EventData;
use crate::transfer::diamonds_transfer;
use base::corestate::{check_diamond_delivery_revertible, DiamondBatch};
use base::{ExecFrom, ExecMode, TransferAsset};
use field::{Address, DiamondName, DiamondNameListMax200};
use sys::Rerr;

/// Close the TEX segment (old `exec/tex.rs::do_settlement`): settlement
/// checks (residuals must cancel), then FIFO delivery of the committed
/// diamonds from each payer to its `diatrs` recipients. Top-only, once
/// per transaction. Lives here (not in exec.rs) because it drives the
/// typed escrow ledger + the diamonds_transfer apply path.
pub(crate) fn do_settlement(ledger: &mut dyn base::Ledger) -> Rerr {
    if ledger.exec_from() != ExecFrom::Top {
        return Err(sys::errf!("do_settlement only allowed in TOP context"));
    }
    let fast_sync = ledger.env().mode == ExecMode::Sync;
    let mut diamond_trs: Vec<(Address, Address, DiamondNameListMax200)> = Vec::new();
    {
        let table = ledger.tex_ledger_mut_top()?;
        if table.settled {
            return Err(sys::errf!(
                "tex settlement can only run once per transaction"
            ));
        }
        // The residual checks are strict-execution only; fast sync
        // trusts the PoW chain (the block was checked when first
        // executed). The diamond delivery runs in EVERY mode.
        if !fast_sync {
            if table.zhu != 0 || table.sat != 0 || table.dia != 0 {
                return Err(sys::errf!("coin settlement check failed"));
            }
            // Asset residuals must cancel per serial. A BTreeMap keeps
            // the failure report deterministic (the old map iteration
            // picked an arbitrary offending serial).
            let mut assets = std::collections::BTreeMap::<u64, i128>::new();
            for entry in &table.entries {
                let next = assets
                    .entry(entry.asset_serial)
                    .or_insert(0)
                    .checked_add(entry.delta);
                match next {
                    Some(v) => *assets.get_mut(&entry.asset_serial).unwrap() = v,
                    None => {
                        return Err(sys::errf!(
                            "asset <{}> settlement overflow",
                            entry.asset_serial
                        ))
                    }
                }
            }
            for (serial, delta) in &assets {
                if *delta != 0 {
                    return Err(sys::errf!("asset <{}> settlement check failed", serial));
                }
            }
        }
        // Deferred clearing: the pay-records never moved, so hand them
        // out now, FIFO, to the `diatrs` recipients (old
        // `take_head_diamonds` grouping).
        let mut pays = table.diamonds.clone();
        for (addr, count) in &table.diatrs {
            let segments = take_head_diamonds(&mut pays, *count)?;
            for (payer, dialist) in segments {
                diamond_trs.push((payer, *addr, dialist));
            }
        }
        if !fast_sync && !pays.is_empty() {
            return Err(sys::errf!("diamonds settlement check failed"));
        }
    }
    // A name is booked once. Recheck all FIFO segments against the same
    // state, including self-delivery, before the first delivery writes.
    if diamond_trs.len() > 1 || diamond_trs.first().is_some_and(|(from, to, _)| from == to) {
        let form = crate::transfer::diamond_form(ledger)?;
        let mut batch = DiamondBatch::default();
        for (payer, recipient, names) in &diamond_trs {
            batch.inspect(check_diamond_delivery_revertible(
                ledger.layer(),
                payer,
                recipient,
                names,
                form,
            ))?;
        }
        batch.finish()?;
    }
    for (payer, addr, dialist) in diamond_trs {
        if payer != addr {
            diamonds_transfer(ledger, &payer, &addr, &dialist)?;
        }
        if ledger.receipt_features().any(crate::receipt::TEX) {
            ledger.record_event(
                EventData::TexDelivery {
                    from: payer,
                    to: addr,
                    asset: TransferAsset::Diamond(dialist),
                }
                .into(),
            );
        }
    }
    ledger.tex_ledger_mut_top()?.close_segment();
    Ok(())
}

/// Take the next `count` FIFO pay-records for one `diatrs` entry and
/// group them into per-payer segments in pay order (old
/// `take_head_diamonds`).
fn take_head_diamonds(
    pays: &mut Vec<(Address, DiamondName)>,
    count: usize,
) -> sys::Ret<Vec<(Address, DiamondNameListMax200)>> {
    if count == 0 {
        return Err(sys::errf!("diamond get count cannot be zero"));
    }
    if pays.len() < count {
        return Err(sys::errf!("diamonds settlement check failed"));
    }
    let mut segments: Vec<(Address, Vec<DiamondName>)> = Vec::new();
    for (payer, name) in pays.drain(..count) {
        match segments.last_mut() {
            Some((p, names)) if *p == payer => names.push(name),
            _ => segments.push((payer, vec![name])),
        }
    }
    segments
        .into_iter()
        .map(|(payer, names)| {
            let list = DiamondNameListMax200::from(names)?;
            list.check()?;
            Ok((payer, list))
        })
        .collect()
}
