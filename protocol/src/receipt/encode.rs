use super::codec::{put_asset, put_var};
use super::*;
use field::Encode;

pub(super) fn record(data: EventData) -> Record {
    let mut bytes = Vec::new();
    let out = &mut bytes;
    let kind = match data {
        EventData::Transfer { transfer } => {
            transfer.from.encode_to(out);
            transfer.to.encode_to(out);
            put_asset(out, &transfer.asset);
            put_var(out, u64::from(transfer.action_kind));
            TRANSFER_KIND
        }
        EventData::TexDirected {
            kind,
            repeat,
            cell,
            from,
            to,
            asset,
        } => {
            put_var(out, u64::from(kind));
            put_var(out, u64::from(repeat));
            put_var(out, u64::from(cell));
            from.encode_to(out);
            to.encode_to(out);
            put_asset(out, &asset);
            TEX_DIRECTED
        }
        EventData::TexEscrow {
            kind,
            repeat,
            cell,
            owner,
            pay,
            value,
        } => {
            put_var(out, u64::from(kind));
            put_var(out, u64::from(repeat));
            put_var(out, u64::from(cell));
            owner.encode_to(out);
            out.push(u8::from(pay));
            match value {
                TexValue::Asset(asset) => {
                    out.push(1);
                    put_asset(out, &asset);
                }
                TexValue::DiamondCount(count) => {
                    out.push(2);
                    put_var(out, u64::from(count));
                }
            }
            TEX_ESCROW
        }
        EventData::TexDelivery { from, to, asset } => {
            from.encode_to(out);
            to.encode_to(out);
            put_asset(out, &asset);
            TEX_DELIVERY
        }
        EventData::Fee {
            payer,
            paid,
            received,
        } => {
            payer.encode_to(out);
            paid.encode_to(out);
            out.push(u8::from(paid != received));
            if paid != received {
                received.encode_to(out);
            }
            FEE_PAID
        }
        EventData::GasFee {
            payer,
            escrow,
            refund,
            burned,
        } => {
            payer.encode_to(out);
            escrow.encode_to(out);
            burned.encode_to(out);
            // Amount equality compares the exact representation, including unit.
            let derived = escrow
                .sub_mode_u128(&burned)
                .is_ok_and(|value| value == refund);
            out.push(u8::from(!derived));
            if !derived {
                refund.encode_to(out);
            }
            GAS_FEE_KIND
        }
        EventData::Reward { receiver, amount } => {
            receiver.encode_to(out);
            amount.encode_to(out);
            REWARD_KIND
        }
        EventData::FeeCredit { receiver, amount } => {
            receiver.encode_to(out);
            amount.encode_to(out);
            FEE_CREDIT
        }
        EventData::Extension { kind, data } => return Record { kind, data },
        EventData::AstIf { condition } => return CoreEvent::AstIf { condition }.into(),
        EventData::AstSelect { count, selected } => {
            return CoreEvent::AstSelect { count, selected }.into()
        }
        EventData::Log(entry) => return CoreEvent::Log(entry).into(),
        EventData::Burn { owner, asset, kind } => {
            return CoreEvent::Burn { owner, asset, kind }.into()
        }
    };
    Record { kind, data: bytes }
}
