use super::codec::{
    get_asset, get_bool, get_bytes, get_field, get_u16, get_u32, get_u8, invalid, take,
};
use super::*;
use sys::Ret;

struct PayloadDecoder<'a>(chain_policy::DecodeContext<'a>);
impl PayloadDecoder<'_> {
    fn get_address(&self, input: &mut &[u8]) -> Ret<Address> {
        let (address, used) = <Address as field::Decode<_>>::decode(input, self.0)?;
        take(input, used)?;
        Ok(address)
    }

    fn decode(&self, event: &Event) -> Ret<EventData> {
        let mut bytes = event.data.as_slice();
        let input = &mut bytes;
        let data = match event.kind {
            AST_IF => EventData::AstIf {
                condition: get_bool(input)?,
            },
            LOG_KIND => EventData::Log(LogEntry {
                topic: String::from_utf8(get_bytes(input)?)
                    .map_err(|_| invalid("invalid log topic UTF-8"))?,
                data: get_bytes(input)?,
            }),
            AST_SELECT => {
                let prefix = get_u8(input)?;
                let count = if prefix == 255 {
                    get_u32(input)?
                        .checked_add(255)
                        .ok_or_else(|| invalid("AST selection count overflow"))?
                } else {
                    u32::from(prefix)
                };
                let selected = take(input, (count as usize).div_ceil(8))?.to_vec();
                if count % 8 != 0 && selected.last().is_some_and(|last| last >> (count % 8) != 0) {
                    return Err(invalid("invalid AST selection bitmap"));
                }
                EventData::AstSelect { count, selected }
            }
            TRANSFER_KIND => EventData::Transfer {
                transfer: ResolvedTransfer {
                    from: self.get_address(input)?,
                    to: self.get_address(input)?,
                    asset: get_asset(input)?,
                    action_kind: get_u16(input)?,
                },
            },
            TEX_DIRECTED => EventData::TexDirected {
                kind: get_u16(input)?,
                repeat: get_u32(input)?,
                cell: get_u32(input)?,
                from: self.get_address(input)?,
                to: self.get_address(input)?,
                asset: get_asset(input)?,
            },
            TEX_ESCROW => EventData::TexEscrow {
                kind: get_u16(input)?,
                repeat: get_u32(input)?,
                cell: get_u32(input)?,
                owner: self.get_address(input)?,
                pay: get_bool(input)?,
                value: match get_u8(input)? {
                    1 => TexValue::Asset(get_asset(input)?),
                    2 => TexValue::DiamondCount(get_u32(input)?),
                    _ => return Err(invalid("unknown TEX value")),
                },
            },
            TEX_DELIVERY => EventData::TexDelivery {
                from: self.get_address(input)?,
                to: self.get_address(input)?,
                asset: get_asset(input)?,
            },
            FEE_PAID => {
                let payer = self.get_address(input)?;
                let paid: Amount = get_field(input)?;
                let received = if get_bool(input)? {
                    get_field(input)?
                } else {
                    paid.clone()
                };
                EventData::Fee {
                    payer,
                    paid,
                    received,
                }
            }
            GAS_FEE_KIND => {
                let payer = self.get_address(input)?;
                let escrow: Amount = get_field(input)?;
                let burned: Amount = get_field(input)?;
                let explicit = get_bool(input)?;
                if escrow.is_negative() || burned.is_negative() || burned > escrow {
                    return Err(invalid("invalid gas escrow or burn"));
                }
                let expected = escrow
                    .sub_exact(&burned)
                    .map_err(|_| invalid("invalid derived gas refund"))?;
                let refund = if explicit {
                    let amount: Amount = get_field(input)?;
                    if amount.is_negative() || !amount.cmp(&expected).is_eq() {
                        return Err(invalid("gas refund does not balance escrow"));
                    }
                    amount
                } else {
                    expected
                };
                EventData::GasFee {
                    payer,
                    escrow,
                    refund,
                    burned,
                }
            }
            REWARD_KIND => EventData::Reward {
                receiver: self.get_address(input)?,
                amount: get_field(input)?,
            },
            BURN_KIND => EventData::Burn {
                owner: self.get_address(input)?,
                asset: get_asset(input)?,
                kind: get_u16(input)?,
            },
            FEE_CREDIT => EventData::FeeCredit {
                receiver: self.get_address(input)?,
                amount: get_field(input)?,
            },
            kind => {
                return Ok(EventData::Extension {
                    kind,
                    data: event.data.clone(),
                })
            }
        };
        if !bytes.is_empty() {
            return Err(invalid("trailing receipt payload"));
        }
        Ok(data)
    }
}

pub(super) fn payload(event: &Event, ctx: chain_policy::DecodeContext) -> Ret<EventData> {
    PayloadDecoder(ctx).decode(event)
}
