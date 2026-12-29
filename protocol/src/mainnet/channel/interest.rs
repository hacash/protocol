//! Channel interest compounds at the original scale for each full 10,000
//! blocks. Only the final gain of each beneficiary is limited to eight bytes.

use field::{divmod_u64_b256, mul_u64_b256, sub_b256, Amount, Uint1};

/// Raise the decimal unit only as far as necessary to fit a u64. Any
/// remaining decimal zeroes are removed losslessly by the Amount constructor.
fn limit_interest(mut unit: u8, mut gain: Vec<u8>) -> sys::Ret<Amount> {
    while gain.len() > size_of::<u64>() {
        unit = unit
            .checked_add(1)
            .ok_or_else(|| sys::errf!("channel interest unit overflow"))?;
        gain = divmod_u64_b256(&gain, 10).0;
    }
    let mantissa = gain.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
    Ok(Amount::coin(mantissa, unit))
}

fn earned(base: &Amount, periods: u64, rate: u64) -> sys::Ret<Amount> {
    let Some(unit) = base.unit().checked_sub(8) else {
        return Ok(Amount::zero());
    };
    if periods == 0 || base.is_zero() {
        return Ok(Amount::zero());
    }
    let factor = 10_000u64
        .checked_add(rate)
        .ok_or_else(|| sys::errf!("channel interest rate overflow"))?;
    let principal = mul_u64_b256(base.byte(), 100_000_000);
    let mut gross = principal.clone();
    for _ in 0..periods {
        gross = divmod_u64_b256(&mul_u64_b256(&gross, factor), 10_000).0;
    }
    limit_interest(unit, sub_b256(gross, &principal)?)
}

pub fn calculate_interest(
    user_distribute_amt: &Amount,
    interest_calc_base_amt: &Amount,
    calc_loop: u64,
    wfzn: u64,
) -> sys::Ret<Amount> {
    user_distribute_amt.add_mode_u128(&earned(interest_calc_base_amt, calc_loop, wfzn)?)
}

fn gains(
    mode: Uint1,
    left: &Amount,
    right: &Amount,
    periods: u64,
    rate: u64,
) -> sys::Ret<(Amount, Amount)> {
    match mode {
        field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_DEFAULT => {
            Ok((earned(left, periods, rate)?, earned(right, periods, rate)?))
        }
        field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_ALL_TO_LEFT => Ok((
            earned(&left.add_mode_u128(right)?, periods, rate)?,
            Amount::zero(),
        )),
        field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_ALL_TO_RIGHT => Ok((
            Amount::zero(),
            earned(&left.add_mode_u128(right)?, periods, rate)?,
        )),
        _ => Ok((Amount::zero(), Amount::zero())),
    }
}

pub fn both_interest(
    distribute_type: Uint1,
    amtl: &Amount,
    amtr: &Amount,
    calc_loop: u64,
    wfzn: u64,
) -> sys::Ret<(Amount, Amount)> {
    let (li, ri) = gains(distribute_type, amtl, amtr, calc_loop, wfzn)?;
    Ok((amtl.add_mode_u128(&li)?, amtr.add_mode_u128(&ri)?))
}

fn periods_between(close: u64, open: u64) -> sys::Ret<u64> {
    let elapsed = close.checked_sub(open).ok_or_else(|| {
        sys::errf!("current block height cannot be less than channel open height")
    })?;
    Ok(elapsed / 10_000)
}

pub fn calculate_interest_of_height(
    curblkhei: u64,
    chanopenblkhei: u64,
    distribute_type: Uint1,
    amtl: &Amount,
    amtr: &Amount,
) -> sys::Ret<(Amount, Amount)> {
    both_interest(
        distribute_type,
        amtl,
        amtr,
        periods_between(curblkhei, chanopenblkhei)?,
        10,
    )
}

/// Payouts include the original principal. The two unit-238 fields are statistics.
pub struct ChannelSettlement {
    pub left_paid: Amount,
    pub right_paid: Amount,
    pub interest: Amount,
    pub interest_238: u64,
    pub locked_238: u64,
}

pub fn settle_channel(
    close_height: u64,
    open_height: u64,
    attribution: Uint1,
    left: &Amount,
    right: &Amount,
) -> sys::Ret<ChannelSettlement> {
    let periods = periods_between(close_height, open_height)?;
    let (li, ri) = gains(attribution, left, right, periods, 10)?;
    // The statistics use unit 238 only after summing the actual gains.
    let interest = li.add_exact(&ri)?;
    Ok(ChannelSettlement {
        left_paid: left.add_mode_u128(&li)?,
        right_paid: right.add_mode_u128(&ri)?,
        interest_238: interest.to_238_u64()?,
        interest,
        locked_238: left.add_mode_u128(right)?.to_238_u64()?,
    })
}
