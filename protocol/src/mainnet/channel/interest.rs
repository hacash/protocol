//! Channel interest calculation — verbatim port of the old
//! `mint-core/src/interest.rs` (moved there from mint's genesis): pure
//! field math, no consensus-state dependency. The compounding loop runs
//! once per full 10_000 blocks a channel stayed open, growing the locked
//! HAC by a factor of `(10_000 + 10) / 10_000` per loop.

use field::{Amount, Uint1};
use field::{divmod_u64_b256, mul_u64_b256};

pub fn calculate_interest(
    user_distribute_amt: &Amount,
    interest_calc_base_amt: &Amount,
    calc_loop: u64,
    wfzn: u64,
) -> sys::Ret<Amount> {
    let newunit = interest_calc_base_amt.unit() as i32 - 8;
    if newunit < 0 {
        return Ok(user_distribute_amt.clone());
    }
    // Mantissa arithmetic on field's base-256 byte-array core (the single
    // production big-number implementation).
    let mut coinnum = mul_u64_b256(interest_calc_base_amt.byte(), 1_0000_0000u64);
    for _ in 0..calc_loop {
        coinnum = mul_u64_b256(&coinnum, 10_000u64 + wfzn);
        let (quotient, _) = divmod_u64_b256(&coinnum, 10_000u64);
        coinnum = quotient;
    }
    let mut unit = newunit as u8;
    loop {
        let (quotient, remainder) = divmod_u64_b256(&coinnum, 10u64);
        if unit == 255 || remainder != 0 {
            break;
        }
        coinnum = quotient;
        unit += 1;
    }
    let realbest = Amount::from_unit_byte(unit, coinnum)?.sub_mode_u64(interest_calc_base_amt)?;
    realbest.add_mode_u64(user_distribute_amt)
}

pub fn both_interest(
    distribute_type: Uint1,
    amtl: &Amount,
    amtr: &Amount,
    calc_loop: u64,
    wfzn: u64,
) -> sys::Ret<(Amount, Amount)> {
    if field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_DEFAULT == distribute_type {
        let amt1 = calculate_interest(amtl, amtl, calc_loop, wfzn)?;
        let amt2 = calculate_interest(amtr, amtr, calc_loop, wfzn)?;
        return Ok((amt1, amt2));
    }

    let total = amtl.add_mode_u64(amtr)?;
    let mut res = (amtl.clone(), amtr.clone());
    if field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_ALL_TO_LEFT == distribute_type {
        res.0 = calculate_interest(amtl, &total, calc_loop, wfzn)?;
    }
    if field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_ALL_TO_RIGHT == distribute_type {
        res.1 = calculate_interest(amtr, &total, calc_loop, wfzn)?;
    }
    Ok(res)
}

pub fn calculate_interest_of_height(
    curblkhei: u64,
    chanopenblkhei: u64,
    distribute_type: Uint1,
    amtl: &Amount,
    amtr: &Amount,
) -> sys::Ret<(Amount, Amount)> {
    if curblkhei < chanopenblkhei {
        return Err(sys::errf!("current block height cannot be less than channel open height"));
    }
    let calc_loop = (curblkhei - chanopenblkhei) / 10_000;
    let wfzn = 10;
    if calc_loop == 0 {
        return Ok((amtl.clone(), amtr.clone()));
    }
    both_interest(distribute_type, amtl, amtr, calc_loop, wfzn)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple LCG, avoiding a rand dependency for tests.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
        fn pick(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// The mantissa loop re-implemented over u128 where the value fits;
    /// cross-checks the byte-array core on values within u128 reach.
    fn reference_interest_small(
        user: &Amount,
        base: &Amount,
        calc_loop: u64,
        wfzn: u64,
    ) -> sys::Ret<Amount> {
        let newunit = base.unit() as i32 - 8;
        if newunit < 0 {
            return Ok(user.clone());
        }
        let mut coinnum: u128 = 0;
        for (idx, b) in base.byte().iter().enumerate() {
            coinnum = coinnum
                .checked_mul(256)
                .and_then(|v| v.checked_add(*b as u128))
                .ok_or_else(|| sys::Error::fault("reference overflow"))?;
            let _ = idx;
        }
        coinnum = coinnum
            .checked_mul(1_0000_0000u64 as u128)
            .ok_or_else(|| sys::Error::fault("reference overflow"))?;
        for _ in 0..calc_loop {
            coinnum = coinnum
                .checked_mul(10_000 + wfzn as u128)
                .ok_or_else(|| sys::Error::fault("reference overflow"))?;
            coinnum /= 10_000;
        }
        let mut unit = newunit as u8;
        loop {
            let remainder = coinnum % 10;
            if unit == 255 || remainder != 0 {
                break;
            }
            coinnum /= 10;
            unit += 1;
        }
        let realbest = Amount::from_unit_byte(unit, coinnum.to_be_bytes().to_vec())?
            .sub_mode_u64(base)?;
        realbest.add_mode_u64(user)
    }

    /// Differential test: the production loop must agree with an
    /// independent u128 implementation. Values stay inside the u128 reach
    /// of the reference (small mantissa, unit <= 244, <= 500 loops).
    #[test]
    fn interest_matches_reference_within_u128() {
        let mut lcg = Lcg(0x1e57);
        for _ in 0..300 {
            let user = Amount::coin(lcg.pick(1_000) as u64, 246 + lcg.pick(3) as u8);
            let base = Amount::coin(1 + lcg.pick(1_000) as u64, 240 + lcg.pick(5) as u8);
            let calc_loop = lcg.pick(500) as u64;
            let wfzn = lcg.pick(100) as u64;
            match (
                calculate_interest(&user, &base, calc_loop, wfzn),
                reference_interest_small(&user, &base, calc_loop, wfzn),
            ) {
                (Ok(g), Ok(e)) => assert_eq!(g, e, "user={user} base={base} loop={calc_loop} wfzn={wfzn}"),
                (Err(_), Err(_)) => {}
                (g, e) => panic!(
                    "interest diverged: got {g:?} expected {e:?} user={user} base={base} loop={calc_loop} wfzn={wfzn}"
                ),
            }
        }
    }

    /// Units below the 8th read straight back (no compounding possible on
    /// a mantissa that small).
    #[test]
    fn low_unit_returns_user_amount_unchanged() {
        let user = Amount::mei(5);
        let base = Amount::coin(7, 6);
        let got = calculate_interest(&user, &base, 10, 10).unwrap();
        assert_eq!(got, user);
    }

    /// A zero-length compounding loop returns the distribution amounts
    /// unchanged (that branch lives in `calculate_interest_of_height`).
    #[test]
    fn same_height_channel_has_no_interest() {
        let amtl = Amount::mei(500);
        let amtr = Amount::mei(30);
        let (l, r) =
            calculate_interest_of_height(1_000, 1_000, field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_DEFAULT, &amtl, &amtr)
                .unwrap();
        assert_eq!((l, r), (amtl, amtr));
    }

    /// One full 10_000-block loop compounds each side by (10_010/10_000)
    /// on its own balance under the default attribution.
    #[test]
    fn one_loop_compounds_both_sides() {
        let amtl = Amount::coin(1, 248); // 1 HAC
        let amtr = Amount::coin(5, 247); // 0.5 HAC
        let (l, r) = calculate_interest_of_height(
            10_000,
            0,
            field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_DEFAULT,
            &amtl,
            &amtr,
        )
        .unwrap();
        // 1 HAC * 10010/10000 = 1.001 HAC; 0.5 HAC -> 0.5005 HAC (compare
        // the u238 images; the normalized unit may differ).
        assert_eq!(
            l.to_238_u64().unwrap(),
            Amount::coin(1001, 245).to_238_u64().unwrap()
        );
        assert_eq!(
            r.to_238_u64().unwrap(),
            Amount::coin(5005, 244).to_238_u64().unwrap()
        );
    }

    /// One-sided attribution concentrates the whole compounding base.
    #[test]
    fn attribution_shifts_the_interest() {
        let amtl = Amount::mei(100);
        let amtr = Amount::mei(100);
        let (ll, _) = calculate_interest_of_height(
            20_000,
            0,
            field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_ALL_TO_LEFT,
            &amtl,
            &amtr,
        )
        .unwrap();
        let (_, rr) = calculate_interest_of_height(
            20_000,
            0,
            field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_ALL_TO_RIGHT,
            &amtl,
            &amtr,
        )
        .unwrap();
        assert!(ll > amtl, "left-only attribution grows left");
        assert!(rr > amtr, "right-only attribution grows right");
    }

    /// The close height below the open height is an error.
    #[test]
    fn height_below_open_height_is_error() {
        let amt = Amount::mei(1);
        assert!(
            calculate_interest_of_height(5, 6, field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_DEFAULT, &amt, &amt)
                .is_err()
        );
    }
}
