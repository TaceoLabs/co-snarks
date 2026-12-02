//! Integer division
//!
//! Quotient and remainder of the canonical representative of a shared value of a field of
//! any modulus `p` by a public divisor `d`: no bound on the value is assumed, and none is
//! needed between its size and the modulus.
//!
//! The protocols for a public divisor in the literature (Veugen and Abspoel, PoPETs 2021)
//! mask the dividend with a much larger random number, divide the opened sum in the clear
//! and correct the result; the mask needs room in the modulus, which a field element as
//! dividend does not leave. Here the mask is uniform in the field, and what the sum wraps
//! around the modulus is computed, as in a full bit decomposition
//! ([`super::bits::decompose`]):
//!
//! 1. Each party `0..=t` deals a uniform field element `r_i`, the bits of its canonical
//!    representative over GF(2^8), and `r_i div d` and `r_i mod d`. `c = x + sum r_i mod p`
//!    is opened, which hides `x` perfectly.
//! 2. Over the integers `x = c + k p - R` for the sum `R` of the `r_i` and one `k` in
//!    `0..=t + 1`: the number of `j` in `0..=t` for which `c + j p - R` has a borrow out.
//! 3. With every term split into its quotient and remainder by `d`, `x = d Q' + e` for
//!    `Q' = c div d + k (p div d) - sum (r_i div d)` and
//!    `e = c mod d + k (p mod d) - sum (r_i mod d)`, which lies strictly between
//!    `-(t + 1) d` and `(t + 2) d`. So `e' = e + (t + 1) d` is positive and below
//!    `(2 t + 3) d`, and the quotient is `Q' - (t + 1) + f` for `f = e' div d`: the
//!    number of the multiples `d, 2 d, ..., (2 t + 2) d` which `e'` reaches. The remainder
//!    is `e' - f d`.
//!
//! `e'` has few bits more than `d`; its bits come from a bounded decomposition if the field
//! has room for the mask of one, and from a full one otherwise. If `(2 t + 3) d` exceeds
//! the modulus, `e'` could wrap around; the quotient is then below `2 t + 4`, and is
//! counted directly on the bits of `x`.
//!
//! # Shared divisor
//!
//! [`div_shared`] divides by a shared divisor with Goldschmidt's iteration on fixed-point
//! numbers (Catrina and Saxena, FC 2010). Its products have more than twice the bits of a
//! field element, so it runs in a wider field, [`Wide`], among the same parties:
//!
//! 1. Dividend and divisor move to the wide field as in step 1 and 2 above: each dealer
//!    shares its number in the wide field as well, and `x = c + k p - R` holds there, with
//!    a daBit for each binary digit of `k`.
//! 2. The divisor is decomposed into bits over GF(2^8). A prefix circuit finds its most
//!    significant bit, which gives the bits of `s` with the divisor normalised to `D 2^s`
//!    in `[2^(W - 1), 2^W)`. They reach the wide field with a daBit each, and `2^s` is the
//!    product of the `1 + s_i (2^(2^i) - 1)`.
//! 3. With `v = D 2^s / 2^W` in `[1/2, 1)`: `N_1 = 375/128 - 2 v`, for which `v N_1` is
//!    within `2^-3.5` of 1, `D_1 = v N_1`, and then `F_i = 2 - D_i`, `N_(i + 1) = N_i F_i`,
//!    `D_(i + 1) = D_i F_i`. `D_i` tends to 1 and `N_i` to `1 / v`, with twice the correct
//!    bits after every step. A product and its truncation take one round: the product is
//!    opened under a mask whose high part every dealer shares as well.
//! 4. The dividend times the reciprocal, times `2^s`, is the quotient up to a few units.
//!    The remainder for that estimate is compared with the multiples of the divisor, which
//!    gives the exact quotient.
//! 5. The quotient returns to the field of the values under a mask which every dealer
//!    shares in both fields: it is opened in the wide field, and the mask subtracted in
//!    the field of the values.
//!
//! The result for a divisor of zero is unspecified; nothing is revealed about the dividend.
//!
//! The comparisons of step 4 hide their inputs only if the estimate is at most 1 below
//! and `t + 1` above the quotient, which the precision of the reciprocal guarantees: see
//! the next section. Nothing checks that at run time: a comparison of an estimate
//! outside those bounds would be wrong, and what it opens could leak.
//!
//! ## The error of the estimate
//!
//! Write `W` for the bits of a field element, `f = W + GUARD` for the fraction bits,
//! `u = 2^-f` for the unit of the fixed-point numbers, `k` for the number of numerators
//! (`iterations`, at most 14), and `X`, `D` for dividend and divisor, with `D` not zero
//! and `Q = X div D`. Sharing over GF(2^8) limits the parties to 255, so `t + 2 <= 2^8`;
//! the bound uses no more than `t + 2 <= 2^16`.
//!
//! **A truncation.** A product `P >= 0` is opened as `P + R` for the sum `R` of the masks
//! `r_i` of the `t + 1` dealers, and the result is `(P + R) >> m` less the sum of the
//! `r_i >> m`. The low `m` bits of `P` and of the `r_i` sum to less than `(t + 2) 2^m`,
//! so the result is `floor(P / 2^m) + c` with a carry `c` in `0..=t + 1`: as a real
//! number, `P / 2^m + e` with `-1 < e <= t + 1`. Every product below is one of positive
//! numbers, below `2^bound`, so nothing wraps around the modulus of the wide field.
//!
//! **The recurrence.** As real numbers, with `a_i`, `b_i` the errors of the truncations,
//! each in `(-u, (t + 1) u]`:
//!
//! - `n_1 = 375/128 - 2 v` exactly, and `d_1 = v n_1 + b_0`;
//! - `n_(i + 1) = n_i (2 - d_i) + a_i` and `d_(i + 1) = d_i (2 - d_i) + b_i`.
//!
//! `v n_1 = 375/128 v - 2 v^2` lies in `[119/128, 140625/131072]` for `v` in `[1/2, 1)`,
//! so `g_1 = 1 - d_1` has `|g_1| <= 0.0729 + (t + 1) u < 2^-3.5`. With `g_i = 1 - d_i`,
//! `g_(i + 1) = g_i^2 - b_i`, and by induction
//! `|g_i| <= 2^(-3.5 * 2^(i - 1)) + 2 (t + 1) u`: the square of that bound plus
//! `(t + 1) u` is below the next one since `4 * 2^-3.5 + 4 (t + 1) u <= 1`. The
//! factors `2 - d_i = 1 + g_i` are therefore positive, and their product over all `i` is
//! below 1.1.
//!
//! Without truncations `v n_i = d_i` for all `i`. With them, `x_i = v n_i - d_i` has
//! `x_1 = -b_0` and `x_(i + 1) = (1 + g_i) x_i + v a_i - b_i`, in which
//! `|v a_i - b_i| < (t + 2) u`, so `|x_k| < 1.1 k (t + 2) u`. The last step computes no
//! denominator; with `d_k = d_(k - 1) (2 - d_(k - 1))` standing in for it, `b_(k - 1) = 0`
//! and `g_k = g_(k - 1)^2`, which is positive and below `u`, as `iterations` is chosen
//! with `7 * 2^(k - 2) >= f + 8`. Together, `v n_k = 1 - g_k + x_k`, that is
//!
//! `n_k = (1 + h) / v` with `|h| < (1.1 k + 1) (t + 2) u <= (t + 2) 2^(4 - f)`.
//!
//! **The quotient.** The reciprocal is the integer `n_k 2^f`, and `v = D 2^s / 2^W`. The
//! first truncation gives `partial = X n_k 2^EXTRA + e_1` with `e_1` in `(-1, t + 1]`.
//!
//! Let `y = partial 2^s / 2^(W + EXTRA)`, so that `estimate = floor(y) + c` with the
//! carry `c` in `0..=t + 1` of the last truncation, and
//! `y = X / D + (h X + e_1 2^-EXTRA 2^(s - W) D) / D`. Since `X < 2^W` and
//! `2^s D < 2^W`, the numerator of the second term is, in absolute value, below
//! `z = (t + 2) 2^(4 - GUARD) + (t + 1) 2^-EXTRA`, which is below 1. So
//! `|y - X / D| < z / D < 1 / D`, and with the remainder `r = X - Q D` in `0..=D - 1`:
//!
//! - `y < Q + (D - 1) / D + 1 / D = Q + 1`, so `floor(y) <= Q`: the errors before the
//!   last truncation are too small to carry the estimate past the quotient, whatever
//!   the remainder;
//! - `y > Q - 1 / D >= Q - 1`, so `floor(y) >= Q - 1`.
//!
//! With the carry of the last truncation, the integer `estimate` satisfies
//!
//! `Q - 1 <= estimate <= Q + t + 1`,
//!
//! and both ends occur.
//!
//! **The comparisons.** With `estimate = Q + j` for `j` in `-1..=t + 1`, the left
//! operand is `X - estimate D + (t + 2) D = r + (t + 2 - j) D`, which is at least `D`
//! and below `(t + 4) D`. It always reaches `D` and never `(t + 4) D`, so only the
//! multiples `2 D, ..., (t + 3) D` are compared with it, as the right operands: one
//! comparison less than the estimate has values. All operands are non-negative and
//! below `(t + 4) 2^W <= 2^compared_bits`, which is the precondition of
//! [`bits::lt_bounded_binary`]. The left operand reaches the multiples up to
//! `(t + 2 - j) D`, `t + 1 - j` of those compared, which gives `Q`. That number is a
//! count in unary, so only its binary digits are converted to the wide field. For a
//! divisor of zero the estimate is arbitrary, but it is only used times the divisor: the
//! left operand is `X` and the right ones are zero, which are in range as well.

use ark_ff::{Field, PrimeField};
use mpc_net::Network;
use num_bigint::BigUint;
use num_traits::Zero;
use rand::RngCore;

use super::{
    ShamirPreprocessing, ShamirPrimeFieldShare, ShamirState, arithmetic,
    binary::{self, Gf256},
    bits::{self, DaBits, EdaBits},
    dealing::{self, ShareField},
};

type ShamirShare<F> = ShamirPrimeFieldShare<F>;

fn public_bits(number: &BigUint, width: usize) -> Vec<Gf256> {
    (0..width as u64)
        .map(|i| Gf256::promote(number.bit(i)))
        .collect()
}

/// For every `per` bits over GF(2^8), of which those that are set come first, how many
/// are set, as shares of the field.
///
/// Such bits are a count in unary: bit `i` is whether the count exceeds `i`. Digit `b` of
/// the count in binary is then the XOR of the bits `2^b - 1, 2 * 2^b - 1, ...`, which is
/// local, and only the digits are converted: a daBit for each of the `ilog2(per) + 1`
/// digits, not one per bit. For bits in another order the result is wrong.
fn count_leading<F: PrimeField, N: Network>(
    bits: &[Gf256],
    per: usize,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    debug_assert!(per > 0 && bits.len().is_multiple_of(per));
    let digits = per.ilog2() as usize + 1;
    let binary: Vec<Gf256> = bits
        .chunks(per)
        .flat_map(|unary| {
            (0..digits).map(move |digit| {
                let every = 1 << digit;
                let exceeded = (1..=per / every).map(|multiple| unary[multiple * every - 1]);
                exceeded.fold(Gf256::ZERO, |acc, bit| acc + bit)
            })
        })
        .collect();
    let binary = bits::to_field(&binary, dabits, net, state)?;
    Ok(binary
        .chunks(digits)
        .map(|digits| {
            let double_and_add = |acc: ShamirShare<F>, digit: &ShamirShare<F>| acc + acc + *digit;
            digits
                .iter()
                .rev()
                .fold(ShamirShare::zero_share(), double_and_add)
        })
        .collect())
}

/// For numbers given by their bits over GF(2^8), how many of the multiples
/// `divisor, 2 * divisor, ..., max * divisor` each of them reaches, as shares of the field.
/// The multiples must fit the width of the numbers.
fn count_multiples<F: PrimeField, N: Network>(
    numbers: &[Vec<Gf256>],
    divisor: &BigUint,
    max: usize,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    if max == 0 {
        return Ok(vec![ShamirShare::zero_share(); numbers.len()]);
    }
    let multiples: Vec<BigUint> = (1..=max).map(|j| divisor * j).collect();
    let lhs: Vec<Vec<Gf256>> = numbers
        .iter()
        .flat_map(|number| std::iter::repeat_n(number.clone(), max))
        .collect();
    let multiple = |v: usize, i: usize| multiples[v % max].bit(i as u64);
    let less = binary::less_than_public(&lhs, multiple, net, state.dealing())?;
    let reached: Vec<Gf256> = less.into_iter().map(|bit| bit + Gf256::ONE).collect();
    // A number which reaches a multiple reaches the smaller ones.
    count_leading(&reached, max, dabits, net, state)
}

/// Opens `c = x + r mod p` for values `x` and masks `r`, each the sum of one uniform field
/// element from every party `0..=t`, and counts what the sum wraps around the modulus.
/// `dealt` holds, per dealer, the bits of the canonical representatives of its elements,
/// one value after the other.
///
/// Returns the opened `c` and, per value, the bits `c + j p < R` for `j` in `0..=t` over
/// GF(2^8), where `R` is the sum of the elements over the integers: `x = c + k p - R` for
/// the number `k` of those bits which are set.
fn open_wraps<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    masks: &[ShamirShare<F>],
    dealt: &[Vec<Gf256>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<(Vec<BigUint>, Vec<Gf256>)> {
    let candidates = state.threshold + 1;
    let modulus: BigUint = F::MODULUS.into();
    let width = F::MODULUS_BIT_SIZE as usize;
    // The bits of R, which is below (t + 1) p.
    let sum_width = width + candidates.next_power_of_two().ilog2() as usize;
    let summands = dealt
        .iter()
        .map(|dealt| dealt.chunks(width).map(<[_]>::to_vec).collect())
        .collect();
    let mask_bits = binary::sum(summands, sum_width, net, state.dealing())?;

    let masked: Vec<ShamirShare<F>> = values.iter().zip(masks).map(|(x, r)| *x + *r).collect();
    let opened: Vec<BigUint> = arithmetic::open_vec(&masked, net, state)?
        .into_iter()
        .map(Into::into)
        .collect();

    // Only the borrows out of the differences c + j p - R are needed.
    let operands: Vec<BigUint> = opened
        .iter()
        .flat_map(|c| (0..candidates).map(move |j| (c, j)))
        .map(|(c, j)| c + &modulus * j)
        .collect();
    let subtrahends: Vec<Vec<Gf256>> = mask_bits
        .iter()
        .flat_map(|bits| std::iter::repeat_n(bits.clone(), candidates))
        .collect();
    let operand = |chain: usize, i: usize| operands[chain].bit(i as u64);
    let wraps = binary::greater_than_public(&subtrahends, operand, net, state.dealing())?;
    Ok((opened, wraps))
}

/// The bits over GF(2^8) of the canonical representatives of field elements, one after the
/// other.
fn bits_of<F: PrimeField>(numbers: &[F]) -> Vec<Gf256> {
    let width = F::MODULUS_BIT_SIZE as usize;
    let bits = |number: &F| public_bits(&(*number).into(), width);
    numbers.iter().flat_map(bits).collect()
}

/// The quotients and the remainders of the canonical representatives of the values by a
/// public divisor, which must not be zero; see the [module documentation](self).
///
/// Consumes a daBit per binary digit of the number of comparisons which hold: at most
/// `2 ilog2(t + 1) + 3` per value. EdaBits are only taken
/// for divisors of more bits than a bounded decomposition has room for, one per value.
#[expect(clippy::type_complexity)]
pub fn div_rem_public<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    divisor: F,
    edabits: &mut EdaBits<F>,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<(Vec<ShamirShare<F>>, Vec<ShamirShare<F>>)> {
    let d: BigUint = divisor.into();
    eyre::ensure!(!d.is_zero(), "div_rem_public: division by zero");
    let (count, t) = (values.len(), state.threshold);
    if count == 0 {
        return Ok((vec![], vec![]));
    }
    let modulus: BigUint = F::MODULUS.into();
    let width = F::MODULUS_BIT_SIZE as usize;
    let remainders = |quotients: &[ShamirShare<F>], of: &[ShamirShare<F>]| {
        let remainder = |(q, v): (&ShamirShare<F>, &ShamirShare<F>)| *v - *q * divisor;
        quotients.iter().zip(of).map(remainder).collect::<Vec<_>>()
    };

    // The divisor is so large that the quotient is small: count it on the bits of x.
    let bound = &d * (2 * t + 3);
    if bound >= modulus {
        let max = usize::try_from((&modulus - 1u8) / &d).expect("below 2 t + 4");
        let numbers = bits::decompose_selected_binary(values, width, edabits, net, state)?;
        let quotients = count_multiples(&numbers, &d, max, dabits, net, state)?;
        let remainders = remainders(&quotients, values);
        return Ok((quotients, remainders));
    }

    // The number of each dealer: a uniform field element, the bits of its canonical
    // representative, and its quotient and remainder. All dealt in one round.
    let dealers: Vec<usize> = (0..=t).collect();
    let own: Option<Vec<F>> = dealers.contains(&state.id).then(|| {
        let rng = &mut state.rng_buffer.rng;
        (0..count).map(|_| F::rand(rng)).collect()
    });
    let own_bits: Option<Vec<Gf256>> = own.as_deref().map(bits_of);
    let own_field: Option<Vec<F>> = own.map(|numbers| {
        let split = |number: &F| {
            let number: BigUint = (*number).into();
            (F::from(&number / &d), F::from(&number % &d))
        };
        let (quotients, remainders): (Vec<F>, Vec<F>) = numbers.iter().map(split).unzip();
        [numbers, quotients, remainders].concat()
    });
    let dealing = state.dealing();
    let sent_bits = dealing.deal_send(&dealers, own_bits.as_deref(), count * width, net)?;
    let sent_field = dealing.deal_send(&dealers, own_field.as_deref(), 3 * count, net)?;
    let dealt = dealing.deal_receive(&dealers, sent_bits, net)?;
    let field = dealing.deal_receive(&dealers, sent_field, net)?;
    let mut masks = ShamirShare::convert_vec_rev(dealing::sum_columns(&field, 3 * count));
    let mask_remainders = masks.split_off(2 * count);
    let mask_quotients = masks.split_off(count);

    // k: the number of j in 0..=t for which c + j p < R.
    let candidates = t + 1;
    let (opened, wraps) = open_wraps(values, &masks, &dealt, net, state)?;
    // The differences shrink with j: one which has a borrow follows only such ones.
    let wraps = count_leading(&wraps, candidates, dabits, net, state)?;

    // Q' - (t + 1) and e' = e + (t + 1) d
    let (modulus_quotient, modulus_remainder) = (F::from(&modulus / &d), F::from(&modulus % &d));
    let shift = F::from((t + 1) as u64);
    let (mut quotients, mut shifted) = (Vec::with_capacity(count), Vec::with_capacity(count));
    for (v, c) in opened.iter().enumerate() {
        let wraps = wraps[v];
        let quotient = wraps * modulus_quotient - mask_quotients[v];
        quotients.push(arithmetic::add_public(quotient, F::from(c / &d) - shift));
        let remainder = wraps * modulus_remainder - mask_remainders[v];
        shifted.push(arithmetic::add_public(
            remainder,
            F::from(c % &d) + shift * divisor,
        ));
    }

    // f = e' div d, for e' below (2 t + 3) d
    let bound_bits = bound.bits() as usize;
    let numbers = match bits::bounded_fits::<F>(bound_bits, t) {
        true => bits::decompose_bounded_binary(&shifted, bound_bits, net, state)?,
        false => bits::decompose_selected_binary(&shifted, bound_bits, edabits, net, state)?,
    };
    let corrections = count_multiples(&numbers, &d, 2 * t + 2, dabits, net, state)?;
    for (quotient, correction) in quotients.iter_mut().zip(&corrections) {
        *quotient += *correction;
    }
    let remainders = remainders(&corrections, &shifted);
    Ok((quotients, remainders))
}

// In a module of its own: the derived code names constants which `ShareField` has as well.
mod wide {
    /// The integers modulo the 768-bit prime of the first Oakley group (RFC 2409),
    /// `2^768 - 2^704 - 1 + 2^64 (floor(2^638 pi) + 149686)`: the field in which
    /// [`div_shared`](super::div_shared) computes with fixed-point numbers.
    #[derive(ark_ff::MontConfig)]
    #[modulus = "1552518092300708935130918131258481755631334049434514313202351194902966239949102107258669453876591642442910007680288864229150803718918046342632727613031282983744380820890196288509170691316593175367469551763119843371637221007210577919"]
    #[generator = "7"]
    pub struct WideConfig;
    /// See [`WideConfig`].
    pub type Wide = ark_ff::Fp768<ark_ff::MontBackend<WideConfig, 12>>;
}
pub use wide::{Wide, WideConfig};

/// The fraction bits of the fixed-point numbers beyond the bits of a field element: what
/// the errors of the truncations may take from the reciprocal.
const GUARD: usize = 32;
/// The bits which the dividend times the reciprocal keeps below the quotient until it is
/// multiplied by the normalisation of the divisor.
const EXTRA: usize = 16;

/// The state of the parties in the wide field of [`div_shared`], and its daBits.
pub struct WideState {
    state: ShamirState<Wide>,
    dabits: DaBits<Wide>,
}

impl WideState {
    /// A state among the parties of `net`, which must be those of the state of the values
    /// to divide, with the same threshold.
    pub fn new<N: Network>(num_parties: usize, threshold: usize, net: &N) -> eyre::Result<Self> {
        let state = ShamirPreprocessing::new(num_parties, threshold, 0, net)?.into();
        Ok(Self {
            state,
            dabits: DaBits::default(),
        })
    }
}

/// The dividends of [`div_shared`].
#[derive(Clone, Copy)]
pub enum Dividend<'a, F: PrimeField> {
    /// Shared values
    Shared(&'a [ShamirShare<F>]),
    /// Public values
    Public(&'a [F]),
}

impl<F: PrimeField> Dividend<'_, F> {
    fn len(&self) -> usize {
        match self {
            Self::Shared(values) => values.len(),
            Self::Public(values) => values.len(),
        }
    }
}

/// A uniformly random number of `bits` bits.
fn random_number(rng: &mut impl RngCore, bits: usize) -> BigUint {
    let mut bytes = vec![0u8; bits.div_ceil(8)];
    rng.fill_bytes(&mut bytes);
    BigUint::from_bytes_le(&bytes) >> (bytes.len() * 8 - bits)
}

/// Masks for products which are truncated as they are opened: for each a random number of
/// `bits` bits from every dealer, summed, and the sum of what the truncation leaves of
/// those numbers.
struct TruncationMasks {
    low: std::vec::IntoIter<ShamirShare<Wide>>,
    high: std::vec::IntoIter<ShamirShare<Wide>>,
    shifts: std::vec::IntoIter<usize>,
}

impl TruncationMasks {
    /// One mask per entry of `shifts`, the number of bits its truncation drops. All in one
    /// round.
    fn deal<N: Network>(
        shifts: Vec<usize>,
        bits: usize,
        net: &N,
        state: &mut ShamirState<Wide>,
    ) -> eyre::Result<Self> {
        let dealers: Vec<usize> = (0..=state.threshold).collect();
        let own: Option<Vec<Wide>> = dealers.contains(&state.id).then(|| {
            let rng = &mut state.rng_buffer.rng;
            let numbers: Vec<BigUint> = (0..shifts.len())
                .map(|_| random_number(rng, bits))
                .collect();
            let high = numbers.iter().zip(&shifts).map(|(r, shift)| r >> *shift);
            let high: Vec<Wide> = high.map(Wide::from).collect();
            numbers.into_iter().map(Wide::from).chain(high).collect()
        });
        let mut low = dealing::deal_sum(&dealers, own.as_deref(), 2 * shifts.len(), net, state)?;
        let high = low.split_off(shifts.len());
        Ok(Self {
            low: low.into_iter(),
            high: high.into_iter(),
            shifts: shifts.into_iter(),
        })
    }

    /// `a[i] * b[i]` without its `shift` low bits, plus a carry of at most `t + 1`: the
    /// products are opened under the next masks, in one round, and the high parts of the
    /// masks subtracted from those of the opened numbers.
    fn mul<N: Network>(
        &mut self,
        a: &[ShamirShare<Wide>],
        b: &[ShamirShare<Wide>],
        shift: usize,
        net: &N,
        state: &mut ShamirState<Wide>,
    ) -> eyre::Result<Vec<ShamirShare<Wide>>> {
        let low: Vec<_> = self.low.by_ref().take(a.len()).collect();
        let high: Vec<_> = self.high.by_ref().take(a.len()).collect();
        let shifts = self.shifts.by_ref().take(a.len());
        eyre::ensure!(
            low.len() == a.len() && shifts.into_iter().all(|of_mask| of_mask == shift),
            "the masks were dealt for other truncations"
        );
        let opened = arithmetic::mul_add_open_vec(a, b, &low, net, state)?;
        Ok(opened
            .into_iter()
            .zip(high)
            .map(|(opened, high)| {
                let opened: BigUint = opened.into();
                arithmetic::add_public(-high, Wide::from(opened >> shift))
            })
            .collect())
    }
}

/// Shares in the wide field of the canonical representatives of shared values, as integers.
///
/// Each party `0..=t` deals a uniform element `r_i` of the field of the values there, the
/// same number in the wide field, and its bits over GF(2^8). `c = x + sum r_i mod p` is
/// opened, which hides `x` perfectly, and `x = c + k p - R` over the integers for the sum
/// `R` of the `r_i`, which the wide field holds without wrapping, and the number `k` of
/// wraps ([`open_wraps`]): a count of `t + 1` bits, which reaches the wide field with a
/// daBit for each of its binary digits ([`count_leading`]).
fn to_wide<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    wide: &mut WideState,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<Wide>>> {
    let (count, candidates) = (values.len(), state.threshold + 1);
    if count == 0 {
        return Ok(vec![]);
    }
    let width = F::MODULUS_BIT_SIZE as usize;
    let dealers: Vec<usize> = (0..candidates).collect();
    let own: Option<Vec<F>> = dealers.contains(&state.id).then(|| {
        let rng = &mut state.rng_buffer.rng;
        (0..count).map(|_| F::rand(rng)).collect()
    });
    let own_bits: Option<Vec<Gf256>> = own.as_deref().map(bits_of);
    let own_wide: Option<Vec<Wide>> = own.as_ref().map(|numbers| {
        let wide = |number: &F| Wide::from(Into::<BigUint>::into(*number));
        numbers.iter().map(wide).collect()
    });
    // One round: the dealings are received in the order in which they were sent.
    let sent_bits = state
        .dealing()
        .deal_send(&dealers, own_bits.as_deref(), count * width, net)?;
    let sent_field = state
        .dealing()
        .deal_send(&dealers, own.as_deref(), count, net)?;
    let sent_wide = wide
        .state
        .dealing()
        .deal_send(&dealers, own_wide.as_deref(), count, net)?;
    let dealt = state.dealing().deal_receive(&dealers, sent_bits, net)?;
    let field = state.dealing().deal_receive(&dealers, sent_field, net)?;
    let in_wide = wide
        .state
        .dealing()
        .deal_receive(&dealers, sent_wide, net)?;
    let masks = ShamirShare::convert_vec_rev(dealing::sum_columns(&field, count));
    let wide_masks = ShamirShare::<Wide>::convert_vec_rev(dealing::sum_columns(&in_wide, count));

    let (opened, wraps) = open_wraps(values, &masks, &dealt, net, state)?;
    // The differences shrink with j: one which has a borrow follows only such ones.
    let wraps = count_leading(&wraps, candidates, &mut wide.dabits, net, &mut wide.state)?;
    let modulus = Wide::from(Into::<BigUint>::into(F::MODULUS));
    Ok(opened
        .into_iter()
        .zip(wraps)
        .zip(wide_masks)
        .map(|((c, k), mask)| arithmetic::add_public(k * modulus - mask, Wide::from(c)))
        .collect())
}

/// The quotients of the canonical representatives of the dividends by those of shared
/// divisors, rounded down; see the [module documentation](self). For a divisor of zero
/// the quotient is unspecified.
///
/// Consumes an edaBit per divisor; the daBits of the wide field are generated as they are
/// needed: per division `ilog2(t + 1) + 1` for each shared value, one per bit of the
/// position of the most significant bit of the divisor, and `ilog2(t + 2) + 1` for the
/// comparisons, whose results are counts in unary, of which only the binary digits are
/// converted.
pub fn div_shared<F: PrimeField, N: Network>(
    dividends: Dividend<F>,
    divisors: &[ShamirShare<F>],
    edabits: &mut EdaBits<F>,
    wide: &mut WideState,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let (count, t) = (divisors.len(), state.threshold);
    eyre::ensure!(
        dividends.len() == count,
        "div_shared: {} dividends for {count} divisors",
        dividends.len()
    );
    eyre::ensure!(
        (wide.state.num_parties, wide.state.threshold) == (state.num_parties, t),
        "div_shared: the wide state is one of other parties or another threshold"
    );
    if count == 0 {
        return Ok(vec![]);
    }
    let width = F::MODULUS_BIT_SIZE as usize;
    // Fixed-point numbers with `fraction` bits after the point. The error of the
    // reciprocal is below 2^-3.5 for the first numerator and squares with every step:
    // after `iterations` factors its exponent is 7 * 2^(iterations - 2).
    let fraction = width + GUARD;
    let iterations = 2 + (fraction + 8).div_ceil(7).next_power_of_two().ilog2() as usize;
    // What is truncated stays below 2^bound, also for a divisor of zero, for which the
    // numerator starts below 4 and doubles with every step.
    let bound = 2 * fraction + 16;
    let mask_bits = bound + bits::STATISTICAL as usize;
    eyre::ensure!(
        (2..=14).contains(&iterations)
            && mask_bits + (t + 1).ilog2() as usize + 2 < Wide::MODULUS_BIT_SIZE as usize - 1,
        "div_shared: field elements of {width} bits are too wide"
    );

    // Divisors and shared dividends in the wide field
    let mut shared = divisors.to_vec();
    if let Dividend::Shared(dividends) = dividends {
        shared.extend_from_slice(dividends);
    }
    let mut wide_divisors = to_wide(&shared, wide, net, state)?;
    let wide_dividends: Vec<ShamirShare<Wide>> = match dividends {
        Dividend::Shared(_) => wide_divisors.split_off(count),
        Dividend::Public(dividends) => dividends
            .iter()
            .map(|dividend| {
                arithmetic::promote_to_trivial_share(Wide::from(Into::<BigUint>::into(*dividend)))
            })
            .collect(),
    };
    let (wide_state, wide_dabits) = (&mut wide.state, &mut wide.dabits);

    // From the most significant bit of a divisor down, whether a bit is set up to here:
    // that changes at the most significant bit, `s` positions from the top. The bits of
    // `s` are the XOR of the changes at the positions which have that bit set.
    let divisor_bits = bits::decompose_selected_binary(divisors, width, edabits, net, state)?;
    let from_top = divisor_bits.iter().flat_map(|bits| bits.iter().rev());
    let generate: Vec<Gf256> = from_top.copied().collect();
    let propagate = generate.iter().map(|bit| *bit + Gf256::ONE).collect();
    let dealing = state.dealing();
    let prefixes = binary::carries(generate, propagate, count, width, net, dealing)?;
    let exponent_bits = width.next_power_of_two().ilog2() as usize;
    let exponents: Vec<Gf256> = prefixes
        .chunks(width)
        .flat_map(|prefixes| {
            let below = std::iter::once(&Gf256::ZERO).chain(prefixes);
            let leading: Vec<Gf256> = prefixes
                .iter()
                .zip(below)
                .map(|(here, below)| *here + *below)
                .collect();
            (0..exponent_bits).map(move |bit| {
                let positions = (0..width).filter(|position| position >> bit & 1 == 1);
                positions.fold(Gf256::ZERO, |acc, position| acc + leading[position])
            })
        })
        .collect();

    // 2^s: the product of the 2^(2^i s_i) = 1 + s_i (2^(2^i) - 1), in a tree
    let exponents = bits::to_field(&exponents, wide_dabits, net, wide_state)?;
    let mut powers: Vec<Vec<ShamirShare<Wide>>> = exponents
        .chunks(exponent_bits)
        .map(|bits| {
            let power = |(i, bit): (usize, &ShamirShare<Wide>)| {
                let one = Wide::from(1u64);
                let factor = Wide::from(2u64).pow([1u64 << i]) - one;
                arithmetic::add_public(*bit * factor, one)
            };
            bits.iter().enumerate().map(power).collect()
        })
        .collect();
    while powers[0].len() > 1 {
        let pairs = powers[0].len() / 2;
        let side = |from: usize| -> Vec<ShamirShare<Wide>> {
            let of_value = |powers: &Vec<ShamirShare<Wide>>| powers[from..from + pairs].to_vec();
            powers.iter().flat_map(of_value).collect()
        };
        let products = arithmetic::mul_vec(&side(0), &side(pairs), net, wide_state)?;
        for (powers, products) in powers.iter_mut().zip(products.chunks(pairs)) {
            let rest = powers.split_off(2 * pairs);
            *powers = products.to_vec();
            powers.extend(rest);
        }
    }
    let shifts: Vec<ShamirShare<Wide>> = powers.into_iter().map(|powers| powers[0]).collect();
    let normalised = arithmetic::mul_vec(&wide_divisors, &shifts, net, wide_state)?;

    // The masks of all truncations: one for the first denominator, per later step one
    // for the numerator and one for the denominator, of which the last step computes
    // only the former, and two for the quotient.
    let mut mask_shifts = vec![fraction; 2 * (iterations - 1) * count];
    mask_shifts.extend(std::iter::repeat_n(fraction - EXTRA, count));
    mask_shifts.extend(std::iter::repeat_n(width + EXTRA, count));
    let mut masks = TruncationMasks::deal(mask_shifts, mask_bits, net, wide_state)?;

    // Goldschmidt's iteration for 2^fraction / v, with v = D 2^s / 2^width. The first
    // numerator is linear in v, so it is local: 375/128 - 2 v.
    let two = Wide::from(2u64).pow([fraction as u64 + 1]);
    let scale = Wide::from(2u64).pow([GUARD as u64]);
    let start = Wide::from(375u64) * Wide::from(2u64).pow([fraction as u64 - 7]);
    let scaled: Vec<_> = normalised.iter().map(|n| *n * scale).collect();
    let mut numerators: Vec<ShamirShare<Wide>> = scaled
        .iter()
        .map(|v| arithmetic::add_public(-(*v + *v), start))
        .collect();
    let mut denominators = masks.mul(&scaled, &numerators, fraction, net, wide_state)?;
    for iteration in 1..iterations {
        let factors: Vec<_> = denominators
            .iter()
            .map(|denominator| arithmetic::add_public(-*denominator, two))
            .collect();
        let last = iteration + 1 == iterations;
        let mut lhs = numerators;
        if !last {
            lhs.extend_from_slice(&denominators);
        }
        let rhs = factors.repeat(lhs.len() / count);
        let mut products = masks.mul(&lhs, &rhs, fraction, net, wide_state)?;
        if !last {
            denominators = products.split_off(count);
        }
        numerators = products;
    }

    // The dividend times the reciprocal, which keeps EXTRA bits below the quotient until
    // it is multiplied by 2^s: the quotient, or up to t + 1 more, or 1 less. See "The
    // error of the estimate" in the module documentation for the bound.
    let partial = masks.mul(
        &wide_dividends,
        &numerators,
        fraction - EXTRA,
        net,
        wide_state,
    )?;
    let estimates = masks.mul(&partial, &shifts, width + EXTRA, net, wide_state)?;

    // The remainder for the estimate, shifted by `above` divisors to be positive: with
    // the estimate 1 less to t + 1 more than the quotient, which is its bound, it is at
    // least the divisor and below `above + 2` times it. Where in between is what the
    // comparisons with the multiples from 2 to `above + 1` find: it reaches as many of
    // them as the quotient exceeds the estimate, plus `above - 1`. Both operands are below (t + 4) D, so
    // below 2^compared_bits, as `lt_bounded_binary` requires of them before it opens their
    // masked difference. For a divisor of zero they are the dividend and zero.
    let above = t + 2;
    let multiples = 2..=above + 1;
    let comparisons = multiples.clone().count();
    let products = arithmetic::mul_vec(&estimates, &wide_divisors, net, wide_state)?;
    let (mut lhs, mut rhs) = (vec![], vec![]);
    for v in 0..count {
        let shifted = wide_dividends[v] - products[v] + wide_divisors[v] * Wide::from(above as u64);
        for multiple in multiples.clone() {
            lhs.push(shifted);
            rhs.push(wide_divisors[v] * Wide::from(multiple as u64));
        }
    }
    let compared_bits = width + (above + 2).next_power_of_two().ilog2() as usize;
    let less = bits::lt_bounded_binary(&lhs, &rhs, compared_bits, net, wide_state)?;
    // A remainder which reaches a multiple reaches the smaller ones.
    let reached: Vec<Gf256> = less.into_iter().map(|bit| bit + Gf256::ONE).collect();
    let reached = count_leading(&reached, comparisons, wide_dabits, net, wide_state)?;
    let quotients: Vec<ShamirShare<Wide>> = estimates
        .iter()
        .zip(reached)
        .map(|(estimate, reached)| {
            arithmetic::add_public(*estimate + reached, -Wide::from(above as u64 - 1))
        })
        .collect();

    // Back to the field of the values. A quotient is below 2^width: each dealer shares a
    // number of STATISTICAL bits more in both fields, the sum hides the quotient
    // statistically when it is opened in the wide field, where nothing wraps, and is
    // subtracted in the field of the values.
    let dealers: Vec<usize> = (0..=t).collect();
    let own: Option<Vec<BigUint>> = dealers.contains(&state.id).then(|| {
        let rng = &mut state.rng_buffer.rng;
        let bits = width + bits::STATISTICAL as usize;
        (0..count).map(|_| random_number(rng, bits)).collect()
    });
    let own_wide: Option<Vec<Wide>> = own
        .as_ref()
        .map(|numbers| numbers.iter().cloned().map(Wide::from).collect());
    let own_field: Option<Vec<F>> = own.map(|numbers| numbers.into_iter().map(F::from).collect());
    let sent_wide = wide_state
        .dealing()
        .deal_send(&dealers, own_wide.as_deref(), count, net)?;
    let sent_field = state
        .dealing()
        .deal_send(&dealers, own_field.as_deref(), count, net)?;
    let in_wide = wide_state
        .dealing()
        .deal_receive(&dealers, sent_wide, net)?;
    let field = state.dealing().deal_receive(&dealers, sent_field, net)?;
    let wide_masks = ShamirShare::<Wide>::convert_vec_rev(dealing::sum_columns(&in_wide, count));
    let masks = ShamirShare::<F>::convert_vec_rev(dealing::sum_columns(&field, count));
    let masked: Vec<ShamirShare<Wide>> = quotients
        .iter()
        .zip(&wide_masks)
        .map(|(q, r)| *q + *r)
        .collect();
    let opened = arithmetic::open_vec(&masked, net, wide_state)?;
    Ok(opened
        .into_iter()
        .zip(masks)
        .map(|(c, mask)| arithmetic::add_public(-mask, F::from(Into::<BigUint>::into(c))))
        .collect())
}
