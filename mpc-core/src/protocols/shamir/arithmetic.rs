//! Arithmetic
//!
//! This module contains operations with arithmetic shares

use ark_ff::{BigInteger, PrimeField};
use itertools::izip;
use mpc_net::Network;
use rayon::prelude::*;

use super::{
    ShamirPrimeFieldShare, ShamirState,
    network::{MIN_PAR_LEN, ShamirNetworkExt},
};

mod ops;
pub(super) mod types;

type ShamirShare<F> = ShamirPrimeFieldShare<F>;

/// Performs addition between two shares.
pub fn add<F: PrimeField>(a: ShamirShare<F>, b: ShamirShare<F>) -> ShamirShare<F> {
    a + b
}

/// Performs addition between two shares where the result is stored in `a`.
pub fn add_assign<F: PrimeField>(a: &mut ShamirShare<F>, b: ShamirShare<F>) {
    *a += b;
}

/// Performs subtraction between two shares.
pub fn sub<F: PrimeField>(a: ShamirShare<F>, b: ShamirShare<F>) -> ShamirShare<F> {
    a - b
}

/// Performs subtraction between two shares where the result is stored in `a`.
pub fn sub_assign<F: PrimeField>(a: &mut ShamirShare<F>, b: ShamirShare<F>) {
    *a -= b;
}

/// Performs element-wise subtraction of two slices of shares and stores the result in `lhs`.
pub fn sub_vec_assign<F: PrimeField>(lhs: &mut [ShamirShare<F>], rhs: &[ShamirShare<F>]) {
    for (a, b) in izip!(lhs.iter_mut(), rhs.iter()) {
        *a -= *b;
    }
}

/// Performs addition between a share and a public value.
pub fn add_public<F: PrimeField>(shared: ShamirShare<F>, public: F) -> ShamirShare<F> {
    shared + public
}

/// Performs addition between a share and a public value where the result is stored in `shared`.
pub fn add_assign_public<F: PrimeField>(shared: &mut ShamirShare<F>, public: F) {
    *shared += public;
}

/// Performs element-wise addition of two slices of shares and stores the result in `lhs`.
pub fn add_vec_assign<F: PrimeField>(lhs: &mut [ShamirShare<F>], rhs: &[ShamirShare<F>]) {
    for (a, b) in izip!(lhs.iter_mut(), rhs.iter()) {
        *a += b;
    }
}

/// Performs multiplication between two shares.
pub fn mul<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    b: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirShare<F>> {
    let mul = a.a * b.a;
    net.degree_reduce(state, mul)
}

/// Performs multiplication between two shares. *DOES NOT REDUCE DEGREE*
pub fn local_mul_vec<F: PrimeField>(a: &[ShamirShare<F>], b: &[ShamirShare<F>]) -> Vec<F> {
    a.par_iter()
        .zip_eq(b.par_iter())
        .with_min_len(1024)
        .map(|(a, b)| a.a * b.a)
        .collect::<Vec<_>>()
}

/// Performs element-wise multiplication of two slices of shares.
pub fn mul_vec<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let mul = a
        .iter()
        .zip(b.iter())
        .map(|(a, b)| a.a * b.a)
        .collect::<Vec<_>>();
    net.degree_reduce_many(state, mul)
}

/// Performs multiplication between a share and a public value.
pub fn mul_public<F: PrimeField>(shared: ShamirShare<F>, public: F) -> ShamirShare<F> {
    shared * public
}

/// Performs multiplication between a share and a public value where the result is stored in `shared`.
pub fn mul_assign_public<F: PrimeField>(shared: &mut ShamirShare<F>, public: F) {
    *shared *= public;
}

/// Performs division of two shared values, returning a / b.
pub fn div<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    b: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirShare<F>> {
    mul(a, inv(b, net, state)?, net, state)
}

/// Performs division of a shared value by a public value, returning shared / public.
pub fn div_shared_by_public<F: PrimeField>(
    shared: ShamirShare<F>,
    public: F,
) -> eyre::Result<ShamirShare<F>> {
    if public.is_zero() {
        eyre::bail!("Cannot invert zero");
    }
    let b_inv = public.inverse().unwrap();
    Ok(mul_public(shared, b_inv))
}

/// Performs division of a public value by a shared value, returning public / shared.
pub fn div_public_by_shared<F: PrimeField, N: Network>(
    public: F,
    shared: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirShare<F>> {
    Ok(mul_public(inv(shared, net, state)?, public))
}

/// Computes the inverse of a shared field element. Fails if the value is zero, which
/// reveals that it is.
pub fn inv<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirShare<F>> {
    let r = state.rand(net)?;
    let y = mul_open(a, r, net, state)?;
    if y.is_zero() {
        eyre::bail!("Cannot compute inverse of zero");
    }
    let y_inv = y.inverse().unwrap();
    Ok(r * y_inv)
}

/// Computes the inverse of a vector of shared field elements. Fails if one of them is
/// zero, which reveals that one is.
pub fn inv_vec<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let r = state.rand_vec(net, a.len())?;
    let mut y = mul_open_vec(a, &r, net, state)?;
    if y.iter().any(|y| y.is_zero()) {
        eyre::bail!("Cannot compute inverse of zero");
    }

    // One inversion for all elements; none of the y is zero
    ark_ff::batch_inversion(&mut y);
    Ok(izip!(r, y).map(|(r, y)| r * y).collect())
}

/// Outputs whether a shared value is zero (true) or not (false).
///
/// Opens the product with a random value, which is zero if the value is and uniform
/// otherwise, except if the random value is zero. A nonzero value is therefore reported
/// as zero with probability `1/p`, so the field must have more than 128 bits, which is
/// checked at compile time.
pub fn is_zero<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<bool> {
    const { assert!(F::MODULUS_BIT_SIZE > 128) };
    let r = state.rand(net)?;
    Ok(mul_open(a, r, net, state)?.is_zero())
}

/// Computes a square root of a shared value: either of the two, the caller picks the
/// sign. Fails if the value is not a square.
///
/// Reveals whether the value is zero and whether it is a square; [`sqrt_or_zero`]
/// reveals neither.
pub fn sqrt<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirShare<F>> {
    let r = state.rand(net)?;
    let r_inv = state.rand(net)?;
    let rr = mul(r, r, net, state)?;
    // r^2 * a, of which the root is taken in public, and r * r_inv to invert r
    let opened = mul_open_vec(&[rr, r], &[a, r_inv], net, state)?;
    let Some(root) = opened[0].sqrt() else {
        eyre::bail!("During execution of square root in MPC: cannot compute square root");
    };
    let Some(inverse) = opened[1].inverse() else {
        eyre::bail!("During execution of square root in MPC: cannot compute inverse of zero");
    };
    Ok(r_inv * (inverse * root))
}

/// Computes a square root of a shared value which is not zero: either of the two, the
/// caller picks the sign. The result is zero if the value is not a square.
///
/// Unlike [`sqrt`], this reveals nothing about the value and does not fail for a value
/// which is not a square. The value must not be zero: that would be revealed, as a
/// failure.
///
/// The value is multiplied by `n^b` for a non-square `n` and a random bit `b`, and by the
/// square of a random `r`. That product is opened: it is uniformly random among the values
/// which are not zero, a square or not with the bit. It or its product with `n` is a
/// square, of which the root is taken in public, and from the two the bit tells whether
/// the value is a square.
pub fn sqrt_or_zero<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirShare<F>> {
    // Its order is the largest power of two which divides p - 1, so it has no square
    // root: the order of that would be twice as large
    let non_square = F::TWO_ADIC_ROOT_OF_UNITY;
    let r = state.rand(net)?;
    let r_inv = state.rand(net)?;
    let bit = super::bits::random_bits(1, net, state)?[0];

    // n^b = 1 + b (n - 1)
    let mask = add_public(mul_public(bit, non_square - F::one()), F::one());
    let products = mul_vec(&[r, a], &[r, mask], net, state)?;
    // r^2 * a * n^b, and r * r_inv to invert r
    let opened = mul_open_vec(&[products[0], r], &[products[1], r_inv], net, state)?;
    let (y, y_inv) = (opened[0], opened[1]);
    if y.is_zero() {
        eyre::bail!("During execution of square root in MPC: the value or the mask is zero");
    }
    let Some(y_inv) = y_inv.inverse() else {
        eyre::bail!("During execution of square root in MPC: cannot compute inverse of zero");
    };

    // The public root times 1 / r is a root of the value if the value is a square, up
    // to the factor which is selected with it
    let (root, select) = match y.sqrt() {
        // The bit is not set if the value is a square, and y = r^2 * a then
        Some(root) => (root, add_public(neg(bit), F::one())),
        // The bit is set if the value is a square, and y * n = r^2 * a * n^2 then
        None => {
            let root = (y * non_square)
                .sqrt()
                .expect("the product of two non-squares is a square");
            let n_inv = non_square.inverse().expect("a non-square is not zero");
            (root, mul_public(bit, n_inv))
        }
    };
    mul(r_inv * (y_inv * root), select, net, state)
}

/// Performs a pow operation using a shared value as base and a public value as exponent.
pub fn pow_public<F: PrimeField, N: Network>(
    shared: ShamirShare<F>,
    public: F,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<ShamirShare<F>> {
    let exponent = public.into_bigint();
    // Least significant bit first. The squaring of the running power and the
    // multiplication into the result are independent, so both go into the
    // same round: `n - 1` squarings and `k - 1` multiplications in at most
    // `n` rounds, for an `n`-bit exponent with `k` set bits.
    let num_bits = exponent.num_bits() as usize;
    let mut res = None;
    let mut power = shared;
    for bit in 0..num_bits {
        let is_set = exponent.get_bit(bit);
        // The power of the top bit is the last one needed
        let square = bit + 1 < num_bits;
        match res {
            Some(acc) if is_set && square => {
                let muls = mul_vec(&[acc, power], &[power, power], net, state)?;
                res = Some(muls[0]);
                power = muls[1];
            }
            Some(acc) if is_set => res = Some(mul(acc, power, net, state)?),
            _ => {
                if is_set {
                    res = Some(power);
                }
                if square {
                    power = mul(power, power, net, state)?;
                }
            }
        }
    }
    Ok(res.unwrap_or_else(|| promote_to_trivial_share(F::one())))
}

/// Performs negation of a share
pub fn neg<F: PrimeField>(a: ShamirShare<F>) -> ShamirShare<F> {
    -a
}

/// Opens a shared value and returns the corresponding field element.
pub fn open<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<F> {
    let rcv = net.broadcast_next(state.num_parties, state.threshold + 1, a.a)?;
    let res = super::reconstruct(&rcv, &state.open_lagrange_t);
    Ok(res)
}

/// Opens a vector of shared values and returns the corresponding field elements.
pub fn open_vec<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<F>> {
    let a_a = ShamirShare::convert_slice(a);

    let rcv = net.broadcast_next(state.num_parties, state.threshold + 1, a_a.to_owned())?;
    reconstruct_vec(a.len(), &rcv, &state.open_lagrange_t)
}

/// Reconstructs `len` values, where `shares[j]` are all shares which belong to `lagrange[j]`.
fn reconstruct_vec<F: PrimeField>(
    len: usize,
    shares: &[Vec<F>],
    lagrange: &[F],
) -> eyre::Result<Vec<F>> {
    debug_assert_eq!(shares.len(), lagrange.len());
    if shares.iter().any(|s| s.len() != len) {
        eyre::bail!("During execution of open in MPC: Invalid number of elements received");
    }
    let reconstruct = |i: usize| {
        shares
            .iter()
            .zip(lagrange.iter())
            .map(|(s, l)| s[i] * l)
            .sum::<F>()
    };
    let res = if len < MIN_PAR_LEN {
        (0..len).map(reconstruct).collect()
    } else {
        (0..len)
            .into_par_iter()
            .with_min_len(MIN_PAR_LEN)
            .map(reconstruct)
            .collect()
    };
    Ok(res)
}

/*
fn neg_vec_in_place(vec: &mut ShamirShare<F>Vec) {
    for a in vec.a.iter_mut() {
        a.neg_in_place();
    }
}
*/

/// Promotes a public value to a trivial share.
pub fn promote_to_trivial_share<F: PrimeField>(public_value: F) -> ShamirShare<F> {
    ShamirShare::<F>::new(public_value)
}

/// Promotes a vector of public values to trivial shares.
pub fn promote_to_trivial_shares<F: PrimeField>(public_values: &[F]) -> Vec<ShamirShare<F>> {
    ShamirShare::convert_vec_rev(public_values.to_owned())
}

/*
fn clone_from_slice(
    &self,
    dst: &mut ShamirShare<F>Vec,
    src: &ShamirShare<F>Vec,
    dst_offset: usize,
    src_offset: usize,
    len: usize,
) {
    assert!(dst.a.len() >= dst_offset + len);
    assert!(src.a.len() >= src_offset + len);
    assert!(len > 0);
    dst.a[dst_offset..dst_offset + len].clone_from_slice(&src.a[src_offset..src_offset + len]);
}
*/

/// This function performs a multiplication directly followed by an opening. This is preferred over Open(Mul(\[x\], \[y\])), since Mul performs resharing of the result for degree reduction. Thus, mul_open(\[x\], \[y\]) requires less communication in fewer rounds compared to Open(Mul(\[x\], \[y\])).
///
/// Consumes one correlated randomness pair to randomize the degree-2t sharing before it is opened.
fn mul_open<F: PrimeField, N: Network>(
    a: ShamirShare<F>,
    b: ShamirShare<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<F> {
    // The product share must be masked with a degree-2t sharing of zero, otherwise the
    // opened shares reveal the product of the two sharing polynomials and thus the inputs.
    let mul = (a * b).a + state.zero_share_2t(net)?;
    let rcv = net.broadcast_next(state.num_parties, 2 * state.threshold + 1, mul)?;
    Ok(super::reconstruct(&rcv, &state.open_lagrange_2t))
}

/// This function performs a multiplication directly followed, by an opening. This is preferred over Open(Mul(\[x\], \[y\])), since Mul performs resharing of the result for degree reduction. Thus, mul_open(\[x\], \[y\]) requires less communication in fewer rounds compared to Open(Mul(\[x\], \[y\])).
///
/// Consumes one correlated randomness pair per element to randomize the degree-2t sharings before they are opened.
pub fn mul_open_vec<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<F>> {
    if a.len() != b.len() {
        eyre::bail!("mul_open_vec: length mismatch ({} != {})", a.len(), b.len());
    }
    let mul = izip!(a, b).map(|(a, b)| a.a * b.a).collect();
    open_vec_2t(mul, net, state)
}

/// Opens `a[i] * b[i] + c[i]` in one round, without sharing the products first. See [`mul_open_vec`].
///
/// Consumes one correlated randomness pair per element to randomize the degree-2t sharings before they are opened.
pub fn mul_add_open_vec<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    c: &[ShamirShare<F>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<F>> {
    if a.len() != b.len() || a.len() != c.len() {
        eyre::bail!(
            "mul_add_open_vec: length mismatch ({}, {}, {})",
            a.len(),
            b.len(),
            c.len()
        );
    }
    let mul = izip!(a, b, c).map(|(a, b, c)| a.a * b.a + c.a).collect();
    open_vec_2t(mul, net, state)
}

/// Opens shares of degree 2t, such as sums of products of two shares.
///
/// The shares are masked with degree-2t sharings of zero, otherwise the opened shares
/// reveal the product of the two sharing polynomials and thus the inputs.
fn open_vec_2t<F: PrimeField, N: Network>(
    mut shares: Vec<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<F>> {
    let len = shares.len();
    let zeros = state.zero_shares_2t(net, len)?;
    for (share, zero) in izip!(shares.iter_mut(), zeros) {
        *share += zero;
    }
    let rcv = net.broadcast_next(state.num_parties, 2 * state.threshold + 1, shares)?;
    reconstruct_vec(len, &rcv, &state.open_lagrange_2t)
}
