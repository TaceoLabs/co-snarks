//! # Shamir
//!
//! This module implements the shamir share and combine operations and shamir preprocessing

use ark_ec::CurveGroup;
use ark_ff::PrimeField;
use itertools::izip;
use mpc_net::Network;
use rand::{CryptoRng, Rng, SeedableRng};
use rngs::ShamirRng;
use std::time::Instant;

use crate::{MpcState, RngType};

pub use arithmetic::types::ShamirPrimeFieldShare;
pub use pointshare::types::ShamirPointShare;

pub mod arithmetic;
pub mod binary;
pub mod bits;
pub mod dealing;
pub mod division;
pub mod network;
pub mod pointshare;
pub mod poly;
mod rngs;
pub mod shuffle;
pub mod sort;

/// This type is used to construct a [`ShamirState`].
/// Preprocess `amount` number of correlated randomness pairs that are consumed while using the protocol.
pub struct ShamirPreprocessing<F: PrimeField> {
    id: usize,
    num_parties: usize,
    threshold: usize,
    rng_buffer: ShamirRng<F>,
}

impl<F: PrimeField> ShamirPreprocessing<F> {
    /// Construct a new [`ShamirPreprocessing`] type and generate `amount` number of corr rand pairs
    pub fn new<N: Network>(
        num_parties: usize,
        threshold: usize,
        amount: usize,
        net: &N,
    ) -> eyre::Result<Self> {
        if 2 * threshold + 1 > num_parties {
            eyre::bail!("Threshold too large for number of parties")
        }

        let seed: [u8; crate::SEED_SIZE] = RngType::from_entropy().r#gen();
        let mut rng_buffer = ShamirRng::new(seed, num_parties, threshold, net)?;

        let start = Instant::now();
        // buffer_triple generates amount * batch_size, so we ceil div the amount we want
        let amount = amount.div_ceil(rng_buffer.get_size_per_batch());
        rng_buffer.buffer_triples(net, amount)?;
        tracing::debug!(
            "generating {amount} triples took {} ms",
            start.elapsed().as_micros() as f64 / 1000.0
        );

        Ok(Self {
            id: net.id(),
            num_parties,
            threshold,
            rng_buffer,
        })
    }
}

impl<F: PrimeField> From<ShamirPreprocessing<F>> for ShamirState<F> {
    fn from(mut value: ShamirPreprocessing<F>) -> Self {
        // We send in circles, so we need to receive from the last parties
        let id = value.id;
        let open_lagrange_t = lagrange_from_coeff(
            &(0..value.threshold + 1)
                .map(|i| (id + value.num_parties - i) % value.num_parties + 1)
                .collect::<Vec<_>>(),
        );
        let open_lagrange_2t = lagrange_from_coeff(
            &(0..2 * value.threshold + 1)
                .map(|i| (id + value.num_parties - i) % value.num_parties + 1)
                .collect::<Vec<_>>(),
        );

        let mul_lagrange_2t =
            lagrange_from_coeff(&(1..=2 * value.threshold + 1).collect::<Vec<_>>());

        debug_assert_eq!(Self::KING_ID, 0); // Slightly different implementation required in degree reduce if not

        // precompute the poly for interpolating a secret with known zero shares
        let num_non_zero = value.num_parties - value.threshold;
        let zero_points = (num_non_zero + 1..=value.num_parties).collect::<Vec<_>>();
        let mul_reconstruct_with_zeros = interpolation_poly_from_zero_points::<F>(&zero_points);
        // The king shares a value v as the polynomial v * mul_reconstruct_with_zeros, so the share of each party is v times a constant
        let mul_king_share_coeffs = (1..=num_non_zero)
            .map(|x| evaluate_poly(&mul_reconstruct_with_zeros, F::from(x as u64)))
            .collect();

        let dealing = dealing::Dealing::new(
            id,
            value.num_parties,
            value.threshold,
            &mut value.rng_buffer.shared_rngs,
        );

        ShamirState {
            id,
            dealing,
            num_parties: value.num_parties,
            threshold: value.threshold,
            open_lagrange_t,
            open_lagrange_2t,
            mul_lagrange_2t,
            mul_king_share_coeffs,
            rng_buffer: value.rng_buffer,
            generation_amount: Self::DEFAULT_PAIR_GEN_AMOUNT,
            pairs_used: 0,
            reserved: 0,
        }
    }
}

/// This struct holds all necessary information for an MPC protocol based on Shamir. It contains the randomness, the threshold and the lagrange polynomials for opening.
pub struct ShamirState<F: PrimeField> {
    id: usize,
    /// The number of parties
    pub num_parties: usize,
    /// The threshold, degree of polynomial
    pub threshold: usize,
    /// The open lagrange coeffs
    pub open_lagrange_t: Vec<F>,
    /// The open lagrange coeffs for threshold * 2
    pub open_lagrange_2t: Vec<F>,
    mul_lagrange_2t: Vec<F>,
    /// The factors which map a value shared by the king to the shares of the first n-t parties (the shares of the others are 0)
    mul_king_share_coeffs: Vec<F>,
    rng_buffer: ShamirRng<F>,
    generation_amount: usize,
    pairs_used: usize,
    reserved: usize,
    dealing: dealing::Dealing,
}

impl<F: PrimeField> ShamirState<F> {
    const KING_ID: usize = 0;
    /// The number of pairs generated by the first on-demand refill; doubles with every refill.
    const DEFAULT_PAIR_GEN_AMOUNT: usize = 2048;

    /// Refills the buffer such that it holds at least `amount` pairs.
    fn ensure_pairs<N: Network>(&mut self, net: &N, amount: usize) -> eyre::Result<()> {
        let present = self.rng_buffer.r_t.len();
        debug_assert_eq!(self.rng_buffer.r_2t.len(), present);
        if present >= amount {
            return Ok(());
        }
        if self.rng_buffer.num_parties != 3 {
            // In the 3-party case no communication is required, so we do not print a warning
            tracing::warn!(
                "Precomputed randomness buffer has {present} of {amount} required pairs, refilling..."
            );
        }
        let pairs = (amount - present).max(self.generation_amount);
        let batches = pairs.div_ceil(self.rng_buffer.get_size_per_batch());
        self.rng_buffer.buffer_triples(net, batches)?;
        self.generation_amount *= 2; // We increase the amount for preprocessing exponentially
        Ok(())
    }

    /// Get a correlated randomness pair
    pub fn get_pair<N: Network>(&mut self, net: &N) -> eyre::Result<(F, F)> {
        self.ensure_pairs(net, 1)?;
        self.pairs_used += 1;
        Ok((
            self.rng_buffer.r_t.pop().unwrap(),
            self.rng_buffer.r_2t.pop().unwrap(),
        ))
    }

    /// Get `amount` correlated randomness pairs at once. Returns the degree-t shares and the degree-2t shares.
    pub fn get_pairs<N: Network>(
        &mut self,
        net: &N,
        amount: usize,
    ) -> eyre::Result<(Vec<F>, Vec<F>)> {
        self.ensure_pairs(net, amount)?;
        self.pairs_used += amount;
        let remaining = self.rng_buffer.r_t.len() - amount;
        Ok((
            self.rng_buffer.r_t.split_off(remaining),
            self.rng_buffer.r_2t.split_off(remaining),
        ))
    }

    /// Makes sure that num_triples are already preprocessed. It will thus create present_triples - num_triples new triples if not enough are present.
    pub fn buffer_triples<N: Network>(&mut self, net: &N, num_triples: usize) -> eyre::Result<()> {
        let present_triples = self.rng_buffer.r_t.len();
        debug_assert_eq!(self.rng_buffer.r_2t.len(), present_triples);
        if present_triples >= num_triples {
            return Ok(());
        }

        self.rng_buffer.buffer_triples(
            net,
            (num_triples - present_triples).div_ceil(self.rng_buffer.get_size_per_batch()),
        )
    }

    /// The number of correlated randomness pairs taken from the buffer so far, including
    /// those handed to forks. Each multiplication, each opened product and each random
    /// value consumes one.
    pub fn pairs_used(&self) -> usize {
        self.pairs_used
    }

    /// The state for [`dealing`].
    pub fn dealing(&mut self) -> &mut dealing::Dealing {
        &mut self.dealing
    }

    /// The number of correlated randomness pairs in the buffer.
    pub fn pairs_available(&self) -> usize {
        self.rng_buffer.r_t.len()
    }

    /// Generates `pairs` correlated randomness pairs for what follows, in one exchange, on
    /// top of what is still reserved. Pairs which were consumed before this call without a
    /// reservation do not count against them; pairs consumed without one while a
    /// reservation is outstanding do.
    ///
    /// Without a reservation the pairs are generated on demand in batches of doubling
    /// size, of which the last one is mostly left over.
    pub fn reserve<N: Network>(&mut self, net: &N, pairs: usize) -> eyre::Result<()> {
        let reserved = self.reserved.max(self.pairs_used) + pairs;
        self.buffer_triples(net, reserved - self.pairs_used)?;
        self.reserved = reserved;
        Ok(())
    }

    /// The pairs covered by [`Self::reserve`] so far, together with those consumed without
    /// a reservation before the last call. If the reservations are exact, this equals
    /// [`Self::pairs_used`] at the end.
    pub fn reserved(&self) -> usize {
        self.reserved
    }

    /// Returns this party's share of a fresh, uniformly random degree-2t sharing of zero.
    ///
    /// A degree-2t sharing must be randomized with such a share before it is opened. The
    /// local product of two degree-t shares lies on the product of the two sharing
    /// polynomials, which is *not* a random degree-2t polynomial, so opening it directly
    /// leaks the inputs.
    ///
    /// Consumes one correlated randomness pair: `r_2t - r_t` shares zero, and since the
    /// two polynomials only have the constant term in common, all its other coefficients
    /// are uniformly random.
    pub fn zero_share_2t<N: Network>(&mut self, net: &N) -> eyre::Result<F> {
        self.get_pair(net).map(|(r_t, r_2t)| r_2t - r_t)
    }

    /// Returns this party's shares of `amount` fresh, uniformly random degree-2t sharings of
    /// zero at once. See [`Self::zero_share_2t`].
    pub fn zero_shares_2t<N: Network>(&mut self, net: &N, amount: usize) -> eyre::Result<Vec<F>> {
        let (mut r_t, r_2t) = self.get_pairs(net, amount)?;
        for (r_t, r_2t) in r_t.iter_mut().zip(r_2t) {
            *r_t = r_2t - *r_t;
        }
        Ok(r_t)
    }

    /// Generates `amount` random field elements at once and returns them as shares.
    pub fn rand_vec<N: Network>(
        &mut self,
        net: &N,
        amount: usize,
    ) -> eyre::Result<Vec<ShamirPrimeFieldShare<F>>> {
        self.get_pairs(net, amount)
            .map(|(r, _)| ShamirPrimeFieldShare::convert_vec_rev(r))
    }

    /// Generates a random field element and returns it as a share.
    pub fn rand<N: Network>(&mut self, net: &N) -> eyre::Result<ShamirPrimeFieldShare<F>> {
        self.get_pair(net)
            .map(|(r, _)| ShamirPrimeFieldShare::new(r))
    }
}

impl<F: PrimeField> MpcState for ShamirState<F> {
    type PartyID = usize;

    fn id(&self) -> Self::PartyID {
        self.id
    }

    fn fork(&mut self, n: usize) -> eyre::Result<Self> {
        self.pairs_used += n;
        let mut rng_buffer = self.rng_buffer.fork_with_pairs(n);
        let dealing = dealing::Dealing::new(
            self.id,
            self.num_parties,
            self.threshold,
            &mut rng_buffer.shared_rngs,
        );
        Ok(Self {
            id: self.id,
            dealing,
            num_parties: self.num_parties,
            threshold: self.threshold,
            open_lagrange_t: self.open_lagrange_t.clone(),
            open_lagrange_2t: self.open_lagrange_2t.clone(),
            mul_lagrange_2t: self.mul_lagrange_2t.clone(),
            mul_king_share_coeffs: self.mul_king_share_coeffs.clone(),
            rng_buffer,
            generation_amount: self.generation_amount,
            pairs_used: 0,
            reserved: 0,
        })
    }
}

/// Share a field element into Shamir shares with given `degree` and `num_parties`
pub fn share_field_element<F: PrimeField, R: Rng + CryptoRng>(
    val: F,
    degree: usize,
    num_parties: usize,
    rng: &mut R,
) -> Vec<ShamirPrimeFieldShare<F>> {
    let shares = share(val, num_parties, degree, rng);
    ShamirPrimeFieldShare::convert_vec_rev(shares)
}

/// Reconstructs a field element from its Shamir shares and lagrange coefficients. Thereby at least `degree` + 1 shares need to be present.
pub fn combine_field_element<F: PrimeField>(
    shares: &[ShamirPrimeFieldShare<F>],
    coeffs: &[usize],
    degree: usize,
) -> eyre::Result<F> {
    if shares.len() != coeffs.len() {
        eyre::bail!(
            "Number of shares ({}) does not match number of party indices ({})",
            shares.len(),
            coeffs.len()
        );
    }
    if shares.len() <= degree {
        eyre::bail!(
            "Not enough shares to reconstruct the secret. Expected {}, got {}",
            degree + 1,
            shares.len()
        );
    }

    let lagrange = lagrange_from_coeff(&coeffs[..=degree]);
    let shares = ShamirPrimeFieldShare::convert_slice(shares);
    let rec = reconstruct(&shares[..=degree], &lagrange);
    Ok(rec)
}

/// Secret shares a vector of field element using Shamir secret sharing and the provided random number generator. The field elements are split into num_parties shares each, where each party holds just one. The outputs are `Vecs` of `Vecs` of type [`ShamirPrimeFieldShare`]. The degree of the sharing polynomial (i.e., the threshold of maximum number of tolerated colluding parties) is specified by the degree parameter.
pub fn share_field_elements<F: PrimeField, R: Rng + CryptoRng>(
    vals: &[F],
    degree: usize,
    num_parties: usize,
    rng: &mut R,
) -> Vec<Vec<ShamirPrimeFieldShare<F>>> {
    let mut result = (0..num_parties)
        .map(|_| Vec::with_capacity(vals.len()))
        .collect::<Vec<_>>();

    for val in vals {
        let shares = share(*val, num_parties, degree, rng);
        let shares = ShamirPrimeFieldShare::convert_vec_rev(shares);
        for (r, s) in izip!(&mut result, shares) {
            r.push(s);
        }
    }

    result
}

/// Reconstructs a vector of field elements from its Shamir shares and lagrange coefficients. The input is a slice of `Vecs` of [ShamirPrimeFieldShare] per party. Thus, shares\[i\]\[j\] represents the j-th share of party i. Thereby at least `degree` + 1 shares need to be present per field element (i.e., i > degree).
pub fn combine_field_elements<F: PrimeField>(
    shares: &[Vec<ShamirPrimeFieldShare<F>>],
    coeffs: &[usize],
    degree: usize,
) -> eyre::Result<Vec<F>> {
    if shares.len() != coeffs.len() {
        eyre::bail!(
            "Number of shares ({}) does not match number of party indices ({})",
            shares.len(),
            coeffs.len()
        );
    }
    if shares.len() <= degree {
        eyre::bail!(
            "Not enough shares to reconstruct the secret. Expected {}, got {}",
            degree + 1,
            shares.len()
        );
    }

    let num_vals = shares[0].len();
    for share in shares.iter().skip(1) {
        if share.len() != num_vals {
            eyre::bail!(
                "Number of shares ({}) does not match number of shares in first party ({})",
                share.len(),
                num_vals
            );
        }
    }
    let mut result = Vec::with_capacity(num_vals);

    let lagrange = lagrange_from_coeff(&coeffs[..=degree]);

    for i in 0..num_vals {
        let s = shares
            .iter()
            .take(degree + 1)
            .map(|s| s[i].a)
            .collect::<Vec<_>>();
        let rec = reconstruct(&s, &lagrange);
        result.push(rec);
    }
    Ok(result)
}

/// Secret shares a curve point using Shamir secret sharing and the provided random number generator. The point is split into num_parties shares, where each party holds just one. The outputs are of type [ShamirPointShare]. The degree of the sharing polynomial (i.e., the threshold of maximum number of tolerated colluding parties) is specified by the degree parameter.
pub fn share_curve_point<C: CurveGroup, R: Rng + CryptoRng>(
    val: C,
    degree: usize,
    num_parties: usize,
    rng: &mut R,
) -> Vec<ShamirPointShare<C>> {
    let shares = share_point(val, num_parties, degree, rng);
    ShamirPointShare::convert_vec_rev(shares)
}

/// Reconstructs a curve point from its Shamir shares and lagrange coefficients. Thereby at least `degree` + 1 shares need to be present.
pub fn combine_curve_point<C: CurveGroup>(
    shares: &[ShamirPointShare<C>],
    coeffs: &[usize],
    degree: usize,
) -> eyre::Result<C> {
    if shares.len() != coeffs.len() {
        eyre::bail!(
            "Number of shares ({}) does not match number of party indices ({})",
            shares.len(),
            coeffs.len()
        );
    }
    if shares.len() <= degree {
        eyre::bail!(
            "Not enough shares to reconstruct the secret. Expected {}, got {}",
            degree + 1,
            shares.len()
        );
    }

    let lagrange = lagrange_from_coeff(&coeffs[..=degree]);
    let shares = ShamirPointShare::convert_slice(shares);
    let rec = reconstruct_point(&shares[..=degree], &lagrange);

    Ok(rec)
}

/// Evaluate the poly at the given x
pub fn evaluate_poly<F: PrimeField>(poly: &[F], x: F) -> F {
    debug_assert!(!poly.is_empty());
    let mut iter = poly.iter().rev();
    let mut eval = iter.next().unwrap().to_owned();
    for coeff in iter {
        eval *= x;
        eval += coeff;
    }
    eval
}

/// Evaluate the poly at the given point
pub fn evaluate_poly_point<C: CurveGroup>(poly: &[C], x: C::ScalarField) -> C {
    debug_assert!(!poly.is_empty());
    let mut iter = poly.iter().rev();
    let mut eval = iter.next().unwrap().to_owned();
    for coeff in iter {
        eval.mul_assign(&x);
        eval.add_assign(coeff);
    }
    eval
}

/// Share
pub fn share<F: PrimeField, R: Rng>(
    secret: F,
    num_shares: usize,
    degree: usize,
    rng: &mut R,
) -> Vec<F> {
    let mut shares = Vec::with_capacity(num_shares);
    let mut coeffs = Vec::with_capacity(degree + 1);
    coeffs.push(secret);
    for _ in 0..degree {
        coeffs.push(F::rand(rng));
    }
    for i in 1..=num_shares {
        let share = evaluate_poly(&coeffs, F::from(i as u64));
        shares.push(share);
    }
    shares
}

/// Share with zeros
// sets the shares of parties in points to 0
pub fn share_with_zeros<F: PrimeField>(
    secret: &F,
    zero_points: &[usize],
    share_points: &[usize],
) -> Vec<F> {
    let poly = interpolate_poly_from_secret_and_zeros(secret, zero_points);
    debug_assert_eq!(poly.len(), zero_points.len() + 1);

    let mut shares = Vec::with_capacity(share_points.len());
    for x in share_points {
        let share = evaluate_poly(&poly, F::from(*x as u64));
        shares.push(share);
    }

    shares
}

/// Create the poly from secret and precomputed values
// sets the shares of parties in points to 0
pub fn poly_with_zeros_from_precomputed<F: PrimeField>(secret: &F, precomp: Vec<F>) -> Vec<F> {
    let mut poly = precomp;
    for r in poly.iter_mut() {
        *r *= *secret;
    }

    poly
}

/// Create the poly from secret point and precomputed values
// sets the shares of parties in points to 0
pub fn poly_with_zeros_from_precomputed_point<F: PrimeField, C>(secret: &C, precomp: &[F]) -> Vec<C>
where
    C: CurveGroup + std::ops::Mul<F, Output = C> + for<'a> std::ops::Mul<&'a F, Output = C>,
{
    let mut poly = Vec::with_capacity(precomp.len());
    for r in precomp.iter() {
        poly.push(secret.mul(r));
    }
    poly
}

/// Share a curve point
pub fn share_point<C: CurveGroup, R: Rng>(
    secret: C,
    num_shares: usize,
    degree: usize,
    rng: &mut R,
) -> Vec<C> {
    let mut shares = Vec::with_capacity(num_shares);
    let mut coeffs = Vec::with_capacity(degree + 1);
    coeffs.push(secret);
    for _ in 0..degree {
        coeffs.push(C::rand(rng));
    }
    for i in 1..=num_shares {
        let share = evaluate_poly_point(&coeffs, C::ScalarField::from(i as u64));
        shares.push(share);
    }
    shares
}

/// Compute the lagrange coeffs
pub fn lagrange_from_coeff<F: PrimeField>(coeffs: &[usize]) -> Vec<F> {
    let num = coeffs.len();
    let mut res = Vec::with_capacity(num);
    for i in coeffs.iter() {
        let mut num = F::one();
        let mut den = F::one();
        let i_ = F::from(*i as u64);
        for j in coeffs.iter() {
            if i != j {
                let j_ = F::from(*j as u64);
                num *= j_;
                den *= j_ - i_;
            }
        }
        let res_ = num * den.inverse().unwrap();
        res.push(res_);
    }
    res
}

#[cfg(test)]
pub(crate) fn lagrange<F: PrimeField>(amount: usize) -> Vec<F> {
    let mut res = Vec::with_capacity(amount);
    for i in 1..=amount {
        let mut num = F::one();
        let mut den = F::one();
        let i_ = F::from(i as u64);
        for j in 1..=amount {
            if i != j {
                let j_ = F::from(j as u64);
                num *= j_;
                den *= j_ - i_;
            }
        }
        let res_ = num * den.inverse().unwrap();
        res.push(res_);
    }
    res
}

/// Reconstruct the from its shares and lagrange coefficients.
pub fn reconstruct<F: PrimeField>(shares: &[F], lagrange: &[F]) -> F {
    debug_assert_eq!(shares.len(), lagrange.len());
    let mut res = F::zero();
    for (s, l) in shares.iter().zip(lagrange.iter()) {
        res += *s * l
    }

    res
}

fn poly_times_root_inplace<F: PrimeField>(poly: &mut Vec<F>, root: &F) {
    poly.insert(0, F::zero());

    for i in 1..poly.len() {
        let tmp = poly[i];
        poly[i - 1] -= tmp * root;
    }
}

/// Precompute the interpolation polys from the given coeffs
pub fn precompute_interpolation_polys<F: PrimeField>(coeffs: &[usize]) -> Vec<Vec<F>> {
    let mut res = Vec::with_capacity(coeffs.len());
    for i in coeffs.iter() {
        let i_f = F::from(*i as u64);
        let mut num = Vec::with_capacity(coeffs.len());
        num.push(F::one());
        let mut d = F::one();
        for j in coeffs.iter() {
            if i != j {
                let j_f = F::from(*j as u64);
                poly_times_root_inplace(&mut num, &j_f);
                d *= i_f - j_f;
            }
        }
        let c = d.inverse().expect("Inverse in lagrange should work");
        for r in num.iter_mut() {
            *r *= c;
        }
        res.push(num);
    }

    res
}

/// Interpolate the poly from the shares and precomputed values
pub fn interpolate_poly_from_precomputed<F: PrimeField>(
    shares: &[F],
    precomputed: &[Vec<F>],
) -> Vec<F> {
    debug_assert_eq!(shares.len(), precomputed.len());

    let mut res = vec![F::zero(); shares.len()];
    for (i, p) in precomputed.iter().zip(shares.iter()) {
        debug_assert_eq!(i.len(), res.len());
        for (r, n) in res.iter_mut().zip(i.iter()) {
            *r += *n * p;
        }
    }
    res
}

#[cfg(test)]
pub(crate) fn interpolate_poly<F: PrimeField>(shares: &[F], coeffs: &[usize]) -> Vec<F> {
    debug_assert_eq!(shares.len(), coeffs.len());

    let mut res = vec![F::zero(); shares.len()];
    for (i, p) in coeffs.iter().zip(shares.iter()) {
        let i_f = F::from(*i as u64);
        let mut num = Vec::with_capacity(coeffs.len());
        num.push(F::one());
        let mut d = F::one();
        for j in coeffs.iter() {
            if i != j {
                let j_f = F::from(*j as u64);
                poly_times_root_inplace(&mut num, &j_f);
                d *= i_f - j_f;
            }
        }
        let mut c = d.inverse().expect("Inverse in lagrange should work");
        c *= p;
        for (r, n) in res.iter_mut().zip(num.iter()) {
            *r += *n * c;
        }
    }
    res
}

/// Interpolate the poly from the given points at zero.
pub fn interpolation_poly_from_zero_points<F: PrimeField>(zero_points: &[usize]) -> Vec<F> {
    let poly_len = zero_points.len() + 1;

    // First round: i = 0, p = secret
    let mut num = Vec::with_capacity(poly_len);
    num.push(F::one());
    let mut d = F::one();
    for j in zero_points.iter() {
        debug_assert_ne!(0, *j);
        let j_f = F::from(*j as u64);
        poly_times_root_inplace(&mut num, &j_f);
        d *= -j_f;
    }
    let c = d.inverse().expect("Inverse in lagrange should work");
    for r in num.iter_mut() {
        *r *= c;
    }
    num
}

/// Puts the secret at x=0 and sets all other p\[x\] to 0 for x in zero_points
pub fn interpolate_poly_from_secret_and_zeros<F: PrimeField>(
    secret: &F,
    zero_points: &[usize],
) -> Vec<F> {
    let num = interpolation_poly_from_zero_points(zero_points);
    poly_with_zeros_from_precomputed(secret, num)
}

/// Reconstructs a curve point from its Shamir shares and lagrange coefficients.
pub fn reconstruct_point<C: CurveGroup>(shares: &[C], lagrange: &[C::ScalarField]) -> C {
    debug_assert_eq!(shares.len(), lagrange.len());
    let mut res = C::zero();
    for (s, l) in shares.iter().zip(lagrange.iter()) {
        res += *s * l
    }

    res
}

#[cfg(test)]
mod shamir_test {
    use super::*;
    use ark_ff::UniformRand;
    use rand::{SeedableRng, seq::IteratorRandom};
    use rand_chacha::ChaCha12Rng;

    const TESTRUNS: usize = 5;

    fn test_shamir<F: PrimeField, const NUM_PARTIES: usize, const DEGREE: usize>() {
        let mut rng = ChaCha12Rng::from_entropy();

        for _ in 0..TESTRUNS {
            let secret = F::rand(&mut rng);
            let shares = super::share(secret, NUM_PARTIES, DEGREE, &mut rng);

            // Test first D+1 shares
            let lagrange = super::lagrange(DEGREE + 1);
            let reconstructed = super::reconstruct(&shares[..=DEGREE], &lagrange);
            assert_eq!(secret, reconstructed);

            // Test random D+1 shares
            let parties = (1..=NUM_PARTIES).choose_multiple(&mut rng, DEGREE + 1);
            let shares = parties.iter().map(|&i| shares[i - 1]).collect::<Vec<_>>();
            let lagrange = super::lagrange_from_coeff(&parties);
            let reconstructed = super::reconstruct(&shares, &lagrange);
            assert_eq!(secret, reconstructed);
        }
    }

    fn test_shamir_point<C: CurveGroup, const NUM_PARTIES: usize, const DEGREE: usize>() {
        let mut rng = ChaCha12Rng::from_entropy();

        for _ in 0..TESTRUNS {
            let secret = C::rand(&mut rng);
            let shares = super::share_point(secret, NUM_PARTIES, DEGREE, &mut rng);

            // Test first D+1 shares
            let lagrange = super::lagrange(DEGREE + 1);
            let reconstructed = super::reconstruct_point(&shares[..=DEGREE], &lagrange);
            assert_eq!(secret, reconstructed);

            // Test random D+1 shares
            let parties = (1..=NUM_PARTIES).choose_multiple(&mut rng, DEGREE + 1);
            let shares = parties.iter().map(|&i| shares[i - 1]).collect::<Vec<_>>();
            let lagrange = super::lagrange_from_coeff(&parties);
            let reconstructed = super::reconstruct_point(&shares, &lagrange);
            assert_eq!(secret, reconstructed);
        }
    }

    fn test_shamir_field_to_point<C: CurveGroup, const NUM_PARTIES: usize, const DEGREE: usize>() {
        let mut rng = ChaCha12Rng::from_entropy();

        for _ in 0..TESTRUNS {
            let secret = C::ScalarField::rand(&mut rng);
            let shares = super::share(secret, NUM_PARTIES, DEGREE, &mut rng);

            // To point
            let secret = C::generator().mul(secret);
            let shares = shares
                .into_iter()
                .map(|s| C::generator().mul(s))
                .collect::<Vec<_>>();

            // Test first D+1 shares
            let lagrange = super::lagrange(DEGREE + 1);
            let reconstructed = super::reconstruct_point(&shares[..=DEGREE], &lagrange);
            assert_eq!(secret, reconstructed);

            // Test random D+1 shares
            let parties = (1..=NUM_PARTIES).choose_multiple(&mut rng, DEGREE + 1);
            let shares = parties.iter().map(|&i| shares[i - 1]).collect::<Vec<_>>();
            let lagrange = super::lagrange_from_coeff(&parties);
            let reconstructed = super::reconstruct_point(&shares, &lagrange);
            assert_eq!(secret, reconstructed);
        }
    }

    fn test_shamir_poly<F: PrimeField, const NUM_PARTIES: usize, const DEGREE: usize>() {
        let mut rng = ChaCha12Rng::from_entropy();

        for _ in 0..TESTRUNS {
            let secret = F::rand(&mut rng);

            // Random poly
            let mut poly = Vec::with_capacity(DEGREE + 1);
            poly.push(secret);
            for _ in 0..DEGREE {
                poly.push(F::rand(&mut rng));
            }

            // Get Shares
            let mut shares = Vec::with_capacity(NUM_PARTIES);
            for i in 1..=NUM_PARTIES {
                let share = evaluate_poly(&poly, F::from(i as u64));
                shares.push(share);
            }

            // Test first D+1 shares
            let reconstructed =
                super::interpolate_poly(&shares[..=DEGREE], &(1..=DEGREE + 1).collect::<Vec<_>>());
            assert_eq!(poly, reconstructed);

            // Test random D+1 shares
            let parties = (1..=NUM_PARTIES).choose_multiple(&mut rng, DEGREE + 1);
            let shares = parties.iter().map(|&i| shares[i - 1]).collect::<Vec<_>>();
            let reconstructed = super::interpolate_poly(&shares, &parties);
            assert_eq!(poly, reconstructed);
        }
    }

    #[test]
    fn test_shamir_3_1() {
        const NUM_PARTIES: usize = 3;
        const DEGREE: usize = 1;
        test_shamir::<ark_bn254::Fr, NUM_PARTIES, DEGREE>();
        test_shamir_point::<ark_bn254::G1Projective, NUM_PARTIES, DEGREE>();
        test_shamir_field_to_point::<ark_bn254::G1Projective, NUM_PARTIES, DEGREE>();
        test_shamir_poly::<ark_bn254::Fr, NUM_PARTIES, DEGREE>();
    }

    #[test]
    fn test_shamir_10_6() {
        const NUM_PARTIES: usize = 10;
        const DEGREE: usize = 6;
        test_shamir::<ark_bn254::Fr, NUM_PARTIES, DEGREE>();
        test_shamir_point::<ark_bn254::G1Projective, NUM_PARTIES, DEGREE>();
        test_shamir_field_to_point::<ark_bn254::G1Projective, NUM_PARTIES, DEGREE>();
        test_shamir_poly::<ark_bn254::Fr, NUM_PARTIES, DEGREE>();
    }
}
