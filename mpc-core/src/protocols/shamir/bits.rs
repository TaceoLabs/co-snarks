//! Bits
//!
//! Shared random bits on Shamir shares, and bits shared over GF(2^8) as shares of a
//! prime field.
//!
//! A bit that a circuit uses is a share of 0 or 1 in a prime field, and Boolean gates on
//! such bits are field operations (`a xor b = a + b - 2ab`). Circuits that only produce
//! bits run on bits shared over GF(2^8) instead ([`super::binary`]), where a share is one
//! byte and a gate needs no correlated randomness.
//!
//! # Random bits
//!
//! The parties `0..=t` each deal a private random bit; the shared bit is their XOR. At
//! least one of `t + 1` dealers is honest, so the bit is uniform and unknown to any `t`
//! parties. A dealer can deal the same bit over several fields, which gives a bit shared
//! over all of them: over two prime fields, or over GF(2^8) and a prime field (a daBit).
//!
//! # From GF(2^8) to a prime field
//!
//! A daBit per bit: the bit is opened masked by the binary half of the daBit and unmasked
//! linearly with its half in the field ([`to_field`]).
//!
//! # Bit decomposition of bounded values
//!
//! For values below `2^k` in a field with room for `k + STATISTICAL` more bits
//! ([`decompose_bounded`]): each party `0..=t` deals one random number below
//! `2^(k + STATISTICAL)` as a field element, and its low `k` bits over GF(2^8). With `R`
//! their sum, `c = x + R` does not wrap around the modulus; its low bits are uniform, and
//! its high part is hidden statistically by the high part of the number of an honest
//! dealer. `c` is opened, and the bits of `x` are the low bits of `c - R`: an adder per
//! further dealer and one subtraction from a public number, over `k` bits. Comparison
//! ([`lt_eq`]) is a decomposition of the shifted difference.

use ark_ff::{BigInteger, PrimeField};
use mpc_net::Network;
use rand::Rng;

use super::{
    ShamirPrimeFieldShare, ShamirState, arithmetic,
    binary::{self, Gf256},
    dealing::{self, ShareField},
};

type ShamirShare<F> = ShamirPrimeFieldShare<F>;

/// The statistical security parameter of the bounded decomposition: what its opening
/// reveals about one value is within `(t + 1) 2^-STATISTICAL` of a fixed distribution.
pub const STATISTICAL: u32 = 100;

/// This party's private bits, if it is one of the dealers `0..=t`.
fn own_bits<F: PrimeField>(state: &mut ShamirState<F>, n: usize) -> Option<Vec<bool>> {
    let rng = &mut state.rng_buffer.rng;
    (state.id <= state.threshold).then(|| (0..n).map(|_| rng.r#gen()).collect())
}

/// Shares of the XOR of the bits that the parties `0..=t` deal: `bits` are those of this
/// party, if it is one of them.
fn deal_bits<F: PrimeField, N: Network>(
    bits: Option<&[bool]>,
    n: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let dealers: Vec<usize> = (0..=state.threshold).collect();
    let values: Option<Vec<F>> = bits.map(|bits| bits.iter().map(|b| F::from(*b)).collect());
    let mut parts = dealing::deal(&dealers, values.as_deref(), n, net, state)?;
    // XOR in a tree: one multiplication level per halving.
    while parts.len() > 1 {
        let (pairs, rest) = parts.as_chunks::<2>();
        let lhs: Vec<_> = pairs.iter().flat_map(|[a, _]| a.iter().copied()).collect();
        let rhs: Vec<_> = pairs.iter().flat_map(|[_, b]| b.iter().copied()).collect();
        let products = arithmetic::mul_vec(&lhs, &rhs, net, state)?;
        let xor = |at: usize| lhs[at] + rhs[at] - products[at] - products[at];
        let mut next: Vec<Vec<ShamirShare<F>>> = (0..pairs.len())
            .map(|pair| (0..n).map(|i| xor(pair * n + i)).collect())
            .collect();
        next.extend(rest.iter().cloned());
        parts = next;
    }
    Ok(parts.pop().expect("at least one dealer"))
}

/// The same for the half over GF(2^8), where the XOR is local.
fn deal_bits_binary<N: Network>(
    bits: Option<&[bool]>,
    n: usize,
    net: &N,
    state: &mut dealing::Dealing,
) -> eyre::Result<Vec<Gf256>> {
    let dealers: Vec<usize> = (0..=state.threshold()).collect();
    let values: Option<Vec<Gf256>> =
        bits.map(|bits| bits.iter().map(|b| Gf256::promote(*b)).collect());
    state.deal_sum(&dealers, values.as_deref(), n, net)
}

/// `n` shared random bits. Consumes `n * t` correlated randomness pairs.
pub fn random_bits<F: PrimeField, N: Network>(
    n: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let bits = own_bits(state, n);
    deal_bits(bits.as_deref(), n, net, state)
}

/// `n` random bits, each shared over both fields, by states among the same parties with
/// the same threshold. Consumes `n * t` correlated randomness pairs of either state.
#[expect(clippy::type_complexity)]
pub fn random_bits_both<A: PrimeField, B: PrimeField, N: Network>(
    n: usize,
    net: &N,
    state_a: &mut ShamirState<A>,
    state_b: &mut ShamirState<B>,
) -> eyre::Result<(Vec<ShamirShare<A>>, Vec<ShamirShare<B>>)> {
    eyre::ensure!(
        state_a.num_parties == state_b.num_parties && state_a.threshold == state_b.threshold,
        "random_bits_both: the states differ in their parties or threshold"
    );
    let bits = own_bits(state_a, n);
    Ok((
        deal_bits(bits.as_deref(), n, net, state_a)?,
        deal_bits(bits.as_deref(), n, net, state_b)?,
    ))
}

/// daBits: random bits shared over GF(2^8) and over a prime field. They do not depend on
/// any input, so they can be prepared ahead of time, all in the same rounds.
pub struct DaBits<F: PrimeField> {
    binary: Vec<Gf256>,
    field: Vec<ShamirShare<F>>,
    shortfall: usize,
}

impl<F: PrimeField> Default for DaBits<F> {
    fn default() -> Self {
        Self {
            binary: vec![],
            field: vec![],
            shortfall: 0,
        }
    }
}

impl<F: PrimeField> DaBits<F> {
    /// `n` fresh daBits: their halves over GF(2^8) and over the field. Consumes `n * t`
    /// correlated randomness pairs.
    pub fn generate<N: Network>(
        n: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<(Vec<Gf256>, Vec<ShamirShare<F>>)> {
        let bits = own_bits(state, n);
        let binary = deal_bits_binary(bits.as_deref(), n, net, state.dealing())?;
        Ok((binary, deal_bits(bits.as_deref(), n, net, state)?))
    }

    /// Adds `n` fresh daBits to the prepared ones.
    pub fn prepare<N: Network>(
        &mut self,
        n: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<()> {
        if n > 0 {
            let (binary, field) = Self::generate(n, net, state)?;
            self.binary.extend(binary);
            self.field.extend(field);
        }
        Ok(())
    }

    /// The number of prepared daBits.
    pub fn len(&self) -> usize {
        self.field.len()
    }

    /// Whether no daBits are prepared.
    pub fn is_empty(&self) -> bool {
        self.field.is_empty()
    }

    /// The number of daBits which [`Self::take`] had to generate so far.
    pub fn shortfall(&self) -> usize {
        self.shortfall
    }

    /// `n` daBits: prepared ones as far as there are, fresh ones for the rest.
    pub fn take<N: Network>(
        &mut self,
        n: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<(Vec<Gf256>, Vec<ShamirShare<F>>)> {
        let prepared = n.min(self.len());
        let at = self.len() - prepared;
        let mut binary = self.binary.split_off(at);
        let mut field = self.field.split_off(at);
        if prepared < n {
            self.shortfall += n - prepared;
            let (fresh_binary, fresh_field) = Self::generate(n - prepared, net, state)?;
            binary.extend(fresh_binary);
            field.extend(fresh_field);
        }
        Ok((binary, field))
    }
}

/// Bits which were opened under the binary half of daBits, unmasked with the half of the
/// daBits in a field.
pub fn unmask<F: PrimeField>(opened: &[Gf256], dabits: &[ShamirShare<F>]) -> Vec<ShamirShare<F>> {
    debug_assert_eq!(opened.len(), dabits.len());
    let unmask = |(opened, dabit): (&Gf256, &ShamirShare<F>)| match *opened == Gf256::ZERO {
        true => *dabit,
        false => arithmetic::add_public(-*dabit, F::one()),
    };
    opened.iter().zip(dabits).map(unmask).collect()
}

/// Bits shared over GF(2^8) as shares of the field: one round and one daBit per bit.
pub fn to_field<F: PrimeField, N: Network>(
    bits: &[Gf256],
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let (binary_half, field_half) = dabits.take(bits.len(), net, state)?;
    let masked: Vec<Gf256> = bits.iter().zip(binary_half).map(|(b, r)| *b + r).collect();
    let opened = binary::open(&masked, net, state.dealing())?;
    eyre::ensure!(
        opened.iter().all(|bit| bit.0 <= 1),
        "to_field: the inputs are not bits"
    );
    Ok(unmask(&opened, &field_half))
}

/// Whether [`decompose_bounded`] works for `num_bits` bits with threshold `threshold`:
/// the masked values, below `2^num_bits (1 + (t + 1) 2^STATISTICAL)`, must stay below the
/// modulus.
pub fn bounded_fits<F: PrimeField>(num_bits: usize, threshold: usize) -> bool {
    let mask_width = num_bits + STATISTICAL as usize;
    mask_width + (threshold + 1).ilog2() as usize + 2 < F::MODULUS_BIT_SIZE as usize - 1
}

/// The bits of values below `2^num_bits`, least significant first and shared over
/// GF(2^8); see [`decompose_bounded`].
pub fn decompose_bounded_binary<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    num_bits: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<Gf256>>> {
    eyre::ensure!(
        bounded_fits::<F>(num_bits, state.threshold),
        "decompose_bounded: the field is too small for masks of {num_bits} bits"
    );
    let count = values.len();
    if count == 0 || num_bits == 0 {
        return Ok(vec![vec![]; count]);
    }
    let dealers: Vec<usize> = (0..=state.threshold).collect();
    // The number below 2^(num_bits + STATISTICAL) of each dealer, as a field element, and
    // its low bits.
    let own: Option<(Vec<F>, Vec<Gf256>)> = dealers.contains(&state.id).then(|| {
        let rng = &mut state.rng_buffer.rng;
        let mut values = Vec::with_capacity(count);
        let mut low = Vec::with_capacity(count * num_bits);
        let shift = F::from(2u64).pow([num_bits as u64]);
        for _ in 0..count {
            let bits: Vec<bool> = (0..num_bits).map(|_| rng.r#gen()).collect();
            let high = F::from(rng.gen_range(0..1u128 << STATISTICAL));
            let value = bits
                .iter()
                .rev()
                .fold(F::zero(), |acc, bit| acc.double() + F::from(*bit));
            values.push(value + high * shift);
            low.extend(bits.iter().map(|bit| Gf256::promote(*bit)));
        }
        (values, low)
    });
    let (own_values, own_low) = own.unzip();
    let masks = dealing::deal_sum(&dealers, own_values.as_deref(), count, net, state)?;
    let dealt = state
        .dealing()
        .deal(&dealers, own_low.as_deref(), count * num_bits, net)?;
    let masked: Vec<ShamirShare<F>> = values.iter().zip(&masks).map(|(x, r)| *x + *r).collect();
    let opened = arithmetic::open_vec(&masked, net, state)?;

    // The low bits of the sum of the numbers of the dealers: adders modulo 2^num_bits.
    let numbers = |dealt: &Vec<Gf256>| -> Vec<Vec<Gf256>> {
        dealt.chunks(num_bits).map(<[_]>::to_vec).collect()
    };
    let mut dealt = dealt.iter().map(numbers);
    let mut low = dealt.next().expect("at least one dealer");
    for summand in dealt {
        low = binary::add(&low, &summand, net, state.dealing())?;
        low.iter_mut().for_each(|number| number.truncate(num_bits));
    }
    // The low bits of c - R are those of x.
    let operands: Vec<F::BigInt> = opened.iter().map(|c| c.into_bigint()).collect();
    let operand = |v: usize, i: usize| operands[v].get_bit(i);
    let (differences, _) =
        binary::subtract_from_public(operand, &low, num_bits, net, state.dealing())?;
    Ok(differences)
}

/// The `num_bits` low bits, least significant first, of values which the caller
/// guarantees to be below `2^num_bits`; see the [module documentation](self). For other
/// values the result is wrong and the opening may leak. Fails unless [`bounded_fits`].
///
/// Consumes a daBit per bit. For the bits as shares of another field, use
/// [`decompose_bounded_binary`] and [`to_field`] with the state of that field.
pub fn decompose_bounded<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    num_bits: usize,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<ShamirShare<F>>>> {
    let bits = decompose_bounded_binary(values, num_bits, net, state)?;
    let bits = to_field(&bits.concat(), dabits, net, state)?;
    Ok(match num_bits {
        0 => vec![vec![]; values.len()],
        _ => bits.chunks(num_bits).map(<[_]>::to_vec).collect(),
    })
}

/// The product of each row, all rows in the same rounds; 1 for an empty row.
fn products<F: PrimeField, N: Network>(
    mut rows: Vec<Vec<ShamirShare<F>>>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    while rows.iter().any(|row| row.len() > 1) {
        let pairs = rows.iter().flat_map(|row| row.as_chunks::<2>().0);
        let (lhs, rhs): (Vec<_>, Vec<_>) = pairs.map(|[a, b]| (*a, *b)).unzip();
        let mut products = arithmetic::mul_vec(&lhs, &rhs, net, state)?.into_iter();
        for row in rows.iter_mut() {
            let rest = row.as_chunks::<2>().1.to_vec();
            *row = products.by_ref().take(row.len() / 2).collect();
            row.extend(rest);
        }
    }
    let one = arithmetic::promote_to_trivial_share(F::one());
    Ok(rows
        .into_iter()
        .map(|mut row| row.pop().unwrap_or(one))
        .collect())
}

/// Shares of the bits `a[i] < b[i]` and `a[i] == b[i]` for values which the caller
/// guarantees to be below `2^num_bits`: `a - b + 2^num_bits` has bit `num_bits` set unless
/// `a < b`, and no other bit if `a == b`. A [`decompose_bounded`] of `num_bits + 1` bits
/// and `num_bits` multiplications per pair.
#[expect(clippy::type_complexity)]
pub fn lt_eq<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    num_bits: usize,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<(Vec<ShamirShare<F>>, Vec<ShamirShare<F>>)> {
    eyre::ensure!(
        a.len() == b.len(),
        "lt_eq: length mismatch ({} != {})",
        a.len(),
        b.len()
    );
    let shift = F::from(2u64).pow([num_bits as u64]);
    let shifted: Vec<_> = a
        .iter()
        .zip(b)
        .map(|(a, b)| arithmetic::add_public(*a - *b, shift))
        .collect();
    let mut differences = decompose_bounded(&shifted, num_bits + 1, dabits, net, state)?;
    let one = F::one();
    // Equal if the top bit is set and no other.
    let less = differences
        .iter_mut()
        .map(|difference| {
            let top = difference[num_bits];
            for bit in &mut difference[..num_bits] {
                *bit = arithmetic::add_public(-*bit, one);
            }
            arithmetic::add_public(-top, one)
        })
        .collect();
    Ok((less, products(differences, net, state)?))
}
