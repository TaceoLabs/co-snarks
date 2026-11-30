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

use ark_ff::PrimeField;
use mpc_net::Network;
use rand::Rng;

use super::{
    ShamirPrimeFieldShare, ShamirState, arithmetic,
    binary::{self, Gf256},
    dealing::{self, ShareField},
};

type ShamirShare<F> = ShamirPrimeFieldShare<F>;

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
