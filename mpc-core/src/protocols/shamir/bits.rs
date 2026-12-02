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
//! dealer. `c` is opened, and the bits of `x` are the low bits of `c - R`: the sum of the
//! low bits of the dealers ([`binary::sum`]) and one subtraction from a public number,
//! over `k` bits. Comparison
//! ([`lt_and_eq_bounded`]) is a decomposition of the shifted difference.
//!
//! # Bit decomposition of any value
//!
//! For every value of a field of any modulus ([`decompose`]), with an edaBit
//! ([`EdaBits`]) as the mask: each party `0..=t` deals a uniform field element and the
//! bits of its canonical representative over GF(2^8). Their sum `r` in the field is
//! uniform, so the opened `c = x + r` hides `x` perfectly. The bits of the dealers are
//! added as integers and not reduced, so `x` is `c + k p` minus that sum for one of
//! `t + 2` values of `k`, which a borrow per candidate selects.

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

/// Binds a pool to the parties and threshold of the state it is first used with; shares of
/// another sharing would give wrong results or lower the threshold unnoticed.
fn bind<F: PrimeField>(
    sharing: &mut Option<(usize, usize)>,
    state: &ShamirState<F>,
) -> eyre::Result<()> {
    let of_state = (state.num_parties, state.threshold);
    eyre::ensure!(
        *sharing.get_or_insert(of_state) == of_state,
        "pool of (n, t) = {sharing:?} used with a state of {of_state:?}"
    );
    Ok(())
}

/// daBits: random bits shared over GF(2^8) and over a prime field. They do not depend on
/// any input, so they can be prepared ahead of time, all in the same rounds. A pool belongs
/// to the parties and threshold of the state it is first used with.
pub struct DaBits<F: PrimeField> {
    binary: Vec<Gf256>,
    field: Vec<ShamirShare<F>>,
    shortfall: usize,
    sharing: Option<(usize, usize)>,
}

impl<F: PrimeField> Default for DaBits<F> {
    fn default() -> Self {
        Self {
            binary: vec![],
            field: vec![],
            shortfall: 0,
            sharing: None,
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
        bind(&mut self.sharing, state)?;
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
        bind(&mut self.sharing, state)?;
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

/// Opens values below `2^num_bits` under the mask of a bounded decomposition: the opened
/// `c = x + R`, and the bits of `R mod 2^num_bits` over GF(2^8), for the sum `R` of one
/// random number below `2^(num_bits + STATISTICAL)` from each of the parties `0..=t`. The
/// numbers and their low bits are dealt in one round.
#[expect(clippy::type_complexity)]
fn open_bounded<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    num_bits: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<(Vec<F::BigInt>, Vec<Vec<Gf256>>)> {
    eyre::ensure!(
        num_bits > 0 && bounded_fits::<F>(num_bits, state.threshold),
        "decompose_bounded: the field is too small for masks of {num_bits} bits"
    );
    let count = values.len();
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
    // Both dealings leave in the same round, and are received in the order they were sent.
    let dealing = state.dealing();
    let sent_values = dealing.deal_send(&dealers, own_values.as_deref(), count, net)?;
    let sent_low = dealing.deal_send(&dealers, own_low.as_deref(), count * num_bits, net)?;
    let masks = dealing.deal_receive(&dealers, sent_values, net)?;
    let dealt = dealing.deal_receive(&dealers, sent_low, net)?;
    let masks = ShamirShare::convert_vec_rev(dealing::sum_columns(&masks, count));
    let masked: Vec<ShamirShare<F>> = values.iter().zip(&masks).map(|(x, r)| *x + *r).collect();
    let opened = arithmetic::open_vec(&masked, net, state)?;

    // The low bits of the sum of the numbers of the dealers: the sum modulo 2^num_bits.
    let numbers = |dealt: &Vec<Gf256>| -> Vec<Vec<Gf256>> {
        dealt.chunks(num_bits).map(<[_]>::to_vec).collect()
    };
    let summands = dealt.iter().map(numbers).collect();
    let low = binary::sum(summands, num_bits, net, state.dealing())?;
    Ok((opened.iter().map(|c| c.into_bigint()).collect(), low))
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
    let (operands, low) = open_bounded(values, num_bits, net, state)?;
    // The low bits of c - R are those of x.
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

/// The AND of each row of bits over GF(2^8), all rows in the same rounds; 1 for an empty
/// row.
fn all<N: Network>(
    mut rows: Vec<Vec<Gf256>>,
    net: &N,
    state: &mut dealing::Dealing,
) -> eyre::Result<Vec<Gf256>> {
    while rows.iter().any(|row| row.len() > 1) {
        let pairs = rows.iter().flat_map(|row| row.as_chunks::<2>().0);
        let (lhs, rhs): (Vec<_>, Vec<_>) = pairs.map(|[a, b]| (*a, *b)).unzip();
        let mut products = binary::and(&lhs, &rhs, net, state)?.into_iter();
        for row in rows.iter_mut() {
            let rest = row.as_chunks::<2>().1.to_vec();
            *row = products.by_ref().take(row.len() / 2).collect();
            row.extend(rest);
        }
    }
    Ok(rows
        .into_iter()
        .map(|mut row| row.pop().unwrap_or(Gf256::ONE))
        .collect())
}

/// Shares of the bits `a[i] < b[i]` and `a[i] == b[i]` for values which the caller
/// guarantees to be below `2^num_bits`: `a - b + 2^num_bits` has bit `num_bits` set unless
/// `a < b`, and no other bit if `a == b`.
///
/// A [`decompose_bounded_binary`] of `num_bits + 1` bits and `num_bits` ANDs per pair,
/// all over GF(2^8); only the two results are converted to the field, with a daBit each.
#[expect(clippy::type_complexity)]
pub fn lt_and_eq_bounded<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    num_bits: usize,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<(Vec<ShamirShare<F>>, Vec<ShamirShare<F>>)> {
    eyre::ensure!(
        a.len() == b.len(),
        "lt_and_eq_bounded: length mismatch ({} != {})",
        a.len(),
        b.len()
    );
    let shift = F::from(2u64).pow([num_bits as u64]);
    let shifted: Vec<_> = a
        .iter()
        .zip(b)
        .map(|(a, b)| arithmetic::add_public(*a - *b, shift))
        .collect();
    let mut differences = decompose_bounded_binary(&shifted, num_bits + 1, net, state)?;
    // Less unless the top bit is set; equal if it is set and no other.
    let less: Vec<Gf256> = differences
        .iter_mut()
        .map(|difference| {
            for bit in &mut difference[..num_bits] {
                *bit += Gf256::ONE;
            }
            difference[num_bits] + Gf256::ONE
        })
        .collect();
    let equal = all(differences, net, state.dealing())?;
    let mut less = to_field(&[less, equal].concat(), dabits, net, state)?;
    let equal = less.split_off(a.len());
    Ok((less, equal))
}

/// Shares of the bits `a[i] < b[i]` for values which the caller guarantees to be below
/// `2^num_bits`; for other values the result is wrong and the opening may leak.
///
/// [`lt_and_eq_bounded`] without the equality: `a - b + 2^num_bits` is opened under the
/// mask of a bounded decomposition of `num_bits + 1` bits, and only its top bit is
/// computed, which is set unless `a < b`. That bit of `c - R` is those of `c` and `R` and
/// the borrow out of the bits below, one [`binary::carry_out`]: no difference bits, no
/// AND over them, and one daBit per pair.
pub fn lt_bounded<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    num_bits: usize,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let less = lt_bounded_binary(a, b, num_bits, net, state)?;
    to_field(&less, dabits, net, state)
}

/// [`lt_bounded`] with the bits left shared over GF(2^8): no daBits.
///
/// The same precondition holds, and nothing here checks it: both `a[i]` and `b[i]` must
/// be in `[0, 2^num_bits)` as integers, so that `a[i] - b[i] + 2^num_bits` is a number of
/// `num_bits + 1` bits, which the mask of the opening hides statistically. The caller
/// has to derive that range from its own protocol; the result of this comparison cannot
/// establish it afterwards.
pub fn lt_bounded_binary<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    num_bits: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Gf256>> {
    eyre::ensure!(
        a.len() == b.len(),
        "lt_bounded: length mismatch ({} != {})",
        a.len(),
        b.len()
    );
    if a.is_empty() {
        return Ok(vec![]);
    }
    let shift = F::from(2u64).pow([num_bits as u64]);
    let shifted: Vec<_> = a
        .iter()
        .zip(b)
        .map(|(a, b)| arithmetic::add_public(*a - *b, shift))
        .collect();
    let (operands, mask) = open_bounded(&shifted, num_bits + 1, net, state)?;
    let below: Vec<Vec<Gf256>> = mask.iter().map(|bits| bits[..num_bits].to_vec()).collect();
    let operand = |v: usize, i: usize| operands[v].get_bit(i);
    let borrows = binary::greater_than_public(&below, operand, net, state.dealing())?;
    // Less unless the top bit of the difference is set.
    Ok(borrows
        .iter()
        .enumerate()
        .map(|(v, borrow)| {
            let top = Gf256::promote(operands[v].get_bit(num_bits)) + mask[v][num_bits] + *borrow;
            top + Gf256::ONE
        })
        .collect())
}

/// The bits of a block of the borrow circuit that is resolved without interaction.
const BLOCK: usize = 4;

/// For each number, given by its bits over GF(2^8), the products of every subset of the
/// bits within each block of [`BLOCK`] bits: `out[v][block * 16 + subset]`, with the
/// subset as a bit mask over the positions of the block (the empty one is 1, a single bit
/// is the bit). Eleven ANDs per block in two levels.
///
/// The first two levels of the borrow chain of `C - R` only combine bits within a block,
/// and what they compute is a polynomial in the bits of `R` in the block whose
/// coefficients follow from the public `C`. With these products prepared for a mask `R`,
/// the two levels are local for every `C`: see [`block_prefixes`].
fn block_monomials<N: Network>(
    bits: &[Vec<Gf256>],
    net: &N,
    state: &mut dealing::Dealing,
) -> eyre::Result<Vec<Vec<Gf256>>> {
    let blocks = |number: &Vec<Gf256>| number.len().div_ceil(BLOCK);
    let bit = |number: &Vec<Gf256>, block: usize, i: usize| -> Gf256 {
        number.get(block * BLOCK + i).copied().unwrap_or_default()
    };
    const PAIRS: [(usize, usize); 6] = [(0, 1), (2, 3), (0, 2), (0, 3), (1, 2), (1, 3)];
    let (mut lhs, mut rhs) = (vec![], vec![]);
    for number in bits {
        for block in 0..blocks(number) {
            for (i, j) in PAIRS {
                lhs.push(bit(number, block, i));
                rhs.push(bit(number, block, j));
            }
        }
    }
    let pairs = binary::and(&lhs, &rhs, net, state)?;
    // {0,1,2}, {0,1,3}, {0,2,3}, {1,2,3} and all four, from the pairs {0,1} and {2,3}.
    let (mut lhs, mut rhs) = (vec![], vec![]);
    let mut at = 0;
    for number in bits {
        for block in 0..blocks(number) {
            let (low, high) = (pairs[at], pairs[at + 1]);
            lhs.extend([low, low, high, high, low]);
            rhs.extend([
                bit(number, block, 2),
                bit(number, block, 3),
                bit(number, block, 0),
                bit(number, block, 1),
                high,
            ]);
            at += PAIRS.len();
        }
    }
    let more = binary::and(&lhs, &rhs, net, state)?;
    let (mut pairs, mut more) = (
        pairs.as_chunks::<6>().0.iter(),
        more.as_chunks::<5>().0.iter(),
    );
    Ok(bits
        .iter()
        .map(|number| {
            let mut out = vec![Gf256::ZERO; blocks(number) * 16];
            for block in 0..blocks(number) {
                let entries = &mut out[block * 16..(block + 1) * 16];
                entries[0] = Gf256::ONE;
                for i in 0..BLOCK {
                    entries[1 << i] = bit(number, block, i);
                }
                let pairs = pairs.next().expect("one set per block");
                for ((i, j), product) in PAIRS.iter().zip(pairs) {
                    entries[1 << i | 1 << j] = *product;
                }
                let more = more.next().expect("one set per block");
                for (subset, product) in [0b0111, 0b1011, 0b1101, 0b1110, 0b1111].iter().zip(more) {
                    entries[*subset] = *product;
                }
            }
            out
        })
        .collect())
}

/// For every value of the four public bits of a block of `C` (as a number, bit `i` at
/// position `i`) and every position `j` of the block: generate and propagate of the
/// borrow chain of `C - R` from the start of the block to `j`, as polynomials in the bits
/// of `R` in the block. A polynomial is a bit mask over the subsets of the bits of the
/// block, as [`block_monomials`] numbers them: its value is the XOR of their products.
///
/// At one position the borrow is generated by `r` and passed on by `1 - r` if the bit of
/// `C` is 0, and never generated and passed on by `r` if it is 1. The bits are
/// idempotent, so the product of two monomials is the monomial of the union.
fn block_prefixes() -> [[(u16, u16); BLOCK]; 16] {
    let multiply = |a: u16, b: u16| -> u16 {
        let mut out = 0u16;
        for x in (0..16).filter(|x| a >> x & 1 == 1) {
            for y in (0..16).filter(|y| b >> y & 1 == 1) {
                out ^= 1 << (x | y);
            }
        }
        out
    };
    std::array::from_fn(|c| {
        let mut prefixes = [(0u16, 0u16); BLOCK];
        let (mut generate, mut propagate) = (0u16, 1u16);
        for (i, prefix) in prefixes.iter_mut().enumerate() {
            let single = 1u16 << (1 << i);
            let (g, p) = match c >> i & 1 {
                0 => (single, 1 | single),
                _ => (0, single),
            };
            (generate, propagate) = (g ^ multiply(p, generate), multiply(p, propagate));
            *prefix = (generate, propagate);
        }
        prefixes
    })
}

/// edaBits (Escudero, Ghosh, Keller, Rachuri and Scholl, CRYPTO 2020) in their
/// semi-honest form: random masks `r` shared in the field together with the bits, shared
/// over GF(2^8), of an integer `R` with `r = R mod p`. `R` is the sum of one number below
/// `p` from each of the parties `0..=t`, so it has `ceil(log2(p)) + ceil(log2(t + 1))`
/// bits. The number of an honest dealer is uniform below `p`, so `r` is uniform in the
/// field, of any modulus; `R` is not reduced, which [`decompose`] accounts for.
///
/// They do not depend on any input, so they can be prepared ahead of time, all in the same
/// rounds; each masks one full decomposition ([`decompose`]). They belong to the parties and
/// threshold of the state which generated them.
pub struct EdaBits<F: PrimeField> {
    values: Vec<ShamirShare<F>>,
    bits: Vec<Vec<Gf256>>,
    /// [`block_monomials`] of the bits.
    monomials: Vec<Vec<Gf256>>,
    shortfall: usize,
    sharing: Option<(usize, usize)>,
}

impl<F: PrimeField> Default for EdaBits<F> {
    fn default() -> Self {
        Self {
            values: vec![],
            bits: vec![],
            monomials: vec![],
            shortfall: 0,
            sharing: None,
        }
    }
}

impl<F: PrimeField> EdaBits<F> {
    /// `count` fresh edaBits.
    pub fn generate<N: Network>(
        count: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<Self> {
        let width = F::MODULUS_BIT_SIZE as usize;
        let sharing = Some((state.num_parties, state.threshold));
        let dealers: Vec<usize> = (0..=state.threshold).collect();
        // The number of each dealer: a uniform field element, and the bits of its
        // canonical representative.
        let own_values: Option<Vec<F>> = dealers.contains(&state.id).then(|| {
            let rng = &mut state.rng_buffer.rng;
            (0..count).map(|_| F::rand(rng)).collect()
        });
        let own_bits: Option<Vec<Gf256>> = own_values.as_ref().map(|values| {
            let bits = |value: &F| {
                let value = value.into_bigint();
                (0..width).map(move |i| Gf256::promote(value.get_bit(i)))
            };
            values.iter().flat_map(bits).collect()
        });
        let values = dealing::deal_sum(&dealers, own_values.as_deref(), count, net, state)?;
        let state = state.dealing();
        let dealt = state.deal(&dealers, own_bits.as_deref(), count * width, net)?;

        // The bits of the sum of the numbers of the dealers, which is below `(t + 1) 2^width`.
        let numbers = |dealt: &Vec<Gf256>| -> Vec<Vec<Gf256>> {
            dealt.chunks(width).map(<[_]>::to_vec).collect()
        };
        let sum_width = width + dealers.len().next_power_of_two().ilog2() as usize;
        let summands = dealt.iter().map(numbers).collect();
        let bits = binary::sum(summands, sum_width, net, state)?;
        let monomials = block_monomials(&bits, net, state)?;
        Ok(Self {
            values,
            bits,
            monomials,
            shortfall: 0,
            sharing,
        })
    }

    fn extend(&mut self, other: Self) {
        self.values.extend(other.values);
        self.bits.extend(other.bits);
        self.monomials.extend(other.monomials);
    }

    /// Adds `count` fresh edaBits to the prepared ones.
    pub fn prepare<N: Network>(
        &mut self,
        count: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<()> {
        bind(&mut self.sharing, state)?;
        if count > 0 {
            self.extend(Self::generate(count, net, state)?);
        }
        Ok(())
    }

    /// The number of prepared edaBits.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether no edaBits are prepared.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The number of edaBits which [`Self::take`] had to generate so far.
    pub fn shortfall(&self) -> usize {
        self.shortfall
    }

    /// `count` edaBits: prepared ones as far as there are, fresh ones for the rest.
    pub fn take<N: Network>(
        &mut self,
        count: usize,
        net: &N,
        state: &mut ShamirState<F>,
    ) -> eyre::Result<Self> {
        bind(&mut self.sharing, state)?;
        let prepared = count.min(self.len());
        let at = self.len() - prepared;
        let mut taken = Self {
            values: self.values.split_off(at),
            bits: self.bits.split_off(at),
            monomials: self.monomials.split_off(at),
            shortfall: 0,
            sharing: self.sharing,
        };
        if prepared < count {
            self.shortfall += count - prepared;
            taken.extend(Self::generate(count - prepared, net, state)?);
        }
        Ok(taken)
    }
}

/// The bits of decomposed values, shared over GF(2^8), before the right candidate is
/// selected: per value and candidate its selector, repeated for every bit, and the bits of
/// the candidate. [`Self::open_masked`] selects, masks and opens in one round, once.
pub struct Selection {
    select: Vec<Gf256>,
    bits: Vec<Gf256>,
    per_value: usize,
    num_bits: usize,
}

impl Selection {
    /// The number of bits, of all values.
    pub fn len(&self) -> usize {
        self.select.len() / self.per_value.max(1) * self.num_bits
    }

    /// Whether there are no bits.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bits plus `masks`, opened: `num_bits` per value, least significant first, one
    /// value after the other. With the binary halves of daBits as masks, [`unmask`] gives
    /// the bits as shares of the field of the daBits, which need not be that of the values.
    ///
    /// The opened values hide the bits only as far as the masks do: every mask must be a
    /// fresh shared random bit which is used nowhere else.
    pub fn open_masked<N: Network>(
        self,
        masks: &[Gf256],
        net: &N,
        state: &mut dealing::Dealing,
    ) -> eyre::Result<Vec<Gf256>> {
        eyre::ensure!(masks.len() == self.len(), "open_masked: one mask per bit");
        let slot = |p: usize| p / self.per_value * self.num_bits + p % self.num_bits;
        binary::open_sums_of_products(&self.select, &self.bits, slot, masks, net, state)
    }

    /// The selected bits, still shared over GF(2^8): `num_bits` per value, least
    /// significant first. One degree reduction per bit, in one round: the products of the
    /// candidates are summed locally, as shares of degree `2t`.
    pub fn select<N: Network>(
        self,
        net: &N,
        state: &mut dealing::Dealing,
    ) -> eyre::Result<Vec<Vec<Gf256>>> {
        if self.is_empty() {
            return Ok(vec![]);
        }
        let mut sums = vec![Gf256::ZERO; self.len()];
        for (p, (select, bit)) in self.select.iter().zip(&self.bits).enumerate() {
            sums[p / self.per_value * self.num_bits + p % self.num_bits] += *select * *bit;
        }
        let bits = binary::degree_reduce(&sums, net, state)?;
        Ok(bits.chunks(self.num_bits).map(<[_]>::to_vec).collect())
    }
}

/// What a decomposition opens under its masks.
#[derive(Clone, Copy)]
enum Input<'a, F: PrimeField> {
    Values(&'a [ShamirShare<F>]),
    /// `a[i] * b[i] + c[i]`: opened without sharing the products first.
    Products(
        &'a [ShamirShare<F>],
        &'a [ShamirShare<F>],
        &'a [ShamirShare<F>],
    ),
}

/// The integers `c + k p` for every opened `c` and `k` in `0..candidates`, one after the
/// other, in `limbs` limbs.
fn candidate_numbers<F: PrimeField>(
    opened: &[F],
    candidates: usize,
    limbs: usize,
) -> Vec<Vec<u64>> {
    let modulus = F::MODULUS;
    let add_modulus = |number: &mut Vec<u64>| {
        let mut carry = 0u128;
        for (i, limb) in number.iter_mut().enumerate() {
            let sum = *limb as u128 + *modulus.as_ref().get(i).unwrap_or(&0) as u128 + carry;
            (*limb, carry) = (sum as u64, sum >> 64);
        }
        assert_eq!(carry, 0, "the candidates fit their limbs");
    };
    let mut numbers = Vec::with_capacity(opened.len() * candidates);
    for c in opened {
        let mut number = c.into_bigint().as_ref().to_vec();
        number.resize(limbs, 0);
        for k in 0..candidates {
            if k > 0 {
                add_modulus(&mut number);
            }
            numbers.push(number.clone());
        }
    }
    numbers
}

fn decompose_binary_of<F: PrimeField, N: Network>(
    input: Input<F>,
    num_bits: usize,
    edabits: &mut EdaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Selection> {
    let values = match input {
        Input::Values(values) | Input::Products(_, _, values) => values,
    };
    let modulus_bits = F::MODULUS_BIT_SIZE as usize;
    eyre::ensure!(
        num_bits <= modulus_bits,
        "decompose: a field element has {modulus_bits} bits"
    );
    let (count, t) = (values.len(), state.threshold);
    eyre::ensure!(t >= 1, "decompose: a threshold of 0 shares nothing");
    if count == 0 || num_bits == 0 {
        return Ok(Selection {
            select: vec![],
            bits: vec![],
            per_value: 0,
            num_bits,
        });
    }
    let masks = edabits.take(count, net, state)?;
    let masked: Vec<ShamirShare<F>> = values
        .iter()
        .zip(&masks.values)
        .map(|(x, r)| *x + *r)
        .collect();
    let opened = match input {
        Input::Values(_) => arithmetic::open_vec(&masked, net, state)?,
        Input::Products(a, b, _) => arithmetic::mul_add_open_vec(a, b, &masked, net, state)?,
    };

    // Candidates c + k p for k in 0..=t + 1, as integers below (t + 2) p. R is smaller.
    let candidates = t + 2;
    let width = modulus_bits + candidates.next_power_of_two().ilog2() as usize;
    let limbs = width / 64 + 1;
    let operands = candidate_numbers(&opened, candidates, limbs);
    let operand = |chain: usize, i: usize| (operands[chain][i / 64] >> (i % 64)) & 1 == 1;
    // R has fewer bits than the candidates. The borrow circuit runs over its bits only;
    // above them a borrow passes on where the bit of the candidate is 0 and ends where it
    // is 1, which is public.
    let shared_width = masks.bits[0].len().min(width);
    assert!(num_bits <= shared_width);

    // All differences at once, then one AND per bit and candidate selects. The first two
    // levels of the borrow circuit are local: the prefixes within blocks of four bits are
    // public combinations of the prepared products of the mask.
    let prefixes = block_prefixes();
    let chains = count * candidates;
    let mut generate = Vec::with_capacity(chains * shared_width);
    let mut propagate = Vec::with_capacity(chains * shared_width);
    for chain in 0..chains {
        let monomials = &masks.monomials[chain / candidates];
        for block in 0..shared_width.div_ceil(BLOCK) {
            let entries = &monomials[block * 16..(block + 1) * 16];
            let value = |polynomial: u16| -> Gf256 {
                let subsets = (0..16).filter(|subset| polynomial >> subset & 1 == 1);
                subsets.fold(Gf256::ZERO, |acc, subset| acc + entries[subset])
            };
            let positions = (block * BLOCK..shared_width).take(BLOCK);
            let c = positions.clone().enumerate();
            let c = c.fold(0, |acc, (i, at)| acc | (operand(chain, at) as usize) << i);
            for (i, _) in positions.enumerate() {
                let (g, p) = prefixes[c][i];
                generate.push(value(g));
                propagate.push(value(p));
            }
        }
    }
    let dealing = state.dealing();
    let carries = binary::carries_from(generate, propagate, chains, shared_width, 2, net, dealing)?;
    let mut borrows: Vec<Gf256> = (0..chains)
        .map(|chain| carries[chain * shared_width + shared_width - 1])
        .collect();
    for (chain, borrow) in borrows.iter_mut().enumerate() {
        if (shared_width..width).any(|i| operand(chain, i)) {
            *borrow = Gf256::ZERO;
        }
    }
    // The borrows out of c + k p - R fall from 1 to 0 along k; the candidate at the fall
    // is x.
    let (mut select, mut bits) = (vec![], vec![]);
    for chain in 0..chains {
        let selector = match chain % candidates {
            0 => Gf256::ONE + borrows[chain],
            _ => borrows[chain - 1] + borrows[chain],
        };
        select.extend(std::iter::repeat_n(selector, num_bits));
        let at = chain * shared_width;
        let subtrahend = &masks.bits[chain / candidates];
        bits.extend((0..num_bits).map(|i| {
            let incoming = match i {
                0 => Gf256::ZERO,
                _ => carries[at + i - 1],
            };
            Gf256::promote(operand(chain, i)) + subtrahend[i] + incoming
        }));
    }
    Ok(Selection {
        select,
        bits,
        per_value: candidates * num_bits,
        num_bits,
    })
}

/// The `num_bits` low bits of the canonical representative of every value, shared over
/// GF(2^8) and not yet selected; see [`decompose`] and [`Selection::open_masked`].
pub fn decompose_binary<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    num_bits: usize,
    edabits: &mut EdaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Selection> {
    decompose_binary_of(Input::Values(values), num_bits, edabits, net, state)
}

/// [`decompose_binary`] of the values `a[i] * b[i] + c[i]`: the masked values are opened
/// from the local products, in the round that would share the products.
pub fn decompose_products_binary<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    c: &[ShamirShare<F>],
    num_bits: usize,
    edabits: &mut EdaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Selection> {
    eyre::ensure!(
        a.len() == c.len() && b.len() == c.len(),
        "decompose_products: length mismatch ({}, {}, {})",
        a.len(),
        b.len(),
        c.len()
    );
    decompose_binary_of(Input::Products(a, b, c), num_bits, edabits, net, state)
}

/// Selects the bits, opens them under daBits and returns them per value.
fn select_to_field<F: PrimeField, N: Network>(
    selection: Selection,
    count: usize,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<ShamirShare<F>>>> {
    let (masks, field_half) = dabits.take(selection.len(), net, state)?;
    let num_bits = selection.num_bits;
    let opened = selection.open_masked(&masks, net, state.dealing())?;
    let bits = unmask(&opened, &field_half);
    Ok(match num_bits {
        0 => vec![vec![]; count],
        num_bits => bits.chunks(num_bits).map(<[_]>::to_vec).collect(),
    })
}

/// The `num_bits` low bits, least significant first, of the canonical representative of
/// every value, of a field of any modulus `p`. With an edaBit `r` per value:
///
/// 1. `c = x + r mod p` is opened; `r` is uniform in the field, so `c` hides `x`
///    perfectly. `R`, the integer whose bits are shared, is below `(t + 1) p`, so over the
///    integers `x + R = c + k p` for one `k` in `0..=t + 1`.
/// 2. The right `k` is the smallest for which `c + k p - R` has no borrow out. All `t + 2`
///    differences are computed, subtractions from a public number in `ceil(log2)` AND
///    levels of which the first two are prepared with the edaBit, and one AND per bit and
///    `k` selects.
/// 3. The selection is opened under a daBit per bit, and unmasked in the field.
///
/// Consumes an edaBit per value and a daBit per bit.
pub fn decompose<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    num_bits: usize,
    edabits: &mut EdaBits<F>,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<ShamirShare<F>>>> {
    let selection = decompose_binary(values, num_bits, edabits, net, state)?;
    select_to_field(selection, values.len(), dabits, net, state)
}

/// [`decompose`] of the values `a[i] * b[i] + c[i]`, see [`decompose_products_binary`].
#[expect(clippy::too_many_arguments)]
pub fn decompose_products<F: PrimeField, N: Network>(
    a: &[ShamirShare<F>],
    b: &[ShamirShare<F>],
    c: &[ShamirShare<F>],
    num_bits: usize,
    edabits: &mut EdaBits<F>,
    dabits: &mut DaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<ShamirShare<F>>>> {
    let selection = decompose_products_binary(a, b, c, num_bits, edabits, net, state)?;
    select_to_field(selection, c.len(), dabits, net, state)
}

/// The `num_bits` low bits of a public value as public shares over GF(2^8), least
/// significant first.
pub fn public_bits<F: PrimeField>(value: F, num_bits: usize) -> Vec<Gf256> {
    let value = value.into_bigint();
    (0..num_bits)
        .map(|i| Gf256::promote(value.get_bit(i)))
        .collect()
}

/// [`decompose`] with the bits left shared over GF(2^8), for circuits on them: an edaBit
/// per value, and one degree reduction per bit more than [`decompose_binary`].
pub fn decompose_selected_binary<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    num_bits: usize,
    edabits: &mut EdaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<Gf256>>> {
    if num_bits == 0 {
        return Ok(vec![vec![]; values.len()]);
    }
    let selection = decompose_binary(values, num_bits, edabits, net, state)?;
    selection.select(net, state.dealing())
}

/// The bits `x == 0` for every value of a field of any modulus, shared over GF(2^8).
///
/// With an edaBit `r` per value, `c = x + r mod p` is opened, which hides `x` perfectly.
/// `R`, the integer whose bits are shared, is below `(t + 1) p`, so `x` is zero if and
/// only if `R = c + k p` for one `k` in `0..=t`: an AND over the bits per candidate, of
/// which at most one holds. No borrow circuit, so fewer rounds than a decomposition.
///
/// Consumes an edaBit per value.
pub fn eq_zero_binary<F: PrimeField, N: Network>(
    values: &[ShamirShare<F>],
    edabits: &mut EdaBits<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Gf256>> {
    let count = values.len();
    if count == 0 {
        return Ok(vec![]);
    }
    let masks = edabits.take(count, net, state)?;
    let masked: Vec<ShamirShare<F>> = values
        .iter()
        .zip(&masks.values)
        .map(|(x, r)| *x + *r)
        .collect();
    let opened = arithmetic::open_vec(&masked, net, state)?;

    let candidates = state.threshold + 1;
    let width = masks.bits[0].len();
    let numbers = candidate_numbers(&opened, candidates, width / 64 + 1);
    let rows = numbers
        .iter()
        .enumerate()
        .map(|(at, number)| {
            let bit = |i: usize| Gf256::promote((number[i / 64] >> (i % 64)) & 1 == 1);
            let mask = &masks.bits[at / candidates];
            (0..width).map(|i| mask[i] + bit(i) + Gf256::ONE).collect()
        })
        .collect();
    let equal = all(rows, net, state.dealing())?;
    Ok(equal
        .chunks(candidates)
        .map(|of_value| of_value.iter().fold(Gf256::ZERO, |acc, bit| acc + *bit))
        .collect())
}
