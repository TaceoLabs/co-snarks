//! Sort
//!
//! A radix sort by shared permutations on Shamir shares (Asharov et al., ePrint
//! 2019/695): a shared permutation is opened under a fresh random shuffle
//! ([`super::shuffle`]), which reveals nothing about it, and then applied as a public
//! permutation of the shuffled rows.
//!
//! - **The sort returns the permutation** ([`sort_permutation`]), which is then applied,
//!   or its inverse, to rows of any number of columns and fields with one opening
//!   ([`open_permutation`], [`Opened`]).
//! - **Positions and bits may live in a small field.** A position needs a few bits, a bit
//!   one, so their shares can be over a field like the 31-bit [`Position`], with its own
//!   [`ShamirState`]. Only the rows that a permutation moves are shares over their fields.
//! - **A round sorts by a digit of up to four key bits**, by counting: with the one-hot
//!   vector of the digit of an element, its destination is the inner product of that
//!   vector with, per digit value, the number of elements with a smaller digit plus the
//!   number of earlier elements with the same digit. Both counts are sums of one-hot
//!   entries, so the destination costs the one-hot vector and one degree reduction.
//! - **Several arrays are sorted in the same rounds**, as segments of the rows.
//!
//! In a sort by several digits, one opening of the permutation so far serves two steps:
//! moving the next digit, and chaining the permutation of that digit. The argument for
//! this, semi-honest and not a simulation proof: the only opened value which depends on
//! the shuffle is the permutation under it, once, and every value a party receives in a
//! shuffle is masked by fresh stream output or is a share of a fresh sharing.

use std::ops::Range;

use ark_ff::PrimeField;
use mpc_net::Network;

use super::{
    ShamirPrimeFieldShare, ShamirState, arithmetic,
    dealing::Dealing,
    network::ShamirNetworkExt,
    shuffle::{Rows, Shuffle, ShuffleState, Shuffled},
};

type ShamirShare<F> = ShamirPrimeFieldShare<F>;

/// A field for bits, counters and positions of up to `2^31 - 2` rows: the integers modulo
/// `2^31 - 1`.
#[derive(ark_ff::MontConfig)]
#[modulus = "2147483647"]
#[generator = "7"]
pub struct PositionConfig;
/// See [`PositionConfig`].
pub type Position = ark_ff::Fp64<ark_ff::MontBackend<PositionConfig, 1>>;

/// The widest digit of a round. A key is split into as few digits as that allows, of even
/// widths: ten bits into 4, 3 and 3, not into 3, 3, 3 and 1, where the last round would
/// pay its shuffles for one bit.
const MAX_DIGIT_BITS: usize = 4;

/// The widths of the digits for a key of `bits` bits, least significant first.
fn digit_widths(bits: usize) -> Vec<usize> {
    let rounds = bits.div_ceil(MAX_DIGIT_BITS).max(1);
    (0..rounds)
        .map(|round| bits / rounds + (round < bits % rounds) as usize)
        .collect()
}

/// A shared permutation `rho` prepared for application: opened under a random shuffle.
/// It may move any number of rows.
pub struct Opened {
    shuffle: Shuffle,
    /// `rho` of the row that the shuffle moves to position `j`.
    targets: Vec<usize>,
}

/// Opens the shared permutation `rho`, the destination of every row counted from 0, under
/// a fresh random shuffle, to apply it to rows. `rows` travel with it in the same shuffle
/// and are moved as by [`Opened::apply_inverse`].
///
/// Fails if `rho` is not a permutation; its values behind the shuffle are open by then.
pub fn open_permutation<P: PrimeField, N: Network>(
    rho: &[ShamirShare<P>],
    rows: &mut [&mut (dyn Shuffled<N> + '_)],
    shuffles: &mut ShuffleState,
    net: &N,
    state: &mut ShamirState<P>,
) -> eyre::Result<Opened> {
    let len = rho.len();
    let shuffle = shuffles.random_permutation(len);
    let mut shuffled = Rows::new(ShamirShare::convert_slice(rho).to_vec(), 1);
    {
        let mut all: Vec<&mut (dyn Shuffled<N> + '_)> = vec![&mut shuffled];
        all.extend(rows.iter_mut().map(|rows| &mut **rows));
        shuffles.shuffle_many(&shuffle, &mut all, false, net, state.dealing())?;
    }
    let shuffled = ShamirShare::convert_vec_rev(shuffled.into_cells());
    let opened = arithmetic::open_vec(&shuffled, net, state)?;
    let mut seen = vec![false; len];
    let targets = opened
        .iter()
        .map(|target| {
            let limbs = target.into_bigint();
            let limbs = limbs.as_ref();
            let index = limbs[0] as usize;
            eyre::ensure!(
                limbs[1..].iter().all(|limb| *limb == 0)
                    && index < len
                    && !std::mem::replace(&mut seen[index], true),
                "open_permutation: not a permutation"
            );
            Ok(index)
        })
        .collect::<eyre::Result<Vec<usize>>>()?;
    rows.iter_mut()
        .for_each(|rows| rows.reorder(&targets, true));
    Ok(Opened { shuffle, targets })
}

impl Opened {
    /// Replaces the rows with fresh shares of them, moved to their destinations: row `i`
    /// goes to position `rho[i]`.
    pub fn apply_inverse<N: Network>(
        &self,
        rows: &mut [&mut (dyn Shuffled<N> + '_)],
        shuffles: &ShuffleState,
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()> {
        shuffles.shuffle_many(&self.shuffle, rows, false, net, dealing)?;
        rows.iter_mut()
            .for_each(|rows| rows.reorder(&self.targets, true));
        Ok(())
    }

    /// Replaces the rows with fresh shares of them, taken from their destinations: row
    /// `i` of the result is the row at position `rho[i]`. This undoes
    /// [`Self::apply_inverse`], and chains permutations: applied to a permutation `sigma`
    /// it gives `sigma[rho[i]]`.
    pub fn apply<N: Network>(
        &self,
        rows: &mut [&mut (dyn Shuffled<N> + '_)],
        shuffles: &ShuffleState,
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()> {
        for rows in rows.iter_mut() {
            let len = rows.num_rows()?;
            eyre::ensure!(
                len == self.targets.len(),
                "apply: {len} rows for a permutation of {}",
                self.targets.len()
            );
            rows.reorder(&self.targets, false);
        }
        shuffles.shuffle_many(&self.shuffle, rows, true, net, dealing)
    }
}

/// Per element the one-hot vector of the number which its bits, least significant first,
/// make up: `2^width` shares for `width > 0` bits, the same for all elements. One round
/// per bit after the first, and `2^width - width - 1` multiplications per element.
pub fn one_hot<F: PrimeField, N: Network>(
    bits: &[Vec<ShamirShare<F>>],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<ShamirShare<F>>>> {
    let width = bits.first().map_or(0, Vec::len);
    eyre::ensure!(
        bits.iter().all(|bits| bits.len() == width) && (bits.is_empty() || width > 0),
        "one_hot: every element needs the same number of bits, and at least one"
    );
    let one = F::one();
    let mut vectors: Vec<Vec<ShamirShare<F>>> = bits
        .iter()
        .map(|b| vec![arithmetic::add_public(-b[0], one), b[0]])
        .collect();
    for next in 1..width {
        // Every entry but the last times the next bit; the entries sum to 1, so their
        // products with the bit sum to the bit.
        let len = (1 << next) - 1;
        let lhs: Vec<_> = vectors.iter().flat_map(|v| &v[..len]).copied().collect();
        let rhs: Vec<_> = bits.iter().flat_map(|b| vec![b[next]; len]).collect();
        let products = arithmetic::mul_vec(&lhs, &rhs, net, state)?;
        for ((vector, products), bits) in vectors.iter_mut().zip(products.chunks(len)).zip(bits) {
            let mut high = products.to_vec();
            high.push(products.iter().fold(bits[next], |acc, p| acc - *p));
            for (entry, high) in vector.iter_mut().zip(&high) {
                *entry -= *high;
            }
            vector.extend(high);
        }
    }
    Ok(vectors)
}

/// The stable permutation that sorts each segment of the elements by a digit given as
/// shares of its bits: `bits[i]` holds bit `i`, least significant first, of every element.
/// The segments must follow each other and cover the elements. The result is the
/// destination of every element, counted from 0.
pub fn digit_permutation<P: PrimeField, N: Network>(
    bits: &[Vec<ShamirShare<P>>],
    segments: &[Range<usize>],
    net: &N,
    state: &mut ShamirState<P>,
) -> eyre::Result<Vec<ShamirShare<P>>> {
    let len = bits.first().map_or(0, Vec::len);
    eyre::ensure!(
        !bits.is_empty() && bits.iter().all(|column| column.len() == len),
        "digit_permutation: a digit needs bits, of every element"
    );
    let ends = segments.iter().try_fold(0, |end, segment| {
        (segment.start == end && segment.end >= end).then_some(segment.end)
    });
    eyre::ensure!(
        ends == Some(len),
        "digit_permutation: the segments do not cover the elements"
    );
    let per_element: Vec<Vec<ShamirShare<P>>> = (0..len)
        .map(|i| bits.iter().map(|column| column[i]).collect())
        .collect();
    let one_hot = one_hot(&per_element, net, state)?;
    let digits = 1 << bits.len();

    let mut destinations = Vec::with_capacity(len);
    for segment in segments {
        let one_hot = &one_hot[segment.clone()];
        // Per digit value, where its elements start: behind the earlier segments and the
        // elements with a smaller digit.
        let mut next = Vec::with_capacity(digits);
        let mut before = arithmetic::promote_to_trivial_share(P::from(segment.start as u64));
        for digit in 0..digits {
            next.push(before);
            before = one_hot.iter().fold(before, |acc, e| acc + e[digit]);
        }
        // An element goes to the start of its digit value plus the number of earlier
        // elements with that value: the sum of the products is a share of degree 2t.
        for element in one_hot {
            let products = element.iter().zip(&next);
            destinations.push(products.map(|(e, at)| e.a * at.a).sum());
            for (at, e) in next.iter_mut().zip(element) {
                *at += *e;
            }
        }
    }
    net.degree_reduce_many(state, destinations)
}

/// The stable permutation that sorts each segment of the elements by a key given as shares
/// of its bits: `bits[i]` holds bit `i`, least significant first, of every element. The
/// segments must follow each other and cover the elements. The result is the destination
/// of every element, counted from 0; [`open_permutation`] applies it.
///
/// One round of [`digit_permutation`] per digit of up to four bits, and two shuffles of
/// positions between the rounds. The field `P` must be larger than the number of elements.
pub fn sort_permutation<P: PrimeField, N: Network>(
    bits: &[Vec<ShamirShare<P>>],
    segments: &[Range<usize>],
    shuffles: &mut ShuffleState,
    net: &N,
    state: &mut ShamirState<P>,
) -> eyre::Result<Vec<ShamirShare<P>>> {
    eyre::ensure!(!bits.is_empty(), "sort_permutation: a key of no bits");
    let len = bits[0].len();
    eyre::ensure!(
        P::MODULUS_BIT_SIZE > usize::BITS || len < P::MODULUS.as_ref()[0] as usize,
        "sort_permutation: the field is too small for {len} positions"
    );
    let mut rest = bits;
    let mut digits = digit_widths(bits.len()).into_iter().map(|width| {
        let digit;
        (digit, rest) = rest.split_at(width);
        digit
    });
    let first = digits.next().expect("at least one digit");
    let mut rho = digit_permutation(first, segments, net, state)?;
    for digit in digits {
        // Sort the next digit by the lower ones, sort by it, and chain the two. Both
        // steps go through `rho`, so one opening of it serves them.
        let width = digit.len();
        let rows = (0..len).flat_map(|i| digit.iter().map(move |column| column[i].a));
        let mut rows = Rows::new(rows.collect(), width);
        let opened = open_permutation(&rho, &mut [&mut rows], shuffles, net, state)?;
        let sorted = ShamirShare::convert_vec_rev(rows.into_cells());
        let sorted: Vec<Vec<ShamirShare<P>>> = (0..width)
            .map(|c| sorted.iter().skip(c).step_by(width).copied().collect())
            .collect();
        let step = digit_permutation(&sorted, segments, net, state)?;
        let mut step = Rows::new(ShamirShare::convert_vec(step), 1);
        opened.apply(&mut [&mut step], shuffles, net, state.dealing())?;
        rho = ShamirShare::convert_vec_rev(step.into_cells());
    }
    Ok(rho)
}

#[cfg(test)]
mod tests {
    #[test]
    fn digits_are_few_and_even() {
        assert_eq!(super::digit_widths(1), [1]);
        assert_eq!(super::digit_widths(4), [4]);
        assert_eq!(super::digit_widths(5), [3, 2]);
        assert_eq!(super::digit_widths(10), [4, 3, 3]);
    }
}
