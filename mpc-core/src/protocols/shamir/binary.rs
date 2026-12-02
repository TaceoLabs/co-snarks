//! Binary
//!
//! Shamir sharing of bits over GF(2^8), for up to 255 parties.
//!
//! A share is one byte: party `i` holds `f(i + 1)` for a polynomial `f` of degree `t`
//! over GF(2^8) with the bit at 0. XOR is the addition of the field and local; a public
//! bit is its own share. AND is the multiplication: the local products are a sharing of
//! degree `2t`, which the parties `0..=2t` turn into one of degree `t` by dealing their
//! Lagrange-weighted product (Gennaro, Rabin and Rabin, PODC 1998). One round and
//! `n - 1 - t` bytes per gate and dealer, without correlated randomness.
//!
//! On top of the gates: addition of shared numbers and subtraction of a shared number from
//! a public one, both with carries from a parallel-prefix circuit, and the sum of several
//! numbers by carry-save addition.
//!
//! The functions take the [`Dealing`] of a [`ShamirState`](super::ShamirState) of any
//! field among the same parties.

use std::ops::{Add, AddAssign, Mul, Sub};

use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Valid, Validate,
};
use mpc_net::Network;
use rand::Rng;

use super::{
    dealing::{Dealing, ShareField, interpolation_weights},
    network::ShamirNetworkExt,
};

/// Multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`.
const fn mul_slow(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// Powers of the generator 3, twice over, and the logarithms to that base.
const fn tables() -> ([u8; 510], [u8; 256]) {
    let (mut exp, mut log) = ([0u8; 510], [0u8; 256]);
    let (mut power, mut i) = (1u8, 0);
    while i < 255 {
        exp[i] = power;
        exp[i + 255] = power;
        log[power as usize] = i as u8;
        power = mul_slow(power, 3);
        i += 1;
    }
    (exp, log)
}

const TABLES: ([u8; 510], [u8; 256]) = tables();

/// An element of GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`. As a share of a bit, 0 and 1
/// are the public bits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Gf256(pub u8);

impl Gf256 {
    /// A public bit as a share.
    pub fn promote(bit: bool) -> Self {
        Self(bit as u8)
    }
}

impl Add for Gf256 {
    type Output = Self;
    #[expect(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl AddAssign for Gf256 {
    #[expect(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Sub for Gf256 {
    type Output = Self;
    #[expect(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl Mul for Gf256 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        if self.0 == 0 || rhs.0 == 0 {
            return Self(0);
        }
        Self(TABLES.0[TABLES.1[self.0 as usize] as usize + TABLES.1[rhs.0 as usize] as usize])
    }
}

impl ShareField for Gf256 {
    const MAX_PARTIES: usize = 255;
    const ZERO: Self = Self(0);
    const ONE: Self = Self(1);
    fn point(party: usize) -> Self {
        assert!(
            party < Self::MAX_PARTIES,
            "GF(2^8) has points for 255 parties"
        );
        Self(party as u8 + 1)
    }
    fn inverse(self) -> Self {
        assert!(self.0 != 0, "zero has no inverse");
        Self(TABLES.0[255 - TABLES.1[self.0 as usize] as usize])
    }
    fn sample<R: Rng>(rng: &mut R) -> Self {
        Self(rng.r#gen())
    }
    fn sample_vec<R: Rng>(rng: &mut R, len: usize) -> Vec<Self> {
        let mut bytes = vec![0u8; len];
        rng.fill_bytes(&mut bytes);
        bytes.into_iter().map(Self).collect()
    }
}

impl Valid for Gf256 {
    fn check(&self) -> Result<(), SerializationError> {
        Ok(())
    }
}

impl CanonicalSerialize for Gf256 {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        self.0.serialize_with_mode(writer, compress)
    }
    fn serialized_size(&self, compress: Compress) -> usize {
        self.0.serialized_size(compress)
    }
}

impl CanonicalDeserialize for Gf256 {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        u8::deserialize_with_mode(reader, compress, validate).map(Self)
    }
}

/// The Lagrange coefficients at 0 for the shares of `parties`.
pub fn lagrange(parties: &[usize]) -> Vec<Gf256> {
    let points: Vec<Gf256> = parties.iter().map(|party| Gf256::point(*party)).collect();
    interpolation_weights(&points, Gf256::ZERO)
}

/// Element-wise AND.
pub fn and<N: Network>(
    a: &[Gf256],
    b: &[Gf256],
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    eyre::ensure!(
        a.len() == b.len(),
        "and: length mismatch ({} != {})",
        a.len(),
        b.len()
    );
    let products: Vec<Gf256> = a.iter().zip(b).map(|(a, b)| *a * *b).collect();
    degree_reduce(&products, net, state)
}

/// Shares of degree `2t`, such as sums of products of two shares, as shares of degree
/// `t`: the parties `0..=2t` deal their Lagrange-weighted share.
pub fn degree_reduce<N: Network>(
    inputs: &[Gf256],
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    if inputs.is_empty() {
        return Ok(vec![]);
    }
    let dealers: Vec<usize> = (0..=2 * state.threshold()).collect();
    let weighted = dealers.contains(&state.id()).then(|| {
        let lambda = lagrange(&dealers)[state.id()];
        inputs.iter().map(|v| lambda * *v).collect::<Vec<_>>()
    });
    state.deal_sum(&dealers, weighted.as_deref(), inputs.len(), net)
}

/// Opens shares: every party sends its shares to the `t` parties after it and
/// reconstructs from its own and those of the `t` parties before it.
pub fn open<N: Network>(a: &[Gf256], net: &N, state: &Dealing) -> eyre::Result<Vec<Gf256>> {
    if a.is_empty() {
        return Ok(vec![]);
    }
    let (id, n, t) = (state.id(), state.num_parties(), state.threshold());
    eyre::ensure!(
        n <= Gf256::MAX_PARTIES,
        "GF(2^8) has points for 255 parties"
    );
    let holders: Vec<usize> = (0..=t).map(|step| (id + n - step) % n).collect();
    let lambda = lagrange(&holders);
    let received = net.broadcast_next(n, t + 1, a.to_vec())?;
    let mut opened = vec![Gf256::ZERO; a.len()];
    for (shares, lambda) in received.iter().zip(lambda) {
        eyre::ensure!(
            shares.len() == a.len(),
            "During execution of open in MPC: Invalid number of elements received"
        );
        for (opened, share) in opened.iter_mut().zip(shares) {
            *opened += *share * lambda;
        }
    }
    Ok(opened)
}

/// Opens `plus[j]` plus the sum of the products `a[p] * b[p]` with `slot(p) = j`, in one
/// round and without sharing the products first.
///
/// The local sums are shares of degree `2t`, which the parties `0..=2t` publish, each
/// masked with its share of a fresh random sharing of zero of degree `2t`: the additive
/// one from the streams these parties share pairwise, each summand divided by the
/// Lagrange coefficient of its party. Only the opened values are revealed.
pub fn open_sums_of_products<N: Network>(
    a: &[Gf256],
    b: &[Gf256],
    slot: impl Fn(usize) -> usize,
    plus: &[Gf256],
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    eyre::ensure!(
        a.len() == b.len(),
        "open_sums_of_products: length mismatch ({} != {})",
        a.len(),
        b.len()
    );
    if plus.is_empty() {
        return Ok(vec![]);
    }
    let (id, n, t) = (state.id(), state.num_parties(), state.threshold());
    let holders: Vec<usize> = (0..=2 * t).collect();
    let lambda = lagrange(&holders);
    let mut opened = vec![Gf256::ZERO; plus.len()];
    if let Some(zero) = state.additive_zero::<Gf256>(&holders, plus.len())? {
        let unweight = lambda[id].inverse();
        let mut share: Vec<Gf256> = plus
            .iter()
            .zip(zero)
            .map(|(plus, zero)| *plus + unweight * zero)
            .collect();
        for (p, (a, b)) in a.iter().zip(b).enumerate() {
            let slot = slot(p);
            eyre::ensure!(slot < share.len(), "product {p} has no slot");
            share[slot] += *a * *b;
        }
        for other in (0..n).filter(|other| *other != id) {
            net.send_many(other, &share)?;
        }
        for (opened, share) in opened.iter_mut().zip(share) {
            *opened += share * lambda[id];
        }
    }
    for holder in holders.into_iter().filter(|holder| *holder != id) {
        let shares = net.recv_many::<Gf256>(holder)?;
        eyre::ensure!(
            shares.len() == opened.len(),
            "party {holder} sent a wrong number of shares"
        );
        for (opened, share) in opened.iter_mut().zip(shares) {
            *opened += share * lambda[holder];
        }
    }
    Ok(opened)
}

/// The carries of `chains` ripple chains of `width` bits, in `ceil(log2(width))` AND
/// levels: bit `i` of a chain generates a carry (`generate[chain * width + i]`) or passes
/// the incoming one on (`propagate`), never both. Element `chain * width + i` of the
/// result is the carry out of bit `i` for no carry into bit 0.
pub fn carries<N: Network>(
    generate: Vec<Gf256>,
    propagate: Vec<Gf256>,
    chains: usize,
    width: usize,
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    carries_from(generate, propagate, chains, width, 0, net, state)
}

/// [`carries`] from level `first_level` on, for inputs that hold the prefixes within
/// blocks of `2^first_level` bits already.
pub fn carries_from<N: Network>(
    mut generate: Vec<Gf256>,
    mut propagate: Vec<Gf256>,
    chains: usize,
    width: usize,
    first_level: usize,
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    eyre::ensure!(
        generate.len() == chains * width && propagate.len() == chains * width,
        "carries: {chains} chains of {width} bits expected"
    );
    // Sklansky's prefix network: at each level, the upper half of every block of
    // 2^(level + 1) bits absorbs the prefix of the lower half.
    let mut level = first_level;
    while 1 << level < width {
        let upper = (0..width).filter(|i| (i >> level) & 1 == 1);
        // (position, last position of the lower half, whether the block is the first)
        let steps: Vec<(usize, usize, bool)> = (0..chains)
            .flat_map(|chain| {
                upper.clone().map(move |i| {
                    let lower = ((i >> level) << level) - 1;
                    (
                        chain * width + i,
                        chain * width + lower,
                        i >> (level + 1) == 0,
                    )
                })
            })
            .collect();
        // g <- g xor p g', and p <- p p' unless the prefix is complete.
        let (mut lhs, mut rhs) = (vec![], vec![]);
        for (at, lower, _) in &steps {
            lhs.push(propagate[*at]);
            rhs.push(generate[*lower]);
        }
        for (at, lower, _) in steps.iter().filter(|(_, _, first)| !first) {
            lhs.push(propagate[*at]);
            rhs.push(propagate[*lower]);
        }
        let products = and(&lhs, &rhs, net, state)?;
        let (to_generate, to_propagate) = products.split_at(steps.len());
        for ((at, _, _), product) in steps.iter().zip(to_generate) {
            generate[*at] += *product;
        }
        let rest = steps.iter().filter(|(_, _, first)| !first);
        for ((at, _, _), product) in rest.zip(to_propagate) {
            propagate[*at] = *product;
        }
        level += 1;
    }
    Ok(generate)
}

/// The carry out of the top bit of each chain of [`carries`], and nothing else: the pairs
/// of generate and propagate are combined in a tree, with two ANDs per pair of neighbours
/// and one for the pair that holds bit 0, whose propagate nothing uses. The same
/// `ceil(log2(width))` AND levels as [`carries`], but about `2 * width` ANDs per chain, not
/// `width` per level. Zero for chains of no bits.
pub fn carry_out<N: Network>(
    mut generate: Vec<Gf256>,
    mut propagate: Vec<Gf256>,
    chains: usize,
    width: usize,
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    eyre::ensure!(
        generate.len() == chains * width && propagate.len() == chains * width,
        "carry_out: {chains} chains of {width} bits expected"
    );
    if width == 0 {
        return Ok(vec![Gf256::ZERO; chains]);
    }
    let mut width = width;
    while width > 1 {
        // Node `j` of the next level combines the nodes `2 j` (lower) and `2 j + 1`; a
        // last node without a neighbour moves up as it is.
        let pairs = width / 2;
        let next_width = width - pairs;
        let (mut lhs, mut rhs) = (vec![], vec![]);
        for chain in 0..chains {
            for pair in 0..pairs {
                let lower = chain * width + 2 * pair;
                lhs.push(propagate[lower + 1]);
                rhs.push(generate[lower]);
            }
        }
        for chain in 0..chains {
            for pair in 1..pairs {
                let lower = chain * width + 2 * pair;
                lhs.push(propagate[lower + 1]);
                rhs.push(propagate[lower]);
            }
        }
        let products = and(&lhs, &rhs, net, state)?;
        let (to_generate, to_propagate) = products.split_at(chains * pairs);
        let mut to_propagate = to_propagate.iter();
        let mut next_generate = Vec::with_capacity(chains * next_width);
        let mut next_propagate = Vec::with_capacity(chains * next_width);
        for chain in 0..chains {
            for pair in 0..pairs {
                let upper = chain * width + 2 * pair + 1;
                // g <- g xor p g' of the lower node, and p <- p p'
                next_generate.push(generate[upper] + to_generate[chain * pairs + pair]);
                next_propagate.push(match pair {
                    0 => Gf256::ZERO,
                    _ => *to_propagate.next().expect("one per pair above the first"),
                });
            }
            if width % 2 == 1 {
                let last = chain * width + width - 1;
                next_generate.push(generate[last]);
                next_propagate.push(propagate[last]);
            }
        }
        (generate, propagate, width) = (next_generate, next_propagate, next_width);
    }
    Ok(generate)
}

/// The sums `a[v] + b[v]` of numbers given by their bits, least significant first: one
/// bit more than the summands, which must have the same width for all `v`.
pub fn add<N: Network>(
    a: &[Vec<Gf256>],
    b: &[Vec<Gf256>],
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Vec<Gf256>>> {
    eyre::ensure!(a.len() == b.len(), "add: one summand per number");
    let width = a.first().map_or(0, Vec::len);
    eyre::ensure!(
        a.iter().chain(b).all(|bits| bits.len() == width),
        "add: summands of unequal widths"
    );
    if width == 0 {
        return Ok(vec![vec![Gf256::ZERO]; a.len()]);
    }
    let (flat_a, flat_b) = (a.concat(), b.concat());
    let generate = and(&flat_a, &flat_b, net, state)?;
    let propagate: Vec<Gf256> = flat_a.iter().zip(&flat_b).map(|(a, b)| *a + *b).collect();
    let carries = carries(generate, propagate.clone(), a.len(), width, net, state)?;
    Ok((0..a.len())
        .map(|v| {
            let at = v * width;
            let mut sum = vec![propagate[at]];
            sum.extend((1..width).map(|i| propagate[at + i] + carries[at + i - 1]));
            sum.push(carries[at + width - 1]);
            sum
        })
        .collect())
}

/// The sums modulo `2^width` of several numbers given by their bits, least significant
/// first: element `v` of the result is the sum of `summands[s][v]` over `s`. Numbers
/// shorter than `width` are extended with zeros, longer ones cut.
///
/// Three summands become two in one AND level, by carry-save addition: bit by bit their
/// XOR, and their majority one position higher, which is one AND per bit. One adder
/// ([`add`]) remains for the last two, so `k` summands take `k - 2` carry-save steps and
/// one adder, not `k - 1` adders.
pub fn sum<N: Network>(
    summands: Vec<Vec<Vec<Gf256>>>,
    width: usize,
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Vec<Gf256>>> {
    let count = summands.first().map_or(0, Vec::len);
    eyre::ensure!(
        !summands.is_empty() && summands.iter().all(|numbers| numbers.len() == count),
        "sum: every summand needs the same number of numbers, and there must be one"
    );
    if width == 0 {
        return Ok(vec![vec![]; count]);
    }
    // Per summand its numbers, one after the other at `width` bits each, and how many of
    // the low bits can be set: the gates run over those only.
    let mut summands: Vec<(usize, Vec<Gf256>)> = summands
        .into_iter()
        .map(|numbers| {
            let used = numbers.iter().map(Vec::len).max().unwrap_or(0).min(width);
            let fit = |mut number: Vec<Gf256>| {
                number.resize(width, Gf256::ZERO);
                number
            };
            (used, numbers.into_iter().flat_map(fit).collect())
        })
        .collect();
    while summands.len() > 2 {
        let (triples, rest) = summands.as_chunks::<3>();
        let used = |[a, b, c]: &[(usize, Vec<Gf256>); 3]| a.0.max(b.0).max(c.0);
        // Bit by bit `x xor y` of the low bits of two summands of a triple.
        let xor = |x: &[Gf256], y: &[Gf256], used: usize| -> Vec<Gf256> {
            let numbers = x.chunks(width).zip(y.chunks(width));
            numbers
                .flat_map(|(x, y)| x[..used].iter().zip(&y[..used]).map(|(x, y)| *x + *y))
                .collect()
        };
        // The majority of a, b and c is a xor (a xor b)(a xor c).
        let lhs: Vec<Vec<Gf256>> = triples
            .iter()
            .map(|triple| xor(&triple[0].1, &triple[1].1, used(triple)))
            .collect();
        let rhs: Vec<Vec<Gf256>> = triples
            .iter()
            .map(|triple| xor(&triple[0].1, &triple[2].1, used(triple)))
            .collect();
        let products = and(&lhs.concat(), &rhs.concat(), net, state)?;
        let mut products = products.iter();
        let mut next = Vec::with_capacity(triples.len() * 2 + rest.len());
        for (triple, a_xor_b) in triples.iter().zip(&lhs) {
            let used = used(triple);
            let ([a, _, c], mut a_xor_b) = (triple, a_xor_b.iter());
            let (mut xors, mut carries) = (vec![], vec![]);
            for (a, c) in a.1.chunks(width).zip(c.1.chunks(width)) {
                // The carries move up by one position; one beyond the width is dropped.
                carries.push(Gf256::ZERO);
                for (a, c) in a[..used].iter().zip(&c[..used]) {
                    xors.push(*a_xor_b.next().expect("one per bit") + *c);
                    carries.push(*a + *products.next().expect("one per bit"));
                }
                xors.resize(xors.len() + width - used, Gf256::ZERO);
                carries.resize(carries.len() + width - used, Gf256::ZERO);
                carries.truncate(xors.len());
            }
            next.push((used, xors));
            next.push(((used + 1).min(width), carries));
        }
        next.extend(rest.iter().cloned());
        summands = next;
    }
    let numbers = |flat: &[Gf256], used: usize| -> Vec<Vec<Gf256>> {
        flat.chunks(width).map(|n| n[..used].to_vec()).collect()
    };
    let (used_last, last) = summands.pop().expect("at least one summand");
    let Some((used_first, first)) = summands.pop() else {
        return Ok(numbers(&last, width));
    };
    let used = used_first.max(used_last);
    let mut sums = add(&numbers(&first, used), &numbers(&last, used), net, state)?;
    sums.iter_mut()
        .for_each(|sum| sum.resize(width, Gf256::ZERO));
    Ok(sums)
}

/// Generate and propagate of the borrow chains of `C - r[chain]` over `width` bits: the
/// borrow out of bit `i` is `r_i` or the incoming borrow if `C_i` is 0, and `r_i` and the
/// incoming borrow otherwise.
fn borrow_terms(
    operand: &impl Fn(usize, usize) -> bool,
    r: &[Vec<Gf256>],
    width: usize,
) -> (Vec<Gf256>, Vec<Gf256>) {
    let (mut generate, mut propagate) = (vec![], vec![]);
    for (chain, bits) in r.iter().enumerate() {
        for (i, bit) in bits[..width].iter().enumerate() {
            let (g, p) = match operand(chain, i) {
                false => (*bit, *bit + Gf256::ONE),
                true => (Gf256::ZERO, *bit),
            };
            generate.push(g);
            propagate.push(p);
        }
    }
    (generate, propagate)
}

/// The differences `C - r[chain]` of public numbers `C` and shared numbers over `width`
/// bits, least significant first, and the borrow out of the top bit, which is `C < r`.
/// `operand(chain, i)` is bit `i` of `C`; `r[chain]` holds at least `width` bits.
pub fn subtract_from_public<N: Network>(
    operand: impl Fn(usize, usize) -> bool,
    r: &[Vec<Gf256>],
    width: usize,
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<(Vec<Vec<Gf256>>, Vec<Gf256>)> {
    eyre::ensure!(
        width > 0 && r.iter().all(|bits| bits.len() >= width),
        "subtract_from_public: the subtrahends have fewer than {width} bits"
    );
    let (generate, propagate) = borrow_terms(&operand, r, width);
    let borrows = carries(generate, propagate, r.len(), width, net, state)?;
    let differences = (0..r.len())
        .map(|chain| {
            let at = chain * width;
            (0..width)
                .map(|i| {
                    let incoming = match i {
                        0 => Gf256::ZERO,
                        _ => borrows[at + i - 1],
                    };
                    Gf256::promote(operand(chain, i)) + r[chain][i] + incoming
                })
                .collect()
        })
        .collect();
    let out = (0..r.len()).map(|chain| borrows[chain * width + width - 1]);
    Ok((differences, out.collect()))
}

/// The bits `a[v] < b[v]` of numbers given by their bits, least significant first and of
/// the same width: the borrow out of `a[v] - b[v]`. One AND level more than [`carry_out`].
/// A public number is given by its bits as public shares.
pub fn less_than<N: Network>(
    a: &[Vec<Gf256>],
    b: &[Vec<Gf256>],
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    eyre::ensure!(a.len() == b.len(), "less_than: one number per side");
    let width = a.first().map_or(0, Vec::len);
    eyre::ensure!(
        a.iter().chain(b).all(|bits| bits.len() == width),
        "less_than: numbers of unequal widths"
    );
    if width == 0 {
        return Ok(vec![Gf256::ZERO; a.len()]);
    }
    // A borrow is generated where the bit of a is 0 and that of b is 1, and passed on
    // where the bits are equal.
    let (flat_a, flat_b) = (a.concat(), b.concat());
    let not_a: Vec<Gf256> = flat_a.iter().map(|a| *a + Gf256::ONE).collect();
    let generate = and(&not_a, &flat_b, net, state)?;
    let propagate = not_a.iter().zip(&flat_b).map(|(a, b)| *a + *b).collect();
    carry_out(generate, propagate, a.len(), width, net, state)
}

/// [`less_than`] for public numbers on the right: the bits `a[v] < b[v]`, where
/// `operand(v, i)` is bit `i` of `b[v]`, which must fit the width of `a[v]`. The AND
/// level which [`less_than`] has more than [`carry_out`] is local here.
pub fn less_than_public<N: Network>(
    a: &[Vec<Gf256>],
    operand: impl Fn(usize, usize) -> bool,
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    let width = a.first().map_or(0, Vec::len);
    eyre::ensure!(
        a.iter().all(|bits| bits.len() == width),
        "less_than_public: numbers of unequal widths"
    );
    if width == 0 {
        return Ok(vec![Gf256::ZERO; a.len()]);
    }
    // A borrow is generated where the bit of a is 0 and that of b is 1, and passed on
    // where the bits are equal.
    let (mut generate, mut propagate) = (vec![], vec![]);
    for (v, bits) in a.iter().enumerate() {
        for (i, bit) in bits.iter().enumerate() {
            let not_bit = *bit + Gf256::ONE;
            let (g, p) = match operand(v, i) {
                false => (Gf256::ZERO, not_bit),
                true => (not_bit, *bit),
            };
            generate.push(g);
            propagate.push(p);
        }
    }
    carry_out(generate, propagate, a.len(), width, net, state)
}

/// [`less_than_public`] with the sides exchanged: the bits `a[v] > b[v]` for public
/// numbers `b[v]`: the borrow out of `b[v] - a[v]`, see [`subtract_from_public`], of which
/// only the last is computed ([`carry_out`]).
pub fn greater_than_public<N: Network>(
    a: &[Vec<Gf256>],
    operand: impl Fn(usize, usize) -> bool,
    net: &N,
    state: &mut Dealing,
) -> eyre::Result<Vec<Gf256>> {
    let width = a.first().map_or(0, Vec::len);
    eyre::ensure!(
        a.iter().all(|bits| bits.len() == width),
        "greater_than_public: numbers of unequal widths"
    );
    if width == 0 {
        return Ok(vec![Gf256::ZERO; a.len()]);
    }
    let (generate, propagate) = borrow_terms(&operand, a, width);
    carry_out(generate, propagate, a.len(), width, net, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_arithmetic() {
        // The example of FIPS 197: {57} x {83} = {c1}.
        assert_eq!(Gf256(0x57) * Gf256(0x83), Gf256(0xc1));
        for a in 1..=255u8 {
            assert_eq!(Gf256(a) * Gf256(a).inverse(), Gf256::ONE);
            assert_eq!((Gf256(a) * Gf256(0x53)).0, mul_slow(a, 0x53));
        }
    }

    #[test]
    fn weights_interpolate() {
        // f(x) = 0x17 + 0x2a x + 0x99 x^2 from its values at 1, 2, 3.
        let f = |x: Gf256| Gf256(0x17) + Gf256(0x2a) * x + Gf256(0x99) * x * x;
        let points = [Gf256(1), Gf256(2), Gf256(3)];
        for at in [0u8, 7, 200].map(Gf256) {
            let w = interpolation_weights(&points, at);
            let value = points
                .iter()
                .zip(&w)
                .fold(Gf256::ZERO, |acc, (x, w)| acc + f(*x) * *w);
            assert_eq!(value, f(at));
        }
    }
}
