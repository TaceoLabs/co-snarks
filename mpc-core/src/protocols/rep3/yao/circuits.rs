// Parts of this file are adapted from swanky (https://github.com/GaloisInc/swanky),
// rev 5ff648457218b74da9d8323b7ca47166ff5be4b3. Copyright © 2019-2022 Galois, Inc.
// Licensed under the MIT license, see THIRD_PARTY_NOTICES in the mpc-core crate root.

//! Circuits
//!
//! This module contains some garbled circuit implementations.

use super::bristol_fashion::BristolFashionEvaluator;
use super::fancy::{BinaryBundle, Fancy, FancyBinary, GcError};
use crate::protocols::rep3::yao::{GCUtils, bristol_fashion::BristolFashionCircuit};
use crate::uint::FieldUint;
use ark_ff::One;
use core::panic;
use itertools::izip;
use num_traits::WrappingSub;
use std::sync::LazyLock;

/// The SHA-256 compression function as Bristol fashion circuit, parsed once on first use.
static SHA256_CIRCUIT: LazyLock<BristolFashionCircuit> = LazyLock::new(|| {
    BristolFashionCircuit::from_reader(
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/protocols/rep3/yao/bristol_fashion/circuit_files/sha256.txt"
        ))
        .as_bytes(),
    )
    .expect("sha256 circuit works")
});

/// AES-128 (with key expansion) as Bristol fashion circuit, parsed once on first use.
static AES128_CIRCUIT: LazyLock<BristolFashionCircuit> = LazyLock::new(|| {
    BristolFashionCircuit::from_reader(
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/protocols/rep3/yao/bristol_fashion/circuit_files/aes_128.txt"
        ))
        .as_bytes(),
    )
    .expect("aes128 circuit works")
});

/// A binary gate of a garbled circuit, such as XOR or AND.
type Gate<G> =
    fn(&mut G, &<G as Fancy>::Item, &<G as Fancy>::Item) -> Result<<G as Fancy>::Item, GcError>;

/// Splits `bits` into consecutive slices of the given sizes.
fn split_by_sizes<'a, T>(bits: &'a [T], sizes: &'a [u32]) -> impl Iterator<Item = &'a [T]> {
    sizes.iter().scan(0, move |offset, &size| {
        let start = *offset;
        *offset += size as usize;
        Some(&bits[start..*offset])
    })
}

/// This trait allows to lazily initialize the constants 0 and 1 for the garbled circuit, such that these constants are only send at most once each.
pub trait FancyBinaryConstant: FancyBinary {
    /// Takes an already initialized constant 0 or adds it to the garbled circuit if not yet present
    fn const_zero(&mut self) -> Result<Self::Item, GcError>;

    /// Takes an already initialized constant 1 or adds it to the garbled circuit if not yet present
    fn const_one(&mut self) -> Result<Self::Item, GcError>;
}

impl<G: FancyBinary + FancyBinaryConstant> BristolFashionEvaluator for G {
    type WireValue = G::Item;
    type Error = GcError;

    fn constant(&mut self, input: bool) -> Result<G::Item, GcError> {
        if input {
            self.const_one()
        } else {
            self.const_zero()
        }
    }

    fn inv(&mut self, input: &G::Item) -> Result<G::Item, GcError> {
        FancyBinary::negate(self, input)
    }

    fn xor(&mut self, input1: &G::Item, input2: &G::Item) -> Result<G::Item, GcError> {
        FancyBinary::xor(self, input1, input2)
    }

    fn and(&mut self, input1: &G::Item, input2: &G::Item) -> Result<G::Item, GcError> {
        FancyBinary::and(self, input1, input2)
    }
}

/// An enum used for using the right table in the garbled circuit implementation of SHA256.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SHA256Table {
    /// Picks the CHOOSE_NORMALIZATION_TABLE (see plookup.rs)
    Choose,
    /// Picks the MAJORITY_NORMALIZATION_TABLE (see plookup.rs)
    Majority,
    /// Picks the WITNESS_EXTENSION_NORMALIZATION_TABLE (see plookup.rs)
    WitnessExtension,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ReturnType {
    BinaryAsArithmetic,
    Arithmetic,
}

/// This struct contains some predefined garbled circuits.
pub struct GarbledCircuits {}

impl GarbledCircuits {
    fn constant_bundle_from_u32<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        c: u32,
        size: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        Self::constant_bundle_from_usize(g, c as usize, size)
    }

    fn constant_bundle_from_usize<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        c: usize,
        size: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let mut result = Vec::with_capacity(size);

        for i in 0..size {
            let bit = (c >> i) & 1 != 0;
            if bit {
                result.push(g.const_one()?);
            } else {
                result.push(g.const_zero()?);
            }
        }

        Ok(result)
    }
    fn full_adder_const<G: FancyBinary>(
        g: &mut G,
        a: &G::Item,
        b: bool,
        c: &G::Item,
    ) -> Result<(G::Item, G::Item), GcError> {
        let (s, c) = if b {
            let z1 = g.negate(a)?;
            let s = g.xor(&z1, c)?;
            let z3 = g.xor(a, c)?;
            let z4 = g.and(&z1, &z3)?;
            let c = g.xor(&z4, a)?;
            (s, c)
        } else {
            let z1 = a;
            let s = g.xor(z1, c)?;
            let z3 = &s;
            let z4 = g.and(z1, z3)?;
            let c = g.xor(&z4, a)?;
            (s, c)
        };

        Ok((s, c))
    }

    fn half_adder<G: FancyBinary>(
        g: &mut G,
        a: &G::Item,
        b: &G::Item,
    ) -> Result<(G::Item, G::Item), GcError> {
        let s = g.xor(a, b)?;
        let c = g.and(a, b)?;
        Ok((s, c))
    }

    fn half_adder_const<G: FancyBinaryConstant>(
        g: &mut G,
        a: &G::Item,
        b: bool,
    ) -> Result<(G::Item, G::Item), GcError> {
        if b {
            Ok((g.negate(a)?, a.to_owned()))
        } else {
            Ok((a.to_owned(), g.const_zero()?))
        }
    }

    /// Full adder, just outputs carry
    fn full_adder_carry<G: FancyBinary>(
        g: &mut G,
        a: &G::Item,
        b: &G::Item,
        c: &G::Item,
    ) -> Result<G::Item, GcError> {
        let z1 = g.xor(a, b)?;
        let z3 = g.xor(a, c)?;
        let z4 = g.and(&z1, &z3)?;
        let c = g.xor(&z4, a)?;
        Ok(c)
    }

    fn full_adder<G: FancyBinary>(
        g: &mut G,
        a: &G::Item,
        b: &G::Item,
        c: &G::Item,
    ) -> Result<(G::Item, G::Item), GcError> {
        let z1 = g.xor(a, b)?;
        let s = g.xor(&z1, c)?;
        let z3 = g.xor(a, c)?;
        let z4 = g.and(&z1, &z3)?;
        let c = g.xor(&z4, a)?;
        Ok((s, c))
    }

    /// Full adder with carry in set
    fn full_adder_cin_set<G: FancyBinary>(
        g: &mut G,
        a: &G::Item,
        b: &G::Item,
    ) -> Result<(G::Item, G::Item), GcError> {
        let z1 = g.xor(a, b)?;
        let s = g.negate(&z1)?;
        let z3 = g.negate(a)?;
        let z4 = g.and(&z1, &z3)?;
        let c = g.xor(&z4, a)?;
        Ok((s, c))
    }

    /// Full adder with carry in set
    fn full_adder_const_cin_set<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        a: &G::Item,
        b: bool,
    ) -> Result<(G::Item, G::Item), GcError> {
        let (s, c) = if b {
            (a.clone(), g.const_one()?)
        } else {
            (g.negate(a)?, a.clone())
        };
        Ok((s, c))
    }

    /// Full adder with carry in set, just outputs carry
    fn full_adder_carry_cin_set<G: FancyBinary>(
        g: &mut G,
        a: &G::Item,
        b: &G::Item,
    ) -> Result<G::Item, GcError> {
        let z1 = g.xor(a, b)?;
        let z3 = g.negate(a)?;
        let z4 = g.and(&z1, &z3)?;
        let c = g.xor(&z4, a)?;
        Ok(c)
    }

    /// Adds `xs` to `ys` bit by bit, starting with the carry `c`, and returns the sum bits and the final carry. `xs` may be shorter than `ys`; its missing bits are zero.
    fn ripple_carry<G: FancyBinary>(
        g: &mut G,
        xs: &[G::Item],
        ys: &[G::Item],
        mut c: G::Item,
    ) -> Result<(Vec<G::Item>, G::Item), GcError> {
        let mut result = Vec::with_capacity(ys.len());
        for (i, y) in ys.iter().enumerate() {
            let (s, c_) = match xs.get(i) {
                Some(x) => Self::full_adder(g, x, y, &c)?,
                None => Self::half_adder(g, y, &c)?,
            };
            result.push(s);
            c = c_;
        }
        Ok((result, c))
    }

    /// Binary addition. Returns the result (of the size of `ys`) and the carry. `xs` may be shorter than `ys`; its missing bits are zero.
    fn bin_addition<G: FancyBinary>(
        g: &mut G,
        xs: &[G::Item],
        ys: &[G::Item],
    ) -> Result<(Vec<G::Item>, G::Item), GcError> {
        debug_assert!(!xs.is_empty());
        debug_assert!(xs.len() <= ys.len());
        let (s, c) = Self::half_adder(g, &xs[0], &ys[0])?;
        let (rest, c) = Self::ripple_carry(g, &xs[1..], &ys[1..], c)?;
        let mut result = Vec::with_capacity(ys.len());
        result.push(s);
        result.extend(rest);
        Ok((result, c))
    }

    /// Binary addition modulo `2^ys.len()`. Returns just the result. `xs` may be shorter than `ys`; its missing bits are zero.
    fn bin_addition_no_carry<G: FancyBinary>(
        g: &mut G,
        xs: &[G::Item],
        ys: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        debug_assert!(!xs.is_empty());
        debug_assert!(xs.len() <= ys.len());
        let n = ys.len();
        if n == 1 {
            return Ok(vec![g.xor(&xs[0], &ys[0])?]);
        }

        let mut result = Vec::with_capacity(n);
        let (s, c) = Self::half_adder(g, &xs[0], &ys[0])?;
        result.push(s);
        let xs_mid = &xs[1..xs.len().min(n - 1)];
        let (mid, c) = Self::ripple_carry(g, xs_mid, &ys[1..n - 1], c)?;
        result.extend(mid);

        // The top bit needs no carry
        let s = g.xor(&ys[n - 1], &c)?;
        let s = match xs.get(n - 1) {
            Some(x) => g.xor(x, &s)?,
            None => s,
        };
        result.push(s);
        Ok(result)
    }

    /// Binary addition. Returns just the result.
    fn bin_addition_constant_no_carry<G: FancyBinaryConstant>(
        g: &mut G,
        xs: &[G::Item],
        ys: &[bool],
    ) -> Result<Vec<G::Item>, GcError> {
        debug_assert_eq!(xs.len(), ys.len());
        if xs.len() == 1 {
            if ys[0] {
                return Ok(vec![g.negate(&xs[0])?]);
            } else {
                return Ok(vec![xs[0].clone()]);
            }
        }

        let mut result = Vec::with_capacity(xs.len());

        let (mut s, mut c) = Self::half_adder_const(g, &xs[0], ys[0])?;
        result.push(s);

        for (x, y) in xs.iter().zip(ys.iter()).take(xs.len() - 1).skip(1) {
            let res = Self::full_adder_const(g, x, *y, &c)?;
            s = res.0;
            c = res.1;
            result.push(s);
        }

        // Finally, just the xor of the full_adder
        let z1 = if *ys.last().unwrap() {
            g.negate(xs.last().unwrap())?
        } else {
            xs.last().unwrap().clone()
        };
        let s = g.xor(&z1, &c)?;
        result.push(s);

        Ok(result)
    }

    /// Binary subtraction. Returns the result (of the size of `ys`) and the carry, which is 1 if it did not underflow.
    /// I.e., calculates 2^k + x1 - x2. `xs` may be shorter than `ys`; its missing bits are zero.
    pub fn bin_subtraction<G: FancyBinary>(
        g: &mut G,
        xs: &[G::Item],
        ys: &[G::Item],
    ) -> Result<(Vec<G::Item>, G::Item), GcError> {
        debug_assert!(!xs.is_empty());
        debug_assert!(xs.len() <= ys.len());
        // Two's complement is negation + 1, we implement it by setting the carry in, so only negation is required
        let mut result = Vec::with_capacity(ys.len());
        let y0 = g.negate(&ys[0])?;
        let (s, mut c) = Self::full_adder_cin_set(g, &xs[0], &y0)?;
        result.push(s);
        for (i, y) in ys.iter().enumerate().skip(1) {
            let y = g.negate(y)?;
            let (s, c_) = match xs.get(i) {
                Some(x) => Self::full_adder(g, x, &y, &c)?,
                None => Self::half_adder(g, &y, &c)?,
            };
            result.push(s);
            c = c_;
        }
        Ok((result, c))
    }

    /// Needed for subtraction in binary division (for shared/public) where xs is (conceptually) a constant 0 bundle with only some values set and the subtrahend is a constant/public
    fn bin_subtraction_partial_by_constant<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        xs: &[G::Item],
        ys: &[bool],
    ) -> Result<(Vec<G::Item>, G::Item), GcError> {
        let mut result = Vec::with_capacity(xs.len());
        // Twos complement is negation + 1, we implement by having cin in adder = 1, so only negation is required
        let (mut s, mut c) = Self::full_adder_const_cin_set(g, &xs[0], !ys[0])?;
        result.push(s);
        for (x, y) in xs.iter().zip(ys.iter()).skip(1) {
            (s, c) = Self::full_adder_const(g, x, !y, &c)?;
            result.push(s);
        }
        for y in ys[xs.len()..].iter() {
            // FULL ADDER with a=0 (x=0)
            (s, c) = if *y {
                (c, g.const_zero()?)
            } else {
                (g.negate(&c)?, c)
            };
            result.push(s);
        }
        Ok((result, c))
    }

    /// Needed for subtraction in binary division (public/shared) where xs is (conceptually) a constant 0 bundle with only some constant/public values set
    fn bin_subtraction_partial_from_constant<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        xs: &[bool],
        ys: &[G::Item],
    ) -> Result<(Vec<G::Item>, G::Item), GcError> {
        let mut result = Vec::with_capacity(xs.len());
        // Twos complement is negation + 1, we implement by having cin in adder = 1, so only negation is required
        let y0 = g.negate(&ys[0])?;
        let (mut s, mut c) = Self::full_adder_const_cin_set(g, &y0, xs[0])?;
        result.push(s);
        for (x, y) in xs.iter().zip(ys.iter()).skip(1) {
            let y = g.negate(y)?;
            (s, c) = Self::full_adder_const(g, &y, *x, &c)?;
            result.push(s);
        }
        for y in ys[xs.len()..].iter() {
            // Full adder with x = 0
            let y = g.negate(y)?;
            (s, c) = Self::half_adder(g, &y, &c)?;
            result.push(s);
        }
        Ok((result, c))
    }

    /// Binary subtraction. Returns whether it underflowed.
    /// I.e., calculates the msb of 2^k + x1 - x2
    fn bin_subtraction_get_carry_only<G: FancyBinary>(
        g: &mut G,
        xs: &[G::Item],
        ys: &[G::Item],
    ) -> Result<G::Item, GcError> {
        debug_assert_eq!(xs.len(), ys.len());
        // Twos complement is negation + 1, we implement by having cin in adder = 1, so only negation is required

        let y0 = g.negate(&ys[0])?;
        let mut c = Self::full_adder_carry_cin_set(g, &xs[0], &y0)?;

        for (x, y) in xs.iter().zip(ys.iter()).skip(1) {
            let y = g.negate(y)?;
            c = Self::full_adder_carry(g, x, &y, &c)?;
        }

        Ok(c)
    }

    // From swanky:
    /// Binary division
    fn bin_div<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        dividend: &[G::Item],
        divisor: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        let mut acc: Vec<G::Item> = Vec::with_capacity(dividend.len());
        let mut qs: Vec<G::Item> = vec![];
        for x in dividend.iter().rev() {
            if acc.len() == dividend.len() {
                acc.pop();
            }
            acc.insert(0, x.clone());

            let (res, cout) = Self::bin_subtraction(g, &acc, divisor)?;

            acc = Self::bin_multiplex(g, &cout, &acc, &res)?;
            qs.push(cout);
        }
        qs.reverse(); // Switch back to little-endian
        Ok(qs)
    }

    /// Binary division by a public value. Returns the quotient and the remainder, both of `dividend.len()` bits.
    ///
    /// Restoring division that only works on the divisor's bit length `l`: the running remainder stays below the divisor, so it needs `l` bits (`l + 1` after shifting in the next dividend bit), and the top `l - 1` quotient bits are zero. A divisor that is a power of two costs no gates. A zero divisor yields the quotient `2^n - 1` and the dividend as remainder.
    #[expect(clippy::type_complexity)]
    fn bin_div_by_public<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        dividend: &[G::Item],
        divisor: &[bool],
    ) -> Result<(Vec<G::Item>, Vec<G::Item>), GcError> {
        let n = dividend.len();
        let zero = g.const_zero()?;
        let Some(msb) = divisor.iter().rposition(|b| *b) else {
            let one = g.const_one()?;
            return Ok((vec![one; n], dividend.to_vec()));
        };
        let l = msb + 1;
        if n < l {
            return Ok((vec![zero.clone(); n], dividend.to_vec()));
        }
        if divisor[..msb].iter().all(|b| !b) {
            let mut quotient = dividend[msb..].to_vec();
            quotient.resize(n, zero.clone());
            let mut remainder = dividend[..msb].to_vec();
            remainder.resize(n, zero);
            return Ok((quotient, remainder));
        }

        let mut divisor = divisor[..l].to_vec();
        divisor.push(false);
        let mut quotient = vec![zero.clone(); n];
        // The top l - 1 bits are below the divisor, so they are the first running remainder
        let mut acc = dividend[n - msb..].to_vec();
        let mut shifted = Vec::with_capacity(l + 1);
        for i in (0..=n - l).rev() {
            shifted.clear();
            shifted.push(dividend[i].clone());
            shifted.extend_from_slice(&acc);
            let (diff, no_underflow) =
                Self::bin_subtraction_partial_by_constant(g, &shifted, &divisor[..shifted.len()])?;
            // The new remainder is below the divisor, so its bit l is zero
            acc = Self::bin_multiplex(g, &no_underflow, &shifted[..l], &diff[..l])?;
            quotient[i] = no_underflow;
        }
        acc.resize(n, zero);
        Ok((quotient, acc))
    }

    // From swanky:
    /// Binary division of a public by a shared value
    fn bin_div_by_shared<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        dividend: &[bool],
        divisor: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        let mut acc: Vec<bool> = vec![false; divisor.len() - 1];
        let mut acc_g;
        let mut qs: Vec<G::Item> = vec![];
        acc.insert(0, *dividend.last().unwrap());

        let (res, cout) = Self::bin_subtraction_partial_from_constant(g, &acc, divisor)?;

        acc_g = Self::bin_multiplex_const(g, &cout, &acc, &res)?;
        qs.push(cout);
        for x in dividend.iter().rev().skip(1) {
            if acc_g.len() == divisor.len() {
                acc_g.pop();
            }
            acc_g.insert(0, if *x { g.const_one()? } else { g.const_zero()? });
            let (res, cout) = Self::bin_subtraction(g, &acc_g, divisor)?;
            // The lowest bit of acc_g is the public bit x
            let mut acc_g_tmp = Self::bin_multiplex_const(g, &cout, &[*x], &res[..1])?;
            acc_g_tmp.extend(Self::bin_multiplex(g, &cout, &acc_g[1..], &res[1..])?);
            acc_g = acc_g_tmp;
            qs.push(cout);
        }
        qs.reverse(); // Switch back to little-endian
        Ok(qs)
    }

    /// Multiplex gadget for binary bundles
    fn bin_multiplex<G: FancyBinary>(
        g: &mut G,
        b: &G::Item,
        x: &[G::Item],
        y: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        x.iter()
            .zip(y.iter())
            .map(|(xwire, ywire)| g.mux(b, xwire, ywire))
            .collect::<Result<Vec<G::Item>, GcError>>()
    }

    /// Multiplex gadget for public/shared
    fn bin_multiplex_const<G: FancyBinary>(
        g: &mut G,
        b: &G::Item,
        x: &[bool],
        y: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        x.iter()
            .zip(y.iter())
            .map(|(xwire, ywire)| {
                if *xwire {
                    let b_not = g.negate(b)?;
                    g.or(&b_not, ywire)
                } else {
                    g.and(b, ywire)
                }
            })
            .collect::<Result<Vec<G::Item>, GcError>>()
    }

    /// Subtracts p from wires (with carry) and returns the result and the overflow bit.
    fn sub_p<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires: &[G::Item],
        carry: G::Item,
    ) -> Result<(Vec<G::Item>, G::Item), GcError> {
        let bitlen = wires.len();
        debug_assert_eq!(bitlen, F::MODULUS_BIT_SIZE as usize);

        // Prepare p for subtraction
        let new_bitlen = bitlen + 1;
        let p_ = (F::Uint::one() << new_bitlen).wrapping_sub(&F::modulus_uint());
        let p_bits = GCUtils::uint_to_bits(&p_, new_bitlen);

        // manual_rca:
        let mut subtracted = Vec::with_capacity(bitlen);
        // half_adder:
        debug_assert!(p_bits[0]);
        let s = g.negate(&wires[0])?;
        subtracted.push(s);
        let mut c = wires[0].to_owned();
        // full_adders:
        for (a, b) in wires.iter().zip(p_bits.iter()).skip(1) {
            let (s, c_) = Self::full_adder_const(g, a, *b, &c)?;
            c = c_;
            subtracted.push(s);
        }
        // final_full_adder to get ov bit
        let z = if p_bits[bitlen] {
            g.negate(&carry)?
        } else {
            carry
        };
        let ov = g.xor(&z, &c)?;

        Ok((subtracted, ov))
    }

    fn sub_p_and_mux_with_output_size<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires: &[G::Item],
        carry: G::Item,
        outlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let (subtracted, ov) = Self::sub_p::<_, F>(g, wires, carry)?;

        // multiplex for result
        let mut result = Vec::with_capacity(outlen);
        for (s, a) in subtracted.iter().zip(wires.iter()).take(outlen) {
            // CMUX
            let r = g.mux(&ov, s, a)?;
            result.push(r);
        }

        Ok(result)
    }

    /// Adds two shared field elements mod p. The field elements are encoded as Yao shared wires. The output is only of size outlen.
    fn adder_mod_p_with_output_size<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        outlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let bitlen = wires_a.len();
        debug_assert_eq!(bitlen, wires_b.len());
        debug_assert_eq!(bitlen, F::MODULUS_BIT_SIZE as usize);

        // First addition
        let (added, carry_add) = Self::bin_addition(g, wires_a, wires_b)?;

        let result = Self::sub_p_and_mux_with_output_size::<_, F>(g, &added, carry_add, outlen)?;
        Ok(result)
    }

    /// Adds two shared field elements mod p. The field elements are encoded as Yao shared wires.
    pub fn adder_mod_p<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let bitlen = wires_a.size();
        debug_assert_eq!(bitlen, wires_b.size());
        let res = Self::adder_mod_p_with_output_size::<_, F>(
            g,
            wires_a.wires(),
            wires_b.wires(),
            bitlen,
        )?;
        Ok(BinaryBundle::new(res))
    }

    /// Like [Self::adder_mod_p], but `wires_a` may hold any value `< 2^MODULUS_BIT_SIZE` (e.g., the XOR of two field elements) and is reduced mod p first.
    pub fn adder_mod_p_reduce_lhs<G: FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let bitlen = wires_a.size();
        debug_assert_eq!(bitlen, wires_b.size());
        let zero = g.const_zero()?;
        let reduced =
            Self::sub_p_and_mux_with_output_size::<_, F>(g, wires_a.wires(), zero, bitlen)?;
        let res = Self::adder_mod_p_with_output_size::<_, F>(g, &reduced, wires_b.wires(), bitlen)?;
        Ok(BinaryBundle::new(res))
    }

    /// Adds two vectors of shared field elements mod p. The field elements are encoded as Yao shared wires.
    pub fn adder_mod_p_many<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
    ) -> Result<Vec<BinaryBundle<G::Item>>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let mut results = Vec::with_capacity(wires_a.size() / input_bitlen);
        for (chunk_a, chunk_b) in izip!(
            wires_a.wires().chunks(input_bitlen),
            wires_b.wires().chunks(input_bitlen),
        ) {
            results.push(BinaryBundle::new(
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_a, chunk_b, input_bitlen)?,
            ));
        }
        Ok(results)
    }

    /// Adds two shared ring elements mod 2^k. The ring elements are encoded as Yao shared wires.
    pub fn adder_mod_2k<G: FancyBinary>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let res = Self::bin_addition_no_carry(g, wires_a.wires(), wires_b.wires())?;
        Ok(BinaryBundle::new(res))
    }

    /// XORs two bundles of wires. Does not require any network interaction.
    pub(crate) fn xor_many<G: FancyBinary>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        Ok(BinaryBundle::new(Self::xor_many_as_wires(
            g,
            wires_a.wires(),
            wires_b.wires(),
        )?))
    }

    /// XORs two bundles of wires. Does not require any network interaction.
    pub(crate) fn xor_many_as_wires<G: FancyBinary>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        let bitlen = wires_a.len();
        debug_assert_eq!(bitlen, wires_b.len());

        let mut result = Vec::with_capacity(wires_a.len());
        for (a, b) in wires_a.iter().zip(wires_b.iter()) {
            let r = g.xor(a, b)?;
            result.push(r);
        }
        Ok(result)
    }

    fn compose_field_element<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        field_wires: &[G::Item],
        rand_wires: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = field_wires.len();
        debug_assert!(input_bitlen <= F::MODULUS_BIT_SIZE as usize);
        debug_assert_eq!(rand_wires.len(), F::MODULUS_BIT_SIZE as usize);

        // The mask is a field element, so composing zero is the mask itself
        if field_wires.is_empty() {
            return Ok(rand_wires.to_owned());
        }

        let (added, c) = Self::bin_addition(g, field_wires, rand_wires)?;
        Self::sub_p_and_mux_with_output_size::<_, F>(g, &added, c, F::MODULUS_BIT_SIZE as usize)
    }

    /// Composes each of the first `num_outputs` bits into its own field element, padding with zeros up to `num_outputs` elements. The padding costs no gates: a composed zero is just its random mask.
    fn compose_bits_zero_padded<'a, G: FancyBinary, F: FieldUint>(
        g: &mut G,
        bits: impl IntoIterator<Item = &'a G::Item>,
        num_outputs: usize,
        rands: &mut std::slice::Chunks<'_, G::Item>,
    ) -> Result<Vec<G::Item>, GcError>
    where
        G::Item: 'a,
    {
        let mut bits = bits.into_iter();
        let mut results = Vec::with_capacity(num_outputs * F::MODULUS_BIT_SIZE as usize);
        for _ in 0..num_outputs {
            let bit = bits.next();
            results.extend(Self::compose_field_element::<_, F>(
                g,
                bit.map(std::slice::from_ref).unwrap_or_default(),
                rands.next().unwrap(),
            )?);
        }
        Ok(results)
    }

    /// Composes each of the given bit slices into a field element, with the next mask from `rands` for each.
    fn compose_field_elements<'a, G: FancyBinary, F: FieldUint>(
        g: &mut G,
        slices: impl IntoIterator<Item = &'a [G::Item]>,
        rands: &mut std::slice::Chunks<'_, G::Item>,
    ) -> Result<Vec<G::Item>, GcError>
    where
        G::Item: 'a,
    {
        let mut results = Vec::new();
        for slice in slices {
            results.extend(Self::compose_field_element::<_, F>(
                g,
                slice,
                rands.next().expect("one mask per output"),
            )?);
        }
        Ok(results)
    }

    /// Runs `f` on every input element and concatenates the results. An element consists of the chunks of `input_bitlen` bits of `wires_a` and `wires_b`, and the chunk of `chunk_c` bits of `wires_c` (usually the masks of its outputs).
    fn map_inputs<G: FancyBinary>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        chunk_c: usize,
        mut f: impl FnMut(&mut G, &[G::Item], &[G::Item], &[G::Item]) -> Result<Vec<G::Item>, GcError>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        debug_assert_eq!(wires_a.size() % input_bitlen, 0);
        let mut results = Vec::with_capacity(wires_c.size());
        for (a, b, c) in izip!(
            wires_a.wires().chunks(input_bitlen),
            wires_b.wires().chunks(input_bitlen),
            wires_c.wires().chunks(chunk_c),
        ) {
            results.extend(f(g, a, b, c)?);
        }
        Ok(BinaryBundle::new(results))
    }

    /// Like [Self::map_inputs] for circuits with two inputs `x` and `y` per element: the first halves of `wires_x1` and `wires_x2` hold the shares of all `x`, the second halves those of all `y`.
    fn map_input_pairs<G: FancyBinary>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        chunk_c: usize,
        mut f: impl FnMut(
            &mut G,
            &[G::Item],
            &[G::Item],
            &[G::Item],
            &[G::Item],
            &[G::Item],
        ) -> Result<Vec<G::Item>, GcError>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        debug_assert_eq!(wires_x1.size() % (2 * input_bitlen), 0);
        let (x1s, y1s) = wires_x1.wires().split_at(wires_x1.size() / 2);
        let (x2s, y2s) = wires_x2.wires().split_at(wires_x2.size() / 2);
        let mut results = Vec::with_capacity(wires_c.size());
        for (x1, x2, y1, y2, c) in izip!(
            x1s.chunks(input_bitlen),
            x2s.chunks(input_bitlen),
            y1s.chunks(input_bitlen),
            y2s.chunks(input_bitlen),
            wires_c.wires().chunks(chunk_c),
        ) {
            results.extend(f(g, x1, x2, y1, y2, c)?);
        }
        Ok(BinaryBundle::new(results))
    }

    /// Decomposes a field element (represented as two bitdecompositions wires_a, wires_b which need to be added first) into a vector of num_decomposition ring elements of size decompose_bitlen. For the bitcomposition, wires_c are used.
    #[cfg(feature = "rep3-ring")]
    fn decompose_field_element_to_rings<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
        num_decomps_per_field: usize,
        decompose_bitlen: usize,
        output_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let total_output_bitlen = decompose_bitlen * num_decomps_per_field;
        debug_assert_eq!(wires_a.len(), wires_b.len());
        let input_bitlen = wires_a.len();
        debug_assert_eq!(input_bitlen, F::MODULUS_BIT_SIZE as usize);
        debug_assert!(decompose_bitlen <= total_output_bitlen);
        debug_assert_eq!(wires_c.len(), output_bitlen * num_decomps_per_field);
        debug_assert!(output_bitlen >= decompose_bitlen);

        let input_bits =
            Self::adder_mod_p_with_output_size::<_, F>(g, wires_a, wires_b, total_output_bitlen)?;

        let mut results = Vec::with_capacity(wires_c.len());

        for (xs, ys) in izip!(
            input_bits.chunks(decompose_bitlen),
            wires_c.chunks(output_bitlen),
        ) {
            results.extend(Self::bin_addition_no_carry(g, xs, ys)?);
        }

        Ok(results)
    }

    /// Decomposes a vector of field elements (represented as two bitdecompositions wires_a, wires_b which need to be added first) into a vector of num_decomposition ring elements of size decompose_bitlen. For the bitcomposition, wires_c are used.
    #[cfg(feature = "rep3-ring")]
    pub(crate) fn decompose_field_element_to_rings_many<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        num_decomps_per_field: usize,
        decompose_bitlen: usize,
        output_bitlen: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let num_inputs = input_size / input_bitlen;

        let total_output_bitlen_per_field = decompose_bitlen * num_decomps_per_field;
        let total_output_elements = num_decomps_per_field * num_inputs;

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert!(decompose_bitlen <= total_output_bitlen_per_field);
        debug_assert!(output_bitlen >= decompose_bitlen);
        debug_assert_eq!(wires_c.size(), output_bitlen * total_output_elements);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            output_bitlen * num_decomps_per_field,
            |g, a, b, c| {
                Self::decompose_field_element_to_rings::<_, F>(
                    g,
                    a,
                    b,
                    c,
                    num_decomps_per_field,
                    decompose_bitlen,
                    output_bitlen,
                )
            },
        )
    }

    /// Decomposes a vector of field elements (represented as two bitdecompositions wires_a, wires_b which need to be added first) into a vector of num_decomposition field elements of size decompose_bitlen. For the bitcomposition, wires_c are used.
    pub(crate) fn decompose_field_element_many<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        decompose_bitlen: usize,
        total_output_bitlen_per_field: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        Self::decompose_field_element_to_other_field_many::<_, F, F>(
            g,
            wires_a,
            wires_b,
            wires_c,
            decompose_bitlen,
            total_output_bitlen_per_field,
        )
    }

    /// Decomposes a field element (represented as two bitdecompositions wires_a, wires_b which need to be added first) into a vector of num_decomposition field elements of size decompose_bitlen. For the bitcomposition, wires_c are used.
    fn decompose_field_element_to_other_field<G: FancyBinary, F: FieldUint, K: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
        decompose_bitlen: usize,
        total_output_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let num_decomps_per_field = total_output_bitlen.div_ceil(decompose_bitlen);
        debug_assert_eq!(wires_a.len(), wires_b.len());
        let input_bitlen = wires_a.len();
        let output_bitlen = K::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(input_bitlen, F::MODULUS_BIT_SIZE as usize);
        debug_assert!(input_bitlen >= total_output_bitlen);
        debug_assert!(decompose_bitlen <= total_output_bitlen);
        debug_assert_eq!(wires_c.len(), output_bitlen * num_decomps_per_field);

        let input_bits =
            Self::adder_mod_p_with_output_size::<_, F>(g, wires_a, wires_b, total_output_bitlen)?;

        Self::compose_field_elements::<_, K>(
            g,
            input_bits.chunks(decompose_bitlen),
            &mut wires_c.chunks(output_bitlen),
        )
    }

    /// Decomposes a vector of field elements (represented as two bitdecompositions wires_a, wires_b which need to be added first) into a vector of num_decomposition field elements of size decompose_bitlen. For the bitcomposition, wires_c are used.
    pub(crate) fn decompose_field_element_to_other_field_many<
        G: FancyBinary,
        F: FieldUint,
        K: FieldUint,
    >(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        decompose_bitlen: usize,
        total_output_bitlen_per_field: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let output_bitlen = K::MODULUS_BIT_SIZE as usize;
        let num_inputs = input_size / input_bitlen;

        let num_decomps_per_field = total_output_bitlen_per_field.div_ceil(decompose_bitlen);
        let total_output_elements = num_decomps_per_field * num_inputs;

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert!(input_bitlen >= total_output_bitlen_per_field);
        debug_assert!(decompose_bitlen <= total_output_bitlen_per_field);
        debug_assert_eq!(wires_c.size(), output_bitlen * total_output_elements);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            output_bitlen * num_decomps_per_field,
            |g, a, b, c| {
                Self::decompose_field_element_to_other_field::<_, F, K>(
                    g,
                    a,
                    b,
                    c,
                    decompose_bitlen,
                    total_output_bitlen_per_field,
                )
            },
        )
    }

    /// Slices a field element (represented as two bitdecompositions wires_a, wires_b which need to be added first) at given indices (lo, mid), into lo and hi, where lo has all bits from lsb to (excluding) msb and hi all bits from msb up to bitsize.. For the bitcomposition, wires_c are used.
    fn slice_field_element<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
        lo: usize,
        mid: usize,
        bitsize: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        debug_assert_eq!(wires_a.len(), wires_b.len());
        let input_bitlen = wires_a.len();
        debug_assert_eq!(input_bitlen, F::MODULUS_BIT_SIZE as usize);
        debug_assert!(input_bitlen >= bitsize);
        debug_assert!(mid >= lo);
        debug_assert!(mid < bitsize);
        debug_assert_eq!(wires_c.len(), input_bitlen * 2);

        let input_bits = Self::adder_mod_p_with_output_size::<_, F>(g, wires_a, wires_b, bitsize)?;
        let mut rands = wires_c.chunks(input_bitlen);

        let lo =
            Self::compose_field_element::<_, F>(g, &input_bits[lo..mid], rands.next().unwrap())?;

        let hi = Self::compose_field_element::<_, F>(g, &input_bits[mid..], rands.next().unwrap())?;

        let mut results = lo;
        results.extend(hi);

        Ok(results)
    }

    /// Slices a vector of field elements (represented as two bitdecompositions wires_a, wires_b which need to be added first) at given indices (lo, mid), into lo and hi, where lo has all bits from lsb to (excluding) msb and hi all bits from msb up to bitsize.. For the bitcomposition, wires_c are used.
    pub(crate) fn slice_field_element_many<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        lo: usize,
        mid: usize,
        bitsize: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let num_inputs = input_size / input_bitlen;

        let total_output_elements = 2 * num_inputs;

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert!(input_bitlen >= bitsize);
        debug_assert!(lo <= mid);
        debug_assert!(lo < bitsize);
        debug_assert_eq!(wires_c.size(), input_bitlen * total_output_elements);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            input_bitlen * 2,
            |g, a, b, c| Self::slice_field_element::<_, F>(g, a, b, c, lo, mid, bitsize),
        )
    }

    fn unsigned_ge<G: FancyBinary>(
        g: &mut G,
        a: &[G::Item],
        b: &[G::Item],
    ) -> Result<G::Item, GcError> {
        debug_assert_eq!(a.len(), b.len());
        Self::bin_subtraction_get_carry_only(g, a, b)
    }

    fn unsigned_lt<G: FancyBinary>(
        g: &mut G,
        a: &[G::Item],
        b: &[G::Item],
    ) -> Result<G::Item, GcError> {
        let ge = Self::unsigned_ge(g, a, b)?;
        g.negate(&ge)
    }

    fn unsigned_gt<G: FancyBinary>(
        g: &mut G,
        a: &[G::Item],
        b: &[G::Item],
    ) -> Result<G::Item, GcError> {
        Self::unsigned_lt(g, b, a)
    }

    fn batcher_odd_even_merge_sort_inner<G: FancyBinary>(
        g: &mut G,
        inputs: &mut [Vec<G::Item>],
    ) -> Result<(), GcError>
    where
        G::Item: Default,
    {
        debug_assert!(!inputs.is_empty());
        let len = inputs.len();
        let inner_len = inputs[0].len();
        let mut lhs_result = vec![G::Item::default(); inner_len];
        let mut rhs_result = vec![G::Item::default(); inner_len];

        let mut p = 1;
        while p < len {
            let mut k = p;
            while k >= 1 {
                for j in (k % p..len - k).step_by(2 * k) {
                    for i in 0..std::cmp::min(k, len - j - k) {
                        if (i + j) / (2 * p) == (i + j + k) / (2 * p) {
                            {
                                let lhs = &inputs[i + j];
                                let rhs = &inputs[i + j + k];
                                debug_assert_eq!(lhs.len(), rhs.len());
                                debug_assert_eq!(lhs.len(), inner_len);

                                let cmp = Self::unsigned_gt(g, lhs, rhs)?;

                                for (l, r, l_res, r_res) in izip!(
                                    lhs.iter(),
                                    rhs.iter(),
                                    lhs_result.iter_mut(),
                                    rhs_result.iter_mut()
                                ) {
                                    // This is a cmux, setting lres to l if cmp is 0, else r
                                    let xor = g.xor(l, r)?;
                                    let and = g.and(&cmp, &xor)?;
                                    *l_res = g.xor(&and, l)?;
                                    // sets r_res to the opposite of l_res
                                    *r_res = g.xor(&xor, l_res)?;
                                }
                            }
                            inputs[i + j].clone_from_slice(&lhs_result);
                            inputs[i + j + k].clone_from_slice(&rhs_result);
                        }
                    }
                }
                k >>= 1;
            }
            p <<= 1;
        }

        Ok(())
    }

    /// Sorts a vector of field elements (represented as two bitdecompositions wires_a, wires_b which need to be added first). Thereby, only bitsize bits are used in sorting. Finally, the sorted vector is composed to shared field elements using wires_c.
    pub(crate) fn batcher_odd_even_merge_sort<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        bitlen: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        debug_assert_eq!(wires_a.size(), wires_c.size());
        let input_size = wires_a.size();
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let num_inputs = input_size / input_bitlen;

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert!(input_bitlen >= bitlen);

        // Add wires_a and wires_b to get the input bits as Yao wires
        let mut inputs = Vec::with_capacity(num_inputs);
        for (chunk_a, chunk_b) in izip!(
            wires_a.wires().chunks(input_bitlen),
            wires_b.wires().chunks(input_bitlen),
        ) {
            let input_bits =
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_a, chunk_b, bitlen)?;
            inputs.push(input_bits);
        }

        // Perform the actual sorting
        Self::batcher_odd_even_merge_sort_inner(g, &mut inputs)?;

        // Compose the sorted values
        Ok(BinaryBundle::new(Self::compose_field_elements::<_, F>(
            g,
            inputs.iter().map(Vec::as_slice),
            &mut wires_c.wires().chunks(input_bitlen),
        )?))
    }

    /// Transforms a field_sharing (represented as two bitdecompositions wires_a, wires_b which need to be added first) to a sharing of a ring. The ring share is composed using wires_c.
    #[cfg(feature = "rep3-ring")]
    fn field_to_ring<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let output_bitlen = wires_c.len();
        debug_assert_eq!(input_bitlen, wires_a.len());
        debug_assert_eq!(input_bitlen, wires_b.len());
        debug_assert!(output_bitlen <= input_bitlen);

        // Add wires_a and wires_b to get the input bits as Yao wires
        let input_bits =
            Self::adder_mod_p_with_output_size::<_, F>(g, wires_a, wires_b, output_bitlen)?;
        Self::bin_addition_no_carry(g, &input_bits, wires_c)
    }

    /// Transforms a vector of field_sharings (represented as two bitdecompositions wires_a, wires_b which need to be added first) to a sharing vector of rings. The ring shares are composed using wires_c.
    #[cfg(feature = "rep3-ring")]
    pub(crate) fn field_to_ring_many<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        output_bitlen: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();
        let num_inputs = input_size / input_bitlen;

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), num_inputs * output_bitlen);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            output_bitlen,
            |g, a, b, c| Self::field_to_ring::<_, F>(g, a, b, c),
        )
    }

    /// Transforms a ring_sharing (represented as two bitdecompositions wires_a, wires_b which need to be added first) to a sharing of a field. The field share is composed using wires_c.
    #[cfg(feature = "rep3-ring")]
    fn ring_to_field<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = wires_a.len();
        let output_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(input_bitlen, wires_b.len());
        debug_assert_eq!(wires_c.len(), output_bitlen);

        // Add wires_a and wires_b to get the input bits as Yao wires
        let input_bits = Self::bin_addition_no_carry(g, wires_a, wires_b)?;
        Self::compose_field_element::<_, F>(g, &input_bits, wires_c)
    }

    /// Transforms a vector of ring_sharings (represented as two bitdecompositions wires_a, wires_b which need to be added first) to a sharing vector of fields. The field shares are composed using wires_c.
    #[cfg(feature = "rep3-ring")]
    pub(crate) fn ring_to_field_many<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();
        let num_inputs = input_size / input_bitlen;

        debug_assert_eq!(input_size % input_bitlen, 0);
        let output_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_c.size(), num_inputs * output_bitlen);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            output_bitlen,
            |g, a, b, c| Self::ring_to_field::<_, F>(g, a, b, c),
        )
    }

    /// Transforms a ring_sharing (represented as two bitdecompositions wires_a, wires_b which need to be added first) to a sharing of another ring. The output ring share is composed using wires_c.
    #[cfg(feature = "rep3-ring")]
    fn ring_to_ring_upcast<G: FancyBinary>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = wires_a.len();
        let output_bitlen = wires_c.len();
        debug_assert_eq!(input_bitlen, wires_b.len());
        debug_assert!(output_bitlen > input_bitlen);

        // Add wires_a and wires_b to get the input bits as Yao wires
        let input_bits = Self::bin_addition_no_carry(g, wires_a, wires_b)?;

        // Compose with the mask
        Self::bin_addition_no_carry(g, &input_bits, wires_c)
    }

    /// Transforms a vector of ring_sharings (represented as two bitdecompositions wires_a, wires_b which need to be added first) to a sharing vector of another ring. The output ring shares are composed using wires_c.
    #[cfg(feature = "rep3-ring")]
    pub(crate) fn ring_to_ring_upcast_many<G: FancyBinary>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        output_bitlen: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();
        let num_inputs = input_size / input_bitlen;

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), num_inputs * output_bitlen);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            output_bitlen,
            |g, a, b, c| Self::ring_to_ring_upcast(g, a, b, c),
        )
    }

    /// Divides a ring element by a power of 2. The ring element is represented as two bitdecompositions wires_a, wires_b which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as wires_a and wires_b.
    #[cfg(feature = "rep3-ring")]
    fn ring_div_power_2<G: FancyBinary>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
        divisor_bit: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = wires_a.len();
        debug_assert_eq!(input_bitlen, wires_b.len());
        debug_assert_eq!(input_bitlen, wires_c.len());
        debug_assert!(divisor_bit < input_bitlen);
        debug_assert!(divisor_bit > 0);

        // Add wires_a and wires_b to get the input bits as Yao wires
        // TODO we do some XORs too much since we do not need the s-values for the first divisor_bit bits. However, this does not effect communication
        let input_bits = Self::bin_addition_no_carry(g, wires_a, wires_b)?;

        // Compose the shifted value with the mask
        Self::bin_addition_no_carry(g, &input_bits[divisor_bit..], wires_c)
    }

    /// Divides a field element by a power of 2. The field element is represented as two bitdecompositions wires_a, wires_b which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as wires_a and wires_b.
    fn field_int_div_power_2<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
        divisor_bit: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = wires_a.len();
        let n_bits = F::MODULUS_BIT_SIZE as usize;
        assert_eq!(input_bitlen, n_bits);
        debug_assert_eq!(input_bitlen, wires_b.len());
        debug_assert_eq!(input_bitlen, wires_c.len());
        debug_assert!(divisor_bit < input_bitlen);
        debug_assert!(divisor_bit > 0);

        // Add wires_a and wires_b to get the input bits as Yao wires
        let (added, carry_add) = Self::bin_addition(g, wires_a, wires_b)?;
        let (subtracted, ov) = Self::sub_p::<_, F>(g, &added, carry_add)?;

        // multiplex for result
        let mut input_bits = Vec::with_capacity(input_bitlen - divisor_bit);
        for (s, a) in subtracted.iter().zip(added.iter()).skip(divisor_bit) {
            // CMUX
            let r = g.mux(&ov, s, a)?;
            input_bits.push(r);
        }

        // compose chunk_bits again
        let result = Self::compose_field_element::<G, F>(g, &input_bits, wires_c)?;

        Ok(result)
    }

    /// Divides a ring element by another. The ring elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as the input wires.
    fn ring_div<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        y1s: &[G::Item],
        y2s: &[G::Item],
        wires_c: &[G::Item],
        input_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let dividend = Self::bin_addition_no_carry(g, x1s, x2s)?;
        let divisor = Self::bin_addition_no_carry(g, y1s, y2s)?;

        debug_assert_eq!(dividend.len(), input_bitlen);
        debug_assert_eq!(dividend.len(), divisor.len());
        let quotient = Self::bin_div(g, &dividend, &divisor)?;
        Self::bin_addition_no_carry(g, &quotient, wires_c)
    }

    /// Divides a ring element by another public ring element. The ring element is represented as bitdecompositions x1s and x2s which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as the input wires.
    fn ring_div_by_public<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        divisor: &[bool],
        wires_c: &[G::Item],
        input_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let dividend = Self::bin_addition_no_carry(g, x1s, x2s)?;

        debug_assert_eq!(dividend.len(), input_bitlen);
        debug_assert_eq!(dividend.len(), divisor.len());
        let quotient = Self::bin_div_by_public(g, &dividend, divisor)?.0;
        Self::bin_addition_no_carry(g, &quotient, wires_c)
    }

    /// Divides a public ring element by another shared ring element. The ring element is represented as bitdecompositions x1s and x2s which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as the input wires.
    fn ring_div_by_shared<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        dividend: &[bool],
        wires_c: &[G::Item],
        input_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let divisor = Self::bin_addition_no_carry(g, x1s, x2s)?;

        debug_assert_eq!(dividend.len(), input_bitlen);
        debug_assert_eq!(divisor.len(), dividend.len());
        let quotient = Self::bin_div_by_shared(g, dividend, &divisor)?;
        Self::bin_addition_no_carry(g, &quotient, wires_c)
    }

    /// Divides a field element by another. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as the input wires.
    fn field_int_div<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        y1s: &[G::Item],
        y2s: &[G::Item],
        wires_c: &[G::Item],
        input_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let n_bits = F::MODULUS_BIT_SIZE as usize;
        assert_eq!(input_bitlen, n_bits);
        debug_assert_eq!(input_bitlen, x1s.len());
        debug_assert_eq!(input_bitlen, wires_c.len());

        // Add x1s and x2s to get the first input bits as Yao wires
        let added1 = Self::adder_mod_p_with_output_size::<_, F>(g, x1s, x2s, x1s.len())?;

        // Add y1s and y2s to get the second input bits as Yao wires
        let added2 = Self::adder_mod_p_with_output_size::<_, F>(g, y1s, y2s, x1s.len())?;

        // compute the division
        let quotient = Self::bin_div(g, &added1, &added2)?;

        // compose chunk_bits again
        let result = Self::compose_field_element::<G, F>(g, &quotient, wires_c)?;

        Ok(result)
    }

    /// Divides a field element by another public field element. The field elements is represented as bitdecompositions x1s and x2s which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as the input wires.
    fn field_int_div_by_public<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        divisor: &[bool],
        wires_c: &[G::Item],
        input_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let n_bits = F::MODULUS_BIT_SIZE as usize;
        assert_eq!(input_bitlen, n_bits);
        debug_assert_eq!(input_bitlen, x1s.len());
        debug_assert_eq!(input_bitlen, wires_c.len());

        // Add x1s and x2s to get the first input bits as Yao wires
        let added1 = Self::adder_mod_p_with_output_size::<_, F>(g, x1s, x2s, x1s.len())?;

        // compute the division
        let quotient = Self::bin_div_by_public(g, &added1, divisor)?.0;

        // compose chunk_bits again
        let result = Self::compose_field_element::<G, F>(g, &quotient, wires_c)?;

        Ok(result)
    }

    /// Divides a public field element by another shared field element. The field elements is represented as bitdecompositions x1s and x2s which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as the input wires.
    fn field_int_div_by_shared<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        dividend: &[bool],
        wires_c: &[G::Item],
        input_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let n_bits = F::MODULUS_BIT_SIZE as usize;
        assert_eq!(input_bitlen, n_bits);
        debug_assert_eq!(input_bitlen, x1s.len());
        debug_assert_eq!(input_bitlen, wires_c.len());

        // Add x1s and x2s to get the first input bits as Yao wires
        let added1 = Self::adder_mod_p_with_output_size::<_, F>(g, x1s, x2s, x1s.len())?;

        // compute the division
        let quotient = Self::bin_div_by_shared(g, dividend, &added1)?;

        // compose chunk_bits again
        let result = Self::compose_field_element::<G, F>(g, &quotient, wires_c)?;

        Ok(result)
    }

    /// Divides a ring element by a power of 2. The ring element is represented as two bitdecompositions wires_a, wires_b which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as wires_a and wires_b.
    #[cfg(feature = "rep3-ring")]
    pub(crate) fn ring_div_power_2_many<G: FancyBinary>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        divisor_bit: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert!(divisor_bit < input_bitlen);
        debug_assert!(divisor_bit > 0);
        debug_assert_eq!(wires_c.size(), input_size);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, a, b, c| Self::ring_div_power_2(g, a, b, c, divisor_bit),
        )
    }

    /// Divides a field element by a power of 2. The field element is represented as two bitdecompositions wires_a, wires_b which need to be added first. The output is composed using wires_c, whereas wires_c are the same size as wires_a and wires_b.
    pub(crate) fn field_int_div_power_2_many<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        divisor_bit: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        debug_assert_eq!(wires_a.size(), wires_b.size());
        let input_size = wires_a.size();
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;

        debug_assert_eq!(input_size % input_bitlen, 0);
        debug_assert!(divisor_bit < input_bitlen);
        debug_assert!(divisor_bit > 0);
        debug_assert_eq!(wires_c.size(), input_size);

        Self::map_inputs(
            g,
            wires_a,
            wires_b,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, a, b, c| Self::field_int_div_power_2::<G, F>(g, a, b, c, divisor_bit),
        )
    }

    /// Binary division for two vecs of inputs
    pub fn ring_div_many<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);

        debug_assert_eq!(length / 2 % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), length / 2);
        Self::map_input_pairs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, x1, x2, y1, y2, c| Self::ring_div(g, x1, x2, y1, y2, c, input_bitlen),
        )
    }

    /// Divides the quotient by a public divisor and then returns the quotient as field elements in limbs_per_field many limbs in one field F and the remainder in another field K. The field elements are composed using wires_c.
    #[expect(clippy::too_many_arguments)]
    pub fn ring_div_by_public_to_fr_limbs_and_fq_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
        K: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        limb_size: usize,
        num_limbs_per_field: usize,
        divisor: &[bool],
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let length = wires_x1.size();

        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        debug_assert_eq!(length % input_bitlen, 0);
        debug_assert_eq!(
            wires_c.size(),
            num_limbs_per_field * F::MODULUS_BIT_SIZE as usize * (length / input_bitlen)
                + K::MODULUS_BIT_SIZE as usize * (length / input_bitlen)
        );

        let num_outputs_per_chunk =
            num_limbs_per_field * F::MODULUS_BIT_SIZE as usize + K::MODULUS_BIT_SIZE as usize;
        Self::map_inputs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            num_outputs_per_chunk,
            |g, x1, x2, c| {
                Self::ring_div_by_public_to_fr_limbs_and_fq::<G, F, K>(
                    g,
                    x1,
                    x2,
                    c,
                    divisor,
                    input_bitlen,
                    limb_size,
                    num_limbs_per_field,
                )
            },
        )
    }

    /// Divides the quotient by a public divisor and then returns the quotient as field elements in limbs_per_field many limbs in one field F and the remainder in another field K. The field elements are composed using wires_c.
    #[expect(clippy::too_many_arguments)]
    fn ring_div_by_public_to_fr_limbs_and_fq<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
        K: FieldUint,
    >(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        wires_c: &[G::Item],
        divisor: &[bool],
        input_bitlen: usize,
        output_bitlen: usize,
        limbs_per_field: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let dividend = Self::bin_addition_no_carry(g, x1s, x2s)?;

        debug_assert_eq!(dividend.len(), input_bitlen);
        debug_assert_eq!(dividend.len(), divisor.len());
        debug_assert_eq!(
            wires_c.len(),
            F::MODULUS_BIT_SIZE as usize * limbs_per_field + K::MODULUS_BIT_SIZE as usize
        );
        let (quotient, remainder) = Self::bin_div_by_public(g, &dividend, divisor)?;

        let mut results = Vec::with_capacity(
            F::MODULUS_BIT_SIZE as usize * limbs_per_field + K::MODULUS_BIT_SIZE as usize,
        );

        let (wires_c_f, wires_c_k) =
            wires_c.split_at(F::MODULUS_BIT_SIZE as usize * limbs_per_field);

        results.extend(Self::compose_field_elements::<_, F>(
            g,
            quotient.chunks(output_bitlen).take(limbs_per_field),
            &mut wires_c_f.chunks(F::MODULUS_BIT_SIZE as usize),
        )?);
        results.extend(Self::compose_field_element::<_, K>(
            g,
            remainder[..K::MODULUS_BIT_SIZE as usize].as_ref(),
            wires_c_k,
        )?);
        Ok(results)
    }

    /// Divides the quotient by a public divisor and then returns the quotient and remainder as field elements in limbs_per_field many limbs of size limb_size. The field elements are composed using wires_c.
    #[expect(clippy::too_many_arguments)]
    pub fn ring_div_by_public_to_limbs_many<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        divisor: &[bool],
        limb_size: usize,
        num_limbs_per_field: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let length = wires_x1.size();

        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        debug_assert_eq!(length % input_bitlen, 0);
        debug_assert_eq!(
            wires_c.size(),
            2 * F::MODULUS_BIT_SIZE as usize * num_limbs_per_field * (length / input_bitlen)
        );

        let num_outputs_per_chunk = 2 * F::MODULUS_BIT_SIZE as usize * num_limbs_per_field;
        Self::map_inputs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            num_outputs_per_chunk,
            |g, x1, x2, c| {
                Self::ring_div_by_public_to_limbs::<G, F>(
                    g,
                    x1,
                    x2,
                    c,
                    divisor,
                    input_bitlen,
                    limb_size,
                    num_limbs_per_field,
                )
            },
        )
    }

    /// Divides the quotient by a public divisor and then returns the quotient and remainder as field elements in limbs_per_field many limbs of size limb_size. The field elements are composed using wires_c.
    #[expect(clippy::too_many_arguments)]
    fn ring_div_by_public_to_limbs<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        wires_c: &[G::Item],
        divisor: &[bool],
        input_bitlen: usize,
        limb_size: usize,
        num_limbs_per_field: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let dividend = Self::bin_addition_no_carry(g, x1s, x2s)?;

        debug_assert_eq!(dividend.len(), input_bitlen);
        debug_assert_eq!(dividend.len(), divisor.len());
        debug_assert_eq!(
            wires_c.len(),
            F::MODULUS_BIT_SIZE as usize * 2 * num_limbs_per_field
        );
        let (quotient, remainder) = Self::bin_div_by_public(g, &dividend, divisor)?;

        Self::compose_field_elements::<_, F>(
            g,
            quotient
                .chunks(limb_size)
                .take(num_limbs_per_field)
                .chain(remainder.chunks(limb_size).take(num_limbs_per_field)),
            &mut wires_c.chunks(F::MODULUS_BIT_SIZE as usize),
        )
    }

    /// Binary division for two vecs of inputs. The ring elements are represented as two bitdecompositions wires_a, wires_b which need to be split first to get the two inputs. The output is composed using wires_c, whereas wires_c is half the size as wires_a and wires_b.
    pub fn ring_div_by_public_many<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        divisor: Vec<bool>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);

        debug_assert_eq!(length % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), length);
        debug_assert_eq!(divisor.len(), length);
        let mut publics = divisor.chunks(input_bitlen);
        Self::map_inputs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, x1, x2, c| {
                Self::ring_div_by_public(
                    g,
                    x1,
                    x2,
                    publics.next().expect("one public value per input"),
                    c,
                    input_bitlen,
                )
            },
        )
    }

    /// Binary division for two vecs of inputs. The ring elements are represented as two bitdecompositions wires_a, wires_b which need to be split first to get the two inputs. The output is composed using wires_c, whereas wires_c is half the size as wires_a and wires_b.
    pub fn ring_div_by_shared_many<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitlen: usize,
        dividend: Vec<bool>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);

        debug_assert_eq!(length % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), length);
        debug_assert_eq!(dividend.len(), length);
        let mut publics = dividend.chunks(input_bitlen);
        Self::map_inputs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, x1, x2, c| {
                Self::ring_div_by_shared(
                    g,
                    x1,
                    x2,
                    publics.next().expect("one public value per input"),
                    c,
                    input_bitlen,
                )
            },
        )
    }

    /// Divides a field element by another. The field elements are represented as two bitdecompositions wires_a, wires_b which need to be split first to get the two inputs. The output is composed using wires_c, whereas wires_c is half the size as wires_a and wires_b.
    pub(crate) fn field_int_div_many<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);

        debug_assert_eq!(length / 2 % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), length / 2);
        Self::map_input_pairs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, x1, x2, y1, y2, c| Self::field_int_div::<G, F>(g, x1, x2, y1, y2, c, input_bitlen),
        )
    }

    /// Divides a field element by another public. The field elements are represented as two bitdecompositions wires_a, wires_b which need to be split first to get the two inputs. The output is composed using wires_c, whereas wires_c is half the size as wires_a and wires_b.
    pub(crate) fn field_int_div_by_public_many<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        divisor: Vec<bool>,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);

        debug_assert_eq!(length % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), length);
        debug_assert_eq!(divisor.len(), length);
        let mut publics = divisor.chunks(input_bitlen);
        Self::map_inputs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, x1, x2, c| {
                Self::field_int_div_by_public::<G, F>(
                    g,
                    x1,
                    x2,
                    publics.next().expect("one public value per input"),
                    c,
                    input_bitlen,
                )
            },
        )
    }

    /// Divides public field elements by another shared. The field elements are represented as two bitdecompositions wires_a, wires_b which need to be split first to get the two inputs. The output is composed using wires_c, whereas wires_c is half the size as wires_a and wires_b.
    pub(crate) fn field_int_div_by_shared_many<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        dividend: Vec<bool>,
    ) -> Result<BinaryBundle<G::Item>, GcError>
    where
        G::Item: Default,
    {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);

        debug_assert_eq!(length % input_bitlen, 0);
        debug_assert_eq!(wires_c.size(), length);
        debug_assert_eq!(dividend.len(), length);
        let mut publics = dividend.chunks(input_bitlen);
        Self::map_inputs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            input_bitlen,
            |g, x1, x2, c| {
                Self::field_int_div_by_shared::<G, F>(
                    g,
                    x1,
                    x2,
                    publics.next().expect("one public value per input"),
                    c,
                    input_bitlen,
                )
            },
        )
    }

    /// Slices two field elements in chunks, combines the slices bitwise with `gate` (XOR or AND) and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two sets of inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    #[expect(clippy::too_many_arguments)]
    fn slice_and_get_gate_rotate_values_from_key<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        y1s: &[G::Item],
        y2s: &[G::Item],
        wires_c: &[G::Item],
        base_bit: usize,
        rotation: usize,
        total_output_bitlen_per_field: usize,
        gate: Gate<G>,
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let num_decomps_per_field = total_output_bitlen_per_field.div_ceil(base_bit);
        debug_assert_eq!(x1s.len(), input_bitlen);
        debug_assert_eq!(x2s.len(), input_bitlen);
        debug_assert_eq!(y1s.len(), input_bitlen);
        debug_assert_eq!(y2s.len(), input_bitlen);
        debug_assert_eq!(wires_c.len(), 3 * input_bitlen * num_decomps_per_field);

        // Combine the inputs
        let input_bits_1 =
            Self::adder_mod_p_with_output_size::<_, F>(g, x1s, x2s, total_output_bitlen_per_field)?;
        let input_bits_2 =
            Self::adder_mod_p_with_output_size::<_, F>(g, y1s, y2s, total_output_bitlen_per_field)?;

        let mut results = Vec::with_capacity(input_bitlen * num_decomps_per_field);
        let mut rands = wires_c.chunks(input_bitlen);

        // Perform the actual gate
        let res = input_bits_1
            .iter()
            .zip(input_bits_2.iter())
            .map(|(x, y)| gate(g, x, y))
            .collect::<Result<Vec<_>, _>>()?;

        // Compose the inputs
        results.extend(Self::compose_field_elements::<_, F>(
            g,
            input_bits_1
                .chunks(base_bit)
                .chain(input_bits_2.chunks(base_bit)),
            &mut rands,
        )?);

        // Compose the results
        for xs in res.chunks(base_bit) {
            if rotation == 0 {
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    xs,
                    rands.next().unwrap(),
                )?);
            } else {
                let mut rotated = xs.to_owned();
                rotated.resize(64, g.const_zero()?);
                rotated.rotate_left(rotation);
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    &rotated,
                    rands.next().unwrap(),
                )?);
            }
        }
        Ok(results)
    }

    /// Like [Self::slice_and_get_gate_rotate_values_from_key] for vectors of inputs. The field elements are represented as two bitdecompositions wires_x1, wires_x2 which need to be split first to get the two inputs.
    #[expect(clippy::too_many_arguments)]
    fn slice_and_get_gate_rotate_values_from_key_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        base_bit: usize,
        rotation: usize,
        total_output_bitlen_per_field: usize,
        gate: Gate<G>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);
        let num_decomps_per_field = total_output_bitlen_per_field.div_ceil(base_bit);
        let num_inputs = (length / 2) / input_bitlen;

        let total_output_elements = 3 * num_decomps_per_field * num_inputs;
        debug_assert_eq!(wires_c.size(), total_output_elements * input_bitlen);
        debug_assert_eq!((length / 2) % input_bitlen, 0);

        Self::map_input_pairs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            3 * input_bitlen * num_decomps_per_field,
            |g, x1, x2, y1, y2, c| {
                Self::slice_and_get_gate_rotate_values_from_key::<G, F>(
                    g,
                    x1,
                    x2,
                    y1,
                    y2,
                    c,
                    base_bit,
                    rotation,
                    total_output_bitlen_per_field,
                    gate,
                )
            },
        )
    }

    /// Slices field elements in chunks, then XORs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as two bitdecompositions wires_x1, wires_x2 which need to be split first to get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    pub(crate) fn slice_and_get_xor_rotate_values_from_key_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        base_bit: usize,
        rotation: usize,
        total_output_bitlen_per_field: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        Self::slice_and_get_gate_rotate_values_from_key_many::<G, F>(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            base_bit,
            rotation,
            total_output_bitlen_per_field,
            <G as FancyBinary>::xor,
        )
    }

    /// Slices field elements in chunks, then ANDs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as two bitdecompositions wires_x1, wires_x2 which need to be split first to get the two sets of inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    pub(crate) fn slice_and_get_and_rotate_values_from_key_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        base_bit: usize,
        rotation: usize,
        total_output_bitlen_per_field: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        Self::slice_and_get_gate_rotate_values_from_key_many::<G, F>(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            base_bit,
            rotation,
            total_output_bitlen_per_field,
            <G as FancyBinary>::and,
        )
    }

    /// Slice two field elements in chunks, then XORs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two sets of inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn slice_and_get_xor_rotate_values_from_key_with_filter<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        y1s: &[G::Item],
        y2s: &[G::Item],
        wires_c: &[G::Item],
        base_bits: &[u64],
        rotation: &[usize],
        filter: &[bool],
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let base_bits = base_bits.iter().map(|x| x.ilog2()).collect::<Vec<_>>();
        let total_bits: u32 = base_bits.iter().sum();
        let num_decomps_per_field = base_bits.len();
        debug_assert_eq!(x1s.len(), input_bitlen);
        debug_assert_eq!(x2s.len(), input_bitlen);
        debug_assert_eq!(y1s.len(), input_bitlen);
        debug_assert_eq!(y2s.len(), input_bitlen);
        debug_assert_eq!(wires_c.len(), 3 * input_bitlen * num_decomps_per_field);

        // Combine the inputs
        let mut input_bits_1 =
            Self::adder_mod_p_with_output_size::<_, F>(g, x1s, x2s, total_bits as usize)?;
        let mut input_bits_2 =
            Self::adder_mod_p_with_output_size::<_, F>(g, y1s, y2s, total_bits as usize)?;

        // Compose the inputs
        let mut results = Vec::with_capacity(3 * input_bitlen * num_decomps_per_field);
        let mut rands = wires_c.chunks(input_bitlen);
        results.extend(Self::compose_field_elements::<_, F>(
            g,
            split_by_sizes(&input_bits_1, &base_bits)
                .chain(split_by_sizes(&input_bits_2, &base_bits)),
            &mut rands,
        )?);

        let mut sum = 0;
        for (i, filt) in filter.iter().enumerate() {
            let len = base_bits[i] as usize;
            if *filt {
                for (i1, i2) in input_bits_1
                    .iter_mut()
                    .zip(input_bits_2.iter_mut())
                    .skip(sum)
                    .take(len)
                    .skip(2)
                {
                    *i1 = g.const_zero()?;
                    *i2 = g.const_zero()?;
                }
            }
            sum += len;
        }

        // Perform the actual XOR
        let res = Self::xor_many_as_wires(g, &input_bits_1, &input_bits_2)?;

        // Compose the results
        for (xs, rot) in split_by_sizes(&res, &base_bits).zip(rotation.iter()) {
            if *rot == 0 {
                let xs = if xs.len() > 32 { &xs[0..32] } else { xs };
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    xs,
                    rands.next().unwrap(),
                )?);
            } else {
                let mut rotated = xs.to_owned();
                rotated.resize(32, g.const_zero()?); // For Blake we need 32 here
                rotated.rotate_left(*rot);
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    &rotated,
                    rands.next().unwrap(),
                )?);
            }
        }
        Ok(results)
    }

    /// Slices field elements in chunks, then XORs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as two bitdecompositions wires_x1, wires_x2 which need to be split first to get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    pub(crate) fn slice_and_get_xor_rotate_values_from_key_with_filter_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        base_bits: &[u64],
        rotation: &[usize],
        filter: &[bool],
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);
        let num_decomps_per_field = base_bits.len();
        let num_inputs = (length / 2) / input_bitlen;

        let total_output_elements = 3 * num_decomps_per_field * num_inputs;
        debug_assert_eq!(wires_c.size(), total_output_elements * input_bitlen);
        debug_assert_eq!((length / 2) % input_bitlen, 0);

        Self::map_input_pairs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            3 * input_bitlen * num_decomps_per_field,
            |g, x1, x2, y1, y2, c| {
                Self::slice_and_get_xor_rotate_values_from_key_with_filter::<G, F>(
                    g, x1, x2, y1, y2, c, base_bits, rotation, filter,
                )
            },
        )
    }

    /// Slice two field elements in chunks, then ANDs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    pub(crate) fn slice_and_get_sparse_table_with_rotation_values_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        base_bits: &[u64],
        rotation: &[u32],
        total_output_bitlen_per_field: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);
        let num_decomps_per_field = base_bits.len();
        let num_inputs = length / input_bitlen;

        let total_output_elements =
            num_inputs * num_decomps_per_field + 32 * 2 * (num_inputs / 2) * num_decomps_per_field;

        debug_assert_eq!(wires_c.size(), total_output_elements * input_bitlen);
        debug_assert_eq!(length % input_bitlen, 0);

        Self::map_input_pairs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            (2 * num_decomps_per_field + 32 * 2 * num_decomps_per_field) * input_bitlen,
            |g, x1, x2, y1, y2, c| {
                Self::slice_and_get_sparse_table_with_rotation_values::<G, F>(
                    g,
                    x1,
                    x2,
                    y1,
                    y2,
                    c,
                    base_bits,
                    rotation,
                    total_output_bitlen_per_field,
                )
            },
        )
    }

    /// Slice two field elements in chunks, then ANDs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn slice_and_get_sparse_table_with_rotation_values<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        y1s: &[G::Item],
        y2s: &[G::Item],
        wires_c: &[G::Item],
        base_bits: &[u64],
        rotation: &[u32],
        total_output_bitlen_per_field: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let base_bits = base_bits.iter().map(|x| x.ilog2()).collect::<Vec<_>>();
        let num_decomps_per_field = base_bits.len();
        debug_assert_eq!(x1s.len(), input_bitlen);
        debug_assert_eq!(x2s.len(), input_bitlen);
        debug_assert_eq!(y1s.len(), input_bitlen);
        debug_assert_eq!(y2s.len(), input_bitlen);
        debug_assert_eq!(
            wires_c.len(),
            (2 * num_decomps_per_field + 32 * 2 * num_decomps_per_field) * input_bitlen
        );
        debug_assert_eq!(base_bits.len(), rotation.len());
        // Combine the inputs
        let input_bits_1 =
            Self::adder_mod_p_with_output_size::<_, F>(g, x1s, x2s, total_output_bitlen_per_field)?;
        let input_bits_2 =
            Self::adder_mod_p_with_output_size::<_, F>(g, y1s, y2s, total_output_bitlen_per_field)?;
        let mut results = Vec::with_capacity(input_bitlen * num_decomps_per_field);
        let mut rands = wires_c.chunks(input_bitlen);
        results.extend(Self::compose_field_elements::<_, F>(
            g,
            split_by_sizes(&input_bits_1, &base_bits)
                .chain(split_by_sizes(&input_bits_2, &base_bits)),
            &mut rands,
        )?);
        let mut offset = 0;
        // Compose the results
        for (&bits, rot) in base_bits.iter().zip(rotation.iter()) {
            let end = offset + bits as usize;
            if end > input_bits_1.len() {
                break;
            }
            // Pad to 32 bits with known zeros (None), which compose without any gates
            let mut resized = input_bits_1[offset..end]
                .iter()
                .cloned()
                .map(Some)
                .collect::<Vec<_>>();
            resized.resize(32, None);
            let mut rotated = resized.clone();
            rotated.rotate_left(*rot as usize);
            for bit in resized.iter().chain(rotated.iter()) {
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    bit.as_slice(),
                    rands.next().unwrap(),
                )?);
            }
            offset = end;
        }
        Ok(results)
    }

    /// The first part of the sparse-form circuits. Adds the shares of the two keys, slices both into `base_bits.len()` slices of the (equal) sizes `base_bits` and composes these slices into field elements. Returns the composed slices and the bits of the first key's slices.
    #[expect(clippy::type_complexity)]
    fn slice_sparse_keys<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        [x1s, x2s, y1s, y2s]: [&[G::Item]; 4],
        base_bits: &[u64],
        total_output_bitlen_per_field: usize,
        rands: &mut std::slice::Chunks<'_, G::Item>,
    ) -> Result<(Vec<G::Item>, Vec<Vec<G::Item>>), GcError> {
        let base_bit = base_bits[0];
        if !base_bits.iter().all(|&x| x == base_bit) {
            panic!("Base bits are not all the same");
        }
        let base_bit_log = base_bit.next_power_of_two().ilog2() as usize;
        let num_slices = base_bits.len();

        let mut keys = [(x1s, x2s), (y1s, y2s)]
            .into_iter()
            .map(|(a, b)| {
                Self::adder_mod_p_with_output_size::<_, F>(g, a, b, total_output_bitlen_per_field)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if total_output_bitlen_per_field < base_bit_log * num_slices {
            let zero = g.const_zero()?;
            for key in keys.iter_mut() {
                key.resize(base_bit_log * num_slices, zero.clone());
            }
        }

        let slices = keys
            .iter()
            .map(|key| {
                if base_bit.is_power_of_two() {
                    Ok(key.chunks(base_bit_log).map(<[_]>::to_vec).collect())
                } else {
                    Self::bin_slicing_using_arbitrary_base(g, key, base_bit, num_slices)
                }
            })
            .collect::<Result<Vec<Vec<_>>, _>>()?;
        let composed = Self::compose_field_elements::<_, F>(
            g,
            slices.iter().flatten().map(Vec::as_slice),
            rands,
        )?;
        let [key_slices, _] = <[_; 2]>::try_from(slices).expect("two keys");
        Ok((composed, key_slices))
    }

    /// Slice two field elements in chunks, then ANDs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn slice_and_get_sparse_normalization_values_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        base_bits: &[u64],
        base: u64,
        total_output_bitlen_per_field: usize,
        table_type: &SHA256Table,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);
        let num_decomps_per_field = base_bits.len();
        let num_inputs = length / input_bitlen;

        let total_output_elements = 3 * num_decomps_per_field * (num_inputs / 2);
        debug_assert_eq!(wires_c.size(), total_output_elements * input_bitlen);
        debug_assert_eq!(length % input_bitlen, 0);

        Self::map_input_pairs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            (3 * num_decomps_per_field) * input_bitlen,
            |g, x1, x2, y1, y2, c| {
                Self::slice_and_get_sparse_normalization_values::<G, F>(
                    g,
                    x1,
                    x2,
                    y1,
                    y2,
                    c,
                    base_bits,
                    base,
                    total_output_bitlen_per_field,
                    table_type,
                )
            },
        )
    }

    /// Slice two field elements in chunks, then ANDs the slices and rotates them (over u64), a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn slice_and_get_sparse_normalization_values<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        y1s: &[G::Item],
        y2s: &[G::Item],
        wires_c: &[G::Item],
        base_bits: &[u64],
        base: u64,
        total_output_bitlen_per_field: usize,
        table_type: &SHA256Table,
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let num_decomps_per_field = base_bits.len();

        debug_assert_eq!(x1s.len(), input_bitlen);
        debug_assert_eq!(x2s.len(), input_bitlen);
        debug_assert_eq!(y1s.len(), input_bitlen);
        debug_assert_eq!(y2s.len(), input_bitlen);
        debug_assert_eq!(wires_c.len(), (3 * num_decomps_per_field) * input_bitlen);

        let mut rands = wires_c.chunks(input_bitlen);
        let (mut results, key_slices) = Self::slice_sparse_keys::<_, F>(
            g,
            [x1s, x2s, y1s, y2s],
            base_bits,
            total_output_bitlen_per_field,
            &mut rands,
        )?;

        // Normalize the digits of each slice of the first key and accumulate them
        let base_bit_is_power_of_two = base_bits[0].is_power_of_two();
        if base_bit_is_power_of_two && !base.is_power_of_two() {
            panic!("Base is not a power of 2");
        }
        let base_log = base.next_power_of_two().ilog2() as usize;
        for slice in key_slices {
            let accumulator = if base_bit_is_power_of_two {
                Self::accumulate_normalized_slices(g, slice.chunks(base_log), table_type)?
            } else {
                let num_digits = slice.len().div_ceil(base_log);
                let digits = Self::bin_slicing_using_arbitrary_base(g, &slice, base, num_digits)?;
                Self::accumulate_normalized_slices(g, digits.iter().map(Vec::as_slice), table_type)?
            };
            results.extend(Self::compose_field_element::<_, F>(
                g,
                &accumulator,
                rands.next().unwrap(),
            )?);
        }

        Ok(results)
    }

    /// Normalizes each slice with the SHA-256 table `table_type` and returns the bits of `sum_i table(slice_i) * 2^i`.
    ///
    /// A table value has two bits, `v0 + 2 * v1`, so the sum is `A + 2B` with `A = sum_i v0_i * 2^i` and `B = sum_i v1_i * 2^i`: a single addition over the number of slices.
    fn accumulate_normalized_slices<'a, G: FancyBinaryConstant>(
        g: &mut G,
        slices: impl IntoIterator<Item = &'a [G::Item]>,
        table_type: &SHA256Table,
    ) -> Result<Vec<G::Item>, GcError>
    where
        G::Item: 'a,
    {
        let table_value = match table_type {
            SHA256Table::Choose => Self::get_choose_normalization_table_value::<G>,
            SHA256Table::Majority => Self::get_majority_normalization_table_value::<G>,
            SHA256Table::WitnessExtension => {
                Self::get_witness_extension_normalization_table_value::<G>
            }
        };
        let mut a = Vec::new();
        let mut b = Vec::new();
        for slice in slices {
            let value = table_value(g, slice)?;
            debug_assert_eq!(value.len(), 2);
            let [v0, v1] = <[_; 2]>::try_from(value).expect("table values have two bits");
            a.push(v0);
            b.push(v1);
        }
        let Some((a0, a_rest)) = a.split_first() else {
            return Ok(Vec::new());
        };
        // Bit 0 is a0, the bits above are a_rest + b
        let mut a_rest = a_rest.to_vec();
        a_rest.push(g.const_zero()?);
        let (sum, carry) = Self::bin_addition(g, &a_rest, &b)?;
        let mut result = Vec::with_capacity(sum.len() + 2);
        result.push(a0.clone());
        result.extend(sum);
        result.push(carry);
        Ok(result)
    }

    /// Computes the Majority Normalization Table value for the given input. The input is expected to be of length 3. The arithmetization comes from a Moebius Transformation on the truth table.
    pub(crate) fn get_majority_normalization_table_value<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        x: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        debug_assert!(x.len() >= 3);
        let x1_and_x2 = g.and(&x[1], &x[2])?;
        let x1_xor_x2 = g.xor(&x[1], &x[2])?;
        Ok([x1_xor_x2, x1_and_x2].to_vec())
    }

    /// Computes the Choose Normalization Table value for the given input. The input is expected to be of length 5. The arithmetization comes from a Moebius Transformation on the truth table.
    pub(crate) fn get_choose_normalization_table_value<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        x: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        debug_assert_eq!(x.len(), 5);
        let x0_and_x1 = g.and(&x[0], &x[1])?;
        let x0_and_x2 = g.and(&x[0], &x[2])?;
        let x1_and_x2 = g.and(&x[1], &x[2])?;
        let x1_and_x3 = g.and(&x[1], &x[3])?;
        let x2_and_x3 = g.and(&x[2], &x[3])?;
        let x0_and_x4 = g.and(&x[0], &x[4])?;
        let x2_and_x4 = g.and(&x[2], &x[4])?;
        let x3_and_x4 = g.and(&x[3], &x[4])?;
        let x0_and_x1_and_x3 = g.and(&x0_and_x1, &x[3])?;
        let x0_and_x2_and_x3 = g.and(&x0_and_x2, &x[3])?;
        let x0_and_x1_and_x4 = g.and(&x0_and_x1, &x[4])?;
        let x0_and_x3_and_x4 = g.and(&x0_and_x4, &x[3])?;
        let x1_and_x3_and_x4 = g.and(&x1_and_x3, &x[4])?;
        let x1_and_x2_and_x4 = g.and(&x1_and_x2, &x[4])?;
        let x0_and_x1_and_x2_and_x3 = g.and(&x0_and_x1_and_x3, &x[2])?;
        let x0_and_x1_and_x3_and_x4 = g.and(&x0_and_x1_and_x3, &x[4])?;

        let mut shared_sum = g.xor(&x1_and_x3, &x1_and_x3_and_x4)?;
        shared_sum = g.xor(&shared_sum, &x2_and_x3)?;
        shared_sum = g.xor(&shared_sum, &x0_and_x1_and_x2_and_x3)?;
        shared_sum = g.xor(&shared_sum, &x3_and_x4)?;

        let mut f1 = g.xor(&shared_sum, &x0_and_x1)?;

        f1 = g.xor(&f1, &x0_and_x2)?;
        f1 = g.xor(&f1, &x1_and_x2)?;
        f1 = g.xor(&f1, &x[3])?;
        f1 = g.xor(&f1, &x0_and_x2_and_x3)?;
        f1 = g.xor(&f1, &x0_and_x4)?;
        f1 = g.xor(&f1, &x0_and_x1_and_x4)?;
        f1 = g.xor(&f1, &x2_and_x4)?;
        f1 = g.xor(&f1, &x1_and_x2_and_x4)?;
        f1 = g.xor(&f1, &x0_and_x1_and_x3_and_x4)?;

        let mut f2 = g.xor(&shared_sum, &x0_and_x1_and_x3)?;
        f2 = g.xor(&f2, &x0_and_x3_and_x4)?;

        Ok([f1, f2].to_vec())
    }

    /// Computes the Witness Extension Normalization Table value for the given input. The input is expected to be of length 3. The arithmetization comes from a Moebius Transformation on the truth table.
    pub(crate) fn get_witness_extension_normalization_table_value<
        G: FancyBinary + FancyBinaryConstant,
    >(
        g: &mut G,
        x: &[G::Item],
    ) -> Result<Vec<G::Item>, GcError> {
        debug_assert!(x.len() >= 3);
        let x0_and_x2 = g.and(&x[0], &x[2])?;
        let x0_xor_x2 = g.xor(&x[0], &x[2])?;
        Ok([x0_xor_x2, x0_and_x2].to_vec())
    }

    /// Slices field elements in chunks, then slices these again according to base, a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have. return_type specifies whether it is then used as arithmetic shares of the binary representation or as one arithmetic share, depending on whether it is used for normalization or sbox.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn slice_and_map_from_sparse_form_many<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        base_bits: &[u64],
        base: u64,
        total_output_bitlen_per_field: usize,
        return_type: ReturnType,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);
        let num_decomps_per_field = base_bits.len();
        let num_inputs = length / input_bitlen;

        let total_output_elements = match return_type {
            ReturnType::BinaryAsArithmetic => {
                num_inputs * num_decomps_per_field + 8 * (num_inputs / 2) * num_decomps_per_field
            }
            ReturnType::Arithmetic => {
                num_inputs * num_decomps_per_field + (num_inputs / 2) * num_decomps_per_field
            }
        };
        debug_assert_eq!(wires_c.size(), total_output_elements * input_bitlen);
        debug_assert_eq!(length % input_bitlen, 0);

        let chunk_size = match return_type {
            ReturnType::BinaryAsArithmetic => (10 * num_decomps_per_field) * input_bitlen,
            ReturnType::Arithmetic => (3 * num_decomps_per_field) * input_bitlen,
        };
        Self::map_input_pairs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            chunk_size,
            |g, x1, x2, y1, y2, c| {
                Self::slice_and_map_from_sparse_form::<G, F>(
                    g,
                    x1,
                    x2,
                    y1,
                    y2,
                    c,
                    base_bits,
                    base,
                    total_output_bitlen_per_field,
                    return_type,
                )
            },
        )
    }

    /// Slices field elements in chunks, then slices these again according to base, a specific circuit for the plookup accumulator in the builder. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first get the two inputs. The output is composed using wires_c. Base_bit is the size of the slice, rotation the the length of the rotation and total_output_bitlen_per_field is the amount of bits the output field elements have. return_type specifies whether it is then used as arithmetic shares of the binary representation or as one arithmetic share, depending on whether it is used for normalization or sbox.
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn slice_and_map_from_sparse_form<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        x1s: &[G::Item],
        x2s: &[G::Item],
        y1s: &[G::Item],
        y2s: &[G::Item],
        wires_c: &[G::Item],
        base_bits: &[u64],
        base: u64,
        total_output_bitlen_per_field: usize,
        return_type: ReturnType,
    ) -> Result<Vec<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let num_decomps_per_field = base_bits.len();

        debug_assert_eq!(x1s.len(), input_bitlen);
        debug_assert_eq!(x2s.len(), input_bitlen);
        debug_assert_eq!(y1s.len(), input_bitlen);
        debug_assert_eq!(y2s.len(), input_bitlen);
        if return_type == ReturnType::BinaryAsArithmetic {
            debug_assert_eq!(wires_c.len(), (10 * num_decomps_per_field) * input_bitlen);
        } else {
            debug_assert_eq!(wires_c.len(), (3 * num_decomps_per_field) * input_bitlen);
        }

        let mut rands = wires_c.chunks(input_bitlen);
        let (mut results, key_slices) = Self::slice_sparse_keys::<_, F>(
            g,
            [x1s, x2s, y1s, y2s],
            base_bits,
            total_output_bitlen_per_field,
            &mut rands,
        )?;

        // Map each slice of the first key from the sparse form: take the lowest bit of each of its digits
        let base_log = base.next_power_of_two().ilog2() as usize;
        for slice in key_slices {
            let lowest_bits: Vec<_> = if base_bits[0].is_power_of_two() && base.is_power_of_two() {
                slice
                    .chunks(base_log)
                    .map(|digit| digit[0].clone())
                    .collect()
            } else {
                let num_digits = slice.len().next_power_of_two().div_ceil(base_log);
                // TODO: we can optimize this slicing since we only need the first bit (by doing a modified subtraction and mul).
                Self::bin_slicing_using_arbitrary_base(g, &slice, base, num_digits)?
                    .into_iter()
                    .map(|digit| digit[0].clone())
                    .collect()
            };
            match return_type {
                ReturnType::BinaryAsArithmetic => {
                    results.extend(Self::compose_bits_zero_padded::<_, F>(
                        g,
                        lowest_bits.iter(),
                        8,
                        &mut rands,
                    )?);
                }
                ReturnType::Arithmetic => {
                    results.extend(Self::compose_field_element::<_, F>(
                        g,
                        &lowest_bits,
                        rands.next().unwrap(),
                    )?);
                }
            }
        }

        Ok(results)
    }

    /// A custom circuit for the AES blackbox function. Slices the input in base chunks and then composes these together into one element.
    pub(crate) fn accumulate_from_sparse_bytes<
        G: FancyBinary + FancyBinaryConstant,
        F: FieldUint,
    >(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        input_bitsize: usize,
        output_bitsize: usize,
        base: u64,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        let base_log = base.next_power_of_two().ilog2() as usize;
        let num_decomps_per_field = input_bitsize.div_ceil(base_log);

        let total_output_elements = 1;
        debug_assert_eq!(wires_c.size(), total_output_elements * input_bitlen);
        debug_assert_eq!(length % input_bitlen, 0);

        let mut result = Vec::with_capacity(input_bitlen * num_decomps_per_field);
        for (chunk_a, chunk_b) in izip!(
            wires_x1.wires().chunks(input_bitlen),
            wires_x2.wires().chunks(input_bitlen),
        ) {
            let input_bits =
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_a, chunk_b, input_bitsize)?;

            let mut value = Self::bin_slicing_using_arbitrary_base::<G>(
                g,
                &input_bits,
                base,
                num_decomps_per_field,
            )?;

            value.resize(output_bitsize, vec![g.const_zero()?]);
            value.reverse();
            for slice in value {
                result.insert(0, slice[0].clone());
            }
        }

        Ok(BinaryBundle::new(Self::compose_field_element::<_, F>(
            g,
            &result,
            wires_c.wires(),
        )?))
    }

    /// Slices a field element wrt to 'base' into 'num_decomps_per_field' many slices. Should be used for bases which are not powers of 2, because in that case you can just take the bits directly from the wire.
    pub fn bin_slicing_using_arbitrary_base<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        x: &[G::Item],
        base: u64,
        num_decomps_per_field: usize,
    ) -> Result<Vec<Vec<G::Item>>, GcError> {
        let mut slices_inp: Vec<Vec<_>> = Vec::with_capacity(num_decomps_per_field);
        let mut input = x.to_vec();
        for _ in 0..num_decomps_per_field {
            let (b, k) = Self::bin_modulo_reduction(g, &input, base)?;
            slices_inp.push(b);
            input = k;
        }

        Ok(slices_inp)
    }

    /// Does a modulo reduction on the input 'x' using the modulus 'modulus'. Also returns the integer division of 'x' by 'modulus' as a vector, in case it is needed (e.g. for slicing).
    #[expect(clippy::type_complexity)]
    pub fn bin_modulo_reduction<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        x: &[G::Item],
        modulus: u64,
    ) -> Result<(Vec<G::Item>, Vec<G::Item>), GcError> {
        let mut base_bit_vec: Vec<bool> = (0..u64::BITS)
            .rev()
            .map(|i| (modulus & (1 << i)) != 0)
            .skip_while(|&b| !b)
            .collect();
        base_bit_vec.reverse();
        let modulus_bitlen = base_bit_vec.len();
        let base_ceil = (u64::BITS - modulus.saturating_sub(1).leading_zeros()) as usize;
        if x.len() < modulus_bitlen {
            // x < modulus. Pad to base_ceil bits so that all slices of bin_slicing_using_arbitrary_base have the same size
            let zero = g.const_zero()?;
            let mut b = x.to_vec();
            b.resize(base_ceil.max(x.len()), zero.clone());
            return Ok((b, vec![zero; x.len()]));
        }
        let (mut k, b) = Self::bin_div_by_public(g, x, &base_bit_vec)?;
        // k < 2^len(x) / modulus <= 2^(len(x) - modulus_bitlen + 1), the bits above are zero
        k.truncate(x.len() + 1 - modulus_bitlen.max(1));
        Ok((b[..base_ceil].to_vec(), k))
    }

    /// Computes the SHA256 compression using a Bristol fashion circuit which is first parsed from a .txt file. The field elements are represented as bitdecompositions x1s, x2s, y1s and y2s which need to be added first to get the two inputs. The output is composed using wires_c.
    pub(crate) fn sha256_compression<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        state_length: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;

        let circuit_read = &*SHA256_CIRCUIT;

        let mut state = Vec::new();
        let mut message = Vec::new();

        for (chunk_x1, chunk_x2) in izip!(
            wires_x1.wires()[..state_length * input_bitlen].chunks(input_bitlen),
            wires_x2.wires()[..state_length * input_bitlen].chunks(input_bitlen)
        ) {
            let mut state_bits =
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_x1, chunk_x2, 32)?;
            state_bits.reverse();
            state.extend(state_bits);
        }
        for (chunk_y1, chunk_y2) in izip!(
            wires_x1.wires()[state_length * input_bitlen..].chunks(input_bitlen),
            wires_x2.wires()[state_length * input_bitlen..].chunks(input_bitlen),
        ) {
            let mut message_bits =
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_y1, chunk_y2, 32)?;
            message_bits.reverse();
            message.extend(message_bits);
        }

        message.reverse();
        state.reverse();

        let input = [message, state];
        let zero = g.const_zero()?;
        let mut output = circuit_read.evaluate_with_default(&input, g, zero)?;
        let mut result = output.pop().ok_or(GcError::NoCircuitOutput)?;

        // the input (and the output) for the bristol circuit is in reversed order
        result.reverse();
        for chunk in result.chunks_mut(32) {
            chunk.reverse();
        }

        Ok(BinaryBundle::new(Self::compose_field_elements::<_, F>(
            g,
            result.chunks(32),
            &mut wires_c.wires().chunks(input_bitlen),
        )?))
    }

    /// Adds the shares of the BLAKE inputs and splits them into bytes. Each input has `num_bits` bits, rounded up to whole bytes.
    fn blake_input_bytes<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        num_bits: usize,
    ) -> Result<Vec<Vec<G::Item>>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let bits = num_bits.div_ceil(8) * 8;
        let mut bytes = Vec::new();
        for (chunk_x1, chunk_x2) in izip!(
            wires_a.wires().chunks(input_bitlen),
            wires_b.wires().chunks(input_bitlen),
        ) {
            let input = Self::adder_mod_p_with_output_size::<_, F>(g, chunk_x1, chunk_x2, bits)?;
            bytes.extend(input.chunks(8).map(<[_]>::to_vec));
        }
        Ok(bytes)
    }

    /// Splits a BLAKE input into its full 64-byte blocks and the last block, which may be partial, and is empty only for an empty input.
    fn blake_split_blocks<T>(input: &[T]) -> (&[T], &[T]) {
        let blocks = input.len().div_ceil(64);
        input.split_at(64 * blocks.saturating_sub(1))
    }

    /// Packs up to 64 bytes into the 16 little-endian 32-bit message words of a BLAKE block, padded with zeros.
    fn blake_message_block<G: FancyBinaryConstant>(
        g: &mut G,
        bytes: &[Vec<G::Item>],
    ) -> Result<[Vec<G::Item>; 16], GcError> {
        debug_assert!(bytes.len() <= 64);
        let zero = g.const_zero()?;
        let mut block: [_; 16] = core::array::from_fn(|_| vec![zero.clone(); 32]);
        for (i, byte) in bytes.iter().enumerate() {
            let shift = (i % 4) * 8;
            for (word_bit, bit) in block[i / 4].iter_mut().skip(shift).zip(byte) {
                *word_bit = bit.clone();
            }
        }
        Ok(block)
    }

    /// Composes every byte of the hash words into its own field element.
    fn compose_hash_bytes<G: FancyBinary, F: FieldUint>(
        g: &mut G,
        words: &[Vec<G::Item>],
        wires_c: &BinaryBundle<G::Item>,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        Ok(BinaryBundle::new(Self::compose_field_elements::<_, F>(
            g,
            words.iter().flat_map(|word| word.chunks(8)),
            &mut wires_c.wires().chunks(F::MODULUS_BIT_SIZE as usize),
        )?))
    }

    /// Computes the BLAKE2s hash of inputs of `num_bits` bits each (rounded to the next multiple of 8). The inputs are given as two bitdecompositions wires_a and wires_b, and the output is composed using wires_c. The output is then composed into size 32 Vec of field elements.
    pub(crate) fn blake2s<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        num_bits: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input = Self::blake_input_bytes::<_, F>(g, wires_a, wires_b, num_bits)?;

        // No key provided: the parameter block is 0x0101kknn, where kk is the key length and nn the output length
        let mut h = Self::IV;
        h[0] ^= 0x01010020;
        let mut h = h
            .iter()
            .map(|word| Self::constant_bundle_from_u32(g, *word, 32))
            .collect::<Result<Vec<_>, _>>()?;

        let (full_blocks, last_block) = Self::blake_split_blocks(&input);
        let mut counter: u64 = 0;
        for block in full_blocks.chunks(64) {
            counter += 64;
            let m = Self::blake_message_block(g, block)?;
            h = Self::blake2s_compress(
                g,
                &m,
                &h,
                [counter as u32, (counter >> 32) as u32],
                [0, 0],
            )?;
        }
        counter += last_block.len() as u64;
        let m = Self::blake_message_block(g, last_block)?;
        h = Self::blake2s_compress(
            g,
            &m,
            &h,
            [counter as u32, (counter >> 32) as u32],
            [0xFFFFFFFF, 0],
        )?;

        Self::compose_hash_bytes::<_, F>(g, &h, wires_c)
    }

    /// The BLAKE2s compression function.
    pub(crate) fn blake2s_compress<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        input: &[Vec<G::Item>],
        h: &[Vec<G::Item>],
        t: [u32; 2],
        f: [u32; 2],
    ) -> Result<Vec<Vec<G::Item>>, GcError> {
        let tail = [
            Self::IV[4] ^ t[0],
            Self::IV[5] ^ t[1],
            Self::IV[6] ^ f[0],
            Self::IV[7] ^ f[1],
        ];
        let state = Self::blake_compress_rounds(g, input, h, tail, &Self::SIGMA_BLAKE2)?;
        let mut result = Vec::with_capacity(8);
        for (i, h) in h.iter().enumerate() {
            let tmp = Self::xor_many_as_wires(g, &state[i], &state[i + 8])?;
            result.push(Self::xor_many_as_wires(g, h, &tmp)?);
        }
        Ok(result)
    }

    /// The rounds shared by the BLAKE2s and BLAKE3 compression functions. The state starts as the chaining value `h`, the first four IV words and the four `tail` words; one round per entry of `sigmas`. Returns the final state.
    fn blake_compress_rounds<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        input: &[Vec<G::Item>],
        h: &[Vec<G::Item>],
        tail: [u32; 4],
        sigmas: &[[u8; 16]],
    ) -> Result<Vec<Vec<G::Item>>, GcError> {
        let mut state = Vec::with_capacity(16);
        state.extend(h.iter().cloned());
        for word in Self::IV.iter().take(4).chain(tail.iter()) {
            state.push(Self::constant_bundle_from_u32(g, *word, 32)?);
        }
        for sigma in sigmas {
            Self::blake_round(g, &mut state, input, sigma)?;
        }
        Ok(state)
    }

    /// One round of BLAKE2s/BLAKE3: the mixing function on the four columns, then on the four diagonals of the state, with the message words selected by `sigma`.
    fn blake_round<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        state: &mut [Vec<G::Item>],
        input: &[Vec<G::Item>],
        sigma: &[u8; 16],
    ) -> Result<(), GcError> {
        const LANES: [[usize; 4]; 8] = [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ];
        for (i, [a, b, c, d]) in LANES.into_iter().enumerate() {
            let (na, nb, nc, nd) = Self::blake_mix(
                g,
                &state[a],
                &state[b],
                &state[c],
                &state[d],
                &input[sigma[2 * i] as usize],
                &input[sigma[2 * i + 1] as usize],
            )?;
            state[a] = na;
            state[b] = nb;
            state[c] = nc;
            state[d] = nd;
        }
        Ok(())
    }

    /// The mixing function G of BLAKE2s and BLAKE3.
    #[expect(clippy::type_complexity)]
    fn blake_mix<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        a: &[G::Item],
        b: &[G::Item],
        c: &[G::Item],
        d: &[G::Item],
        x: &[G::Item],
        y: &[G::Item],
    ) -> Result<(Vec<G::Item>, Vec<G::Item>, Vec<G::Item>, Vec<G::Item>), GcError> {
        let mut a = Self::bin_addition_no_carry(g, a, b)?;
        a = Self::bin_addition_no_carry(g, &a, x)?;
        let mut d = Self::xor_many_as_wires(g, d, &a)?;
        d.rotate_left(16);
        let mut c = Self::bin_addition_no_carry(g, c, &d)?;
        let mut b = Self::xor_many_as_wires(g, b, &c)?;
        b.rotate_left(12);
        a = Self::bin_addition_no_carry(g, &a, &b)?;
        a = Self::bin_addition_no_carry(g, &a, y)?;
        d = Self::xor_many_as_wires(g, &d, &a)?;
        d.rotate_left(8);
        c = Self::bin_addition_no_carry(g, &c, &d)?;
        b = Self::xor_many_as_wires(g, &b, &c)?;
        b.rotate_left(7);

        Ok((a, b, c, d))
    }

    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];

    const SIGMA_BLAKE2: [[u8; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];

    /// Computes the BLAKE3 hash of inputs of `num_bits` bits each (rounded to the next multiple of 8). The inputs are given as two bitdecompositions wires_a and wires_b, and the output is composed using wires_c. The output is then composed into size 32 Vec of field elements.
    pub(crate) fn blake3<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_a: &BinaryBundle<G::Item>,
        wires_b: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        num_bits: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input = Self::blake_input_bytes::<_, F>(g, wires_a, wires_b, num_bits)?;

        const CHUNK_LEN: usize = 1024;
        const PARENT: u32 = 4;
        const ROOT: u32 = 8;

        if input.len() <= CHUNK_LEN {
            let h = Self::blake3_chunk_chaining(g, &input, 0, ROOT)?;
            return Self::compose_hash_bytes::<_, F>(g, &h, wires_c);
        }

        // At least two chunks, combined in a Merkle tree
        let mut nodes = input
            .chunks(CHUNK_LEN)
            .enumerate()
            .map(|(i, chunk)| Self::blake3_chunk_chaining(g, chunk, i as u64, 0))
            .collect::<Result<Vec<_>, _>>()?;

        let iv = Self::IV
            .iter()
            .map(|word| Self::constant_bundle_from_u32(g, *word, 32))
            .collect::<Result<Vec<_>, _>>()?;

        let mut message = vec![Vec::new(); 16];
        while nodes.len() > 1 {
            let flag = if nodes.len() == 2 {
                ROOT | PARENT
            } else {
                PARENT
            };
            let mut parents = Vec::with_capacity(nodes.len().div_ceil(2));
            for pair in nodes.chunks(2) {
                match pair {
                    [left, right] => {
                        message[..8].clone_from_slice(left);
                        message[8..].clone_from_slice(right);
                        parents.push(Self::blake3_compress(g, &message, &iv, [0, 0], 64, flag)?);
                    }
                    // An odd node is carried up to the next level
                    [single] => parents.push(single.clone()),
                    _ => unreachable!(),
                }
            }
            nodes = parents;
        }

        Self::compose_hash_bytes::<_, F>(g, &nodes[0], wires_c)
    }

    /// Computes the chaining value of a BLAKE3 chunk of at most 1024 bytes. `flag` is 0 or ROOT (8).
    pub(crate) fn blake3_chunk_chaining<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        input: &[Vec<G::Item>],
        chunk_index: u64,
        flag: u32,
    ) -> Result<Vec<Vec<G::Item>>, GcError> {
        const CHUNK_START: u32 = 1;
        const CHUNK_END: u32 = 2;
        const ROOT: u32 = 8;
        assert!(input.len() <= 1024);
        assert!((flag == 0) | (flag == ROOT));

        let mut h = Self::IV
            .iter()
            .map(|word| Self::constant_bundle_from_u32(g, *word, 32))
            .collect::<Result<Vec<_>, _>>()?;
        let t = [chunk_index as u32, (chunk_index >> 32) as u32];

        let (full_blocks, last_block) = Self::blake_split_blocks(input);
        let mut used_flag = CHUNK_START;
        for block in full_blocks.chunks(64) {
            let m = Self::blake_message_block(g, block)?;
            h = Self::blake3_compress(g, &m, &h, t, 64, used_flag)?;
            used_flag = 0;
        }
        used_flag |= CHUNK_END | flag;
        let m = Self::blake_message_block(g, last_block)?;
        Self::blake3_compress(g, &m, &h, t, last_block.len() as u32, used_flag)
    }

    /// The BLAKE3 compression function, truncated to the 8-word chaining value.
    pub(crate) fn blake3_compress<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        input: &[Vec<G::Item>],
        h: &[Vec<G::Item>],
        t: [u32; 2],
        blocklen: u32,
        flags: u32,
    ) -> Result<Vec<Vec<G::Item>>, GcError> {
        let tail = [t[0], t[1], blocklen, flags];
        let state = Self::blake_compress_rounds(g, input, h, tail, &Self::SIGMA_BLAKE3)?;
        (0..8)
            .map(|i| Self::xor_many_as_wires(g, &state[i], &state[i + 8]))
            .collect()
    }

    const SIGMA_BLAKE3: [[u8; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];

    /// Computes AES ct with given pt, iv and key which are represented as wires_x1 and wires_x2 which need to be added first get the inputs. The output is composed using wires_c. If the plaintext is not of size 0 mod 16 it is padded using PKCS7 padding.
    pub(crate) fn aes128<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        pt_length: usize,
        key_length: usize,
        bitsize: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        const AES_BLOCK_SIZE: usize = 16;
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;

        let circuit_read = &*AES128_CIRCUIT;

        let mut plaintext = Vec::new();
        let mut key = Vec::new();
        let mut iv = Vec::new();

        for (chunk_x1, chunk_x2) in izip!(
            wires_x1.wires()[..pt_length * input_bitlen].chunks(input_bitlen),
            wires_x2.wires()[..pt_length * input_bitlen].chunks(input_bitlen)
        ) {
            let mut plaintext_bits =
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_x1, chunk_x2, bitsize)?;
            plaintext_bits.reverse();
            plaintext.extend(plaintext_bits);
        }
        for (chunk_y1, chunk_y2, chunk_z1, chunk_z2) in izip!(
            wires_x1.wires()
                [pt_length * input_bitlen..pt_length * input_bitlen + key_length * input_bitlen]
                .chunks(input_bitlen),
            wires_x2.wires()
                [pt_length * input_bitlen..pt_length * input_bitlen + key_length * input_bitlen]
                .chunks(input_bitlen),
            wires_x1.wires()[pt_length * input_bitlen + key_length * input_bitlen..]
                .chunks(input_bitlen),
            wires_x2.wires()[pt_length * input_bitlen + key_length * input_bitlen..]
                .chunks(input_bitlen),
        ) {
            let mut key_bits =
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_y1, chunk_y2, bitsize)?;
            key_bits.reverse();
            let mut iv_bits =
                Self::adder_mod_p_with_output_size::<_, F>(g, chunk_z1, chunk_z2, bitsize)?;
            iv_bits.reverse();
            key.extend(key_bits);
            iv.extend(iv_bits);
        }
        // PKCS7 padding:
        let add = AES_BLOCK_SIZE - (pt_length % AES_BLOCK_SIZE);
        let mut add_bundle = Self::constant_bundle_from_usize(g, add, bitsize)?;
        add_bundle.reverse();
        for _ in 0..add {
            plaintext.extend(add_bundle.clone());
        }

        for block in plaintext.chunks_mut(bitsize * AES_BLOCK_SIZE) {
            block.reverse();
        }
        key.reverse();
        iv.reverse();

        debug_assert_eq!(plaintext.len() % AES_BLOCK_SIZE, 0);

        let mut my_iv = iv;
        let mut rest = &mut plaintext[..];

        while rest.len() >= AES_BLOCK_SIZE * bitsize {
            let (block, remain) = rest.split_at_mut(AES_BLOCK_SIZE * bitsize);

            block.iter_mut().zip(my_iv.iter()).try_for_each(|(x, y)| {
                *x = FancyBinary::xor(g, x, y)?;
                Ok::<(), GcError>(())
            })?;

            block.clone_from_slice(&Self::aes128_block::<_>(g, &key, block, circuit_read)?);

            my_iv.clone_from_slice(block);
            rest = remain;
        }

        // we need to reorder here, since we the input for the circuit is in reversed order
        for res in plaintext.chunks_mut(bitsize * AES_BLOCK_SIZE) {
            for i in 0..AES_BLOCK_SIZE / 2 {
                for j in 0..bitsize {
                    res.swap(
                        i * bitsize + j,
                        AES_BLOCK_SIZE * bitsize - (i + 1) * bitsize + j,
                    );
                }
            }
        }

        Ok(BinaryBundle::new(Self::compose_field_elements::<_, F>(
            g,
            plaintext.chunks(bitsize),
            &mut wires_c.wires().chunks(input_bitlen),
        )?))
    }

    /// Computes one single AES block using the parsed Bristol circuit.
    pub(crate) fn aes128_block<G: FancyBinary + FancyBinaryConstant>(
        g: &mut G,
        key: &[G::Item],
        plaintext: &[G::Item],
        circuit: &BristolFashionCircuit,
    ) -> Result<Vec<G::Item>, GcError> {
        debug_assert_eq!(key.len(), 128);
        debug_assert_eq!(plaintext.len(), 128);

        let input = [key, plaintext];
        let one = g.const_one()?;
        circuit
            .evaluate_with_default(&input, g, one)?
            .pop()
            .ok_or(GcError::NoCircuitOutput)
    }

    /// Computes wnaf digits and rows needed in the ECCVM builder.
    pub(crate) fn compute_wnaf_digits_many<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_x1: &BinaryBundle<G::Item>,
        wires_x2: &BinaryBundle<G::Item>,
        wires_c: &BinaryBundle<G::Item>,
        total_output_bitlen_per_field: usize,
    ) -> Result<BinaryBundle<G::Item>, GcError> {
        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        debug_assert_eq!(wires_x1.size(), wires_x2.size());
        let length = wires_x1.size();
        debug_assert_eq!(length % 2, 0);

        Self::map_inputs(
            g,
            wires_x1,
            wires_x2,
            wires_c,
            input_bitlen,
            32 * input_bitlen
                + 32 * input_bitlen
                + input_bitlen
                + 8 * 8 * input_bitlen
                + 8 * input_bitlen
                + 8 * input_bitlen,
            |g, x1, x2, c| {
                Self::compute_wnaf_digits::<G, F>(g, x1, x2, c, total_output_bitlen_per_field)
            },
        )
    }

    /// Computes wnaf digits and rows needed in the ECCVM builder.
    fn compute_wnaf_digits<G: FancyBinary + FancyBinaryConstant, F: FieldUint>(
        g: &mut G,
        wires_a: &[G::Item],
        wires_b: &[G::Item],
        wires_c: &[G::Item],
        total_output_bitlen: usize,
    ) -> Result<Vec<G::Item>, GcError> {
        const NUM_SCALAR_BITS: usize = 128; // The length of scalars handled by the ECCVVM
        const NUM_WNAF_DIGIT_BITS: usize = 4; // Scalars are decompose into base 16 in wNAF form
        const NUM_WNAF_DIGITS_PER_SCALAR: usize = NUM_SCALAR_BITS / NUM_WNAF_DIGIT_BITS; // 32
        const WNAF_DIGITS_PER_ROW: usize = 4;
        let num_rows_per_scalar = NUM_WNAF_DIGITS_PER_SCALAR / WNAF_DIGITS_PER_ROW;

        let input_bitlen = F::MODULUS_BIT_SIZE as usize;
        let mut rands = wires_c.chunks(input_bitlen);

        debug_assert_eq!(wires_a.len(), wires_b.len());

        let mut input_bits =
            Self::adder_mod_p_with_output_size::<_, F>(g, wires_a, wires_b, total_output_bitlen)?;
        let input_bitlen = input_bits.len();
        let mut previous_slice = vec![g.const_zero()?; 5];
        let constant_fifteen = [true, true, true, true, false];

        let mut results = Vec::with_capacity(wires_c.len());

        let is_even = g.negate(&input_bits[0])?; //Gives us whether the input is odd or even

        results.extend(Self::compose_field_element::<_, F>(
            g,
            &[is_even],
            rands.next().unwrap(),
        )?);
        let mut outputs = Vec::with_capacity(NUM_WNAF_DIGITS_PER_SCALAR - 1);
        let mut underflow_bits = Vec::with_capacity(NUM_WNAF_DIGITS_PER_SCALAR - 1);

        for i in 0..NUM_WNAF_DIGITS_PER_SCALAR {
            let raw_slice = &input_bits[..4];
            let is_even = g.negate(&raw_slice[0])?;
            let is_even = [is_even, g.const_zero()?, g.const_zero()?, g.const_zero()?];

            let mut wnaf_slice = raw_slice.to_owned();
            let mut underflow_bit = g.const_zero()?;

            wnaf_slice = Self::bin_addition_no_carry(g, &wnaf_slice, &is_even)?;
            if i != 0 {
                // We optimize the following code
                // let subtrahend = [
                //     g.const_zero()?,
                //     g.const_zero()?,
                //     g.const_zero()?,
                //     g.const_zero()?,
                //     is_even[0].clone(),
                // ]; // Either 0 or 16, depending on is_even
                // (previous_slice, underflow_bit) =
                //     Self::bin_subtraction(g, &previous_slice, &subtrahend)?;

                // Last bit with is_even[0]
                let y = g.negate(&is_even[0])?;
                let res = Self::full_adder_cin_set(g, &previous_slice[4], &y)?;
                previous_slice[4] = res.0;
                underflow_bit = res.1;
            }

            if i > 0 {
                outputs.push(previous_slice);
                underflow_bits.push(underflow_bit);
            }
            previous_slice = wnaf_slice;
            previous_slice.resize(5, g.const_zero()?);

            input_bits = input_bits[4..].to_vec();
            input_bits.resize(input_bitlen, g.const_zero()?);
        }
        outputs.push(previous_slice);
        outputs.reverse();
        underflow_bits.push(g.const_one()?);
        underflow_bits.reverse();

        for i in 0..num_rows_per_scalar {
            let slice0 = &outputs[i * WNAF_DIGITS_PER_ROW];
            let slice1 = &outputs[i * WNAF_DIGITS_PER_ROW + 1];
            let slice2 = &outputs[i * WNAF_DIGITS_PER_ROW + 2];
            let slice3 = &outputs[i * WNAF_DIGITS_PER_ROW + 3];
            let underflow0 = &underflow_bits[i * WNAF_DIGITS_PER_ROW];
            let underflow1 = &underflow_bits[i * WNAF_DIGITS_PER_ROW + 1];
            let underflow2 = &underflow_bits[i * WNAF_DIGITS_PER_ROW + 2];
            let underflow3 = &underflow_bits[i * WNAF_DIGITS_PER_ROW + 3];

            let mut slice0base2 =
                Self::bin_addition_constant_no_carry(g, slice0, &constant_fifteen)?; // The results of this later get (x + 15) / 2. Since these are always even, we can just add 15 and shift
            let mut slice1base2 =
                Self::bin_addition_constant_no_carry(g, slice1, &constant_fifteen)?; // The results of this later get (x + 15) / 2. Since these are always even, we can just add 15 and shift
            let mut slice2base2 =
                Self::bin_addition_constant_no_carry(g, slice2, &constant_fifteen)?; // The results of this later get (x + 15) / 2. Since these are always even, we can just add 15 and shift
            let mut slice3base2 =
                Self::bin_addition_constant_no_carry(g, slice3, &constant_fifteen)?; // The results of this later get (x + 15) / 2. Since these are always even, we can just add 15 and shift
            for (slice, overflow) in [
                (&mut slice0base2, underflow0),
                (&mut slice1base2, underflow1),
                (&mut slice2base2, underflow2),
                (&mut slice3base2, underflow3),
            ] {
                slice.remove(0);
                slice.push(g.const_zero()?);
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    slice,
                    rands.next().unwrap(),
                )?);
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    std::slice::from_ref(overflow),
                    rands.next().unwrap(),
                )?);
            }

            let row_s1 = &slice0base2[2..];
            let row_s2 = &slice0base2[0..2];
            let row_s3 = &slice1base2[2..];
            let row_s4 = &slice1base2[0..2];
            let row_s5 = &slice2base2[2..];
            let row_s6 = &slice2base2[0..2];
            let row_s7 = &slice3base2[2..];
            let row_s8 = &slice3base2[0..2];
            for row in [
                row_s1, row_s2, row_s3, row_s4, row_s5, row_s6, row_s7, row_s8,
            ] {
                results.extend(Self::compose_field_element::<_, F>(
                    g,
                    row,
                    rands.next().unwrap(),
                )?);
            }
            // let row_chunk = slice3 + (slice2 << 4) + (slice1 << 8) + (slice0 << 12); but all slices have 5 bit and might be negative
            let mut slice3_ = vec![slice3[4].to_owned(); 32];
            let mut slice2_ = vec![slice2[4].to_owned(); 28];
            let mut slice1_ = vec![slice1[4].to_owned(); 24];
            let mut slice0_ = vec![slice0[4].to_owned(); 20];
            slice3_[..4].clone_from_slice(&slice3[..4]);
            slice2_[..4].clone_from_slice(&slice2[..4]);
            slice1_[..4].clone_from_slice(&slice1[..4]);
            slice0_[..4].clone_from_slice(&slice0[..4]);

            let add1 = Self::bin_addition_no_carry(g, &slice3_[4..], &slice2_)?;
            let add2 = Self::bin_addition_no_carry(g, &slice1_[4..], &slice0_)?;
            slice3_[4..].clone_from_slice(&add1);
            slice1_[4..].clone_from_slice(&add2);
            let add3 = Self::bin_addition_no_carry(g, &slice3_[8..], &slice1_)?;
            slice3_[8..].clone_from_slice(&add3);
            let mut row_chunk = slice3_;

            // twos complement if negative
            let is_negative_value = row_chunk.last().unwrap().to_owned();
            for x in &mut row_chunk {
                *x = g.xor(x, &is_negative_value)?;
            }

            let mut const_is_negative = vec![g.const_zero()?; 32];
            const_is_negative[0] = is_negative_value.clone();
            let row_chunk = Self::bin_addition_no_carry(g, &row_chunk, &const_is_negative)?;

            results.extend(Self::compose_field_element::<_, F>(
                g,
                &row_chunk,
                rands.next().unwrap(),
            )?);
            results.extend(Self::compose_field_element::<_, F>(
                g,
                &[is_negative_value],
                rands.next().unwrap(),
            )?);
        }

        Ok(results)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::protocols::rep3::{
        Rep3State,
        conversion::A2BType,
        yao::{evaluator::Rep3Evaluator, fancy::WireMod2, garbler::Rep3Garbler},
    };
    use ark_ff::BigInteger;
    use mpc_net::local::LocalNetwork;
    use rand::{Rng, thread_rng};
    use std::marker::PhantomData;

    const TESTRUNS: usize = 5;

    /// A circuit on two encoded field elements, run by the garblers and the evaluator alike.
    trait TestCircuit: Sync {
        fn build<G: FancyBinary<Item = WireMod2> + FancyBinaryConstant>(
            &self,
            g: &mut G,
            x: &BinaryBundle<WireMod2>,
            y: &BinaryBundle<WireMod2>,
        ) -> Result<Vec<WireMod2>, GcError>;
    }

    /// Runs `circuit` on `x` and `y` with [`Rep3Garbler`] (ID1, ID2) and [`Rep3Evaluator`] (ID0) and returns the output bits of all three parties.
    fn run_3party<F: FieldUint>(circuit: &impl TestCircuit, x: F, y: F) -> [Vec<bool>; 3] {
        let [net0, net1, net2] = LocalNetwork::new_3_parties();
        std::thread::scope(|s| {
            let [garbler1, garbler2] = [net1, net2].map(|net| {
                s.spawn(move || {
                    let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                    let mut garbler = Rep3Garbler::new(&net, &mut state);
                    let x = garbler.encode_field(x);
                    let y = garbler.encode_field(y);

                    // This is without OT, just a simulation
                    garbler.add_bundle_to_circuit(&x.evaluator_wires);
                    garbler.add_bundle_to_circuit(&y.evaluator_wires);

                    let output = circuit
                        .build(&mut garbler, &x.garbler_wires, &y.garbler_wires)
                        .unwrap();
                    garbler.output_all_parties(&output).unwrap()
                })
            });
            let evaluator = s.spawn(move || {
                let _state = Rep3State::new(&net0, A2BType::default()).unwrap(); // DONT REMOVE
                let mut evaluator = Rep3Evaluator::new(&net0);
                let n_bits = F::MODULUS_BIT_SIZE as usize;

                // This is without OT, just a simulation
                evaluator.receive_circuit().unwrap();
                let x = evaluator.receive_bundle_from_circuit(n_bits).unwrap();
                let y = evaluator.receive_bundle_from_circuit(n_bits).unwrap();

                let output = circuit.build(&mut evaluator, &x, &y).unwrap();
                evaluator.output_all_parties(&output).unwrap()
            });
            [evaluator, garbler1, garbler2].map(|h| h.join().unwrap())
        })
    }

    /// `x + y mod p`.
    struct AdderModP<F>(PhantomData<F>);

    impl<F: FieldUint> TestCircuit for AdderModP<F> {
        fn build<G: FancyBinary<Item = WireMod2> + FancyBinaryConstant>(
            &self,
            g: &mut G,
            x: &BinaryBundle<WireMod2>,
            y: &BinaryBundle<WireMod2>,
        ) -> Result<Vec<WireMod2>, GcError> {
            Ok(GarbledCircuits::adder_mod_p::<_, F>(g, x, y)?
                .wires()
                .to_vec())
        }
    }

    /// The lowest 64 bits of `x`, each xored with the corresponding bit of the public constant.
    struct XorConstant(u64);

    impl TestCircuit for XorConstant {
        fn build<G: FancyBinary<Item = WireMod2> + FancyBinaryConstant>(
            &self,
            g: &mut G,
            x: &BinaryBundle<WireMod2>,
            _: &BinaryBundle<WireMod2>,
        ) -> Result<Vec<WireMod2>, GcError> {
            let c = GarbledCircuits::constant_bundle_from_usize(g, self.0 as usize, 64)?;
            x.iter().zip(&c).map(|(x, c)| g.xor(x, c)).collect()
        }
    }

    fn gc_test_adder_mod_p<F: FieldUint>() {
        let mut rng = thread_rng();
        let x = F::rand(&mut rng);
        let y = F::rand(&mut rng);

        for output in run_3party(&AdderModP::<F>(PhantomData), x, y) {
            assert_eq!(GCUtils::bits_to_field::<F>(&output).unwrap(), x + y);
        }
    }

    fn gc_test_xor_constant<F: FieldUint>() {
        let mut rng = thread_rng();
        let x = F::rand(&mut rng);
        let c = rng.r#gen::<u64>();

        let x_bits = x.into_bigint().to_bits_le();
        let expected = (0..64)
            .map(|i| x_bits[i] ^ ((c >> i) & 1 == 1))
            .collect::<Vec<_>>();
        for output in run_3party(&XorConstant(c), x, F::zero()) {
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn gc_test_bn254_adder_mod_p() {
        for _ in 0..TESTRUNS {
            gc_test_adder_mod_p::<ark_bn254::Fr>();
        }
    }

    #[test]
    fn gc_test_bn254_xor_constant() {
        for _ in 0..TESTRUNS {
            gc_test_xor_constant::<ark_bn254::Fr>();
        }
    }

    /// Evaluates circuits on plain bits and counts the AND gates, i.e., what a garbled circuit would pay for.
    #[derive(Default)]
    struct PlainCounter {
        ands: usize,
    }

    impl super::super::fancy::Fancy for PlainCounter {
        type Item = bool;

        fn constant(&mut self, x: u16) -> Result<bool, GcError> {
            Ok(x != 0)
        }

        fn output(&mut self, x: &bool) -> Result<Option<u16>, GcError> {
            Ok(Some(*x as u16))
        }
    }

    impl FancyBinary for PlainCounter {
        fn xor(&mut self, x: &bool, y: &bool) -> Result<bool, GcError> {
            Ok(x ^ y)
        }

        fn and(&mut self, x: &bool, y: &bool) -> Result<bool, GcError> {
            self.ands += 1;
            Ok(x & y)
        }

        fn negate(&mut self, x: &bool) -> Result<bool, GcError> {
            Ok(!x)
        }
    }

    impl FancyBinaryConstant for PlainCounter {
        fn const_zero(&mut self) -> Result<bool, GcError> {
            Ok(false)
        }

        fn const_one(&mut self) -> Result<bool, GcError> {
            Ok(true)
        }
    }

    fn to_bits(x: u128, n: usize) -> Vec<bool> {
        (0..n).map(|i| i < 128 && (x >> i) & 1 == 1).collect()
    }

    fn from_bits(bits: &[bool]) -> u128 {
        bits.iter()
            .enumerate()
            .filter(|(_, b)| **b)
            .fold(0, |acc, (i, _)| {
                acc | 1u128.checked_shl(i as u32).expect("value fits in 128 bits")
            })
    }

    #[test]
    fn half_adder_const() {
        let mut g = PlainCounter::default();
        for a in [false, true] {
            for b in [false, true] {
                let (s, c) = GarbledCircuits::half_adder_const(&mut g, &a, b).unwrap();
                assert_eq!((s, c), (a ^ b, a & b), "a={a} b={b}");
            }
        }
    }

    #[test]
    fn bin_addition_constant_no_carry() {
        let mut g = PlainCounter::default();
        for n in 1..=6 {
            let mask = (1u128 << n) - 1;
            for x in 0..=mask {
                for c in 0..=mask {
                    let res = GarbledCircuits::bin_addition_constant_no_carry(
                        &mut g,
                        &to_bits(x, n),
                        &to_bits(c, n),
                    )
                    .unwrap();
                    assert_eq!(from_bits(&res), (x + c) & mask, "n={n} x={x} c={c}");
                }
            }
        }
    }

    fn check_div_by_public(x: u128, d: u128, n: usize, divisor_len: usize) {
        let mut g = PlainCounter::default();
        let (q, r) =
            GarbledCircuits::bin_div_by_public(&mut g, &to_bits(x, n), &to_bits(d, divisor_len))
                .unwrap();
        assert_eq!((q.len(), r.len()), (n, n));
        let q_expected = x.checked_div(d).unwrap_or((1u128 << n) - 1);
        let r_expected = x.checked_rem(d).unwrap_or(x);
        assert_eq!(
            (from_bits(&q), from_bits(&r)),
            (q_expected, r_expected),
            "x={x} d={d} n={n} divisor_len={divisor_len}"
        );
    }

    #[test]
    fn bin_div_by_public_exhaustive() {
        // Covers divisors 0, 1, powers of two, n == bitlen(divisor) and divisors longer than the dividend
        for n in 1..=7 {
            for x in 0..1u128 << n {
                for d in 0..1u128 << (n + 1) {
                    check_div_by_public(x, d, n, n + 1);
                }
            }
        }
    }

    #[test]
    fn bin_div_by_public_wide() {
        let mut rng = thread_rng();
        for n in [64usize, 127] {
            let mask = (1u128 << n) - 1;
            for _ in 0..20 {
                let x = rng.r#gen::<u128>() & mask;
                let random = rng.r#gen::<u128>() & mask;
                let small = rng.r#gen_range(1..1u128 << 16);
                for d in [
                    1,
                    2,
                    3,
                    10,
                    28,
                    255,
                    256,
                    1000,
                    1 << (n - 1),
                    mask,
                    random,
                    small,
                ] {
                    check_div_by_public(x, d, n, n);
                }
            }
        }
    }

    #[test]
    fn bin_modulo_reduction_and_slicing() {
        let mut rng = thread_rng();
        let mut g = PlainCounter::default();
        for modulus in [2u64, 3, 7, 8, 10, 28, 255, 256, 1000, u64::MAX] {
            let base_ceil = (u64::BITS - modulus.saturating_sub(1).leading_zeros()) as usize;
            for n in [1usize, 2, 5, 9, 64] {
                let x = rng.r#gen::<u64>() as u128 & ((1u128 << n) - 1);
                let (b, k) =
                    GarbledCircuits::bin_modulo_reduction(&mut g, &to_bits(x, n), modulus).unwrap();
                assert_eq!(b.len(), base_ceil);
                assert_eq!(
                    from_bits(&b),
                    x % modulus as u128,
                    "x={x} m={modulus} n={n}"
                );
                assert_eq!(
                    from_bits(&k),
                    x / modulus as u128,
                    "x={x} m={modulus} n={n}"
                );

                let num_decomps = 70;
                let slices = GarbledCircuits::bin_slicing_using_arbitrary_base(
                    &mut g,
                    &to_bits(x, n),
                    modulus,
                    num_decomps,
                )
                .unwrap();
                let mut rest = x;
                for slice in slices {
                    assert_eq!(slice.len(), base_ceil);
                    assert_eq!(from_bits(&slice), rest % modulus as u128);
                    rest /= modulus as u128;
                }
            }
        }
    }

    #[test]
    fn accumulate_normalized_slices() {
        let mut rng = thread_rng();
        let mut g = PlainCounter::default();
        for table in [
            SHA256Table::Choose,
            SHA256Table::Majority,
            SHA256Table::WitnessExtension,
        ] {
            for num_slices in 0..=12 {
                let slices = (0..num_slices)
                    .map(|_| (0..5).map(|_| rng.r#gen::<bool>()).collect::<Vec<_>>())
                    .collect::<Vec<_>>();
                let mut expected = 0;
                for (i, slice) in slices.iter().enumerate() {
                    let value = match table {
                        SHA256Table::Choose => {
                            GarbledCircuits::get_choose_normalization_table_value(&mut g, slice)
                        }
                        SHA256Table::Majority => {
                            GarbledCircuits::get_majority_normalization_table_value(&mut g, slice)
                        }
                        SHA256Table::WitnessExtension => {
                            GarbledCircuits::get_witness_extension_normalization_table_value(
                                &mut g, slice,
                            )
                        }
                    }
                    .unwrap();
                    expected += from_bits(&value) << i;
                }
                let result = GarbledCircuits::accumulate_normalized_slices(
                    &mut g,
                    slices.iter().map(Vec::as_slice),
                    &table,
                )
                .unwrap();
                assert_eq!(
                    from_bits(&result),
                    expected,
                    "{table:?} {num_slices} slices"
                );
            }
        }
    }

    /// Against a plain implementation, as BasicTableId::get_xor_rotate_values_from_key_with_filter in co-builder. With zero masks, the composed outputs are the values themselves.
    #[test]
    fn xor_rotate_values_with_filter() {
        let mut rng = thread_rng();
        let n = <ark_bn254::Fr as ark_ff::PrimeField>::MODULUS_BIT_SIZE as usize;
        let mut g = PlainCounter::default();
        // The builder's BLAKE2s tables, and mixed slice sizes
        let cases: [(&[u32], &[usize], &[bool]); 3] = [
            (
                &[6, 6, 6, 6, 6, 2],
                &[0, 0, 4, 0, 0, 0],
                &[false, false, false, false, false, true],
            ),
            (
                &[6, 6, 6, 6, 6, 2],
                &[0, 1, 0, 0, 0, 0],
                &[false, false, false, false, false, true],
            ),
            (
                &[2, 6, 4, 12, 3, 5],
                &[0, 7, 0, 12, 3, 1],
                &[false, true, false, true, true, false],
            ),
        ];
        for (sizes, rotation, filter) in cases {
            let total: u32 = sizes.iter().sum();
            for _ in 0..TESTRUNS {
                let x = rng.r#gen::<u128>() & ((1 << total) - 1);
                let y = rng.r#gen::<u128>() & ((1 << total) - 1);
                let zeros = vec![false; n];
                let wires_c = vec![false; 3 * sizes.len() * n];
                let base_bits = sizes.iter().map(|s| 1u64 << s).collect::<Vec<_>>();
                let result =
                    GarbledCircuits::slice_and_get_xor_rotate_values_from_key_with_filter::<
                        _,
                        ark_bn254::Fr,
                    >(
                        &mut g,
                        &to_bits(x, n),
                        &zeros,
                        &to_bits(y, n),
                        &zeros,
                        &wires_c,
                        &base_bits,
                        rotation,
                        filter,
                    )
                    .unwrap();
                let result = result.chunks(n).map(from_bits).collect::<Vec<_>>();

                let slices = |v: u128| {
                    let mut offset = 0;
                    sizes
                        .iter()
                        .map(|&s| {
                            let slice = (v >> offset) & ((1 << s) - 1);
                            offset += s;
                            slice
                        })
                        .collect::<Vec<_>>()
                };
                let (xs, ys) = (slices(x), slices(y));
                let mut expected = xs.clone();
                expected.extend(&ys);
                for i in 0..sizes.len() {
                    let (a, b) = if filter[i] {
                        (xs[i] & 3, ys[i] & 3)
                    } else {
                        (xs[i], ys[i])
                    };
                    expected.push(((a ^ b) as u32).rotate_right(rotation[i] as u32) as u128);
                }
                assert_eq!(result, expected, "sizes {sizes:?}");
            }
        }
    }

    #[test]
    fn and_counts() {
        let mut rng = thread_rng();
        for (n, d) in [
            (64usize, 10u128),
            (64, 1000),
            (64, 255),
            (128, 3),
            (254, 28),
        ] {
            let x = rng.r#gen::<u128>() & ((1u128 << n.min(127)) - 1);
            let xs = to_bits(x, n);
            let ds = to_bits(d, n);

            let mut g = PlainCounter::default();
            GarbledCircuits::bin_div_by_public(&mut g, &xs, &ds).unwrap();
            let div = g.ands;

            let mut g = PlainCounter::default();
            GarbledCircuits::bin_modulo_reduction(&mut g, &xs, d as u64).unwrap();
            let modred = g.ands;

            println!(
                "n={n:3} d={d:5}: bin_div_by_public {div:6} ANDs, bin_modulo_reduction {modred:6} ANDs"
            );
        }
        let mut random_bits = |n: usize| (0..n).map(|_| rng.r#gen::<bool>()).collect::<Vec<_>>();
        let n = <ark_bn254::Fr as ark_ff::PrimeField>::MODULUS_BIT_SIZE as usize;
        let [x1, x2, y1, y2] = [(); 4].map(|_| random_bits(n));

        let base_bits = [1 << 11, 1 << 11, 1 << 10];
        let wires_c = random_bits((2 * base_bits.len() + 64 * base_bits.len()) * n);
        let mut g = PlainCounter::default();
        GarbledCircuits::slice_and_get_sparse_table_with_rotation_values::<_, ark_bn254::Fr>(
            &mut g,
            &x1,
            &x2,
            &y1,
            &y2,
            &wires_c,
            &base_bits,
            &[6, 0, 3],
            32,
        )
        .unwrap();
        println!(
            "slice_and_get_sparse_table_with_rotation_values(11/11/10 bits): {} ANDs",
            g.ands
        );

        let base_bits = [9u64.pow(4); 2];
        for (return_type, outputs_per_slice) in [
            (ReturnType::BinaryAsArithmetic, 10),
            (ReturnType::Arithmetic, 3),
        ] {
            let wires_c = random_bits(outputs_per_slice * base_bits.len() * n);
            let mut g = PlainCounter::default();
            GarbledCircuits::slice_and_map_from_sparse_form::<_, ark_bn254::Fr>(
                &mut g,
                &x1,
                &x2,
                &y1,
                &y2,
                &wires_c,
                &base_bits,
                9,
                64,
                return_type,
            )
            .unwrap();
            println!(
                "slice_and_map_from_sparse_form({return_type:?}, 2 x 9^4): {} ANDs",
                g.ands
            );
        }

        // The SHA-256 output tables of the builder
        for (table, base_bits, base) in [
            (SHA256Table::Choose, vec![28u64.pow(2); 16], 28),
            (SHA256Table::Majority, vec![16u64.pow(3); 11], 16),
            (SHA256Table::WitnessExtension, vec![16u64.pow(3); 11], 16),
        ] {
            let total_bits = base_bits[0].next_power_of_two().ilog2() as usize * base_bits.len();
            let wires_c = random_bits(3 * base_bits.len() * n);
            let mut g = PlainCounter::default();
            GarbledCircuits::slice_and_get_sparse_normalization_values::<_, ark_bn254::Fr>(
                &mut g, &x1, &x2, &y1, &y2, &wires_c, &base_bits, base, total_bits, &table,
            )
            .unwrap();
            println!(
                "slice_and_get_sparse_normalization_values({table:?}): {} ANDs",
                g.ands
            );
        }

        let xs = to_bits(rng.r#gen::<u128>(), 254);
        let mut g = PlainCounter::default();
        GarbledCircuits::bin_slicing_using_arbitrary_base(&mut g, &xs, 28, 5).unwrap();
        println!(
            "bin_slicing_using_arbitrary_base(254 bits, base 28, 5 slices): {} ANDs",
            g.ands
        );
    }
}
