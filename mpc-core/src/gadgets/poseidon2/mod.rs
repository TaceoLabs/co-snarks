//! Poseidon2
//!
//! This module contains implementations of the Poseidon2 permutation.

#[cfg(feature = "poseidon2-accelerators")]
pub(crate) mod accelerators;
pub(crate) mod poseidon2_params;
pub(crate) mod poseidon2_permutation;
#[cfg(feature = "rep3")]
pub(crate) mod rep3;
#[cfg(feature = "shamir")]
pub(crate) mod shamir;
#[cfg(all(feature = "poseidon2-accelerators", feature = "rep3"))]
pub use accelerators::CircomTraceBatchedHasher;
#[cfg(all(feature = "poseidon2-accelerators", feature = "shamir"))]
pub use accelerators::CircomTraceShamirHasher;
#[cfg(feature = "poseidon2-accelerators")]
pub use accelerators::{CircomTracePlainHasher, has_circom_accelerator};
pub use poseidon2_params::{
    POSEIDON2_BLS12_381_T2_PARAMS, POSEIDON2_BLS12_381_T3_PARAMS, POSEIDON2_BLS12_381_T4_PARAMS,
    POSEIDON2_BLS12_381_T8_PARAMS, POSEIDON2_BLS12_381_T12_PARAMS, POSEIDON2_BLS12_381_T16_PARAMS,
    POSEIDON2_BN254_T2_PARAMS, POSEIDON2_BN254_T3_PARAMS, POSEIDON2_BN254_T4_PARAMS,
    POSEIDON2_BN254_T8_PARAMS, POSEIDON2_BN254_T12_PARAMS, POSEIDON2_BN254_T16_PARAMS,
    Poseidon2Params,
};
pub use poseidon2_permutation::Poseidon2;

/// The powers of an opened Sbox input y = x - r, together with the public coefficients of the binomial expansions of x^2, x^4 and x^5 for x = y + r.
///
/// The small integer factors are applied with additions, which is cheaper than a field multiplication.
#[cfg(any(feature = "rep3", feature = "shamir"))]
pub(crate) struct SboxPowers<F> {
    y: F,
    y2: F,
    y3: F,
    y4: F,
}

#[cfg(any(feature = "rep3", feature = "shamir"))]
impl<F: ark_ff::PrimeField> SboxPowers<F> {
    pub(crate) fn new(y: &F) -> Self {
        let y2 = y.square();
        let y3 = y2 * y;
        let y4 = y2.square();
        Self { y: *y, y2, y3, y4 }
    }

    fn times_4(x: F) -> F {
        x.double().double()
    }

    fn times_5(x: F) -> F {
        Self::times_4(x) + x
    }

    pub(crate) fn y5(&self) -> F {
        self.y4 * self.y
    }

    pub(crate) fn five_y(&self) -> F {
        Self::times_5(self.y)
    }

    pub(crate) fn ten_y2(&self) -> F {
        Self::times_5(self.y2).double()
    }

    pub(crate) fn ten_y3(&self) -> F {
        Self::times_5(self.y3).double()
    }

    pub(crate) fn five_y4(&self) -> F {
        Self::times_5(self.y4)
    }
}

/// The coefficients which only the accelerators need, as they also output x^2 and x^4.
#[cfg(all(
    feature = "poseidon2-accelerators",
    any(feature = "rep3", feature = "shamir")
))]
impl<F: ark_ff::PrimeField> SboxPowers<F> {
    pub(crate) fn y2(&self) -> F {
        self.y2
    }

    pub(crate) fn y4(&self) -> F {
        self.y4
    }

    pub(crate) fn two_y(&self) -> F {
        self.y.double()
    }

    pub(crate) fn four_y(&self) -> F {
        Self::times_4(self.y)
    }

    pub(crate) fn six_y2(&self) -> F {
        let two = self.y2.double();
        two.double() + two
    }

    pub(crate) fn four_y3(&self) -> F {
        Self::times_4(self.y3)
    }
}

/// A struct holding data required for preprocessing the Sbox of the Poseidon2 permutation.
///
/// Each entry (a random value r and its powers) masks the input of exactly one Sbox, which is opened as x - r. An entry must never be used twice: opening two inputs with the same r reveals their difference. The permutations take the entries starting at the current offset and advance it. For the same reason this type does not implement `Clone`.
#[derive(Debug, Default)]
pub struct Poseidon2Precomputations<F> {
    pub(crate) r: Vec<F>,
    pub(crate) r2: Vec<F>,
    pub(crate) r3: Vec<F>,
    pub(crate) r4: Vec<F>,
    pub(crate) r5: Vec<F>,
    pub(crate) offset: usize,
}

impl<F> Poseidon2Precomputations<F> {
    /// Returns the precomputations at a given offset.
    pub fn get(&self, offset: usize) -> (&F, &F, &F, &F, &F) {
        debug_assert!(offset < self.r.len());
        let r = &self.r[offset];
        let r2 = &self.r2[offset];
        let r3 = &self.r3[offset];
        let r4 = &self.r4[offset];
        let r5 = &self.r5[offset];
        (r, r2, r3, r4, r5)
    }

    /// Returns the precomputed r value at a given offset.
    pub fn get_r(&self, offset: usize) -> &F {
        debug_assert!(offset < self.r.len());
        &self.r[offset]
    }

    /// Returns the current offset
    pub fn get_offset(&self) -> usize {
        self.offset
    }

    /// Adds increment to the current offset, i.e., skips entries. The offset must never be decreased, see the documentation of the type.
    pub fn increment_offset(&mut self, increment: usize) {
        self.offset += increment;
    }

    /// Returns whether the precomputations have been consumed.
    pub fn consumed(&self) -> bool {
        debug_assert_eq!(self.r.len(), self.r2.len());
        debug_assert_eq!(self.r.len(), self.r3.len());
        debug_assert_eq!(self.r.len(), self.r4.len());
        debug_assert_eq!(self.r.len(), self.r5.len());
        self.offset >= self.r.len()
    }
}
