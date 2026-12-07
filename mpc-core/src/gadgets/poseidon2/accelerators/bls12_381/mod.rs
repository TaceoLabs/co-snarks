//! Constants specific to the circom accelerator for the Poseidon2 permutation over BLS12-381.
//!
//! The witness layout only depends on the structure of the circom circuit, i.e., on the state size and the number of rounds, and not on the values of the round constants. The parameter sets of BLS12-381 have the same number of rounds as the ones of BN254, so the layouts are the same.

use super::CircomWitnessLayout;

/// Checks at compile time that the parameter sets of both fields have the same number of rounds for a state size.
macro_rules! assert_same_rounds {
    ($($t:ident),+) => {
        $(const _: () = {
            use taceo_poseidon2::{bls12_381, bn254};
            assert!(bls12_381::$t::T == bn254::$t::T);
            assert!(bls12_381::$t::ROUNDS_F == bn254::$t::ROUNDS_F);
            assert!(bls12_381::$t::ROUNDS_P == bn254::$t::ROUNDS_P);
        };)+
    };
}
assert_same_rounds!(t2, t3, t4, t8, t12, t16);

/// Returns the witness layout of the Circom `Poseidon2` component over BLS12-381 for the state size `t`, if it is supported.
pub(crate) fn circom_witness_layout(t: usize) -> Option<CircomWitnessLayout> {
    super::bn254::circom_witness_layout(t)
}
