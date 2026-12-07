//! Accelerators for the Poseidon2 permutation
//!
//! An accelerator computes the permutation together with the intermediate values a circuit needs for its witness, such that the witness extension does not have to evaluate the circuit gate by gate.
//!
//! The code which computes the values is the same for all fields. The position of each value in the witness of the circuit is specific to the parameter set and is thus defined per field in the submodules.

pub(crate) mod bls12_381;
pub(crate) mod bn254;
pub(crate) mod circom;
#[cfg(feature = "shamir")]
pub(crate) mod shamir_circom;

use ark_ff::PrimeField;
#[cfg(feature = "rep3")]
pub use circom::CircomTraceBatchedHasher;
pub use circom::CircomTracePlainHasher;
#[cfg(feature = "shamir")]
pub use shamir_circom::CircomTraceShamirHasher;
use std::any::TypeId;

/// Where the intermediate values of one Poseidon2 permutation are placed in the witness of the Circom `Poseidon2` component.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CircomWitnessLayout {
    /// The position of each traced value, relative to the first intermediate signal of the component. The list is consumed positionally in the order the values are computed, it is not sorted.
    pub(crate) indices: &'static [u16],
    /// The length of the trace, i.e., one more than the largest index.
    pub(crate) size: usize,
}

/// Returns the witness layout of the Circom `Poseidon2` component for the field `F` and the state size `t`, if there is an accelerator for them.
fn try_circom_witness_layout<F: PrimeField>(t: usize) -> Option<CircomWitnessLayout> {
    if TypeId::of::<F>() == TypeId::of::<ark_bn254::Fr>() {
        bn254::circom_witness_layout(t)
    } else if TypeId::of::<F>() == TypeId::of::<ark_bls12_381::Fr>() {
        bls12_381::circom_witness_layout(t)
    } else {
        None
    }
}

/// Returns the witness layout of the Circom `Poseidon2` component for the field `F` and the state size `T`.
pub(crate) fn circom_witness_layout<F: PrimeField, const T: usize>()
-> eyre::Result<CircomWitnessLayout> {
    try_circom_witness_layout::<F>(T).ok_or_else(|| {
        eyre::eyre!("The Poseidon2 accelerator does not support this field with state size {T}")
    })
}

/// Returns whether there is an accelerator for the Circom `Poseidon2` component over the field `F` with the state size `t`.
///
/// The accelerators only exist for the parameter sets of this crate, see [`Poseidon2::default`](super::Poseidon2). For everything else the component has to be evaluated like any other component.
pub fn has_circom_accelerator<F: PrimeField>(t: usize) -> bool {
    try_circom_witness_layout::<F>(t).is_some()
}

#[cfg(test)]
mod tests {
    use super::has_circom_accelerator;

    #[test]
    fn supported_fields_and_state_sizes() {
        for t in 0..=24 {
            let supported = matches!(t, 2 | 3 | 4 | 8 | 12 | 16);
            assert_eq!(has_circom_accelerator::<ark_bn254::Fr>(t), supported);
            assert_eq!(has_circom_accelerator::<ark_bls12_381::Fr>(t), supported);
            assert!(!has_circom_accelerator::<ark_bn254::Fq>(t));
        }
    }
}
