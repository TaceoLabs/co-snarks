//! Tests for the Poseidon2 accelerators of the Circom witness extension.
//!
//! The tests are in `tests.rs`, which is included once per field.

macro_rules! accelerator_tests {
    ($name:ident, $curve:ident, $kat:literal, $prefix:ident) => {
        mod $name {
            type Fr = $curve::Fr;

            static KAT_JSON: &str = include_str!($kat);

            paste::paste! {
                use mpc_core::gadgets::poseidon2::{
                    [<$prefix _T2_PARAMS>] as PARAMS_T2, [<$prefix _T3_PARAMS>] as PARAMS_T3,
                    [<$prefix _T4_PARAMS>] as PARAMS_T4, [<$prefix _T8_PARAMS>] as PARAMS_T8,
                    [<$prefix _T12_PARAMS>] as PARAMS_T12,
                    [<$prefix _T16_PARAMS>] as PARAMS_T16,
                };
            }

            include!("tests.rs");
        }
    };
}

accelerator_tests!(
    bn254,
    ark_bn254,
    "../../../../../test_vectors/Groth16/bn254/poseidon/poseidon_trace.json",
    POSEIDON2_BN254
);
accelerator_tests!(
    bls12_381,
    ark_bls12_381,
    "../../../../../test_vectors/Groth16/bls12_381/poseidon/poseidon_trace.json",
    POSEIDON2_BLS12_381
);
