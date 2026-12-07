use ark_ff::PrimeField;

/// A parameter set containing the parameters for the Poseidon2 permutation.
#[derive(Clone, Debug)]
pub struct Poseidon2Params<F: PrimeField, const T: usize, const D: u64> {
    /// The amount of external rounds at the beginning of the permutation.
    pub rounds_f_beginning: usize,
    /// The amount of external rounds at the end of the permutation.
    pub rounds_f_end: usize,
    /// The amount of internal rounds.
    pub rounds_p: usize,
    /// The diagonal of t x t matrix of the internal permutation. Each element is taken minus 1 for more efficient implementations.
    pub mat_internal_diag_m_1: &'static [F; T],
    /// The round constants of the external rounds.
    pub round_constants_external: &'static [[F; T]],
    /// The round constants of the internal rounds.
    pub round_constants_internal: &'static [F],
}

impl<F: PrimeField, const T: usize, const D: u64> Poseidon2Params<F, T, D> {
    pub(crate) const fn new(
        mat_internal_diag_m_1: &'static [F; T],
        round_constants_external: &'static [[F; T]],
        round_constants_internal: &'static [F],
    ) -> Self {
        assert!(T == 2 || T == 3 || ((T <= 24) && T.is_multiple_of(4)));
        assert!(D % 2 == 1);
        let rounds_f = round_constants_external.len();
        assert!(rounds_f.is_multiple_of(2));

        Self {
            rounds_f_beginning: rounds_f / 2,
            rounds_f_end: rounds_f / 2,
            rounds_p: round_constants_internal.len(),
            mat_internal_diag_m_1,
            round_constants_external,
            round_constants_internal,
        }
    }
}

/// Defines the parameter set of a field for one state size. The constants are taken from the `taceo-poseidon2` crate.
macro_rules! params {
    ($name:ident, $curve:ident, $field:literal, $t:ident, $size:literal) => {
        #[doc = concat!("The Poseidon2 parameters for the ", $field, " scalar field with a state of size t=", $size, ".")]
        pub static $name: Poseidon2Params<
            $curve::Fr,
            { taceo_poseidon2::$curve::$t::T },
            { taceo_poseidon2::$curve::$t::D },
        > = Poseidon2Params::new(
            &taceo_poseidon2::$curve::$t::MAT_DIAG_M_1,
            &taceo_poseidon2::$curve::$t::EXTERNAL_RC,
            &taceo_poseidon2::$curve::$t::INTERNAL_RC,
        );
    };
}

use ark_bls12_381 as bls12_381;
use ark_bn254 as bn254;

params!(POSEIDON2_BN254_T2_PARAMS, bn254, "BN254", t2, 2);
params!(POSEIDON2_BN254_T3_PARAMS, bn254, "BN254", t3, 3);
params!(POSEIDON2_BN254_T4_PARAMS, bn254, "BN254", t4, 4);
params!(POSEIDON2_BN254_T8_PARAMS, bn254, "BN254", t8, 8);
params!(POSEIDON2_BN254_T12_PARAMS, bn254, "BN254", t12, 12);
params!(POSEIDON2_BN254_T16_PARAMS, bn254, "BN254", t16, 16);

params!(POSEIDON2_BLS12_381_T2_PARAMS, bls12_381, "BLS12-381", t2, 2);
params!(POSEIDON2_BLS12_381_T3_PARAMS, bls12_381, "BLS12-381", t3, 3);
params!(POSEIDON2_BLS12_381_T4_PARAMS, bls12_381, "BLS12-381", t4, 4);
params!(POSEIDON2_BLS12_381_T8_PARAMS, bls12_381, "BLS12-381", t8, 8);
params!(
    POSEIDON2_BLS12_381_T12_PARAMS,
    bls12_381,
    "BLS12-381",
    t12,
    12
);
params!(
    POSEIDON2_BLS12_381_T16_PARAMS,
    bls12_381,
    "BLS12-381",
    t16,
    16
);
