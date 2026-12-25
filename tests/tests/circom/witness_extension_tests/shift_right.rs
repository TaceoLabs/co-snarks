//! The right shift of the plain VM gives what circom gives:
//! - for `0 <= k <= p / 2`: `a / 2^k` (zero for `k >= b`, where `b = F::MODULUS_BIT_SIZE`)
//! - for `p / 2 < k < p`: `a << (p - k)` (a shift by a negative amount)
//!
//! That of a shared value by a public shift gives the exact right shift for non-negative
//! shifts, and delegates to left shift by `p - k` for negative shifts `p / 2 < k < p`.

use ark_bls12_381::Bls12_381;
use ark_bn254::{Bn254, Fr};
use ark_ff::{BigInteger, Field, PrimeField, UniformRand, Zero};
use circom_mpc_compiler::{CoCircomCompiler, CompilerConfig, SimplificationLevel};
use circom_mpc_vm::{
    mpc_vm::{Rep3WitnessExtension, ShamirWitnessExtension, VMConfig},
    types::CoCircomCompilerParsed,
    Rep3VmType, ShamirVmType,
};
use itertools::izip;
use mpc_core::protocols::{rep3, shamir};
use mpc_net::local::LocalNetwork;
use num_bigint::BigUint;
use tests::test_utils;

const CIRCUIT: &str = "../test_vectors/WitnessExtension/tests/shift_right.circom";

fn circuit() -> CoCircomCompilerParsed<Fr> {
    let config = CompilerConfig {
        simplification: SimplificationLevel::O2(usize::MAX),
        ..CompilerConfig::default()
    };
    CoCircomCompiler::<Bn254>::parse(CIRCUIT.to_owned(), config).unwrap()
}

fn run_plain_fr(value: Fr, shift: Fr) -> Fr {
    let witness = circuit()
        .to_plain_vm(VMConfig::default())
        .run_with_flat(vec![value, shift])
        .unwrap()
        .into_shared_witness();
    // The constant one, then the output
    witness.public_inputs[1]
}

fn run_rep3_fr(value: Fr, shift: Fr) -> Fr {
    let shares = rep3::share_field_elements(&[value], &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new_3_parties(), shares)
        .map(|(net, share)| {
            std::thread::spawn(move || {
                let input = vec![Rep3VmType::Arithmetic(share[0]), Rep3VmType::Public(shift)];
                Rep3WitnessExtension::new(&net, &circuit(), VMConfig::default())
                    .unwrap()
                    .run_with_flat(input)
                    .unwrap()
                    .into_shared_witness()
            })
        })
        .collect::<Vec<_>>();
    let [r1, r2, r3]: [_; 3] = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    test_utils::combine_field_elements_for_vm(r1, r2, r3)[1]
}

fn run_rep3_public_fr(value: Fr, shift: Fr) -> Fr {
    let threads = LocalNetwork::new_3_parties()
        .into_iter()
        .map(|net| {
            std::thread::spawn(move || {
                let input = vec![Rep3VmType::Public(value), Rep3VmType::Public(shift)];
                Rep3WitnessExtension::new(&net, &circuit(), VMConfig::default())
                    .unwrap()
                    .run_with_flat(input)
                    .unwrap()
                    .into_shared_witness()
            })
        })
        .collect::<Vec<_>>();
    let [r1, r2, r3]: [_; 3] = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    test_utils::combine_field_elements_for_vm(r1, r2, r3)[1]
}

fn run_shamir_fr(value: Fr, shift: Fr) -> Fr {
    let (num_parties, threshold) = (3, 1);
    let shares =
        shamir::share_field_elements(&[value], threshold, num_parties, &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new(num_parties), shares)
        .map(|(net, share)| {
            std::thread::spawn(move || {
                let input = vec![
                    ShamirVmType::Arithmetic(share[0]),
                    ShamirVmType::Public(shift),
                ];
                let config = VMConfig::default();
                ShamirWitnessExtension::new(&net, num_parties, threshold, 0, &circuit(), config)
                    .unwrap()
                    .run_with_flat(input)
                    .unwrap()
                    .into_shared_witness()
            })
        })
        .collect::<Vec<_>>();
    let results = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Vec<_>>();
    let output = results[0].public_inputs[1];
    assert!(results.iter().all(|r| r.public_inputs[1] == output));
    output
}

fn run_shamir_public_fr(value: Fr, shift: Fr) -> Fr {
    let (num_parties, threshold) = (3, 1);
    let threads = LocalNetwork::new(num_parties)
        .into_iter()
        .map(|net| {
            std::thread::spawn(move || {
                let input = vec![ShamirVmType::Public(value), ShamirVmType::Public(shift)];
                let config = VMConfig::default();
                ShamirWitnessExtension::new(&net, num_parties, threshold, 0, &circuit(), config)
                    .unwrap()
                    .run_with_flat(input)
                    .unwrap()
                    .into_shared_witness()
            })
        })
        .collect::<Vec<_>>();
    let results = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Vec<_>>();
    let output = results[0].public_inputs[1];
    assert!(results.iter().all(|r| r.public_inputs[1] == output));
    output
}

/// Exact circom `shift_r` semantics from `circom_algebra::modular_arithmetic` for any `shift` in `F`.
fn circom_shift_r<F: PrimeField>(value: F, shift: F) -> F {
    let neg_one = F::from(2u64).inverse().unwrap(); // (p + 1) / 2
    let val = BigUint::from_bytes_le(&value.into_bigint().to_bytes_le());
    if shift >= neg_one {
        // Negative shift: a >> k = a << (p - k)
        let k = BigUint::from_bytes_le(&(-shift).into_bigint().to_bytes_le());
        let Ok(k) = u64::try_from(&k) else {
            return F::zero();
        };
        if k >= u64::from(F::MODULUS_BIT_SIZE) {
            return F::zero();
        }
        let mask = (BigUint::from(1u64) << F::MODULUS_BIT_SIZE) - 1u64;
        F::from((val << k) & mask)
    } else {
        let k = BigUint::from_bytes_le(&shift.into_bigint().to_bytes_le());
        let Ok(k) = u64::try_from(&k) else {
            return F::zero();
        };
        if k >= u64::from(F::MODULUS_BIT_SIZE) {
            return F::zero();
        }
        F::from(val >> k)
    }
}

#[test]
fn shift_by_the_bits_of_the_modulus_or_more_is_zero() {
    let two_pow_64 = Fr::from(1u128 << 64);
    let half = -Fr::from(1) / Fr::from(2); // (p - 1) / 2
    let shifts = [
        Fr::from(254),
        Fr::from(255),
        Fr::from(256),
        Fr::from(1000),
        Fr::from(u64::from(u32::MAX)),
        Fr::from(1u64 << 32),
        two_pow_64,
        half,
    ];
    for shift in shifts {
        assert!(run_plain_fr(Fr::from(1), shift).is_zero(), "shift {shift}");
        assert!(run_plain_fr(-Fr::from(1), shift).is_zero(), "shift {shift}");
    }
}

#[test]
fn matches_circom_positive_and_negative() {
    let mut rng = rand::thread_rng();
    let half = -Fr::from(1) / Fr::from(2); // (p - 1) / 2
    let neg_one = Fr::from(2u64).inverse().unwrap(); // (p + 1) / 2

    // Exact issue #591 witness vector: 7 >> (p - 1) == 14
    assert_eq!(run_plain_fr(Fr::from(7), -Fr::from(1)), Fr::from(14));
    // Negative right shift masks at 2^254 just like left shift: 3 >> (p - 253) == 2^253
    assert_eq!(
        run_plain_fr(Fr::from(3), -Fr::from(253)),
        Fr::from(2).pow([253])
    );

    let shifts = [
        Fr::from(0),
        Fr::from(1),
        Fr::from(3),
        Fr::from(63),
        Fr::from(64),
        Fr::from(65),
        Fr::from(127),
        Fr::from(128),
        Fr::from(200),
        Fr::from(252),
        Fr::from(253),
        Fr::from(254),
        Fr::from(300),
        Fr::from(1u128 << 64),
        half,
        neg_one,
        -Fr::from(254),
        -Fr::from(253),
        -Fr::from(63),
        -Fr::from(2),
        -Fr::from(1),
    ];
    for shift in shifts {
        for value in [
            Fr::from(0),
            Fr::from(1),
            Fr::from(7),
            -Fr::from(1),
            Fr::rand(&mut rng),
        ] {
            assert_eq!(
                run_plain_fr(value, shift),
                circom_shift_r(value, shift),
                "{value} >> {shift}"
            );
        }
    }
}

#[test]
fn shared_value_by_public_shift() {
    let mut rng = rand::thread_rng();
    let value = Fr::rand(&mut rng);
    let half = -Fr::from(1) / Fr::from(2); // (p - 1) / 2
    let neg_one = Fr::from(2u64).inverse().unwrap(); // (p + 1) / 2

    // Exact issue #591 witness vector: 7 >> (p - 1) == 14
    assert_eq!(run_rep3_public_fr(Fr::from(7), -Fr::from(1)), Fr::from(14));
    assert_eq!(run_rep3_fr(Fr::from(7), -Fr::from(1)), Fr::from(14));
    assert_eq!(
        run_shamir_public_fr(Fr::from(7), -Fr::from(1)),
        Fr::from(14)
    );
    assert_eq!(run_shamir_fr(Fr::from(7), -Fr::from(1)), Fr::from(14));

    // Zero and positive shifts match circom exactly
    for shift in [0u64, 1, 3, 64, 253] {
        let shift = Fr::from(shift);
        let expected = circom_shift_r(value, shift);
        assert_eq!(run_rep3_fr(value, shift), expected, "rep3, shift {shift}");
        assert_eq!(
            run_shamir_fr(value, shift),
            expected,
            "shamir, shift {shift}"
        );
    }

    // Shifts >= MODULUS_BIT_SIZE (both non-negative and negative) give zero
    for shift in [
        Fr::from(254),
        Fr::from(255),
        Fr::from(1000),
        Fr::from(1u64 << 32),
        Fr::from(1u128 << 64),
        half,
        neg_one,
        -Fr::from(254),
    ] {
        assert!(
            run_rep3_public_fr(value, shift).is_zero(),
            "rep3 public, shift {shift}"
        );
        assert!(run_rep3_fr(value, shift).is_zero(), "rep3, shift {shift}");
        assert!(
            run_shamir_public_fr(value, shift).is_zero(),
            "shamir public, shift {shift}"
        );
        assert!(
            run_shamir_fr(value, shift).is_zero(),
            "shamir, shift {shift}"
        );
    }

    // Negative shifts with 1 <= p - k < MODULUS_BIT_SIZE delegate to left shift by p - k
    for neg_k in [1u64, 2, 3, 253] {
        let shift = -Fr::from(neg_k);
        let expected_public = circom_shift_r(value, shift);
        assert_eq!(
            run_rep3_public_fr(value, shift),
            expected_public,
            "rep3 public, shift -{neg_k}"
        );
        assert_eq!(
            run_shamir_public_fr(value, shift),
            expected_public,
            "shamir public, shift -{neg_k}"
        );

        let expected_shared = value * Fr::from(2).pow([neg_k]);
        assert_eq!(
            run_rep3_fr(value, shift),
            expected_shared,
            "rep3 shared, shift -{neg_k}"
        );
        assert_eq!(
            run_shamir_fr(value, shift),
            expected_shared,
            "shamir shared, shift -{neg_k}"
        );
    }
}

#[test]
fn bls12_381_shift_right_matches_circom() {
    type BlsFr = ark_bls12_381::Fr;
    let config = CompilerConfig {
        simplification: SimplificationLevel::O2(usize::MAX),
        ..CompilerConfig::default()
    };
    let parsed = CoCircomCompiler::<Bls12_381>::parse(CIRCUIT.to_owned(), config).unwrap();
    let half = -BlsFr::from(1) / BlsFr::from(2);
    let neg_one = BlsFr::from(2u64).inverse().unwrap();
    let shifts = [
        BlsFr::from(0),
        BlsFr::from(1),
        BlsFr::from(254), // MODULUS_BIT_SIZE - 1
        BlsFr::from(255), // MODULUS_BIT_SIZE
        half,
        neg_one,
        -BlsFr::from(255),
        -BlsFr::from(254),
        -BlsFr::from(1),
    ];
    let mut rng = rand::thread_rng();
    for shift in shifts {
        for value in [
            BlsFr::from(0),
            BlsFr::from(3),
            BlsFr::from(7),
            -BlsFr::from(1),
            BlsFr::rand(&mut rng),
        ] {
            let witness = parsed
                .clone()
                .to_plain_vm(VMConfig::default())
                .run_with_flat(vec![value, shift])
                .unwrap()
                .into_shared_witness();
            assert_eq!(
                witness.public_inputs[1],
                circom_shift_r(value, shift),
                "BLS12-381: {value} >> {shift}"
            );
        }
    }
}
