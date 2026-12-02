//! The left shift of the plain VM gives what circom gives: `((a * 2^k) mod 2^254) mod p`.
//! That of a shared value by a public shift gives zero for a shift of 254 bits or more, as
//! circom does, and the product with the power of two for a smaller one.

use ark_bn254::{Bn254, Fr};
use ark_ff::{Field, PrimeField, UniformRand, Zero};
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

const CIRCUIT: &str = "../test_vectors/WitnessExtension/tests/shift_left.circom";

fn circuit() -> CoCircomCompilerParsed<Fr> {
    let config = CompilerConfig {
        simplification: SimplificationLevel::O2(usize::MAX),
        ..CompilerConfig::default()
    };
    CoCircomCompiler::<Bn254>::parse(CIRCUIT.to_owned(), config).unwrap()
}

fn run_plain(value: Fr, shift: u64) -> Fr {
    let witness = circuit()
        .to_plain_vm(VMConfig::default())
        .run_with_flat(vec![value, Fr::from(shift)])
        .unwrap()
        .into_shared_witness();
    // The constant one, then the output
    witness.public_inputs[1]
}

/// The shift of a shared value by a public number of bits
fn run_rep3(value: Fr, shift: u64) -> Fr {
    let shares = rep3::share_field_elements(&[value], &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new_3_parties(), shares)
        .map(|(net, share)| {
            std::thread::spawn(move || {
                let input = vec![
                    Rep3VmType::Arithmetic(share[0]),
                    Rep3VmType::Public(Fr::from(shift)),
                ];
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

/// The shift of a shared value by a public number of bits
fn run_shamir(value: Fr, shift: u64) -> Fr {
    let (num_parties, threshold) = (3, 1);
    let shares =
        shamir::share_field_elements(&[value], threshold, num_parties, &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new(num_parties), shares)
        .map(|(net, share)| {
            std::thread::spawn(move || {
                let input = vec![
                    ShamirVmType::Arithmetic(share[0]),
                    ShamirVmType::Public(Fr::from(shift)),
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
    // The constant one, then the output, which the parties have opened
    let output = results[0].public_inputs[1];
    assert!(results.iter().all(|r| r.public_inputs[1] == output));
    output
}

/// As `shift_l` of circom's `circom_algebra::modular_arithmetic`, for a shift below p / 2
fn circom(value: Fr, shift: u64) -> Fr {
    let mask = (BigUint::from(1u64) << Fr::MODULUS_BIT_SIZE) - 1u64;
    let shifted: BigUint = BigUint::from(value.into_bigint()) << shift;
    Fr::from(shifted & mask)
}

#[test]
fn shift_by_the_bits_of_the_modulus_or_more_is_zero() {
    for shift in [254, 255, 256, 1000, u64::from(u32::MAX), 1 << 32] {
        assert!(run_plain(Fr::from(1), shift).is_zero(), "shift {shift}");
        assert!(run_plain(-Fr::from(1), shift).is_zero(), "shift {shift}");
    }
}

#[test]
fn bits_shifted_beyond_the_bits_of_the_modulus_are_dropped() {
    let power = Fr::from(2).pow([253]);
    assert_eq!(run_plain(Fr::from(1), 253), power);
    // 3 * 2^253 = 2^254 + 2^253
    assert_eq!(run_plain(Fr::from(3), 253), power);
    // p <= 7 * 2^251 < 2^254: reduced, with no bit dropped
    assert_eq!(
        run_plain(Fr::from(7), 251),
        Fr::from(7) * Fr::from(2).pow([251])
    );
}

#[test]
fn matches_circom() {
    let mut rng = rand::thread_rng();
    for shift in [0, 1, 3, 63, 64, 65, 127, 128, 200, 252, 253, 254, 300] {
        for value in [
            Fr::from(0),
            Fr::from(1),
            Fr::from(5),
            -Fr::from(1),
            Fr::rand(&mut rng),
        ] {
            assert_eq!(
                run_plain(value, shift),
                circom(value, shift),
                "{value} << {shift}"
            );
        }
    }
}

#[test]
fn shared_value_by_public_shift() {
    let value = Fr::rand(&mut rand::thread_rng());
    // Also a shift which does not fit a u32
    for shift in [254, 255, 1000, 1 << 32] {
        assert!(run_rep3(value, shift).is_zero(), "rep3, shift {shift}");
        assert!(run_shamir(value, shift).is_zero(), "shamir, shift {shift}");
    }
    for shift in [0, 3, 253] {
        let should = value * Fr::from(2).pow([shift]);
        assert_eq!(run_rep3(value, shift), should, "rep3, shift {shift}");
        assert_eq!(run_shamir(value, shift), should, "shamir, shift {shift}");
    }
}
