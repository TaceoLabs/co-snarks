//! The operators of unconstrained assignments on secret-shared values give what the plain VM gives.

use ark_bn254::{Bn254, Fr};
use ark_ff::{Field, PrimeField, UniformRand};
use circom_mpc_compiler::{CoCircomCompiler, CompilerConfig, SimplificationLevel};
use circom_mpc_vm::{
    mpc_vm::{Rep3WitnessExtension, ShamirWitnessExtension, VMConfig},
    types::CoCircomCompilerParsed,
    Rep3VmType, ShamirVmType,
};
use itertools::izip;
use mpc_core::protocols::{rep3, shamir};
use mpc_net::local::LocalNetwork;
use tests::test_utils;

const CIRCUIT: &str = "../test_vectors/WitnessExtension/tests/shared_operators.circom";

fn circuit() -> CoCircomCompilerParsed<Fr> {
    let config = CompilerConfig {
        simplification: SimplificationLevel::O2(usize::MAX),
        ..CompilerConfig::default()
    };
    CoCircomCompiler::<Bn254>::parse(CIRCUIT.to_owned(), config).unwrap()
}

fn run_plain(input: [Fr; 4]) -> Vec<Fr> {
    let witness = circuit()
        .to_plain_vm(VMConfig::default())
        .run_with_flat(input.to_vec())
        .unwrap()
        .into_shared_witness();
    [witness.public_inputs, witness.witness].concat()
}

fn run_rep3(input: [Fr; 4]) -> Vec<Fr> {
    let shares = rep3::share_field_elements(&input, &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new_3_parties(), shares)
        .map(|(net, input)| {
            std::thread::spawn(move || {
                Rep3WitnessExtension::new(&net, &circuit(), VMConfig::default())
                    .unwrap()
                    .run_with_flat(input.into_iter().map(Rep3VmType::Arithmetic).collect())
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
    test_utils::combine_field_elements_for_vm(r1, r2, r3)
}

fn run_shamir(input: [Fr; 4], num_parties: usize, threshold: usize) -> Vec<Fr> {
    let shares =
        shamir::share_field_elements(&input, threshold, num_parties, &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new(num_parties), shares)
        .map(|(net, input)| {
            std::thread::spawn(move || {
                let config = VMConfig::default();
                ShamirWitnessExtension::new(&net, num_parties, threshold, 0, &circuit(), config)
                    .unwrap()
                    .run_with_flat(input.into_iter().map(ShamirVmType::Arithmetic).collect())
                    .unwrap()
                    .into_shared_witness()
            })
        })
        .collect::<Vec<_>>();
    let results = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Vec<_>>();
    let mut witness = results[0].public_inputs.clone();
    assert!(results.iter().all(|r| r.public_inputs == witness));
    let shares = results.into_iter().map(|r| r.witness).collect::<Vec<_>>();
    let parties = (1..=num_parties).collect::<Vec<_>>();
    witness.extend(shamir::combine_field_elements(&shares, &parties, threshold).unwrap());
    witness
}

/// Small and large (negative) values, equal ones, and those next to the sign change at (p - 1) / 2
fn inputs() -> Vec<[Fr; 4]> {
    let mut rng = rand::thread_rng();
    let half = -Fr::from(1) / Fr::from(2);
    vec![
        [Fr::from(0), Fr::from(0), Fr::from(0), Fr::from(1)],
        [Fr::from(5), Fr::from(5), Fr::from(1), Fr::from(3)],
        [Fr::from(4), Fr::from(6), Fr::from(7), Fr::from(1u64 << 40)],
        [Fr::from(1234567), Fr::from(77), Fr::from(200), -Fr::from(1)],
        [-Fr::from(1), Fr::from(1), Fr::from(253), half],
        [Fr::from(1), -Fr::from(1), Fr::from(64), Fr::from(7)],
        [-Fr::from(1), -Fr::from(2), Fr::from(13), Fr::rand(&mut rng)],
        [half, half + Fr::from(1), Fr::from(100), Fr::from(u64::MAX)],
        [half + Fr::from(1), half, Fr::from(31), half + Fr::from(1)],
        [
            Fr::rand(&mut rng),
            Fr::rand(&mut rng),
            Fr::from(250),
            Fr::rand(&mut rng),
        ],
        [
            Fr::rand(&mut rng),
            Fr::rand(&mut rng),
            Fr::from(3),
            Fr::from(1000003),
        ],
    ]
}

/// What the plain VM gives, except for the left shifts `out[13]` and `out[14]`: on a shared
/// operand these are the product with the power of two. The plain VM drops the bits shifted
/// beyond the 254 bits of the modulus, as circom does.
fn expected(input: [Fr; 4]) -> Vec<Fr> {
    let mut should = run_plain(input);
    // The constant one, then the outputs
    should[1 + 13] = input[0] * Fr::from(8);
    should[1 + 14] = Fr::from(3) * Fr::from(2).pow(input[2].into_bigint());
    should
}

#[test]
fn shamir_matches_plain() {
    for input in inputs() {
        let should = expected(input);
        assert_eq!(run_shamir(input, 3, 1), should, "input {input:?}");
        assert_eq!(run_shamir(input, 5, 2), should, "input {input:?}");
    }
}

#[test]
fn rep3_matches_plain() {
    for input in inputs() {
        assert_eq!(run_rep3(input), expected(input), "input {input:?}");
    }
}
