//! A square root or a division inside an `if` with a secret-shared condition must only
//! fail if its branch is taken, and the square root must not fail at all.

use ark_bn254::{Bn254, Fr};
use ark_ff::{Field, UniformRand, Zero};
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

const SQRT: &str = "../test_vectors/WitnessExtension/tests/shared_if_sqrt.circom";
const DIVISION: &str = "../test_vectors/WitnessExtension/tests/shared_if_division.circom";

fn circuit(path: &str) -> CoCircomCompilerParsed<Fr> {
    let config = CompilerConfig {
        simplification: SimplificationLevel::O2(usize::MAX),
        ..CompilerConfig::default()
    };
    CoCircomCompiler::<Bn254>::parse(path.to_owned(), config).unwrap()
}

fn run_plain(path: &'static str, input: &[Fr]) -> eyre::Result<Vec<Fr>> {
    let witness = circuit(path)
        .to_plain_vm(VMConfig::default())
        .run_with_flat(input.to_vec())?
        .into_shared_witness();
    Ok([witness.public_inputs, witness.witness].concat())
}

/// Runs the witness extension with the inputs secret shared, except those at `public`
fn run_rep3(path: &'static str, input: &[Fr], public: &[usize]) -> eyre::Result<Vec<Fr>> {
    let shares = rep3::share_field_elements(input, &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new_3_parties(), shares)
        .map(|(net, shares)| {
            let input = izip!(input, shares)
                .enumerate()
                .map(|(i, (value, share))| match public.contains(&i) {
                    true => Rep3VmType::Public(*value),
                    false => Rep3VmType::Arithmetic(share),
                })
                .collect();
            std::thread::spawn(move || {
                let circuit = circuit(path);
                let witness = Rep3WitnessExtension::new(&net, &circuit, VMConfig::default())?
                    .run_with_flat(input)?
                    .into_shared_witness();
                eyre::Ok(witness)
            })
        })
        .collect::<Vec<_>>();
    let mut results = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Result<Vec<_>, _>>()?;
    let result3 = results.pop().unwrap();
    let result2 = results.pop().unwrap();
    let result1 = results.pop().unwrap();
    Ok(test_utils::combine_field_elements_for_vm(
        result1, result2, result3,
    ))
}

/// Runs the witness extension with the inputs Shamir shared among 5 parties, except those
/// at `public`
fn run_shamir(path: &'static str, input: &[Fr], public: &[usize]) -> eyre::Result<Vec<Fr>> {
    const PARTIES: usize = 5;
    const THRESHOLD: usize = 2;
    let shares = shamir::share_field_elements(input, THRESHOLD, PARTIES, &mut rand::thread_rng());
    let threads = izip!(LocalNetwork::new(PARTIES), shares)
        .map(|(net, shares)| {
            let input = izip!(input, shares)
                .enumerate()
                .map(|(i, (value, share))| match public.contains(&i) {
                    true => ShamirVmType::Public(*value),
                    false => ShamirVmType::Arithmetic(share),
                })
                .collect();
            std::thread::spawn(move || {
                let circuit = circuit(path);
                let config = VMConfig::default();
                let witness =
                    ShamirWitnessExtension::new(&net, PARTIES, THRESHOLD, 0, &circuit, config)?
                        .run_with_flat(input)?
                        .into_shared_witness();
                eyre::Ok(witness)
            })
        })
        .collect::<Vec<_>>();
    let results = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Result<Vec<_>, _>>()?;
    let mut witness = results[0].public_inputs.clone();
    let shares = results.into_iter().map(|r| r.witness).collect::<Vec<_>>();
    let parties = (1..=PARTIES).collect::<Vec<_>>();
    witness.extend(shamir::combine_field_elements(
        &shares, &parties, THRESHOLD,
    )?);
    Ok(witness)
}

/// Both MPC backends give the witness of the plain VM
fn assert_as_plain(path: &'static str, input: &[Fr], public: &[usize]) {
    let should = run_plain(path, input).unwrap();
    assert_eq!(run_rep3(path, input, public).unwrap(), should, "rep3");
    assert_eq!(run_shamir(path, input, public).unwrap(), should, "shamir");
}

/// The plain VM and both MPC backends fail, without a panic
fn assert_fails(path: &'static str, input: &[Fr], public: &[usize]) {
    assert!(run_plain(path, input).is_err(), "plain");
    assert!(run_rep3(path, input, public).is_err(), "rep3");
    assert!(run_shamir(path, input, public).is_err(), "shamir");
}

fn non_square() -> Fr {
    let mut rng = rand::thread_rng();
    std::iter::repeat_with(|| Fr::rand(&mut rng))
        .find(|value| value.sqrt().is_none())
        .unwrap()
}

fn fields<const N: usize>(input: [u64; N]) -> [Fr; N] {
    input.map(Fr::from)
}

#[test]
fn sqrt_in_taken_branch() {
    let square = Fr::rand(&mut rand::thread_rng()).square();
    for value in [square, Fr::from(4), Fr::from(1), Fr::zero()] {
        assert_as_plain(SQRT, &[Fr::from(1), value], &[]);
    }
}

// circomlib returns zero for a value which is not a square. Outside of a shared branch
// the accelerator fails for it instead, also in the plain VM.
#[test]
fn sqrt_of_a_non_square_in_taken_branch_is_zero() {
    let input = [Fr::from(1), non_square()];
    assert!(run_plain(SQRT, &input).is_err());
    for witness in [run_rep3(SQRT, &input, &[]), run_shamir(SQRT, &input, &[])] {
        // The constant one, then the output
        assert!(witness.unwrap()[1].is_zero());
    }
    // A public value in a shared branch
    for witness in [run_rep3(SQRT, &input, &[1]), run_shamir(SQRT, &input, &[1])] {
        assert!(witness.unwrap()[1].is_zero());
    }
}

#[test]
fn sqrt_in_untaken_branch_is_ignored() {
    for value in [non_square(), Fr::from(4), Fr::zero()] {
        assert_as_plain(SQRT, &[Fr::zero(), value], &[]);
        // A public value in a shared branch
        assert_as_plain(SQRT, &[Fr::zero(), value], &[1]);
    }
}

#[test]
fn division_in_taken_branch() {
    for public in [&[][..], &[2, 3]] {
        assert_as_plain(DIVISION, &fields([1, 17, 5, 3]), public);
        assert_as_plain(DIVISION, &fields([0, 17, 5, 3]), public);
    }
}

#[test]
fn division_by_zero_in_untaken_branch_is_ignored() {
    // Shared divisors, then public ones
    for public in [&[][..], &[2, 3]] {
        // The integer division and the modulo operation are not taken
        assert_as_plain(DIVISION, &fields([0, 17, 0, 3]), public);
        // The division in the field is not taken
        assert_as_plain(DIVISION, &fields([1, 17, 5, 0]), public);
    }
}

#[test]
fn division_by_zero_in_taken_branch_fails() {
    // By a public zero: the integer division, then the division in the field
    assert_fails(DIVISION, &fields([1, 17, 0, 3]), &[2, 3]);
    assert_fails(DIVISION, &fields([0, 17, 5, 0]), &[2, 3]);
    // The division in the field also fails for a shared zero
    assert_fails(DIVISION, &fields([0, 17, 5, 0]), &[]);
}
