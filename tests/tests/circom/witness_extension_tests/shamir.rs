use ark_bn254::Bn254;
use circom_mpc_compiler::CoCircomCompiler;
use circom_types::Witness;
use itertools::izip;
use mpc_core::protocols::shamir;
use mpc_net::local::LocalNetwork;
use rand::thread_rng;
use std::fs;
use std::fs::File;
use std::str::FromStr;

use circom_mpc_compiler::CompilerConfig;
use circom_mpc_vm::{
    mpc_vm::{ShamirWitnessExtension, VMConfig},
    ShamirVmType,
};

pub struct TestInputs {
    inputs: Vec<Vec<ark_bn254::Fr>>,
    witnesses: Vec<Witness<ark_ff::Fp<ark_ff::MontBackend<ark_bn254::FrConfig, 4>, 4>>>,
}

fn read_field_element(s: &str) -> ark_bn254::Fr {
    if let Some(striped) = s.strip_prefix('-') {
        -ark_bn254::Fr::from_str(striped).unwrap()
    } else {
        ark_bn254::Fr::from_str(s).unwrap()
    }
}

pub fn from_test_name(fn_name: &str) -> TestInputs {
    let mut witnesses: Vec<Witness<ark_ff::Fp<ark_ff::MontBackend<ark_bn254::FrConfig, 4>, 4>>> =
        Vec::new();
    let mut inputs: Vec<Vec<ark_bn254::Fr>> = Vec::new();
    let mut i = 0;
    loop {
        if fs::metadata(format!(
            "../test_vectors/WitnessExtension/kats/{fn_name}/witness{i}.wtns"
        ))
        .is_err()
        {
            break;
        }
        let witness = File::open(format!(
            "../test_vectors/WitnessExtension/kats/{fn_name}/witness{i}.wtns"
        ))
        .unwrap();
        let should_witness = Witness::<ark_bn254::Fr>::from_reader(witness).unwrap();
        witnesses.push(should_witness);
        let input_file = File::open(format!(
            "../test_vectors/WitnessExtension/kats/{fn_name}/input{i}.json"
        ))
        .unwrap();
        let json_str: serde_json::Value = serde_json::from_reader(input_file).unwrap();
        let input = json_str
            .get("in")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|s| read_field_element(s.as_str().unwrap()))
            .collect::<Vec<_>>();
        inputs.push(input);
        i += 1
    }
    if inputs.is_empty() {
        panic!("No test cases found for {fn_name}");
    }
    TestInputs { inputs, witnesses }
}

/// Runs the witness extension with all inputs secret shared among `num_parties` parties.
fn run_test(
    file: &str,
    input: &[ark_bn254::Fr],
    config: CompilerConfig,
    num_parties: usize,
    threshold: usize,
) -> Vec<ark_bn254::Fr> {
    let mut rng = thread_rng();
    let inputs = shamir::share_field_elements(input, threshold, num_parties, &mut rng);
    let threads = izip!(LocalNetwork::new(num_parties), inputs)
        .map(|(net, input)| {
            let (file, mut compiler_config) = (file.to_owned(), config.clone());
            std::thread::spawn(move || {
                compiler_config.simplification =
                    circom_mpc_compiler::SimplificationLevel::O2(usize::MAX);
                compiler_config
                    .link_library
                    .push("../test_vectors/WitnessExtension/tests/libs/".into());
                let circuit = CoCircomCompiler::<Bn254>::parse(file, compiler_config).unwrap();
                // No randomness is prepared ahead, it is generated when it is needed
                let witness_extension = ShamirWitnessExtension::new(
                    &net,
                    num_parties,
                    threshold,
                    0,
                    &circuit,
                    VMConfig::default(),
                )
                .unwrap();
                witness_extension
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

fn run_kats(name: &str, config: CompilerConfig, num_parties: usize, threshold: usize) {
    let inp: TestInputs = from_test_name(name);
    let file = format!("../test_vectors/WitnessExtension/tests/{name}.circom");
    for (input, witness) in izip!(&inp.inputs, &inp.witnesses) {
        let is_witness = run_test(&file, input, config.clone(), num_parties, threshold);
        assert_eq!(is_witness, witness.values);
    }
}

macro_rules! witness_extension_test_shamir {
    ($name: ident) => {
        witness_extension_test_shamir!($name,);
    };
    ($name: ident, $(#[$attr:meta])*) => {
        mod $name {
            use super::*;

            #[test]
            $(#[$attr])*
            fn debug() {
                run_kats(stringify!($name), CompilerConfig::default(), 3, 1);
            }

            #[test]
            $(#[$attr])*
            fn release() {
                run_kats(stringify!($name), CompilerConfig::release(), 3, 1);
            }

            // More dealers, and more candidates per decomposition
            #[test]
            $(#[$attr])*
            fn five_parties() {
                run_kats(stringify!($name), CompilerConfig::release(), 5, 2);
            }
        }
    };
}

// Ignored because they take long, as for REP3.
macro_rules! witness_extension_test_shamir_ignored {
    ($name: ident) => {
        witness_extension_test_shamir!($name, #[ignore]);
    };
}

witness_extension_test_shamir!(aliascheck_test);
witness_extension_test_shamir!(array_equals);
witness_extension_test_shamir!(babyadd_tester);
witness_extension_test_shamir!(babycheck_test);
witness_extension_test_shamir!(babypbk_test);
witness_extension_test_shamir!(binsub_test);
witness_extension_test_shamir!(binsum_test);
witness_extension_test_shamir!(constants_test);
witness_extension_test_shamir!(control_flow);
witness_extension_test_shamir_ignored!(eddsa_test);
witness_extension_test_shamir_ignored!(eddsa_verify);
witness_extension_test_shamir_ignored!(eddsamimc_test);
witness_extension_test_shamir_ignored!(eddsaposeidon_test);
witness_extension_test_shamir!(edwards2montgomery);
witness_extension_test_shamir!(escalarmul_test);
witness_extension_test_shamir!(escalarmul_test_min);
witness_extension_test_shamir!(escalarmulany_test);
witness_extension_test_shamir_ignored!(escalarmulfix_test);
witness_extension_test_shamir!(escalarmulw4table_test);
witness_extension_test_shamir!(escalarmulw4table_test3);
witness_extension_test_shamir!(functions);
witness_extension_test_shamir!(greatereqthan);
witness_extension_test_shamir!(greaterthan);
witness_extension_test_shamir!(isequal);
witness_extension_test_shamir!(iszero);
witness_extension_test_shamir!(lesseqthan);
witness_extension_test_shamir!(lessthan);
witness_extension_test_shamir!(mimc_hasher);
witness_extension_test_shamir!(mimc_sponge_hash_test);
witness_extension_test_shamir!(mimc_sponge_test);
witness_extension_test_shamir!(mimc_test);
witness_extension_test_shamir!(montgomery2edwards);
witness_extension_test_shamir!(montgomeryadd);
witness_extension_test_shamir!(montgomerydouble);
witness_extension_test_shamir!(multiplier16);
witness_extension_test_shamir!(mux1_1);
witness_extension_test_shamir!(mux2_1);
witness_extension_test_shamir!(mux3_1);
witness_extension_test_shamir!(mux4_1);
witness_extension_test_shamir_ignored!(pedersen2_test);
witness_extension_test_shamir!(pedersen_hasher);
witness_extension_test_shamir_ignored!(pedersen_test);
witness_extension_test_shamir!(pointbits_loopback);
witness_extension_test_shamir!(poseidon3_test);
witness_extension_test_shamir!(poseidon6_test);
witness_extension_test_shamir!(poseidon_hasher1);
witness_extension_test_shamir!(poseidon_hasher16);
witness_extension_test_shamir!(poseidon_hasher2);
witness_extension_test_shamir!(poseidonex_test);
witness_extension_test_shamir_ignored!(sha256_2_test);
witness_extension_test_shamir_ignored!(sha256_test448);
witness_extension_test_shamir_ignored!(sha256_test512);
witness_extension_test_shamir!(shared_control_flow);
witness_extension_test_shamir!(shared_control_flow_arrays);
witness_extension_test_shamir!(sign_test);
witness_extension_test_shamir!(sqrt_test);
witness_extension_test_shamir!(smtprocessor10_test);
witness_extension_test_shamir!(smtverifier10_test);
witness_extension_test_shamir!(sum_test);
witness_extension_test_shamir!(winner);
witness_extension_test_shamir!(bitonic_sort);
witness_extension_test_shamir!(num2bits_accelerator);
witness_extension_test_shamir!(reclaim_addbits_accelerator);
witness_extension_test_shamir!(bitwise_field);
