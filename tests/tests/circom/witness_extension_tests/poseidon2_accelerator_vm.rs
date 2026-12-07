//! Runs the Circom witness extension for circuits which consist of one `Poseidon2` component, such that the Poseidon2 accelerator computes the witness, and compares the result with the witness computed by Circom itself.

use circom_mpc_compiler::{CoCircomCompiler, CompilerConfig, SimplificationLevel};
use circom_mpc_vm::{
    mpc_vm::{Rep3WitnessExtension, ShamirWitnessExtension, VMConfig},
    Rep3VmType, ShamirVmType,
};
use circom_types::Witness;
use itertools::izip;
use mpc_core::protocols::{rep3, shamir};
use mpc_net::local::LocalNetwork;
use rand::thread_rng;
use std::{fs::File, str::FromStr};

const NUM_PARTIES: usize = 3;
const THRESHOLD: usize = 1;

fn compiler_config() -> CompilerConfig {
    let mut config = CompilerConfig {
        simplification: SimplificationLevel::O2(usize::MAX),
        ..Default::default()
    };
    config
        .link_library
        .push("../co-circom/co-circom/examples/lib/".into());
    config
}

macro_rules! poseidon2_accelerator_vm_tests {
    ($curve_mod:ident, $pairing:ty, $fr:ty, [$($t:literal),+]) => {
        mod $curve_mod {
            use super::*;

            type Pairing = $pairing;
            type Fr = $fr;

            fn circuit(t: usize) -> String {
                format!(
                    "../test_vectors/WitnessExtension/tests/poseidon2_{}_t{t}.circom",
                    stringify!($curve_mod)
                )
            }

            /// Returns the inputs and the witnesses Circom computed for them.
            fn kats(t: usize) -> Vec<(Vec<Fr>, Vec<Fr>)> {
                let dir = format!(
                    "../test_vectors/WitnessExtension/kats/poseidon2_{}_t{t}",
                    stringify!($curve_mod)
                );
                let mut kats = Vec::new();
                while let Ok(witness) = File::open(format!("{dir}/witness{}.wtns", kats.len())) {
                    let witness = Witness::<Fr>::from_reader(witness).unwrap();
                    let input = File::open(format!("{dir}/input{}.json", kats.len())).unwrap();
                    let input: serde_json::Value = serde_json::from_reader(input).unwrap();
                    let input = input["in"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| Fr::from_str(s.as_str().unwrap()).unwrap())
                        .collect::<Vec<_>>();
                    assert_eq!(input.len(), t);
                    kats.push((input, witness.values));
                }
                assert!(!kats.is_empty(), "No test cases found in {dir}");
                kats
            }

            fn plain(t: usize) {
                for (input, witness) in kats(t) {
                    let circuit =
                        CoCircomCompiler::<Pairing>::parse(circuit(t), compiler_config()).unwrap();
                    let mut is_witness = circuit
                        .to_plain_vm(VMConfig::default())
                        .run_with_flat(input)
                        .unwrap()
                        .into_shared_witness();
                    is_witness.public_inputs.extend(is_witness.witness);
                    assert_eq!(is_witness.public_inputs, witness);
                }
            }

            fn rep3(t: usize) {
                for (input, witness) in kats(t) {
                    let inputs = rep3::share_field_elements(&input, &mut thread_rng());
                    let threads = izip!(LocalNetwork::new_3_parties(), inputs)
                        .map(|(net, input)| {
                            std::thread::spawn(move || {
                                let circuit =
                                    CoCircomCompiler::<Pairing>::parse(circuit(t), compiler_config())
                                        .unwrap();
                                Rep3WitnessExtension::new(&net, &circuit, VMConfig::default())
                                    .unwrap()
                                    .run_with_flat(
                                        input.into_iter().map(Rep3VmType::Arithmetic).collect(),
                                    )
                                    .unwrap()
                                    .into_shared_witness()
                            })
                        })
                        .collect::<Vec<_>>();
                    let [r0, r1, r2]: [_; 3] = threads
                        .into_iter()
                        .map(|thread| thread.join().unwrap())
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap_or_else(|_| panic!("there are three parties"));
                    let mut is_witness = r0.public_inputs.clone();
                    assert!(r1.public_inputs == is_witness && r2.public_inputs == is_witness);
                    is_witness.extend(rep3::combine_field_elements(
                        &r0.witness,
                        &r1.witness,
                        &r2.witness,
                    ));
                    assert_eq!(is_witness, witness);
                }
            }

            fn shamir(t: usize) {
                for (input, witness) in kats(t) {
                    let inputs = shamir::share_field_elements(
                        &input,
                        THRESHOLD,
                        NUM_PARTIES,
                        &mut thread_rng(),
                    );
                    let threads = izip!(LocalNetwork::new(NUM_PARTIES), inputs)
                        .map(|(net, input)| {
                            std::thread::spawn(move || {
                                let circuit =
                                    CoCircomCompiler::<Pairing>::parse(circuit(t), compiler_config())
                                        .unwrap();
                                ShamirWitnessExtension::new(
                                    &net,
                                    NUM_PARTIES,
                                    THRESHOLD,
                                    0,
                                    &circuit,
                                    VMConfig::default(),
                                )
                                .unwrap()
                                .run_with_flat(
                                    input.into_iter().map(ShamirVmType::Arithmetic).collect(),
                                )
                                .unwrap()
                                .into_shared_witness()
                            })
                        })
                        .collect::<Vec<_>>();
                    let results = threads
                        .into_iter()
                        .map(|thread| thread.join().unwrap())
                        .collect::<Vec<_>>();
                    let mut is_witness = results[0].public_inputs.clone();
                    assert!(results.iter().all(|r| r.public_inputs == is_witness));
                    let shares = results.into_iter().map(|r| r.witness).collect::<Vec<_>>();
                    let parties = (1..=NUM_PARTIES).collect::<Vec<_>>();
                    is_witness.extend(
                        shamir::combine_field_elements(&shares, &parties, THRESHOLD).unwrap(),
                    );
                    assert_eq!(is_witness, witness);
                }
            }

            paste::paste! {
                $(
                    #[test]
                    fn [<plain_t $t>]() {
                        plain($t);
                    }

                    #[test]
                    fn [<rep3_t $t>]() {
                        rep3($t);
                    }

                    #[test]
                    fn [<shamir_t $t>]() {
                        shamir($t);
                    }
                )+
            }
        }
    };
}

poseidon2_accelerator_vm_tests!(bn254, ark_bn254::Bn254, ark_bn254::Fr, [2, 3, 4, 8, 12, 16]);
poseidon2_accelerator_vm_tests!(
    bls12_381,
    ark_bls12_381::Bls12_381,
    ark_bls12_381::Fr,
    [2, 3, 4, 8, 12, 16]
);
