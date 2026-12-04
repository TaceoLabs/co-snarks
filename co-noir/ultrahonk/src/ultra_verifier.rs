use ark_ec::{AffineRepr, pairing::Pairing};
use ark_ff::{PrimeField, Zero};
use co_noir_common::{
    constants::PAIRING_POINT_ACCUMULATOR_SIZE,
    honk_curve::HonkCurve,
    honk_proof::{HonkProofError, TranscriptFieldType},
    keys::verification_key::VerifyingKey,
    transcript::{Transcript, TranscriptHasher},
    types::ZeroKnowledge,
};
use noir_types::HonkProof;
use num_bigint::BigUint;

use crate::{
    CONST_PROOF_SIZE_LOG_N,
    decider::{decider_verifier::DeciderVerifier, types::VerifierMemory},
    oink::oink_verifier::OinkVerifier,
    ultra_prover::UltraHonk,
};

pub(crate) type HonkVerifyResult<T> = std::result::Result<T, eyre::Report>;

impl<C: HonkCurve<TranscriptFieldType>, H: TranscriptHasher<TranscriptFieldType>> UltraHonk<C, H> {
    pub fn verify<P: Pairing<G1 = C, G1Affine = C::Affine>>(
        honk_proof: HonkProof<H::DataType>,
        public_inputs: &[H::DataType],
        verifying_key: &VerifyingKey<P>,
        has_zk: ZeroKnowledge,
    ) -> HonkVerifyResult<bool> {
        tracing::trace!("UltraHonk verification");
        let honk_proof = honk_proof.insert_public_inputs(public_inputs.to_vec());
        let accumulator_verified =
            Self::verify_pairing_point_accumulator(honk_proof.inner_as_ref(), verifying_key)?;

        let mut transcript = Transcript::<TranscriptFieldType, H>::new_verifier(honk_proof);

        let oink_verifier = OinkVerifier::new("".to_string());
        let oink_result = oink_verifier.verify(verifying_key, &mut transcript, has_zk)?;

        let log_circuit_size = verifying_key.inner_vk.log_circuit_size;
        let crs = verifying_key.crs;

        let mut memory = VerifierMemory::from_memory_and_key(oink_result, verifying_key);
        let virtual_log_n = if H::USE_PADDING {
            CONST_PROOF_SIZE_LOG_N
        } else {
            log_circuit_size as usize
        };
        memory.gate_challenges = Self::generate_gate_challenges(&mut transcript, virtual_log_n);
        let decider_verifier = DeciderVerifier::new(memory);
        let decider_verified = decider_verifier.verify::<P>(
            log_circuit_size
                .try_into()
                .expect("log circuit size fits in u32"),
            &crs,
            transcript,
            has_zk,
            virtual_log_n,
        )?;
        Ok(decider_verified && accumulator_verified)
    }

    /// Checks the pairing point accumulator (P0, P1) of the recursively verified proofs, which is
    /// stored in the last public inputs. A circuit without recursion has both points at infinity.
    fn verify_pairing_point_accumulator<P: Pairing<G1 = C, G1Affine = C::Affine>>(
        proof: &[H::DataType],
        verifying_key: &VerifyingKey<P>,
    ) -> HonkVerifyResult<bool> {
        let num_public_inputs = verifying_key.inner_vk.num_public_inputs as usize;
        let limbs = num_public_inputs
            .checked_sub(PAIRING_POINT_ACCUMULATOR_SIZE as usize)
            .and_then(|start| {
                proof.get(
                    start * H::NUM_SCALARFIELD_ELEMENTS
                        ..num_public_inputs * H::NUM_SCALARFIELD_ELEMENTS,
                )
            })
            .ok_or(HonkProofError::ProofTooSmall)?
            .chunks(H::NUM_SCALARFIELD_ELEMENTS)
            .map(|limb| Ok(H::convert_scalarfield_back::<C>(limb)?.into()))
            .collect::<HonkVerifyResult<Vec<BigUint>>>()?;

        // Every coordinate is split into its lower 136 and its upper 118 bits
        const LOWER_BITS: u32 = 136;
        let mut points = Vec::with_capacity(2);
        for point in limbs.chunks(4) {
            let mut coords = Vec::with_capacity(2);
            for coord in point.chunks(2) {
                let value = &coord[0] + (&coord[1] << LOWER_BITS);
                if coord[0].bits() > u64::from(LOWER_BITS) || value >= C::BaseField::MODULUS.into()
                {
                    return Ok(false);
                }
                coords.push(C::BaseField::from(value));
            }
            points.push(if coords[0].is_zero() && coords[1].is_zero() {
                C::Affine::zero()
            } else if let Ok(point) = C::g1_affine_from_xy(coords[0], coords[1]) {
                point
            } else {
                return Ok(false);
            });
        }

        Ok(match (points[0].is_zero(), points[1].is_zero()) {
            (true, true) => true,
            (false, false) => DeciderVerifier::<C, H>::pairing_check::<P>(
                points[0],
                points[1],
                verifying_key.crs,
                P::G2Affine::generator(),
            ),
            _ => false,
        })
    }
}
