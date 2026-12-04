use crate::honk_proof::{HonkProofError, HonkProofResult};
use crate::transcript::TranscriptHasher;
use ark_ec::AffineRepr;
use ark_ff::{PrimeField, Zero};
use noir_types::U256;
use num_bigint::BigUint;
use ruint::Uint;
use sha3::{Digest, Keccak256};

/// Converts a value into a field element, rejecting values >= the modulus.
fn canonical_field_element<F: PrimeField>(element: &U256) -> HonkProofResult<F> {
    let value = BigUint::from_bytes_be(&element.0.to_be_bytes::<32>());
    if value >= F::MODULUS.into() {
        return Err(HonkProofError::NonCanonicalFieldElement);
    }
    Ok(F::from(value))
}

impl<F: PrimeField> TranscriptHasher<F> for Keccak256 {
    fn hash(buffer: Vec<Self::DataType>) -> Self::DataType {
        // Losing 2 bits of this is not an issue -> we can just reduce mod p

        let vec = buffer
            .iter()
            .flat_map(|el| el.0.to_be_bytes::<32>().to_vec())
            .collect::<Vec<u8>>();
        let mut hasher = Keccak256::default();
        hasher.update(vec);
        let hash_result = hasher.finalize();

        // Convert the hash result (32 bytes) into a U256
        U256(Uint::<256, 4>::from_be_bytes::<32>(
            hash_result
                .as_slice()
                .try_into()
                .expect("slice with incorrect length"),
        ))
    }

    type DataType = U256;
    const USE_PADDING: bool = false;
    const NUM_BASEFIELD_ELEMENTS: usize = 1;

    fn convert_scalarfield_into<P: crate::honk_curve::HonkCurve<F>>(
        element: &P::ScalarField,
    ) -> Vec<Self::DataType> {
        vec![U256::convert_field_into(element)]
    }

    fn convert_point<P: crate::honk_curve::HonkCurve<F>>(
        element: &P::Affine,
    ) -> Vec<Self::DataType> {
        let (x, y) = if element.is_zero() {
            // we are at infinity
            (
                U256::convert_field_into(&P::BaseField::zero()),
                U256::convert_field_into(&P::BaseField::zero()),
            )
        } else {
            let (x, y) = P::g1_affine_to_xy(element);
            (U256::convert_field_into(&x), U256::convert_field_into(&y))
        };
        vec![x, y]
    }

    fn convert_scalarfield_back<P: crate::honk_curve::HonkCurve<F>>(
        elements: &[Self::DataType],
    ) -> HonkProofResult<P::ScalarField> {
        debug_assert_eq!(elements.len(), 1);
        canonical_field_element(&elements[0])
    }

    fn convert_basefield_back<P: crate::honk_curve::HonkCurve<F>>(
        elements: &[Self::DataType],
    ) -> HonkProofResult<P::BaseField> {
        debug_assert_eq!(elements.len(), 1);
        canonical_field_element(&elements[0])
    }

    fn convert_challenge_into<P: crate::honk_curve::HonkCurve<F>>(challenge: &F) -> Self::DataType {
        U256::convert_field_into(challenge)
    }

    fn convert_destinationfield_to_scalarfield<P: crate::honk_curve::HonkCurve<F>>(
        element: &Self::DataType,
    ) -> P::ScalarField {
        let bytes = element.0.to_be_bytes::<32>();
        P::ScalarField::from_be_bytes_mod_order(&bytes)
    }

    fn to_buffer(buffer: &[Self::DataType]) -> Vec<u8> {
        buffer
            .iter()
            .flat_map(|el| el.0.to_be_bytes::<32>().to_vec())
            .collect::<Vec<u8>>()
    }

    fn from_buffer(buffer: &[u8]) -> Vec<Self::DataType> {
        buffer
            .chunks(32)
            .map(|chunk| {
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(chunk);
                U256(Uint::<256, 4>::from_be_bytes(bytes))
            })
            .collect::<Vec<U256>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;

    #[test]
    fn non_canonical_field_elements_are_rejected() {
        let modulus = Uint::<256, 4>::from_limbs(Fr::MODULUS.0);
        let one = Uint::<256, 4>::from(1u64);
        assert_eq!(
            canonical_field_element::<Fr>(&U256(modulus - one)).unwrap(),
            -Fr::from(1u64)
        );
        assert!(canonical_field_element::<Fr>(&U256(modulus)).is_err());
        assert!(canonical_field_element::<Fr>(&U256(modulus + one)).is_err());
    }
}
