//! Rep3 RNGs
//!
//! This module contains implementations of rep3 rngs

use super::yao::fancy::WireMod2;
use super::{id::PartyID, yao::GCUtils};
use crate::RngType;
use crate::uint::UintBackend;
use ark_ec::CurveGroup;
use ark_ff::{BigInteger, PrimeField};
use rand::{Rng, SeedableRng, distributions::Standard, prelude::Distribution, seq::SliceRandom};
use rayon::prelude::*;

#[derive(Debug)]
/// A correlated rng for rep3
pub struct Rep3CorrelatedRng {
    /// Rep3 rng with this party's rng and the prev party's rng
    pub rand: Rep3Rand,
    pub(crate) bitcomp1: Rep3RandBitComp,
    pub(crate) bitcomp2: Rep3RandBitComp,
    /// Rng for values that are equal on all three parties
    common: RngType,
}

impl Rep3CorrelatedRng {
    /// Construct a new [`Rep3CorrelatedRng`] for the party `id`
    pub fn new(
        rand: Rep3Rand,
        mut bitcomp1: Rep3RandBitComp,
        bitcomp2: Rep3RandBitComp,
        id: PartyID,
    ) -> Self {
        // One of the keys of bitcomp1 is known to all three parties. We derive a dedicated rng for the common randomness from it, since its stream is also advanced by the 3-key methods of bitcomp1, which are only called by two of the parties. This has to happen before any other use of bitcomp1, such that all parties are at the same position of the stream.
        let common_key = match id {
            PartyID::ID0 | PartyID::ID1 => &mut bitcomp1.rng2,
            PartyID::ID2 => &mut bitcomp1.rng1,
        };
        let common = RngType::from_seed(common_key.r#gen());
        Self {
            rand,
            bitcomp1,
            bitcomp2,
            common,
        }
    }

    /// Create a fork of the current rng
    pub fn fork(&mut self) -> Self {
        let rand = self.rand.fork();
        let bitcomp1 = self.bitcomp1.fork();
        let bitcomp2 = self.bitcomp2.fork();
        let common = RngType::from_seed(self.common.r#gen());
        Self {
            rand,
            bitcomp1,
            bitcomp2,
            common,
        }
    }

    /// Generate a value that is equal on all three parties.
    ///
    /// The parties obtain the same values as long as they call this method and [`Self::fork`] in the same order.
    pub fn generate_shared<T>(&mut self) -> T
    where
        Standard: Distribution<T>,
    {
        self.common.r#gen()
    }

    /// Generate a value that is equal on all two garbler parties
    pub fn generate_garbler_randomness<T>(&mut self, id: PartyID) -> T
    where
        Standard: Distribution<T>,
    {
        match id {
            PartyID::ID0 => panic!("Garbler should not be PartyID::ID0"),
            PartyID::ID1 => self.rand.rng1.r#gen(),
            PartyID::ID2 => self.rand.rng2.r#gen(),
        }
    }

    /// Generate a random delta that is equal for the two garblers
    pub fn generate_random_garbler_delta(&mut self, id: PartyID) -> Option<WireMod2> {
        match id {
            PartyID::ID0 => None,
            PartyID::ID1 => Some(GCUtils::random_delta(&mut self.rand.rng1)),
            PartyID::ID2 => Some(GCUtils::random_delta(&mut self.rand.rng2)),
        }
    }
}

#[derive(Debug)]
/// Rep3 rng with this party's rng and the prev party's rng
pub struct Rep3Rand {
    rng1: RngType,
    rng2: RngType,
}

impl Rep3Rand {
    /// Construct a new [`Rep3Rand`]
    pub fn new(seed1: [u8; crate::SEED_SIZE], seed2: [u8; crate::SEED_SIZE]) -> Self {
        let rng1 = RngType::from_seed(seed1);
        let rng2 = RngType::from_seed(seed2);
        Self { rng1, rng2 }
    }

    /// Create a fork of this rng
    pub fn fork(&mut self) -> Self {
        let (seed1, seed2) = self.random_seeds();
        Self::new(seed1, seed2)
    }

    /// Generate a masking field element
    pub fn masking_field_element<F: PrimeField>(&mut self) -> F {
        let (a, b) = self.random_fes::<F>();
        a - b
    }

    /// Generate two random field elements
    pub fn random_fes<F: PrimeField>(&mut self) -> (F, F) {
        let a = F::rand(&mut self.rng1);
        let b = F::rand(&mut self.rng2);
        (a, b)
    }

    /// Generate a masking element
    pub fn masking_element<T>(&mut self) -> T
    where
        Standard: Distribution<T>,
        T: std::ops::Sub<Output = T>,
    {
        let (a, b) = self.random_elements::<T>();
        a - b
    }

    /// Generate two random elements
    pub fn random_elements<T>(&mut self) -> (T, T)
    where
        Standard: Distribution<T>,
    {
        let a = self.rng1.r#gen();
        let b = self.rng2.r#gen();
        (a, b)
    }

    // TODO do not collect the values
    /// Generate a vector of masking field elements
    pub fn masking_field_elements_vec<F: PrimeField>(&mut self, len: usize) -> Vec<F> {
        // Chunk c samples from clones of both streams seeked to word position
        // `base + c * budget` (ChaCha streams are seekable), so the result is a deterministic
        // function of the rng state and the party sharing a stream obtains the same values.
        // arkworks samples field elements by rejection after masking to the modulus bit
        // length, consuming 2 * NUM_LIMBS words per attempt with success probability >= 1/2;
        // with a budget of 8 attempts per element, exhausting a chunk's region has
        // probability < 2^-1000 and is asserted (identically on both parties), since
        // continuing would overlap the next chunk's region and reuse masks.
        const CHUNK: usize = 1024;
        // A single chunk gains nothing from the thread pool, and waking it from a thread
        // outside the pool costs far more than sampling. `len` is public, so the parties
        // take the same branch.
        if len <= CHUNK {
            return (0..len).map(|_| self.masking_field_element()).collect();
        }
        let budget = 2 * <F::BigInt as BigInteger>::NUM_LIMBS as u128 * CHUNK as u128 * 8;
        let (base1, base2) = (self.rng1.get_word_pos(), self.rng2.get_word_pos());
        let n_chunks = len.div_ceil(CHUNK);
        let (rng1, rng2) = (&self.rng1, &self.rng2);
        let res = (0..n_chunks)
            .into_par_iter()
            .map(|c| {
                let (mut r1, mut r2) = (rng1.clone(), rng2.clone());
                r1.set_word_pos(base1 + c as u128 * budget);
                r2.set_word_pos(base2 + c as u128 * budget);
                let take = CHUNK.min(len - c * CHUNK);
                let v = (0..take)
                    .map(|_| F::rand(&mut r1) - F::rand(&mut r2))
                    .collect::<Vec<_>>();
                assert!(
                    r1.get_word_pos() <= base1 + (c as u128 + 1) * budget
                        && r2.get_word_pos() <= base2 + (c as u128 + 1) * budget,
                    "rng chunk budget exhausted"
                );
                v
            })
            .flatten()
            .collect();
        self.rng1.set_word_pos(base1 + n_chunks as u128 * budget);
        self.rng2.set_word_pos(base2 + n_chunks as u128 * budget);
        res
    }

    // TODO do not collect the values
    /// Generate a vector of masking elements
    pub fn masking_elements_vec<T>(&mut self, len: usize) -> Vec<T>
    where
        Standard: Distribution<T>,
        T: Send + Sync + std::ops::Sub<Output = T>,
    {
        let (a, b) = rayon::join(
            || (0..len).map(|_| self.rng1.r#gen()).collect::<Vec<_>>(),
            || (0..len).map(|_| self.rng2.r#gen()).collect::<Vec<_>>(),
        );
        a.into_par_iter()
            .zip_eq(b.into_par_iter())
            .with_min_len(512)
            .map(|(a, b)| a - b)
            .collect()
    }

    /// Create a masking elliptic curve element
    pub fn masking_ec_element<C: CurveGroup>(&mut self) -> C {
        let (a, b) = self.random_ecs::<C>();
        a - b
    }

    /// Generate two random elliptic curve elements
    pub fn random_ecs<C: CurveGroup>(&mut self) -> (C, C) {
        let a = C::rand(&mut self.rng1);
        let b = C::rand(&mut self.rng2);
        (a, b)
    }

    /// Generate two random fixed-width uints with given `bitlen`
    pub fn random_uint<U: UintBackend>(&mut self, bitlen: usize) -> (U, U) {
        let a = U::random_bits(&mut self.rng1, bitlen);
        let b = U::random_bits(&mut self.rng2, bitlen);
        (a, b)
    }

    /// Generate a random fixed-width uint with given `bitlen` from rng1
    pub fn random_uint_rng1<U: UintBackend>(&mut self, bitlen: usize) -> U {
        U::random_bits(&mut self.rng1, bitlen)
    }

    /// Generate a random fixed-width uint with given `bitlen` from rng2
    pub fn random_uint_rng2<U: UintBackend>(&mut self, bitlen: usize) -> U {
        U::random_bits(&mut self.rng2, bitlen)
    }

    /// Generate a random field_element from rng1
    pub fn random_field_element_rng1<F: PrimeField>(&mut self) -> F {
        F::rand(&mut self.rng1)
    }

    /// Generate a random field_element from rng2
    pub fn random_field_element_rng2<F: PrimeField>(&mut self) -> F {
        F::rand(&mut self.rng2)
    }

    /// Generate a random `T` from rng1
    pub fn random_element_rng1<T>(&mut self) -> T
    where
        Standard: Distribution<T>,
    {
        self.rng1.r#gen()
    }

    /// Generate a random `T` from rng1
    pub fn random_element_rng2<T>(&mut self) -> T
    where
        Standard: Distribution<T>,
    {
        self.rng2.r#gen()
    }

    /// Generate a seed from each rng
    pub fn random_seeds(&mut self) -> ([u8; crate::SEED_SIZE], [u8; crate::SEED_SIZE]) {
        let seed1 = self.rng1.r#gen();
        let seed2 = self.rng2.r#gen();
        (seed1, seed2)
    }

    /// Generate a random shared permutation
    pub fn random_perm<T: Clone>(&mut self, input: Vec<T>) -> (Vec<T>, Vec<T>) {
        let mut a = input.to_owned();
        let mut b = input;
        a.shuffle(&mut self.rng1);
        b.shuffle(&mut self.rng2);
        (a, b)
    }
}

/// This struct is responsible for creating random shares for the Binary to Arithmetic conversion. The approach is the following: for a final sharing x = x1 + x2 + x3, we want to have random values x2, x3 and subtract these from the original value x using a binary circuit to get the share x1. Hence, we need to sample random x2 and x3 and share them amongst the parties. One RandBitComp struct is responsible for either sampling x2 or x3. For sampling x2, parties 1 and 2 will get x2 in plain (since this is the final share of x), so they need to have a PRF key from all parties. party 3, however, will not get x2 in plain and must thus only be able to sample its shares of x2, requiring two PRF keys.
#[derive(Debug)]
pub struct Rep3RandBitComp {
    rng1: RngType,
    rng2: RngType,
    rng3: Option<RngType>,
}

impl Rep3RandBitComp {
    /// Construct a new [`Rep3RandBitComp`] w rngs
    pub fn new_2keys(rng1: [u8; crate::SEED_SIZE], rng2: [u8; crate::SEED_SIZE]) -> Self {
        Self {
            rng1: RngType::from_seed(rng1),
            rng2: RngType::from_seed(rng2),
            rng3: None,
        }
    }

    /// Construct a new [`Rep3RandBitComp`] with 3 rngs
    pub fn new_3keys(
        rng1: [u8; crate::SEED_SIZE],
        rng2: [u8; crate::SEED_SIZE],
        rng3: [u8; crate::SEED_SIZE],
    ) -> Self {
        Self {
            rng1: RngType::from_seed(rng1),
            rng2: RngType::from_seed(rng2),
            rng3: Some(RngType::from_seed(rng3)),
        }
    }

    /// Generate three random field elements
    pub fn random_fes_3keys<F: PrimeField>(&mut self) -> (F, F, F) {
        let a = F::rand(&mut self.rng1);
        let b = F::rand(&mut self.rng2);
        let c = if let Some(rng3) = &mut self.rng3 {
            F::rand(rng3)
        } else {
            unreachable!()
        };
        (a, b, c)
    }

    /// Generate three random curve elements
    pub fn random_curves_3keys<C: CurveGroup>(&mut self) -> (C, C, C) {
        let a = C::rand(&mut self.rng1);
        let b = C::rand(&mut self.rng2);
        let c = if let Some(rng3) = &mut self.rng3 {
            C::rand(rng3)
        } else {
            unreachable!()
        };
        (a, b, c)
    }

    /// Generate three random field elements
    pub fn random_elements_3keys<T>(&mut self) -> (T, T, T)
    where
        Standard: Distribution<T>,
    {
        let a = self.rng1.r#gen();
        let b = self.rng2.r#gen();
        let c = if let Some(rng3) = &mut self.rng3 {
            rng3.r#gen()
        } else {
            unreachable!()
        };
        (a, b, c)
    }

    /// Create a fork of this rng
    pub fn fork(&mut self) -> Self {
        let rng1 = RngType::from_seed(self.rng1.r#gen());
        let rng2 = RngType::from_seed(self.rng2.r#gen());
        let rng3 = self
            .rng3
            .as_mut()
            .map(|rng| RngType::from_seed(rng.r#gen()));
        Self { rng1, rng2, rng3 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uint::U256;

    fn seeds() -> ([u8; crate::SEED_SIZE], [u8; crate::SEED_SIZE]) {
        ([1u8; crate::SEED_SIZE], [2u8; crate::SEED_SIZE])
    }

    #[test]
    fn random_uint_masks_and_derives_from_both_rngs() {
        let (seed1, seed2) = seeds();
        let mut rand = Rep3Rand::new(seed1, seed2);
        for _ in 0..100 {
            let (a, b): (U256, U256) = rand.random_uint(100);
            assert!(a.bit_len() <= 100);
            assert!(b.bit_len() <= 100);
        }

        // rng1/rng2 single draws equal the pair components drawn from
        // equal-seeded clones.
        let mut rand_pair = Rep3Rand::new(seed1, seed2);
        let mut rand_single = Rep3Rand::new(seed1, seed2);
        let (pair_a, pair_b): (U256, U256) = rand_pair.random_uint(64);
        let single_a: U256 = rand_single.random_uint_rng1(64);
        let single_b: U256 = rand_single.random_uint_rng2(64);
        assert_eq!(pair_a, single_a);
        assert_eq!(pair_b, single_b);
    }

    // The common randomness has its own rng, as the stream of the key known to all parties is also advanced by conversions, in which only two of the parties use that key
    #[test]
    fn generate_shared_is_equal_on_all_parties() {
        use crate::MpcState;
        use crate::protocols::rep3::{
            Rep3PrimeFieldShare, Rep3State,
            conversion::{self, A2BType},
        };
        use mpc_net::local::LocalNetwork;

        type Seed = [u8; crate::SEED_SIZE];

        // A conversion that advances bitcomp1 on two of the three parties
        fn convert(net: &LocalNetwork, state: &mut Rep3State) {
            let x = Rep3PrimeFieldShare::<ark_bn254::Fr>::zero_share();
            let bits = conversion::a2b_selector(x, net, state).unwrap();
            conversion::b2a_selector(&bits, net, state).unwrap();
        }

        let threads = LocalNetwork::new_3_parties().map(|net| {
            std::thread::spawn(move || {
                let mut state = Rep3State::new(&net, A2BType::default()).unwrap();
                let mut values = Vec::<Seed>::new();
                // fresh
                values.push(state.rngs.generate_shared());
                // after a conversion
                convert(&net, &mut state);
                values.push(state.rngs.generate_shared());
                // on a fork taken after a conversion, and after a conversion on the fork
                let mut fork = state.fork(0).unwrap();
                values.push(fork.rngs.generate_shared());
                convert(&net, &mut fork);
                values.push(fork.rngs.generate_shared());
                // the original state after the fork
                values.push(state.rngs.generate_shared());
                values
            })
        });
        let [values0, values1, values2] = threads.map(|thread| thread.join().unwrap());
        assert_eq!(values0, values1);
        assert_eq!(values0, values2);
        // all values are distinct
        for (i, a) in values0.iter().enumerate() {
            for b in &values0[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
