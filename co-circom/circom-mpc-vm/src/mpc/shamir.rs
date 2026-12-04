use super::{VmCircomWitnessExtension, plain::CircomPlainVmWitnessExtension};
use crate::{mpc::plain::to_usize, mpc_vm::VMConfig};
use ark_ff::{BigInteger, PrimeField};
use co_circom_types::ShamirInputType;
use eyre::bail;
use itertools::Itertools;
use mpc_core::{
    MpcState,
    gadgets::poseidon2::Poseidon2,
    protocols::shamir::{
        ShamirPreprocessing, ShamirPrimeFieldShare, ShamirState, arithmetic,
        binary::{self, Gf256},
        bits::{self, DaBits, EdaBits},
        division::{self, Dividend, WideState},
        network::ShamirNetworkExt,
    },
    uint::FieldUint,
};
use mpc_net::Network;

type ArithmeticShare<F> = ShamirPrimeFieldShare<F>;

/// This type represents a public, arithmetic share, or binary share type used in the co-cricom MPC-VM
#[derive(Clone)]
pub enum ShamirVmType<F: PrimeField> {
    /// The public variant
    Public(F),
    /// The arithmetic share variant
    Arithmetic(ArithmeticShare<F>),
}

impl<F: PrimeField> From<F> for ShamirVmType<F> {
    fn from(value: F) -> Self {
        Self::Public(value)
    }
}

impl<F: PrimeField> From<ArithmeticShare<F>> for ShamirVmType<F> {
    fn from(value: ArithmeticShare<F>) -> Self {
        Self::Arithmetic(value)
    }
}

impl<F: PrimeField> Default for ShamirVmType<F> {
    fn default() -> Self {
        Self::Public(F::zero())
    }
}

impl<F: PrimeField> From<ShamirInputType<F>> for ShamirVmType<F> {
    fn from(value: ShamirInputType<F>) -> Self {
        match value {
            ShamirInputType::Public(public) => Self::Public(public),
            ShamirInputType::Shared(shared) => Self::Arithmetic(shared),
        }
    }
}

/// The witness extension of the co-circom MPC-VM for Shamir shares.
///
/// Whatever is not linear or a multiplication works on the bits of the values: a value
/// is decomposed into bits shared over GF(2^8) with an edaBit as mask, the circuit runs
/// there, and its result is converted to the field with a daBit per bit. The VM executes
/// one operation at a time, so the edaBits and daBits are prepared ahead in batches, in
/// the rounds one of them would take.
pub struct CircomShamirVmWitnessExtension<'a, F: PrimeField, N: Network> {
    net: &'a N,
    state: ShamirState<F>,
    plain: CircomPlainVmWitnessExtension<F>,
    dabits: DaBits<F>,
    edabits: EdaBits<F>,
    /// The number of daBits and edaBits the next refill prepares at least.
    dabit_batch: usize,
    edabit_batch: usize,
    /// The state in the wider field in which a division by a shared value computes; set up
    /// by the first one.
    wide: Option<WideState>,
}

impl<'a, F: PrimeField, N: Network> CircomShamirVmWitnessExtension<'a, F, N> {
    /// The batches double with every refill, from and up to these sizes: a circuit which
    /// needs few prepares few, and one which needs many is not slowed down by the rounds
    /// of preparing them one at a time.
    const DABIT_BATCHES: (usize, usize) = (256, 1 << 14);
    const EDABIT_BATCHES: (usize, usize) = (2, 64);
    /// The number of bits of a field element.
    const WIDTH: usize = F::MODULUS_BIT_SIZE as usize;

    pub fn new(
        net: &'a N,
        num_parties: usize,
        threshold: usize,
        amount: usize,
    ) -> eyre::Result<Self> {
        let shamir_preprocessed = ShamirPreprocessing::new(num_parties, threshold, amount, net)?;
        let state = ShamirState::from(shamir_preprocessed);
        Ok(Self {
            net,
            state,
            plain: CircomPlainVmWitnessExtension::default(),
            dabits: DaBits::default(),
            edabits: EdaBits::default(),
            dabit_batch: Self::DABIT_BATCHES.0,
            edabit_batch: Self::EDABIT_BATCHES.0,
            wide: None,
        })
    }

    /// Makes sure that `count` edaBits are prepared.
    fn reserve_edabits(&mut self, count: usize) -> eyre::Result<()> {
        if let Some(missing) = count.checked_sub(self.edabits.len()).filter(|m| *m > 0) {
            let amount = missing.max(self.edabit_batch);
            self.edabits.prepare(amount, self.net, &mut self.state)?;
            self.edabit_batch = (2 * self.edabit_batch).min(Self::EDABIT_BATCHES.1);
        }
        Ok(())
    }

    /// Makes sure that `count` daBits are prepared.
    fn reserve_dabits(&mut self, count: usize) -> eyre::Result<()> {
        if let Some(missing) = count.checked_sub(self.dabits.len()).filter(|m| *m > 0) {
            let amount = missing.max(self.dabit_batch);
            self.dabits.prepare(amount, self.net, &mut self.state)?;
            self.dabit_batch = (2 * self.dabit_batch).min(Self::DABIT_BATCHES.1);
        }
        Ok(())
    }

    /// The `num_bits` low bits of the canonical representatives of the values, least
    /// significant first and shared over GF(2^8). The shared values are decomposed in the
    /// same rounds; the bits of a public value are public shares.
    fn bits(
        &mut self,
        values: &[ShamirVmType<F>],
        num_bits: usize,
    ) -> eyre::Result<Vec<Vec<Gf256>>> {
        let shared = values
            .iter()
            .filter_map(|value| match value {
                ShamirVmType::Public(_) => None,
                ShamirVmType::Arithmetic(share) => Some(*share),
            })
            .collect_vec();
        self.reserve_edabits(shared.len())?;
        let mut decomposed = bits::decompose_selected_binary(
            &shared,
            num_bits,
            &mut self.edabits,
            self.net,
            &mut self.state,
        )?
        .into_iter();
        Ok(values
            .iter()
            .map(|value| match value {
                ShamirVmType::Public(public) => bits::public_bits(*public, num_bits),
                ShamirVmType::Arithmetic(_) => decomposed.next().expect("one per shared value"),
            })
            .collect())
    }

    /// The `num_bits` low bits of the canonical representative of a shared value, least
    /// significant first, as shares of the field.
    fn decompose(
        &mut self,
        value: ArithmeticShare<F>,
        num_bits: usize,
    ) -> eyre::Result<Vec<ArithmeticShare<F>>> {
        self.reserve_edabits(1)?;
        self.reserve_dabits(num_bits)?;
        let mut bits = bits::decompose(
            &[value],
            num_bits,
            &mut self.edabits,
            &mut self.dabits,
            self.net,
            &mut self.state,
        )?;
        Ok(bits.pop().expect("one value"))
    }

    /// The quotient and the remainder of the canonical representative of a shared value by
    /// a public divisor.
    fn div_rem_public(
        &mut self,
        value: ArithmeticShare<F>,
        divisor: F,
    ) -> eyre::Result<(ArithmeticShare<F>, ArithmeticShare<F>)> {
        // One daBit per binary digit of the two counts of comparisons; edaBits are only
        // taken for very large divisors
        self.reserve_dabits(2 * (self.state.threshold + 1).ilog2() as usize + 3)?;
        let (quotients, remainders) = division::div_rem_public(
            &[value],
            divisor,
            &mut self.edabits,
            &mut self.dabits,
            self.net,
            &mut self.state,
        )?;
        Ok((quotients[0], remainders[0]))
    }

    /// The quotient of the canonical representatives of a value by a shared divisor,
    /// rounded down.
    fn div_shared(
        &mut self,
        dividend: ShamirVmType<F>,
        divisor: ArithmeticShare<F>,
    ) -> eyre::Result<ArithmeticShare<F>> {
        // The divisor is decomposed; nothing else takes prepared randomness of this field
        self.reserve_edabits(1)?;
        let wide = match self.wide.take() {
            Some(wide) => wide,
            None => WideState::new(self.state.num_parties, self.state.threshold, self.net)?,
        };
        let wide = self.wide.insert(wide);
        let (public, shared);
        let dividends = match dividend {
            ShamirVmType::Public(dividend) => {
                public = [dividend];
                Dividend::Public(&public)
            }
            ShamirVmType::Arithmetic(dividend) => {
                shared = [dividend];
                Dividend::Shared(&shared)
            }
        };
        let quotients = division::div_shared(
            dividends,
            &[divisor],
            &mut self.edabits,
            wide,
            self.net,
            &mut self.state,
        )?;
        Ok(quotients[0])
    }

    /// Bits shared over GF(2^8) as shares of the field.
    fn bits_to_field(&mut self, bits: &[Gf256]) -> eyre::Result<Vec<ArithmeticShare<F>>> {
        self.reserve_dabits(bits.len())?;
        bits::to_field(bits, &mut self.dabits, self.net, &mut self.state)
    }

    /// The number with the given bits, least significant first, reduced modulo the
    /// modulus of the field.
    fn compose(bits: &[ArithmeticShare<F>]) -> ArithmeticShare<F> {
        bits.iter()
            .rev()
            .fold(ArithmeticShare::zero_share(), |acc, bit| acc + acc + *bit)
    }

    /// The result of a gate on the bits of two values, of which at least one is shared.
    fn bitwise(
        &mut self,
        a: ShamirVmType<F>,
        b: ShamirVmType<F>,
        gate: impl Fn(&[Gf256], &[Gf256], &N, &mut ShamirState<F>) -> eyre::Result<Vec<Gf256>>,
    ) -> eyre::Result<ShamirVmType<F>> {
        let bits = self.bits(&[a, b], Self::WIDTH)?;
        let result = gate(&bits[0], &bits[1], self.net, &mut self.state)?;
        Ok(Self::compose(&self.bits_to_field(&result)?).into())
    }
}

impl<F: PrimeField + FieldUint, N: Network> CircomShamirVmWitnessExtension<'_, F, N> {
    /// Of a square root and its negation, the one which is not negative in the order of
    /// circom, as circomlib returns it: `2 * is_pos * sqrt - sqrt`.
    fn closest_to_zero(&mut self, sqrt: ArithmeticShare<F>) -> eyre::Result<ShamirVmType<F>> {
        let is_pos = self.ge(sqrt.into(), self.public_zero())?;
        let mul = self.mul(is_pos, sqrt.into())?;
        let double = self.add(mul.clone(), mul)?;
        self.sub(double, sqrt.into())
    }

    /// Shares the bit `a < b` in the order of circom, where the upper half of the field
    /// is negative. At least one of the values is shared.
    ///
    /// As [`CircomPlainVmWitnessExtension::val`] does, both values are shifted such that
    /// the order of their canonical representatives is that order.
    fn less_than(
        &mut self,
        a: ShamirVmType<F>,
        b: ShamirVmType<F>,
    ) -> eyre::Result<ShamirVmType<F>> {
        let shift = ShamirVmType::Public(self.plain.negative_one);
        let a = self.sub(a, shift.clone())?;
        let b = self.sub(b, shift)?;
        // The first AND level of the comparison is local for a public value
        let less = match (a, b) {
            (a @ ShamirVmType::Arithmetic(_), ShamirVmType::Public(b)) => {
                let a = self.bits(&[a], Self::WIDTH)?;
                let b = b.into_bigint();
                binary::less_than_public(&a, |_, i| b.get_bit(i), self.net, self.state.dealing())?
            }
            (ShamirVmType::Public(a), b @ ShamirVmType::Arithmetic(_)) => {
                let b = self.bits(&[b], Self::WIDTH)?;
                let a = a.into_bigint();
                let dealing = self.state.dealing();
                binary::greater_than_public(&b, |_, i| a.get_bit(i), self.net, dealing)?
            }
            (a, b) => {
                let bits = self.bits(&[a, b], Self::WIDTH)?;
                let (a, b) = bits.split_at(1);
                binary::less_than(a, b, self.net, self.state.dealing())?
            }
        };
        Ok(self.bits_to_field(&less)?[0].into())
    }
}

impl<F: PrimeField + FieldUint, N: Network> VmCircomWitnessExtension<F>
    for CircomShamirVmWitnessExtension<'_, F, N>
{
    type Public = F;

    type ArithmeticShare = ArithmeticShare<F>;

    type VmType = ShamirVmType<F>;

    fn add(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.add(a, b)?.into()),
            (ShamirVmType::Public(b), ShamirVmType::Arithmetic(a))
            | (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                Ok(arithmetic::add_public(a, b).into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Arithmetic(b)) => {
                Ok(arithmetic::add(a, b).into())
            }
        }
    }

    fn sub(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.sub(a, b)?.into()),
            (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                Ok(arithmetic::add_public(a, -b).into())
            }
            (ShamirVmType::Public(a), ShamirVmType::Arithmetic(b)) => {
                Ok(arithmetic::add_public(arithmetic::neg(b), a).into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Arithmetic(b)) => {
                Ok(arithmetic::sub(a, b).into())
            }
        }
    }

    fn mul(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.mul(a, b)?.into()),
            (ShamirVmType::Public(b), ShamirVmType::Arithmetic(a))
            | (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                Ok(arithmetic::mul_public(a, b).into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Arithmetic(b)) => {
                Ok(arithmetic::mul(a, b, self.net, &mut self.state)?.into())
            }
        }
    }

    fn div(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.div(a, b)?.into()),
            (ShamirVmType::Public(a), ShamirVmType::Arithmetic(b)) => {
                Ok(arithmetic::div_public_by_shared(a, b, self.net, &mut self.state)?.into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                Ok(arithmetic::div_shared_by_public(a, b)?.into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Arithmetic(b)) => {
                Ok(arithmetic::div(a, b, self.net, &mut self.state)?.into())
            }
        }
    }

    fn int_div(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.int_div(a, b)?.into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                Ok(self.div_rem_public(a, b)?.0.into())
            }
            (a, ShamirVmType::Arithmetic(b)) => Ok(self.div_shared(a, b)?.into()),
        }
    }

    fn pow(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.pow(a, b)?.into()),
            (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                if b.is_zero() {
                    return Ok(ShamirVmType::Public(F::one()));
                }
                Ok(arithmetic::pow_public(a, b, self.net, &mut self.state)?.into())
            }
            _ => bail!("pow with a shared exponent is not implemented for Shamir"),
        }
    }

    fn modulo(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.modulo(a, b)?.into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                Ok(self.div_rem_public(a, b)?.1.into())
            }
            (a, ShamirVmType::Arithmetic(b)) => {
                let quotient = self.div_shared(a.clone(), b)?;
                let product = arithmetic::mul(quotient, b, self.net, &mut self.state)?;
                self.sub(a, product.into())
            }
        }
    }

    fn sqrt(&mut self, a: Self::VmType) -> eyre::Result<Self::VmType> {
        match a {
            ShamirVmType::Public(a) => Ok(self.plain.sqrt(a)?.into()),
            ShamirVmType::Arithmetic(a) => {
                let sqrt = arithmetic::sqrt(a, self.net, &mut self.state)?;
                self.closest_to_zero(sqrt)
            }
        }
    }

    fn sqrt_or_zero(&mut self, a: Self::VmType) -> eyre::Result<Self::VmType> {
        match a {
            ShamirVmType::Public(a) => Ok(self.plain.sqrt_or_zero(a)?.into()),
            a @ ShamirVmType::Arithmetic(_) => {
                // The protocol must not get a zero: it gets a one instead, of which the
                // root is dropped again
                let is_zero = self.eq(a.clone(), self.public_zero())?;
                let not_zero = self.add(a, is_zero.clone())?;
                let not_zero = self.to_share(not_zero)?;
                let sqrt = arithmetic::sqrt_or_zero(not_zero, self.net, &mut self.state)?;
                let keep = self.sub(self.public_one(), is_zero)?;
                let sqrt = self.mul(sqrt.into(), keep)?;
                let sqrt = self.to_share(sqrt)?;
                self.closest_to_zero(sqrt)
            }
        }
    }

    fn neg(&mut self, a: Self::VmType) -> eyre::Result<Self::VmType> {
        match a {
            ShamirVmType::Public(a) => Ok(self.plain.neg(a)?.into()),
            ShamirVmType::Arithmetic(a) => Ok(arithmetic::neg(a).into()),
        }
    }

    fn lt(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.lt(a, b)?.into()),
            (a, b) => self.less_than(a, b),
        }
    }

    fn le(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.le(a, b)?.into()),
            (a, b) => {
                let greater = self.less_than(b, a)?;
                self.bool_not(greater)
            }
        }
    }

    fn gt(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.gt(a, b)?.into()),
            (a, b) => self.less_than(b, a),
        }
    }

    fn ge(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.ge(a, b)?.into()),
            (a, b) => {
                let less = self.less_than(a, b)?;
                self.bool_not(less)
            }
        }
    }

    fn eq(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.eq(a, b)?.into()),
            (a, b) => {
                let difference = self.sub(a, b)?;
                let difference = self.to_share(difference)?;
                self.reserve_edabits(1)?;
                let equal = bits::eq_zero_binary(
                    &[difference],
                    &mut self.edabits,
                    self.net,
                    &mut self.state,
                )?;
                Ok(self.bits_to_field(&equal)?[0].into())
            }
        }
    }

    fn neq(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => Ok(self.plain.neq(a, b)?.into()),
            (a, b) => {
                let equal = self.eq(a, b)?;
                self.bool_not(equal)
            }
        }
    }

    fn shift_r(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.shift_r(a, b)?.into())
            }
            (ShamirVmType::Public(a), ShamirVmType::Arithmetic(_)) => {
                // some special casing
                if a.is_zero() {
                    return Ok(ShamirVmType::Public(F::zero()));
                }
                bail!("shift_r of a public value by a shared one is not implemented for Shamir")
            }
            (a @ ShamirVmType::Arithmetic(_), ShamirVmType::Public(b)) => {
                let shift = to_usize!(b);
                if shift >= Self::WIDTH {
                    return Ok(ShamirVmType::Public(F::zero()));
                }
                // The bits from the shift on, as a number
                let bits = self.bits(&[a], Self::WIDTH)?;
                Ok(Self::compose(&self.bits_to_field(&bits[0][shift..])?).into())
            }
            (_, _) => bail!("shift_r by a shared value is not implemented for Shamir"),
        }
    }

    fn shift_l(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.shift_l(a, b)?.into())
            }
            (ShamirVmType::Public(a), ShamirVmType::Arithmetic(b)) => {
                // some special casing
                if a.is_zero() {
                    return Ok(ShamirVmType::Public(F::zero()));
                }
                // This case is equivalent to a * 2^b, where the size of b is limited to
                // 8 bits b_i: the product of the 2^(2^i * b_i) = 1 + b_i * (2^(2^i) - 1)
                let mut factors = self
                    .decompose(b, 8)?
                    .into_iter()
                    .enumerate()
                    .map(|(i, bit)| {
                        let power = F::from(2u64).pow([1u64 << i]);
                        arithmetic::add_public(bit * (power - F::one()), F::one())
                    })
                    .collect_vec();
                while factors.len() > 1 {
                    let (lhs, rhs) = factors.split_at(factors.len() / 2);
                    let (rhs, rest) = rhs.split_at(lhs.len());
                    let mut products = arithmetic::mul_vec(lhs, rhs, self.net, &mut self.state)?;
                    products.extend_from_slice(rest);
                    factors = products;
                }
                Ok(arithmetic::mul_public(factors[0], a).into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                // As circom, a shift by at least the bits of the modulus is zero. For a
                // smaller one this is a * 2^shift mod p, which is what circom gives only if
                // a * 2^shift is below two to the bits of the modulus: circom drops the
                // bits beyond them.
                let shift = to_usize!(b);
                if shift >= F::MODULUS_BIT_SIZE as usize {
                    return Ok(ShamirVmType::Public(F::zero()));
                }
                Ok(arithmetic::mul_public(a, F::from(2u64).pow([shift as u64])).into())
            }
            (_, _) => {
                bail!("shift_l of a shared value by a shared one is not implemented for Shamir")
            }
        }
    }

    fn bool_not(&mut self, a: Self::VmType) -> eyre::Result<Self::VmType> {
        match a {
            ShamirVmType::Public(a) => Ok(self.plain.bool_not(a)?.into()),
            ShamirVmType::Arithmetic(a) => {
                let neg_a = arithmetic::neg(a);
                let not_a = arithmetic::add_public(neg_a, F::one());
                Ok(not_a.into())
            }
        }
    }

    fn bool_and(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.bool_and(a, b)?.into())
            }
            (a, b) => self.mul(a, b),
        }
    }

    fn bool_or(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.bool_or(a, b)?.into())
            }
            (ShamirVmType::Public(b), ShamirVmType::Arithmetic(a))
            | (ShamirVmType::Arithmetic(a), ShamirVmType::Public(b)) => {
                let mul = arithmetic::mul_public(a, b);
                let add = arithmetic::add_public(a, b);
                let sub = arithmetic::sub(add, mul);
                Ok(sub.into())
            }
            (ShamirVmType::Arithmetic(a), ShamirVmType::Arithmetic(b)) => {
                let mul = arithmetic::mul(a, b, self.net, &mut self.state)?;
                let add = arithmetic::add(a, b);
                let sub = arithmetic::sub(add, mul);
                Ok(sub.into())
            }
        }
    }

    fn cmux(
        &mut self,
        cond: Self::VmType,
        truthy: Self::VmType,
        falsy: Self::VmType,
    ) -> eyre::Result<Self::VmType> {
        match (cond, truthy, falsy) {
            (ShamirVmType::Public(cond), truthy, falsy) => {
                assert!(cond.is_one() || cond.is_zero());
                if cond.is_one() { Ok(truthy) } else { Ok(falsy) }
            }
            (ShamirVmType::Arithmetic(cond), truthy, falsy) => {
                let b_min_a = self.sub(truthy, falsy.clone())?;
                let d = self.mul(cond.into(), b_min_a)?;
                self.add(falsy, d)
            }
        }
    }

    fn bit_xor(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.bit_xor(a, b)?.into())
            }
            (a, b) => self.bitwise(a, b, |a, b, _, _| {
                Ok(a.iter().zip(b).map(|(a, b)| *a + *b).collect())
            }),
        }
    }

    fn bit_or(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.bit_or(a, b)?.into())
            }
            // a or b = a xor b xor (a and b)
            (a, b) => self.bitwise(a, b, |a, b, net, state| {
                let and = binary::and(a, b, net, state.dealing())?;
                Ok(itertools::izip!(a, b, and)
                    .map(|(a, b, and)| *a + *b + and)
                    .collect())
            }),
        }
    }

    fn bit_and(&mut self, a: Self::VmType, b: Self::VmType) -> eyre::Result<Self::VmType> {
        match (a, b) {
            (ShamirVmType::Public(a), ShamirVmType::Public(b)) => {
                Ok(self.plain.bit_and(a, b)?.into())
            }
            (ShamirVmType::Public(mask), a @ ShamirVmType::Arithmetic(_))
            | (a @ ShamirVmType::Arithmetic(_), ShamirVmType::Public(mask)) => {
                // Only the bits of the shared value which the mask keeps are needed
                let mask = mask.into_bigint();
                let num_bits = mask.num_bits() as usize;
                if num_bits == 0 {
                    return Ok(ShamirVmType::Public(F::zero()));
                }
                let kept = (0..num_bits).filter(|i| mask.get_bit(*i)).collect_vec();
                let bits = self.bits(&[a], num_bits)?;
                let bits = kept.iter().map(|i| bits[0][*i]).collect_vec();
                let bits = self.bits_to_field(&bits)?;
                let result = kept
                    .iter()
                    .zip(bits)
                    .map(|(i, bit)| bit * F::from(2u64).pow([*i as u64]))
                    .fold(ArithmeticShare::zero_share(), |acc, bit| acc + bit);
                Ok(result.into())
            }
            (a, b) => self.bitwise(a, b, |a, b, net, state| {
                binary::and(a, b, net, state.dealing())
            }),
        }
    }

    fn is_zero(&mut self, a: Self::VmType, allow_secret_inputs: bool) -> eyre::Result<bool> {
        if !allow_secret_inputs && self.is_shared(&a)? {
            bail!("allow_secret_inputs is false and input is shared");
        }
        match a {
            ShamirVmType::Public(a) => Ok(self.plain.is_zero(a, allow_secret_inputs)?),
            ShamirVmType::Arithmetic(a) => arithmetic::is_zero(a, self.net, &mut self.state),
        }
    }

    fn is_shared(&mut self, a: &Self::VmType) -> eyre::Result<bool> {
        match a {
            ShamirVmType::Public(_) => Ok(false),
            ShamirVmType::Arithmetic(_) => Ok(true),
        }
    }

    fn to_index(&mut self, a: Self::VmType) -> eyre::Result<usize> {
        if let ShamirVmType::Public(a) = a {
            Ok(to_usize!(a))
        } else {
            bail!("ToIndex called on shared value!")
        }
    }

    fn open(&mut self, a: Self::VmType) -> eyre::Result<Self::Public> {
        match a {
            ShamirVmType::Public(a) => Ok(a),
            ShamirVmType::Arithmetic(a) => arithmetic::open(a, self.net, &mut self.state),
        }
    }

    fn to_share(&mut self, a: Self::VmType) -> eyre::Result<Self::ArithmeticShare> {
        match a {
            ShamirVmType::Public(a) => Ok(arithmetic::promote_to_trivial_share(a)),
            ShamirVmType::Arithmetic(a) => Ok(a),
        }
    }

    fn public_one(&self) -> Self::VmType {
        F::one().into()
    }

    fn public_zero(&self) -> Self::VmType {
        F::zero().into()
    }

    fn compare_vm_config(&mut self, config: &VMConfig) -> eyre::Result<()> {
        let ser = bincode::serialize(&config)?;
        let n = self.state.num_parties;
        let id = self.state.id();
        let next = (id + 1) % n;
        let prev = (id + n - 1) % n;
        self.net.send_to(next, ser)?;
        let recv: Vec<u8> = self.net.recv_from(prev)?;
        let deser: VMConfig = bincode::deserialize(&recv)?;
        if config != &deser {
            eyre::bail!("VM Config does not match: {:?} != {:?}", config, deser);
        }
        Ok(())
    }

    fn num2bits(&mut self, a: Self::VmType, bits: usize) -> eyre::Result<Vec<Self::VmType>> {
        match a {
            ShamirVmType::Public(a) => Ok(self
                .plain
                .num2bits(a, bits)?
                .into_iter()
                .map(ShamirVmType::Public)
                .collect()),
            ShamirVmType::Arithmetic(a) => {
                // The bits above those of a field element are zero
                let decomposed = self.decompose(a, bits.min(Self::WIDTH))?;
                let mut result = decomposed.into_iter().map(Into::into).collect_vec();
                result.resize(bits, self.public_zero());
                Ok(result)
            }
        }
    }

    fn addbits(
        &mut self,
        a: Vec<Self::VmType>,
        b: Vec<Self::VmType>,
    ) -> eyre::Result<(Vec<Self::VmType>, Self::VmType)> {
        let public = |values: &[Self::VmType]| -> Option<Vec<F>> {
            let public = |value: &Self::VmType| match value {
                ShamirVmType::Public(value) => Some(*value),
                ShamirVmType::Arithmetic(_) => None,
            };
            values.iter().map(public).collect()
        };
        if let (Some(a), Some(b)) = (public(&a), public(&b)) {
            let (bits, carry) = self.plain.addbits(a, b)?;
            return Ok((
                bits.into_iter().map(ShamirVmType::Public).collect(),
                carry.into(),
            ));
        }
        eyre::ensure!(a.len() == b.len(), "addbits: the numbers differ in length");
        let bitlen = a.len();
        eyre::ensure!(
            bitlen < Self::WIDTH - 1,
            "addbits: the sum of two numbers of {bitlen} bits does not fit the field"
        );
        // The numbers of the bits, most significant first, and the bits of their sum
        let number = |bits: Vec<Self::VmType>| {
            let share = |bit| match bit {
                ShamirVmType::Public(bit) => arithmetic::promote_to_trivial_share(bit),
                ShamirVmType::Arithmetic(bit) => bit,
            };
            bits.into_iter()
                .map(share)
                .fold(ArithmeticShare::zero_share(), |acc, bit| acc + acc + bit)
        };
        let sum = number(a) + number(b);
        let mut result = self.decompose(sum, bitlen + 1)?;
        let carry = result.pop().expect("at least the carry");
        result.reverse();
        Ok((result.into_iter().map(Into::into).collect(), carry.into()))
    }

    fn log(&mut self, a: Self::VmType, allow_leaky_logs: bool) -> eyre::Result<String> {
        match a {
            ShamirVmType::Public(public) => self.plain.log(public, allow_leaky_logs),
            ShamirVmType::Arithmetic(share) => {
                if allow_leaky_logs {
                    let field = arithmetic::open(share, self.net, &mut self.state)?;
                    Ok(field.to_string())
                } else {
                    Ok("secret".to_string())
                }
            }
        }
    }

    fn poseidon2_accelerator<const T: usize>(
        &mut self,
        inputs: Vec<Self::VmType>,
    ) -> eyre::Result<(Vec<Self::VmType>, Vec<Self::VmType>)> {
        if inputs
            .iter()
            .any(|x| matches!(x, ShamirVmType::Arithmetic(_)))
        {
            let poseidon = Poseidon2::<_, T, 5>::default();
            let mut precomp = poseidon.precompute_shamir(1, self.net, &mut self.state)?;

            let mut iter = inputs.into_iter();
            let mut state: [ShamirPrimeFieldShare<F>; T] = std::array::from_fn(|_| {
                match iter
                    .next()
                    .expect("poseidon2_accelerator: not enough inputs")
                {
                    ShamirVmType::Public(x) => arithmetic::promote_to_trivial_share(x),
                    ShamirVmType::Arithmetic(x) => x,
                }
            });

            let trace = poseidon.shamir_permutation_in_place_with_precomputation_intermediate(
                &mut state,
                &mut precomp,
                self.net,
                &mut self.state,
            )?;

            let outputs = state
                .into_iter()
                .map(ShamirVmType::Arithmetic)
                .collect_vec();
            let trace = trace
                .into_iter()
                .map(ShamirVmType::Arithmetic)
                .collect_vec();

            Ok((outputs, trace))
        } else {
            self.plain
                .poseidon2_accelerator::<T>(
                    inputs
                        .into_iter()
                        .map(|x| match x {
                            ShamirVmType::Public(x) => x,
                            _ => unreachable!(),
                        })
                        .collect(),
                )
                .map(|(outs, trace)| {
                    (
                        outs.into_iter().map(ShamirVmType::Public).collect(),
                        trace.into_iter().map(ShamirVmType::Public).collect(),
                    )
                })
        }
    }
}

impl<F: PrimeField> std::fmt::Debug for ShamirVmType<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Public(field) => f.debug_tuple("Public").field(field).finish(),
            Self::Arithmetic(share) => f.debug_tuple("Arithmetic").field(share).finish(),
        }
    }
}

impl<F: PrimeField> std::fmt::Display for ShamirVmType<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Public(field) => f.write_str(&format!("Public ({field})")),
            Self::Arithmetic(arithmetic) => {
                f.write_str(&format!("Arithmetic ({})", arithmetic.inner()))
            }
        }
    }
}
