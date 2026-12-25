use super::VmCircomWitnessExtension;
use crate::mpc_vm::VMConfig;
use ark_ff::PrimeField;
use eyre::Result;
use eyre::eyre;
use mpc_core::gadgets::poseidon2::CircomTracePlainHasher;
use mpc_core::gadgets::poseidon2::Poseidon2;
use mpc_core::uint::{FieldUint, UintBackend};

/// Transforms a field element into an usize if possible.
///
/// Allocation-free: reads the limbs of the stack-allocated `BigInt` repr and
/// only constructs an error if the value exceeds `u64`/`usize` range.
macro_rules! to_usize {
    ($field: expr) => {{
        let bigint = ark_ff::PrimeField::into_bigint($field);
        let limbs: &[u64] = bigint.as_ref();
        if limbs[1..].iter().any(|&limb| limb != 0) {
            eyre::bail!("Cannot convert var into usize");
        }
        usize::try_from(limbs[0])?
    }};
}
pub(crate) use to_usize;

macro_rules! bool_comp_op {
    ($driver: expr, $lhs: expr, $op: tt, $rhs: expr) => {{
        let lhs = $driver.val($lhs);
        let rhs = $driver.val($rhs);
       if (lhs $op rhs){
        tracing::trace!("{}{}{} -> 1", $lhs,stringify!($op), $rhs);
        F::one()
       } else {
        tracing::trace!("{}{}{} -> 0", $lhs,stringify!($op), $rhs);
        F::zero()
       }
    }};
}

pub struct CircomPlainVmWitnessExtension<F: PrimeField> {
    pub(crate) negative_one: F,
}

impl<F: PrimeField> Default for CircomPlainVmWitnessExtension<F> {
    fn default() -> Self {
        // (p + 1) / 2, i.e. the inverse of 2 in F
        Self {
            negative_one: F::from(2u64).inverse().expect("2 is invertible"),
        }
    }
}

impl<F: PrimeField> CircomPlainVmWitnessExtension<F> {
    /// Normally F is split into positive and negative numbers in the range [0, p/2] and [p/2 + 1, p)
    /// However, for comparisons, we want the negative numbers to be "lower" than the positive ones.
    /// Therefore we shift the input by p/2 + 1 to the left, which results in a mapping of [negative, 0, positive] into F.
    /// We can then compare the numbers as if they were unsigned.
    /// While this could be done easier by just comparing the numbers as BigInt, we do it this way because this is easier to replicate in MPC later.
    #[inline(always)]
    pub(crate) fn val(&self, z: F) -> F {
        z - self.negative_one
    }

    #[inline(always)]
    pub(crate) fn is_negative(&self, x: F) -> bool {
        x >= self.negative_one
    }
}

/// Returns `Some(shift)` if the non-negative field element `b` is strictly less than
/// `F::MODULUS_BIT_SIZE`, or `None` if `b >= F::MODULUS_BIT_SIZE`.
#[inline(always)]
pub(crate) fn shift_amount<F: FieldUint>(b: F) -> Option<usize> {
    let shift = b.to_uint().try_to_usize()?;
    (shift < F::MODULUS_BIT_SIZE as usize).then_some(shift)
}

impl<F: PrimeField + FieldUint> CircomPlainVmWitnessExtension<F> {
    fn shift_r_non_negative(&self, a: F, b: F) -> F {
        match shift_amount(b) {
            Some(0) => a,
            Some(shift) => {
                let val = a.to_uint();
                // result < p since shifting right only shrinks the value
                F::from_uint_unchecked(&(val >> shift))
            }
            None => F::zero(),
        }
    }

    fn shift_l_non_negative(&self, a: F, b: F) -> F {
        // As circom: ((a * 2^shift) mod 2^bits) mod p, for the bits of the modulus. A shift
        // by at least that many bits is therefore zero, and a smaller one drops the bits of
        // a from `bits - shift` on. Without wide intermediates: the kept bits are below p.
        match shift_amount(b) {
            Some(0) => a,
            Some(shift) => {
                let bits = F::MODULUS_BIT_SIZE as usize;
                let val = a.to_uint();
                let keep = bits - shift;
                let kept = val ^ ((val >> keep) << keep);
                F::from_uint_unchecked(&kept) * F::from(2u64).pow([shift as u64])
            }
            None => F::zero(),
        }
    }
}

impl<F: PrimeField + FieldUint> VmCircomWitnessExtension<F> for CircomPlainVmWitnessExtension<F> {
    type Public = F;
    type ArithmeticShare = F;

    type VmType = F;

    fn add(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        let result = a + b;
        tracing::trace!("{a}+{b}={result}");
        Ok(result)
    }

    fn sub(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        let result = a - b;
        tracing::trace!("{a}-{b}={result}");
        Ok(a - b)
    }

    fn mul(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(a * b)
    }

    fn div(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(a / b)
    }

    fn int_div(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        let lhs = a.to_uint();
        let rhs = b.to_uint();
        Ok(F::from_uint_reduced(&(lhs / rhs)))
    }

    fn pow(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(a.pow(b.into_bigint()))
    }

    fn modulo(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        let a = a.to_uint();
        let b = b.to_uint();
        Ok(F::from_uint_reduced(&(a % b)))
    }

    fn sqrt(&mut self, a: Self::VmType) -> Result<Self::VmType> {
        let sqrt = a
            .sqrt()
            .ok_or_else(|| eyre!("cannot compute sqrt for {a}"))?;
        if self.is_negative(sqrt) {
            Ok(-sqrt)
        } else {
            Ok(sqrt)
        }
    }

    fn neg(&mut self, a: Self::VmType) -> Result<Self::VmType> {
        Ok(-a)
    }

    fn lt(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(bool_comp_op!(self, a, <, b))
    }

    fn le(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(bool_comp_op!(self, a, <=, b))
    }

    fn gt(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(bool_comp_op!(self, a, >, b))
    }

    fn ge(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(bool_comp_op!(self, a, >=, b))
    }

    fn eq(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        if a == b {
            tracing::trace!("{a}=={b} -> 1");
            Ok(F::one())
        } else {
            tracing::trace!("{a}=={b} -> 0");
            Ok(F::zero())
        }
    }

    fn neq(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        if a != b {
            tracing::trace!("{a}!={b} -> 1");
            Ok(F::one())
        } else {
            tracing::trace!("{a}!={b} -> 0");
            Ok(F::zero())
        }
    }

    fn shift_r(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        if self.is_negative(b) {
            Ok(self.shift_l_non_negative(a, -b))
        } else {
            Ok(self.shift_r_non_negative(a, b))
        }
    }

    fn shift_l(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        if self.is_negative(b) {
            Ok(self.shift_r_non_negative(a, -b))
        } else {
            Ok(self.shift_l_non_negative(a, b))
        }
    }

    fn bool_not(&mut self, a: Self::VmType) -> Result<Self::VmType> {
        assert!(a.is_one() || a.is_zero());
        Ok(F::one() - a)
    }

    fn bool_and(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        let lhs = to_usize!(a);
        let rhs = to_usize!(b);
        debug_assert!(rhs == 0 || rhs == 1);
        debug_assert!(lhs == 0 || lhs == 1);
        if rhs == 1 && lhs == 1 {
            Ok(F::one())
        } else {
            Ok(F::zero())
        }
    }

    fn bool_or(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        let lhs = to_usize!(a);
        let rhs = to_usize!(b);
        debug_assert!(rhs == 0 || rhs == 1);
        debug_assert!(lhs == 0 || lhs == 1);
        if rhs == 1 || lhs == 1 {
            Ok(F::one())
        } else {
            Ok(F::zero())
        }
    }

    fn cmux(
        &mut self,
        cond: Self::VmType,
        truthy: Self::VmType,
        falsy: Self::VmType,
    ) -> Result<Self::VmType> {
        assert!(cond.is_one() || cond.is_zero());
        if cond.is_one() { Ok(truthy) } else { Ok(falsy) }
    }

    fn bit_xor(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(F::from_uint_reduced(&(a.to_uint() ^ b.to_uint())))
    }

    fn bit_or(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(F::from_uint_reduced(&(a.to_uint() | b.to_uint())))
    }

    fn bit_and(&mut self, a: Self::VmType, b: Self::VmType) -> Result<Self::VmType> {
        Ok(F::from_uint_reduced(&(a.to_uint() & b.to_uint())))
    }

    fn is_zero(&mut self, a: Self::VmType, _: bool) -> Result<bool> {
        Ok(a.is_zero())
    }

    fn is_shared(&mut self, _: &Self::VmType) -> Result<bool> {
        Ok(false)
    }

    fn to_index(&mut self, a: Self::VmType) -> Result<usize> {
        Ok(to_usize!(a))
    }

    fn open(&mut self, a: Self::VmType) -> Result<F> {
        Ok(a)
    }

    fn to_share(&mut self, a: Self::VmType) -> Result<Self::ArithmeticShare> {
        Ok(a)
    }

    fn public_one(&self) -> Self::VmType {
        F::one()
    }

    fn public_zero(&self) -> Self::VmType {
        F::zero()
    }

    fn compare_vm_config(&mut self, _config: &VMConfig) -> Result<()> {
        Ok(())
    }

    fn num2bits(&mut self, a: Self::VmType, bits: usize) -> Result<Vec<Self::VmType>> {
        let a = a.to_uint();
        let mut res = Vec::with_capacity(bits);
        for i in 0..bits {
            res.push(F::from(i < F::Uint::BITS && a.bit(i)));
        }
        Ok(res)
    }

    fn addbits(
        &mut self,
        a: Vec<Self::VmType>,
        b: Vec<Self::VmType>,
    ) -> Result<(Vec<Self::VmType>, Self::VmType)> {
        assert!(a.len() == b.len());
        let bitlen = a.len();
        assert!(bitlen < F::MODULUS_BIT_SIZE as usize - 1);
        let acc_a = a.into_iter().fold(F::ZERO, |acc, x| acc.double() + x);
        let acc_b = b.into_iter().fold(F::ZERO, |acc, x| acc.double() + x);

        let sum = (acc_a + acc_b).to_uint();
        let carry = F::from(sum.bit(bitlen));
        let mut res = Vec::with_capacity(bitlen);
        for i in 0..bitlen {
            res.push(F::from(sum.bit(i)));
        }
        res.reverse();
        Ok((res, carry))
    }

    fn log(&mut self, a: Self::VmType, _: bool) -> eyre::Result<String> {
        Ok(a.to_string())
    }

    fn poseidon2_accelerator<const T: usize>(
        &mut self,
        inputs: Vec<Self::VmType>,
    ) -> eyre::Result<(Vec<Self::VmType>, Vec<Self::VmType>)> {
        let inputs_len = inputs.len();
        assert_eq!(inputs_len, T);
        let poseidon = Poseidon2::<_, T, 5>::default();
        let state: [F; T] = inputs.try_into().expect("we checked state size");
        let (state, trace) = poseidon.plain_permutation_intermediate(state)?;
        Ok((state.to_vec(), trace.to_vec()))
    }
}
