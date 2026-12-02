//! Pointshare
//!
//! This module contains operations with point shares

use ark_ec::CurveGroup;
use ark_ec::short_weierstrass::{Affine, SWCurveConfig};
use ark_ff::{UniformRand, Zero};
use mpc_net::Network;

use super::{
    ShamirPointShare, ShamirPrimeFieldShare, ShamirState, network::ShamirNetworkExt, reconstruct,
    reconstruct_point,
};

mod ops;
pub(super) mod types;

type FieldShare<C> = ShamirPrimeFieldShare<C>;
type PointShare<C> = ShamirPointShare<C>;

/// Performs addition between two shares.
pub fn add<C: CurveGroup>(a: &PointShare<C>, b: &PointShare<C>) -> PointShare<C> {
    a + b
}

/// Performs subtraction between two shares.
pub fn sub<C: CurveGroup>(a: &PointShare<C>, b: &PointShare<C>) -> PointShare<C> {
    a - b
}

/// Performs addition between two shares and stores the result in `a`.
pub fn add_assign<C: CurveGroup>(a: &mut PointShare<C>, b: &PointShare<C>) {
    *a += b;
}

/// Performs subtraction between two shares and stores the result in `a`.
pub fn sub_assign<C: CurveGroup>(a: &mut PointShare<C>, b: &PointShare<C>) {
    *a -= b;
}

/// Performs addition between a share and a public value and stores the result in `a`.
pub fn add_assign_public<C: CurveGroup>(a: &mut PointShare<C>, b: &C) {
    a.a += b
}

/// Performs subtraction between a share and a public value and stores the result in `a`.
pub fn sub_assign_public<C: CurveGroup>(a: &mut PointShare<C>, b: &C) {
    a.a -= b
}

/// Performs addition between a share and a public affine value and stores the result in `a`.
pub fn add_assign_public_affine<C: CurveGroup>(
    a: &mut PointShare<C>,
    b: &<C as CurveGroup>::Affine,
) {
    a.a += b
}

/// Performs subtraction between a share and a public affine value and stores the result in `a`.
pub fn sub_assign_public_affine<C: CurveGroup>(
    a: &mut PointShare<C>,
    b: &<C as CurveGroup>::Affine,
) {
    a.a -= b
}

/// Performs multiplication between a field share and a public curve group value and stores the result in `a`.
pub fn scalar_mul_public_point<C: CurveGroup>(
    shared: ShamirPrimeFieldShare<C::ScalarField>,
    public: &C,
) -> PointShare<C> {
    PointShare::<C> {
        a: public.mul(shared.a),
    }
}

/// Performs scalar multiplication between a point share and a public scalar.
pub fn scalar_mul_public_scalar<C: CurveGroup>(
    a: &PointShare<C>,
    b: &C::ScalarField,
) -> PointShare<C> {
    a * b
}

/// Performs scalar multiplication between a point share and a field share: a
/// [`scalar_mul_many`] of one product, in one round and without correlated randomness.
pub fn scalar_mul<C: CurveGroup, N: Network>(
    a: &PointShare<C>,
    b: FieldShare<C::ScalarField>,
    net: &N,
    state: &mut ShamirState<C::ScalarField>,
) -> eyre::Result<PointShare<C>> {
    let mut product = scalar_mul_many(std::slice::from_ref(a), &[b], net, state)?;
    Ok(product.pop().expect("one product"))
}

/// Performs scalar multiplication between point shares and field shares, in one round for
/// the whole batch and without correlated randomness.
///
/// The local products are shares of degree 2t in the exponent. The parties `0..=2t` deal
/// their Lagrange-weighted product, each with a fresh random polynomial of degree t in
/// the exponent; the sum of what they deal is a share of degree t again.
pub fn scalar_mul_many<C: CurveGroup, N: Network>(
    points: &[PointShare<C>],
    scalars: &[FieldShare<C::ScalarField>],
    net: &N,
    state: &mut ShamirState<C::ScalarField>,
) -> eyre::Result<Vec<PointShare<C>>> {
    if points.len() != scalars.len() {
        eyre::bail!(
            "scalar_mul_many: length mismatch ({} != {})",
            points.len(),
            scalars.len()
        );
    }
    let len = points.len();
    if len == 0 {
        return Ok(vec![]);
    }
    let (id, n, t) = (state.id, state.num_parties, state.threshold);
    let mut sum = vec![C::zero(); len];
    if let Some(lambda) = state.mul_lagrange_2t.get(id).copied() {
        let products = points
            .iter()
            .zip(scalars)
            .map(|(point, scalar)| point.a * (scalar.a * lambda))
            .collect::<Vec<_>>();
        // Per point the coefficients of a random polynomial without constant term: the
        // share of a party is the product plus a known multiple of the generator.
        let rng = &mut state.rng_buffer.rng;
        let coefficients = (0..len * t)
            .map(|_| C::ScalarField::rand(rng))
            .collect::<Vec<_>>();
        // The multiples for all parties in one batch: one table of the generator.
        let coefficients = &coefficients;
        let masks = (0..n)
            .flat_map(|party| {
                let x = C::ScalarField::from(party as u64 + 1);
                (0..len).map(move |i| {
                    let coefficients = coefficients[i * t..(i + 1) * t].iter().rev();
                    coefficients.fold(C::ScalarField::zero(), |acc, c| (acc + c) * x)
                })
            })
            .collect::<Vec<_>>();
        let masks = C::generator().batch_mul(&masks);
        for (party, masks) in masks.chunks(len).enumerate() {
            let shares = products.iter().zip(masks).map(|(p, mask)| *p + mask);
            if party == id {
                sum.iter_mut().zip(shares).for_each(|(sum, s)| *sum += s);
            } else {
                let shares = C::normalize_batch(&shares.collect::<Vec<_>>());
                net.send_many(party, &shares)?;
            }
        }
    }
    for dealer in (0..=2 * t).filter(|dealer| *dealer != id) {
        let shares = net.recv_many::<C::Affine>(dealer)?;
        if shares.len() != len {
            eyre::bail!("During scalar_mul_many in MPC: Invalid number of elements received");
        }
        sum.iter_mut().zip(shares).for_each(|(sum, s)| *sum += s);
    }
    Ok(PointShare::convert_vec_rev(sum))
}

/// Performs local part of scalar multiplication between a point share and a field share.
pub fn scalar_mul_local<C: CurveGroup>(a: &PointShare<C>, b: FieldShare<C::ScalarField>) -> C {
    (b * a).a
}

/// Performs opening of a degree-2t point share.
///
/// The share is randomized with a degree-2t sharing of zero before it is sent, since a
/// degree-2t sharing stemming from local multiplications is not uniformly random and would
/// leak information about the inputs. Consumes one correlated randomness pair.
pub fn open_half_point<C: CurveGroup, N: Network>(
    a: C,
    net: &N,
    state: &mut ShamirState<C::ScalarField>,
) -> eyre::Result<C> {
    let a = a + C::generator() * state.zero_share_2t(net)?;
    let rcv = net.broadcast_next(state.num_parties, state.threshold * 2 + 1, a)?;
    let res = reconstruct_point(&rcv, &state.open_lagrange_2t);
    Ok(res)
}

/// Performs opening of two degree-2t point shares (potentially on different curves) in a single communication round.
///
/// Both shares are randomized with independent degree-2t sharings of zero before they are
/// sent, see [`open_half_point`]. Consumes two correlated randomness pairs.
pub fn open_two_half_points<C1, C2, N: Network>(
    a: C1,
    b: C2,
    net: &N,
    state: &mut ShamirState<C1::ScalarField>,
) -> eyre::Result<(C1, C2)>
where
    C1: CurveGroup,
    C2: CurveGroup<ScalarField = C1::ScalarField>,
{
    let a = a + C1::generator() * state.zero_share_2t(net)?;
    let b = b + C2::generator() * state.zero_share_2t(net)?;
    let rcv = net.broadcast_next(state.num_parties, state.threshold * 2 + 1, (a, b))?;
    let (rcv_a, rcv_b): (Vec<_>, Vec<_>) = rcv.into_iter().unzip();
    Ok((
        reconstruct_point(&rcv_a, &state.open_lagrange_2t),
        reconstruct_point(&rcv_b, &state.open_lagrange_2t),
    ))
}

/// Transforms a public value into a shared value: \[a\] = a.
pub fn promote_to_trivial_share<C: CurveGroup>(a: &C) -> PointShare<C> {
    PointShare::new(*a)
}

/// Performs opening of a point share.
pub fn open_point<C: CurveGroup, N: Network>(
    a: &PointShare<C>,
    net: &N,
    state: &mut ShamirState<C::ScalarField>,
) -> eyre::Result<C> {
    let rcv = net.broadcast_next(state.num_parties, state.threshold + 1, a.a)?;
    let res = reconstruct_point(&rcv, &state.open_lagrange_t);
    Ok(res)
}

/// Performs opening of a vector of point shares.
pub fn open_point_many<C: CurveGroup, N: Network>(
    a: &[PointShare<C>],
    net: &N,
    state: &mut ShamirState<C::ScalarField>,
) -> eyre::Result<Vec<C>> {
    let a_a = ShamirPointShare::convert_slice(a);

    let rcv = net.broadcast_next(state.num_parties, state.threshold + 1, a_a.to_owned())?;

    let mut transposed = vec![vec![C::zero(); state.threshold + 1]; a.len()];

    for (j, r) in rcv.into_iter().enumerate() {
        for (i, val) in r.into_iter().enumerate() {
            transposed[i][j] = val;
        }
    }

    let res = transposed
        .into_iter()
        .map(|r| reconstruct_point(&r, &state.open_lagrange_t))
        .collect();
    Ok(res)
}

/// Opens a shared point and a shared field element together
pub fn open_point_and_field<C: CurveGroup, N: Network>(
    a: &PointShare<C>,
    b: &FieldShare<C::ScalarField>,
    net: &N,
    state: &mut ShamirState<C::ScalarField>,
) -> eyre::Result<(C, C::ScalarField)> {
    let rcv = net.broadcast_next(state.num_parties, state.threshold + 1, (a.a, b.a))?;
    let (points, fields): (Vec<_>, Vec<_>) = rcv.into_iter().unzip();
    let res_point = reconstruct_point(&points, &state.open_lagrange_t);
    let res_field = reconstruct(&fields, &state.open_lagrange_t);
    Ok((res_point, res_field))
}

/// Opens a vector shared points and a vector of shared field elements together
pub fn open_point_and_field_many<C: CurveGroup, N: Network>(
    a: &[PointShare<C>],
    b: &[FieldShare<C::ScalarField>],
    net: &N,
    state: &mut ShamirState<C::ScalarField>,
) -> eyre::Result<(Vec<C>, Vec<C::ScalarField>)> {
    debug_assert_eq!(a.len(), b.len());
    let a_a = ShamirPointShare::convert_slice(a);
    let b_a = FieldShare::convert_slice(b);

    let rcv = net.broadcast_next(
        state.num_parties,
        state.threshold + 1,
        (a_a.to_owned(), b_a.to_owned()),
    )?;

    let mut transposed_points = vec![vec![C::zero(); state.threshold + 1]; a.len()];
    let mut transposed_fields = vec![vec![C::ScalarField::zero(); state.threshold + 1]; b.len()];

    for (j, (r_point, r_field)) in rcv.into_iter().enumerate() {
        for (i, val) in r_point.into_iter().enumerate() {
            transposed_points[i][j] = val;
        }
        for (i, val) in r_field.into_iter().enumerate() {
            transposed_fields[i][j] = val;
        }
    }
    let res_points = transposed_points
        .into_iter()
        .map(|r| reconstruct_point(&r, &state.open_lagrange_t))
        .collect();
    let res_fields = transposed_fields
        .into_iter()
        .map(|r| reconstruct(&r, &state.open_lagrange_t))
        .collect();
    Ok((res_points, res_fields))
}

/// Performs MSM between curve points and field shares.
pub fn msm_public_points<C, S>(
    points: &[C::Affine],
    scalars: &[FieldShare<C::ScalarField>],
) -> PointShare<C>
where
    C: CurveGroup<Config = S, Affine = Affine<S>>,
    S: SWCurveConfig<ScalarField = C::ScalarField>,
{
    tracing::trace!("> MSM public points for {} elements", points.len());
    debug_assert_eq!(points.len(), scalars.len());
    let res = taceo_ark_algebra::msm::msm_unchecked(
        points,
        &scalars.iter().map(|s| s.a).collect::<Vec<_>>(),
    );
    tracing::trace!("< MSM public points for {} elements", points.len());
    PointShare::<C> {
        a: C::from(res.into_affine()),
    }
}
