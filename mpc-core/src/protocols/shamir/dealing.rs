//! Dealing
//!
//! Sharing of values which single parties know, with shares derived from pairwise seeds
//! where possible, and what builds on it: turning an additive sharing among some parties
//! into a Shamir sharing, degree reduction without the king, and moving a summand of an
//! additive sharing from one party to others.
//!
//! All of this is secure against up to `t` semi-honest parties. The streams are derived
//! from the pairwise seeds of the [`ShamirState`], each direction with its own stream, and
//! both ends of a stream advance it in the same protocol steps.

use std::ops::{Add, Mul, Sub};

use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use mpc_net::Network;
use rand::Rng;

use super::{ShamirPrimeFieldShare, ShamirState, network::ShamirNetworkExt};
use crate::RngType;

type ShamirShare<F> = ShamirPrimeFieldShare<F>;

/// A field in which values are dealt. The share of party `id` is the evaluation of the
/// sharing polynomial at [`Self::point`]`(id)`.
pub trait ShareField:
    Copy
    + Send
    + Sync
    + PartialEq
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + CanonicalSerialize
    + CanonicalDeserialize
{
    /// The number of parties the field has evaluation points for.
    const MAX_PARTIES: usize;
    /// The additive identity.
    const ZERO: Self;
    /// The multiplicative identity.
    const ONE: Self;
    /// The evaluation point of a party; distinct per party and not zero.
    fn point(party: usize) -> Self;
    /// The multiplicative inverse of a non-zero element.
    fn inverse(self) -> Self;
    /// A uniformly random element.
    fn sample<R: Rng>(rng: &mut R) -> Self;
    /// `len` uniformly random elements.
    fn sample_vec<R: Rng>(rng: &mut R, len: usize) -> Vec<Self> {
        (0..len).map(|_| Self::sample(rng)).collect()
    }
}

impl<F: PrimeField> ShareField for F {
    const MAX_PARTIES: usize = usize::MAX;
    const ZERO: Self = <F as ark_ff::AdditiveGroup>::ZERO;
    const ONE: Self = <F as ark_ff::Field>::ONE;
    fn point(party: usize) -> Self {
        F::from(party as u64 + 1)
    }
    fn inverse(self) -> Self {
        ark_ff::Field::inverse(&self).expect("non-zero")
    }
    fn sample<R: Rng>(rng: &mut R) -> Self {
        F::rand(rng)
    }
}

/// The weights `w` with `f(at) = sum_i w[i] f(points[i])` for polynomials `f` of degree
/// below `points.len()`.
pub(super) fn interpolation_weights<T: ShareField>(points: &[T], at: T) -> Vec<T> {
    let weight = |i: usize| {
        let others = points.iter().enumerate().filter(|(j, _)| *j != i);
        let (num, den) = others.fold((T::ONE, T::ONE), |(num, den), (_, p)| {
            (num * (at - *p), den * (points[i] - *p))
        });
        num * den.inverse()
    };
    (0..points.len()).map(weight).collect()
}

/// The pseudo-random streams two parties share: what this party deals to the other, and
/// what the other deals to this party.
struct Streams {
    to: RngType,
    from: RngType,
}

/// The stream ids of the two directions of dealing between two parties. The pairwise rngs
/// they share the key with stay on stream 0.
const STREAM_UP: u64 = 1;
const STREAM_DOWN: u64 = 2;

/// What [`Dealing::deal_send`] hands to [`Dealing::deal_receive`]: the shares this party
/// has without receiving them.
pub struct Dealt<T> {
    len: usize,
    /// Per dealer, in their order; `None` where the shares are received.
    local: Vec<Option<Vec<T>>>,
}

/// The state for dealing: the streams this party shares with every other party.
pub struct Dealing {
    id: usize,
    num_parties: usize,
    threshold: usize,
    /// `None` for this party itself.
    streams: Vec<Option<Streams>>,
}

impl Dealing {
    /// Derives the streams from the rngs shared with the other parties (ordered by party,
    /// without this party) and leaves these untouched: the streams have the keys of the
    /// rngs, but stream ids of their own.
    pub(super) fn new(
        id: usize,
        num_parties: usize,
        threshold: usize,
        shared_rngs: &[RngType],
    ) -> Self {
        debug_assert_eq!(shared_rngs.len(), num_parties - 1);
        let streams = (0..num_parties)
            .map(|other| {
                (other != id).then(|| {
                    let rng = &shared_rngs[other - usize::from(other > id)];
                    // One stream per direction of dealing
                    let stream = |dealer: usize, receiver: usize| {
                        let mut rng = rng.clone();
                        rng.set_stream(match dealer < receiver {
                            true => STREAM_UP,
                            false => STREAM_DOWN,
                        });
                        rng.set_word_pos(0);
                        rng
                    };
                    Streams {
                        to: stream(id, other),
                        from: stream(other, id),
                    }
                })
            })
            .collect();
        Self {
            id,
            num_parties,
            threshold,
            streams,
        }
    }

    /// The id of this party.
    pub fn id(&self) -> usize {
        self.id
    }

    /// The number of parties.
    pub fn num_parties(&self) -> usize {
        self.num_parties
    }

    /// The threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    fn stream_to(&mut self, party: usize) -> &mut RngType {
        &mut self.streams[party].as_mut().expect("another party").to
    }

    fn stream_from(&mut self, party: usize) -> &mut RngType {
        &mut self.streams[party].as_mut().expect("another party").from
    }

    /// The parties whose shares of what `dealer` deals come from the stream they share
    /// with it: the `t` parties after the dealer.
    fn seeded(&self, dealer: usize) -> Vec<usize> {
        (1..=self.threshold)
            .map(|i| (dealer + i) % self.num_parties)
            .collect()
    }

    fn check_dealers<T: ShareField>(&self, dealers: &[usize]) -> eyre::Result<()> {
        eyre::ensure!(
            self.num_parties <= T::MAX_PARTIES,
            "the field has evaluation points for {} parties only",
            T::MAX_PARTIES
        );
        let distinct = dealers
            .iter()
            .enumerate()
            .all(|(i, dealer)| *dealer < self.num_parties && !dealers[..i].contains(dealer));
        eyre::ensure!(distinct, "dealers must be distinct parties");
        Ok(())
    }

    /// The first half of [`Self::deal`]: sends the shares of this party's values, if it is
    /// one of the `dealers`, and takes what the streams give this party.
    /// [`Self::deal_receive`] needs the result. Messages of another protocol step sent
    /// between the two halves leave in the same round; they must be received in the order
    /// in which they were sent.
    pub fn deal_send<T: ShareField, N: Network>(
        &mut self,
        dealers: &[usize],
        values: Option<&[T]>,
        len: usize,
        net: &N,
    ) -> eyre::Result<Dealt<T>> {
        self.check_dealers::<T>(dealers)?;
        let (id, n) = (self.id, self.num_parties);
        let mut local = Vec::with_capacity(dealers.len());
        for dealer in dealers {
            local.push(if *dealer == id {
                let values = values.ok_or_else(|| eyre::eyre!("a dealer needs its values"))?;
                eyre::ensure!(
                    values.len() == len,
                    "dealer has {} values, not {len}",
                    values.len()
                );
                let seeded = self.seeded(id);
                let from_streams: Vec<Vec<T>> = seeded
                    .iter()
                    .map(|party| T::sample_vec(self.stream_to(*party), len))
                    .collect();
                // The polynomial through the value at 0 and the shares of the seeded parties
                let mut points = vec![T::ZERO];
                points.extend(seeded.iter().map(|party| T::point(*party)));
                let mut own = None;
                for party in (0..n).filter(|party| !seeded.contains(party)) {
                    let weights = interpolation_weights(&points, T::point(party));
                    let shares: Vec<T> = (0..len)
                        .map(|i| {
                            let streams = from_streams.iter().zip(&weights[1..]);
                            streams.fold(values[i] * weights[0], |acc, (s, w)| acc + s[i] * *w)
                        })
                        .collect();
                    if party == id {
                        own = Some(shares);
                    } else {
                        net.send_many(party, &shares)?;
                    }
                }
                own
            } else if self.seeded(*dealer).contains(&id) {
                Some(T::sample_vec(self.stream_from(*dealer), len))
            } else {
                None
            });
        }
        Ok(Dealt { len, local })
    }

    /// The second half of [`Self::deal`]: this party's shares of the values of every
    /// dealer, in the order of `dealers`, which must be those of [`Self::deal_send`].
    pub fn deal_receive<T: ShareField, N: Network>(
        &mut self,
        dealers: &[usize],
        dealt: Dealt<T>,
        net: &N,
    ) -> eyre::Result<Vec<Vec<T>>> {
        eyre::ensure!(
            dealers.len() == dealt.local.len(),
            "not the dealers sent to"
        );
        dealers
            .iter()
            .zip(dealt.local)
            .map(|(dealer, local)| {
                let shares = match local {
                    Some(shares) => shares,
                    None => net.recv_many::<T>(*dealer)?,
                };
                eyre::ensure!(
                    shares.len() == dealt.len,
                    "dealer {dealer} sent a wrong number of shares"
                );
                Ok(shares)
            })
            .collect()
    }

    /// Dealing: each party in `dealers` shares the `len` values it knows, all in the same
    /// round. A dealer passes its `values`; the result has this party's shares of every
    /// dealer's values, in the order of `dealers`.
    ///
    /// The shares of `t` parties are pseudo-random values from a stream each of them
    /// shares with the dealer; together with the value they determine the polynomial.
    /// The dealer sends one element per value to each of the other `n - 1 - t` parties.
    pub fn deal<T: ShareField, N: Network>(
        &mut self,
        dealers: &[usize],
        values: Option<&[T]>,
        len: usize,
        net: &N,
    ) -> eyre::Result<Vec<Vec<T>>> {
        let dealt = self.deal_send(dealers, values, len, net)?;
        self.deal_receive(dealers, dealt, net)
    }

    /// The sum of what the `dealers` deal: turns an additive sharing among them into a
    /// Shamir sharing. A dealer passes its summands.
    pub fn deal_sum<T: ShareField, N: Network>(
        &mut self,
        dealers: &[usize],
        summands: Option<&[T]>,
        len: usize,
        net: &N,
    ) -> eyre::Result<Vec<T>> {
        let dealt = self.deal(dealers, summands, len, net)?;
        Ok(sum_columns(&dealt, len))
    }

    /// Moves the summand of `leaving` in an additive sharing to the parties `staying` and
    /// `entering`: the pieces of the staying parties come from the streams they share with
    /// `leaving`, which sends the rest to `entering`. `leaving` passes its summand; the
    /// staying parties and `entering` get what to add to theirs, the others `None`.
    ///
    /// At least `t` parties must stay: with `entering`, `t + 1` parties take pieces, so
    /// one of them is honest and its piece hides the summand from the others.
    pub fn hand_over<T: ShareField, N: Network>(
        &mut self,
        leaving: usize,
        entering: usize,
        staying: &[usize],
        summand: Option<&[T]>,
        len: usize,
        net: &N,
    ) -> eyre::Result<Option<Vec<T>>> {
        let mut parties = staying.to_vec();
        parties.extend([leaving, entering]);
        self.check_dealers::<T>(&parties)?;
        eyre::ensure!(
            staying.len() >= self.threshold,
            "a summand moves to the receiver and t other parties"
        );
        let id = self.id;
        if id == leaving {
            let summand = summand.ok_or_else(|| eyre::eyre!("no summand to hand over"))?;
            eyre::ensure!(summand.len() == len, "summand of a wrong length");
            let mut rest = summand.to_vec();
            for party in staying {
                let piece = T::sample_vec(self.stream_to(*party), len);
                for (rest, piece) in rest.iter_mut().zip(piece) {
                    *rest = *rest - piece;
                }
            }
            net.send_many(entering, &rest)?;
            Ok(None)
        } else if id == entering {
            let piece = net.recv_many::<T>(leaving)?;
            eyre::ensure!(
                piece.len() == len,
                "party {leaving} sent a wrong number of elements"
            );
            Ok(Some(piece))
        } else if staying.contains(&id) {
            Ok(Some(T::sample_vec(self.stream_from(leaving), len)))
        } else {
            Ok(None)
        }
    }

    /// This party's summands of `len` fresh additive sharings of zero among `holders`,
    /// without communication: each pair of holders adds what one of them subtracts, from
    /// the streams they share. Any set of holders sees those of the others as uniformly
    /// random summands of minus its own sum. `None` for other parties.
    pub fn additive_zero<T: ShareField>(
        &mut self,
        holders: &[usize],
        len: usize,
    ) -> eyre::Result<Option<Vec<T>>> {
        self.check_dealers::<T>(holders)?;
        let id = self.id;
        if !holders.contains(&id) {
            return Ok(None);
        }
        let mut zero = vec![T::ZERO; len];
        for other in holders.iter().filter(|other| **other != id) {
            let plus = T::sample_vec(self.stream_to(*other), len);
            let minus = T::sample_vec(self.stream_from(*other), len);
            for (zero, (plus, minus)) in zero.iter_mut().zip(plus.into_iter().zip(minus)) {
                *zero = *zero + plus - minus;
            }
        }
        Ok(Some(zero))
    }
}

/// The sums over the rows of the elements at the same position.
pub(super) fn sum_columns<T: ShareField>(rows: &[Vec<T>], len: usize) -> Vec<T> {
    (0..len)
        .map(|i| rows.iter().fold(T::ZERO, |acc, row| acc + row[i]))
        .collect()
}

/// Each party in `dealers` shares the `len` values it knows, see [`Dealing::deal`].
pub fn deal<F: PrimeField, N: Network>(
    dealers: &[usize],
    values: Option<&[F]>,
    len: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<Vec<ShamirShare<F>>>> {
    let dealt = state.dealing().deal(dealers, values, len, net)?;
    Ok(dealt
        .into_iter()
        .map(ShamirShare::convert_vec_rev)
        .collect())
}

/// Turns an additive sharing among the `dealers` into a Shamir sharing, see
/// [`Dealing::deal_sum`].
pub fn deal_sum<F: PrimeField, N: Network>(
    dealers: &[usize],
    summands: Option<&[F]>,
    len: usize,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let sum = state.dealing().deal_sum(dealers, summands, len, net)?;
    Ok(ShamirShare::convert_vec_rev(sum))
}

/// Shares of degree `2t`, such as products of two shares, as shares of degree `t` in one
/// round: the parties `0..=2t` deal their Lagrange-weighted share (Gennaro, Rabin and
/// Rabin).
///
/// Does not consume correlated randomness. `degree_reduce_many` sends less for more than
/// three parties, but through the king, which are two messages in sequence.
pub fn degree_reduce_by_dealing<F: PrimeField, N: Network>(
    inputs: &[F],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let dealt = degree_reduce_by_dealing_send(inputs, net, state)?;
    degree_reduce_by_dealing_receive(dealt, net, state)
}

/// The first half of [`degree_reduce_by_dealing`], see [`Dealing::deal_send`].
pub fn degree_reduce_by_dealing_send<F: PrimeField, N: Network>(
    inputs: &[F],
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Dealt<F>> {
    let dealers: Vec<usize> = (0..=2 * state.threshold).collect();
    let weighted = state.mul_lagrange_2t.get(state.id).map(|lambda| {
        inputs
            .iter()
            .map(|input| *input * lambda)
            .collect::<Vec<F>>()
    });
    state
        .dealing()
        .deal_send(&dealers, weighted.as_deref(), inputs.len(), net)
}

/// The second half of [`degree_reduce_by_dealing`], see [`Dealing::deal_receive`].
pub fn degree_reduce_by_dealing_receive<F: PrimeField, N: Network>(
    dealt: Dealt<F>,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirShare<F>>> {
    let dealers: Vec<usize> = (0..=2 * state.threshold).collect();
    let len = dealt.len;
    let dealt = state.dealing().deal_receive(&dealers, dealt, net)?;
    Ok(ShamirShare::convert_vec_rev(sum_columns(&dealt, len)))
}
