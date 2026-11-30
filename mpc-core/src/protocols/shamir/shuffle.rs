//! Shuffle
//!
//! An oblivious shuffle of rows of Shamir shares: the resharing-based shuffle of Laur,
//! Willemson and Zhang (ISC 2011).
//!
//! For every set of `t` parties, the other `n - t` parties, a *group*, share a seed, from
//! which the group derives a random permutation per shuffle. A shuffle is one pass per
//! group. Any `t` parties are outside of one group, so they do not know the permutation
//! of that group, and the composition is unknown to them. `C(n, t)` passes: 3 for three
//! parties, 10 for five with threshold 2, 35 for seven with threshold 3.
//!
//! Between the passes the rows are not Shamir shares but an additive sharing among
//! `t + 1` *holders*, all members of the group of the pass: at the start their
//! Lagrange-weighted shares, at the end dealt as Shamir sharings, which everyone adds up.
//! In a pass the holders permute their summands, which takes no communication. The groups
//! are ordered such that consecutive ones differ in one party (`revolving_door`). So
//! from one pass to the next at most one holder has to be replaced: it hands its summand
//! over, as pieces from the streams it shares with the holders that stay and one piece
//! sent to the new holder ([`Dealing::hand_over`]). A pass thus sends at most one element
//! per cell, and the shuffle at most `C(n, t) - 1 + (t + 1)(n - 1 - t)` in total.
//!
//! Rows of several fields, such as a prime field and GF(2^8), travel through the same
//! passes ([`ShuffleState::shuffle_many`]).
//!
//! # Security
//!
//! Semi-honest, for any `t` corrupted parties. There is no simulation proof; the argument:
//!
//! - The holders of a pass are members of its group, and the group that the corrupted
//!   parties are outside of has only honest members. So in the pass whose permutation
//!   they do not know, all `t + 1` holders are honest and they see nothing of it.
//! - What a party receives in a hand-over is the sent piece: the summand minus a stream
//!   between the party handing over and each holder that stays. Among the `t + 1` new
//!   holders one is honest. If it is the receiver, nobody else sees the piece; otherwise
//!   its stream masks the piece.
//! - Such a stream value shows up again only inside the summand of that honest holder,
//!   which leaves it through another hand-over with a fresh mask or as the secret of a
//!   sharing dealt at the end.
//! - The sharings dealt at the end are uniform to `t` parties.
//!
//! So everything `t` parties receive is uniform, whatever the rows and the permutations.

use ark_ff::PrimeField;
use mpc_net::Network;
use rand::{Rng, SeedableRng, seq::SliceRandom};

use super::{
    ShamirPrimeFieldShare, ShamirState,
    dealing::{Dealing, Dealt, ShareField, interpolation_weights, sum_columns},
    network::ShamirNetworkExt,
};
use crate::RngType;

/// The parties outside of one set of `t` parties.
struct Group {
    /// `t + 1` members: they hold the rows as summands during the pass of the group.
    holders: Vec<usize>,
    /// The generator of the permutations of the group, if this party is a member.
    rng: Option<RngType>,
}

/// A random permutation of rows which nobody knows: one permutation per group, known to
/// its members. A [`Shuffle`] may move any number of rows.
pub struct Shuffle {
    len: usize,
    /// Per group, if this party is a member: element `j` is the row that moves to
    /// position `j`.
    permutations: Vec<Option<Vec<u32>>>,
}

impl Shuffle {
    /// The number of rows.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the shuffle is of no rows.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The `t`-subsets of `0..n` in an order in which consecutive ones differ in one element
/// (the revolving-door Gray code): those without the last element, then, in reverse,
/// those with it.
fn revolving_door(n: usize, t: usize) -> Vec<Vec<usize>> {
    if t == 0 {
        return vec![vec![]];
    }
    if t == n {
        return vec![(0..n).collect()];
    }
    let mut out = revolving_door(n - 1, t);
    let with_last = revolving_door(n - 1, t - 1).into_iter().rev();
    out.extend(with_last.map(|mut subset| {
        subset.push(n - 1);
        subset
    }));
    out
}

/// The steps of a shuffle on rows of one field; implemented by [`Rows`].
pub trait Shuffled<N: Network> {
    /// The number of rows; fails if the cells do not fill rows.
    fn num_rows(&self) -> eyre::Result<usize>;
    /// Reorders the rows by a public permutation: row `j` moves to position `targets[j]`,
    /// or, without `scatter`, the row at position `targets[j]` moves to position `j`.
    fn reorder(&mut self, targets: &[usize], scatter: bool);
    /// Turns the shares into the summand of this party, if it is one of the `holders`.
    fn start(&mut self, id: usize, holders: &[usize]);
    /// The pass of a group: the holders permute their summands, or undo that.
    fn permute(&mut self, permutation: Option<&[u32]>, undo: bool);
    /// A holder which is not one of the next pass hands its summand over.
    fn hand_over(
        &mut self,
        leaving: usize,
        entering: usize,
        staying: &[usize],
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()>;
    /// The holders deal their summands.
    fn finish_send(
        &mut self,
        holders: &[usize],
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()>;
    /// The sum of what the holders dealt: shares again.
    fn finish_receive(
        &mut self,
        holders: &[usize],
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()>;
}

/// Rows of `width` cells each: shares of one field, or what they are on their way through
/// the passes of a shuffle.
pub struct Rows<T> {
    cells: Vec<T>,
    width: usize,
    /// The summand of this party while it is a holder.
    summand: Option<Vec<T>>,
    dealt: Option<Dealt<T>>,
}

impl<T: ShareField> Rows<T> {
    /// Rows of `width` cells each, one row after the other.
    pub fn new(cells: Vec<T>, width: usize) -> Self {
        Self {
            cells,
            width,
            summand: None,
            dealt: None,
        }
    }

    /// The cells, one row after the other.
    pub fn into_cells(self) -> Vec<T> {
        self.cells
    }
}

impl<T: ShareField, N: Network> Shuffled<N> for Rows<T> {
    fn num_rows(&self) -> eyre::Result<usize> {
        eyre::ensure!(
            self.width > 0 && self.cells.len().is_multiple_of(self.width),
            "{} cells do not fill rows of {}",
            self.cells.len(),
            self.width
        );
        Ok(self.cells.len() / self.width)
    }

    fn reorder(&mut self, targets: &[usize], scatter: bool) {
        let width = self.width;
        let mut out = vec![T::ZERO; self.cells.len()];
        for (j, target) in targets.iter().enumerate() {
            let (from, to) = match scatter {
                true => (j, *target),
                false => (*target, j),
            };
            out[to * width..(to + 1) * width]
                .copy_from_slice(&self.cells[from * width..(from + 1) * width]);
        }
        self.cells = out;
    }

    fn start(&mut self, id: usize, holders: &[usize]) {
        self.summand = holders.iter().position(|holder| *holder == id).map(|at| {
            let points: Vec<T> = holders.iter().map(|holder| T::point(*holder)).collect();
            let lambda = interpolation_weights(&points, T::ZERO)[at];
            self.cells.iter().map(|cell| *cell * lambda).collect()
        });
    }

    fn permute(&mut self, permutation: Option<&[u32]>, undo: bool) {
        let width = self.width;
        let Some(cells) = &mut self.summand else {
            return;
        };
        let permutation = permutation.expect("holders are members");
        let mut out = vec![T::ZERO; cells.len()];
        for (j, other) in permutation.iter().enumerate() {
            // Without `undo`, row `other` moves to position `j`.
            let (from, to) = match undo {
                false => (*other as usize, j),
                true => (j, *other as usize),
            };
            out[to * width..(to + 1) * width]
                .copy_from_slice(&cells[from * width..(from + 1) * width]);
        }
        *cells = out;
    }

    fn hand_over(
        &mut self,
        leaving: usize,
        entering: usize,
        staying: &[usize],
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()> {
        let len = self.cells.len();
        let mine = match dealing.id() == leaving {
            true => self.summand.take(),
            false => None,
        };
        let piece = dealing.hand_over(leaving, entering, staying, mine.as_deref(), len, net)?;
        if let Some(piece) = piece {
            let cells = self.summand.get_or_insert_with(|| vec![T::ZERO; len]);
            for (cell, piece) in cells.iter_mut().zip(piece) {
                *cell = *cell + piece;
            }
        }
        Ok(())
    }

    fn finish_send(
        &mut self,
        holders: &[usize],
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()> {
        let summand = self.summand.take();
        let len = self.cells.len();
        self.dealt = Some(dealing.deal_send(holders, summand.as_deref(), len, net)?);
        Ok(())
    }

    fn finish_receive(
        &mut self,
        holders: &[usize],
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()> {
        let dealt = self.dealt.take().expect("sent before");
        let dealt = dealing.deal_receive(holders, dealt, net)?;
        self.cells = sum_columns(&dealt, self.cells.len());
        Ok(())
    }
}

/// The state for shuffles: the seeds of the groups.
pub struct ShuffleState {
    id: usize,
    num_parties: usize,
    threshold: usize,
    groups: Vec<Group>,
}

impl ShuffleState {
    /// Agrees on a seed in every group: its first member sends one to the others.
    pub fn new<N: Network>(num_parties: usize, threshold: usize, net: &N) -> eyre::Result<Self> {
        let (id, n, t) = (net.id(), num_parties, threshold);
        eyre::ensure!(
            t >= 1 && 2 * t < n && id < n,
            "a shuffle needs a threshold of at least 1 and 2t + 1 <= n"
        );
        let mut local = RngType::from_entropy();
        let mut groups = vec![];
        // The holders of a pass: those of the pass before which are members, and for each
        // of the others the first member which is not a holder yet.
        let mut holders: Vec<usize> = vec![];
        for excluded in revolving_door(n, t) {
            let members: Vec<usize> = (0..n).filter(|party| !excluded.contains(party)).collect();
            holders.retain(|holder| members.contains(holder));
            for member in &members {
                if holders.len() <= t && !holders.contains(member) {
                    holders.push(*member);
                }
            }
            holders.sort_unstable();
            let seed = if members[0] == id {
                let seed: [u8; crate::SEED_SIZE] = local.r#gen();
                for member in &members[1..] {
                    net.send_to(*member, seed)?;
                }
                Some(seed)
            } else if members.contains(&id) {
                Some(net.recv_from::<[u8; crate::SEED_SIZE]>(members[0])?)
            } else {
                None
            };
            groups.push(Group {
                holders: holders.clone(),
                rng: seed.map(RngType::from_seed),
            });
        }
        Ok(Self {
            id,
            num_parties,
            threshold,
            groups,
        })
    }

    /// A fresh random permutation of `len` rows: one per group, drawn by its members.
    pub fn random_permutation(&mut self, len: usize) -> Shuffle {
        assert!(len <= u32::MAX as usize, "too many rows");
        let draw = |rng: &mut RngType| {
            let mut permutation: Vec<u32> = (0..len as u32).collect();
            permutation.shuffle(rng);
            permutation
        };
        let groups = self.groups.iter_mut();
        Shuffle {
            len,
            permutations: groups.map(|g| g.rng.as_mut().map(draw)).collect(),
        }
    }

    /// The order of the passes and, after each but the last, who hands over to whom.
    #[expect(clippy::type_complexity)]
    fn passes(&self, undo: bool) -> Vec<(usize, Vec<(usize, usize, Vec<usize>)>)> {
        let groups = &self.groups;
        let order: Vec<usize> = match undo {
            false => (0..groups.len()).collect(),
            true => (0..groups.len()).rev().collect(),
        };
        order
            .iter()
            .enumerate()
            .map(|(step, group)| {
                let holders = &groups[*group].holders;
                let Some(next) = order.get(step + 1) else {
                    return (*group, vec![]);
                };
                let next = &groups[*next].holders;
                let leaving = holders.iter().filter(|party| !next.contains(party));
                let entering = next.iter().filter(|party| !holders.contains(party));
                let hands = leaving.zip(entering).map(|(leaving, entering)| {
                    let staying = next.iter().copied().filter(|p| p != entering).collect();
                    (*leaving, *entering, staying)
                });
                (*group, hands.collect())
            })
            .collect()
    }

    /// Replaces the rows, of any number of fields, with fresh shares of the rows shuffled
    /// by `shuffle`, all in the same passes. With `undo`, the shuffle is undone instead:
    /// the passes in reverse order, each undoing its permutation.
    pub fn shuffle_many<N: Network>(
        &self,
        shuffle: &Shuffle,
        rows: &mut [&mut (dyn Shuffled<N> + '_)],
        undo: bool,
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<()> {
        eyre::ensure!(
            shuffle.permutations.len() == self.groups.len(),
            "shuffle_many: not a shuffle of this state"
        );
        eyre::ensure!(
            (dealing.id(), dealing.num_parties(), dealing.threshold())
                == (self.id, self.num_parties, self.threshold),
            "shuffle_many: the dealing has other parties or another threshold"
        );
        for rows in rows.iter() {
            let len = rows.num_rows()?;
            eyre::ensure!(
                len == shuffle.len,
                "shuffle_many: {len} rows for a shuffle of {}",
                shuffle.len
            );
        }
        let passes = self.passes(undo);
        let first = &self.groups[passes[0].0].holders;
        rows.iter_mut().for_each(|rows| rows.start(self.id, first));
        for (group, hands) in &passes {
            let permutation = shuffle.permutations[*group].as_deref();
            rows.iter_mut()
                .for_each(|rows| rows.permute(permutation, undo));
            for (leaving, entering, staying) in hands {
                // The rows of all fields leave in the same step: a leaving holder only
                // sends, so nobody waits for one field before sending the next.
                for rows in rows.iter_mut() {
                    rows.hand_over(*leaving, *entering, staying, net, dealing)?;
                }
            }
        }
        let last = &self.groups[passes.last().expect("at least one group").0].holders;
        for rows in rows.iter_mut() {
            rows.finish_send(last, net, dealing)?;
        }
        for rows in rows.iter_mut() {
            rows.finish_receive(last, net, dealing)?;
        }
        Ok(())
    }

    /// Fresh shares of the rows (`width` cells each, one row after the other) shuffled by
    /// `shuffle`, or with that shuffle undone.
    pub fn shuffle<T: ShareField, N: Network>(
        &self,
        shuffle: &Shuffle,
        rows: Vec<T>,
        width: usize,
        undo: bool,
        net: &N,
        dealing: &mut Dealing,
    ) -> eyre::Result<Vec<T>> {
        let mut rows = Rows::new(rows, width);
        self.shuffle_many(shuffle, &mut [&mut rows], undo, net, dealing)?;
        Ok(rows.into_cells())
    }
}

/// Fresh shares of the rows (`width` shares each, one row after the other) shuffled by
/// `shuffle`, or with that shuffle undone. See [`ShuffleState::shuffle_many`].
pub fn shuffle<F: PrimeField, N: Network>(
    shuffle_state: &ShuffleState,
    shuffle: &Shuffle,
    rows: &[ShamirPrimeFieldShare<F>],
    width: usize,
    undo: bool,
    net: &N,
    state: &mut ShamirState<F>,
) -> eyre::Result<Vec<ShamirPrimeFieldShare<F>>> {
    let rows = ShamirPrimeFieldShare::convert_slice(rows).to_vec();
    let rows = shuffle_state.shuffle(shuffle, rows, width, undo, net, state.dealing())?;
    Ok(ShamirPrimeFieldShare::convert_vec_rev(rows))
}

#[cfg(test)]
mod tests {
    #[test]
    fn subsets_are_all_and_neighbours_differ_in_one_party() {
        assert_eq!(super::revolving_door(3, 1), [[0], [1], [2]]);
        for (n, t, count) in [(4, 1, 4), (5, 2, 10), (7, 2, 21), (7, 3, 35)] {
            let subsets = super::revolving_door(n, t);
            let distinct: std::collections::HashSet<_> = subsets.iter().collect();
            assert_eq!((subsets.len(), distinct.len()), (count, count));
            assert!(
                subsets
                    .iter()
                    .all(|s| s.len() == t && s.windows(2).all(|w| w[0] < w[1]))
            );
            let common = |w: &[Vec<usize>]| w[0].iter().filter(|p| w[1].contains(p)).count();
            assert!(
                subsets.windows(2).all(|w| common(w) == t - 1),
                "n = {n}, t = {t}"
            );
        }
    }
}
