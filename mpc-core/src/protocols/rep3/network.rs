//! Rep3 Network
//!
//! This module contains the networking functionality for the Rep3 MPC protocol.

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use bytes::Bytes;
use mpc_net::Network;

use super::id::PartyID;

/// A extension trait that REP3 specific methods to [`Network`].
pub trait Rep3NetworkExt: Network {
    /// Sends `data` to the next party and receives from the previous party.
    #[inline(always)]
    fn reshare<F: CanonicalSerialize + CanonicalDeserialize + Send>(
        &self,
        data: F,
    ) -> eyre::Result<F> {
        let mut res = self.reshare_many(&[data])?;
        if res.len() != 1 {
            eyre::bail!("Expected 1 element, got more",)
        } else {
            //we checked that there is really one element
            Ok(res.pop().unwrap())
        }
    }

    /// Perform multiple reshares with one networking round
    #[inline(always)]
    fn reshare_many<F: CanonicalSerialize + CanonicalDeserialize + Send>(
        &self,
        data: &[F],
    ) -> eyre::Result<Vec<F>> {
        let id = PartyID::try_from(self.id())?;
        self.send_and_recv_many(id.next(), data, id.prev())
    }

    /// Broadcast data to the other two parties and receive data from them
    #[inline(always)]
    fn broadcast<F: CanonicalSerialize + CanonicalDeserialize + Send>(
        &self,
        data: F,
    ) -> eyre::Result<(F, F)> {
        let (mut prev, mut next) = self.broadcast_many(&[data])?;
        if prev.len() != 1 || next.len() != 1 {
            eyre::bail!("Expected 1 element, got more",)
        } else {
            //we checked that there is really one element
            let prev = prev.pop().unwrap();
            let next = next.pop().unwrap();
            Ok((prev, next))
        }
    }

    /// Broadcast data to the other two parties and receive data from them
    #[inline(always)]
    fn broadcast_many<F: CanonicalSerialize + CanonicalDeserialize + Send>(
        &self,
        data: &[F],
    ) -> eyre::Result<(Vec<F>, Vec<F>)> {
        let id = PartyID::try_from(self.id())?;
        let next_id = id.next();
        let prev_id = id.prev();
        // Post BOTH sends before blocking on either receive. Each party emits all
        // of its outgoing data up front, so no party can be parked on a `recv`
        // before its peers have sent — which is exactly what previously forced
        // the two send/recv pairs onto separate threads (`mpc_net::join`) to avoid
        // a deadlock in the 3-party ring. This mirrors `shamir::network`'s
        // `broadcast`/`broadcast_next`, which already use this ordering.
        //
        // Safe for arbitrarily large frames on the current transports: the peer's
        // background reader thread drains the socket independently of its main
        // thread's phase, so the sends here cannot deadlock against a peer that
        // is itself still in its send phase.
        self.send_both_many(data)?;
        let prev_res = self.recv_many(prev_id)?;
        let next_res = self.recv_many(next_id)?;
        Ok((prev_res, next_res))
    }

    /// Sends the same data to the other two parties, serializing it only once.
    #[inline(always)]
    fn send_both_many<F: CanonicalSerialize>(&self, data: &[F]) -> eyre::Result<()> {
        let id = PartyID::try_from(self.id())?;
        let size = data.serialized_size(ark_serialize::Compress::No);
        let mut ser_data = Vec::with_capacity(size);
        data.serialize_uncompressed(&mut ser_data)?;
        // `clone` on `Bytes` is a refcount bump, not a copy
        let ser_data = Bytes::from(ser_data);
        self.send(id.prev().into(), ser_data.clone())?;
        self.send(id.next().into(), ser_data)?;
        Ok(())
    }

    /// Sends data to the target party.
    #[inline(always)]
    fn send_to<F: CanonicalSerialize>(&self, to: PartyID, data: F) -> eyre::Result<()> {
        self.send_many(to, &[data])
    }

    /// Sends a vector of data to the target party.
    #[inline(always)]
    fn send_many<F: CanonicalSerialize>(&self, to: PartyID, data: &[F]) -> eyre::Result<()> {
        let size = data.serialized_size(ark_serialize::Compress::No);
        let mut ser_data = Vec::with_capacity(size);
        data.serialize_uncompressed(&mut ser_data)?;
        self.send(to.into(), Bytes::from(ser_data))?;
        Ok(())
    }

    /// Sends data to the party with id = next_id (i.e., my_id + 1 mod 3).
    #[inline(always)]
    fn send_next<F: CanonicalSerialize>(&self, data: F) -> eyre::Result<()> {
        let id = PartyID::try_from(self.id())?;
        self.send_to(id.next(), data)
    }

    /// Sends a vector data to the party with id = next_id (i.e., my_id + 1 mod 3).
    #[inline(always)]
    fn send_next_many<F: CanonicalSerialize>(&self, data: &[F]) -> eyre::Result<()> {
        let id = PartyID::try_from(self.id())?;
        self.send_many(id.next(), data)
    }

    /// Sends data to the party with id = prev_id (i.e., my_id + 2 mod 3).
    #[inline(always)]
    fn send_prev<F: CanonicalSerialize>(&self, data: F) -> eyre::Result<()> {
        let id = PartyID::try_from(self.id())?;
        self.send_to(id.prev(), data)
    }

    /// Sends a vector data to the party with id = prev_id (i.e., my_id + 2 mod 3).
    #[inline(always)]
    fn send_prev_many<F: CanonicalSerialize>(&self, data: &[F]) -> eyre::Result<()> {
        let id = PartyID::try_from(self.id())?;
        self.send_many(id.prev(), data)
    }

    /// Receives data from the party with the given id
    #[inline(always)]
    fn recv_from<F: CanonicalDeserialize>(&self, from: PartyID) -> eyre::Result<F> {
        let mut res = self.recv_many(from)?;
        if res.len() != 1 {
            eyre::bail!("Expected 1 element, got more",)
        } else {
            Ok(res.pop().unwrap())
        }
    }

    /// Receives a vector of data from the party with the given id.
    #[inline(always)]
    fn recv_many<F: CanonicalDeserialize>(&self, from: PartyID) -> eyre::Result<Vec<F>> {
        let data = self.recv(from.into())?;
        let res = Vec::<F>::deserialize_uncompressed_unchecked(&data[..])?;
        Ok(res)
    }

    /// Receives data from the party with the id = next_id (i.e., my_id + 1 mod 3)
    #[inline(always)]
    fn recv_next<F: CanonicalDeserialize>(&self) -> eyre::Result<F> {
        let id = PartyID::try_from(self.id())?;
        self.recv_from(id.next())
    }

    /// Receives a vector of data from the party with the id = next_id (i.e., my_id + 1 mod 3).
    #[inline(always)]
    fn recv_next_many<F: CanonicalDeserialize>(&self) -> eyre::Result<Vec<F>> {
        let id = PartyID::try_from(self.id())?;
        self.recv_many(id.next())
    }

    /// Receives data from the party with the id = prev_id (i.e., my_id + 2 mod 3)
    #[inline(always)]
    fn recv_prev<F: CanonicalDeserialize>(&self) -> eyre::Result<F> {
        let id = PartyID::try_from(self.id())?;
        self.recv_from(id.prev())
    }

    /// Receives a vector of data from the party with the id = prev_id (i.e., my_id + 2 mod 3).
    #[inline(always)]
    fn recv_prev_many<F: CanonicalDeserialize>(&self) -> eyre::Result<Vec<F>> {
        let id = PartyID::try_from(self.id())?;
        self.recv_many(id.prev())
    }

    /// Send and recv `to` and `from` party
    #[inline(always)]
    fn send_and_recv<F: CanonicalSerialize + CanonicalDeserialize + Send>(
        &self,
        to: PartyID,
        data: F,
        from: PartyID,
    ) -> eyre::Result<F> {
        let mut res = self.send_and_recv_many(to, &[data], from)?;
        if res.len() != 1 {
            eyre::bail!("Expected 1 element, got more",)
        } else {
            //we checked that there is really one element
            Ok(res.pop().unwrap())
        }
    }

    /// Send and recv `to` and `from` party
    #[inline(always)]
    fn send_and_recv_many<F: CanonicalSerialize + CanonicalDeserialize + Send>(
        &self,
        to: PartyID,
        data: &[F],
        from: PartyID,
    ) -> eyre::Result<Vec<F>> {
        self.send_many(to, data)?;
        self.recv_many(from)
    }

    /// Sends 16-byte blocks (garbled circuit wires and gates) to the target party.
    ///
    /// The message is just the concatenated blocks: the network frames each message with its length already, so the number of blocks follows from it.
    #[inline(always)]
    fn send_blocks(&self, to: PartyID, blocks: Vec<[u8; 16]>) -> eyre::Result<()> {
        self.send(to.into(), Bytes::from(blocks.into_flattened()))
    }

    /// Sends the same 16-byte blocks to the other two parties. See [`Self::send_blocks`].
    #[inline(always)]
    fn send_both_blocks(&self, blocks: Vec<[u8; 16]>) -> eyre::Result<()> {
        let id = PartyID::try_from(self.id())?;
        let data = Bytes::from(blocks.into_flattened());
        // `clone` on `Bytes` is a refcount bump, not a copy
        self.send(id.prev().into(), data.clone())?;
        self.send(id.next().into(), data)?;
        Ok(())
    }

    /// Sends 16-byte blocks, given as their concatenated bytes, without copying them. Received like the blocks of [`Self::send_blocks`]. Fails if the length is not a multiple of 16.
    #[inline(always)]
    fn send_block_bytes(&self, to: PartyID, blocks: Bytes) -> eyre::Result<()> {
        check_block_message(&blocks)?;
        self.send(to.into(), blocks)
    }

    /// Receives 16-byte blocks sent by [`Self::send_blocks`] or [`Self::send_block_bytes`].
    #[inline(always)]
    fn recv_blocks(&self, from: PartyID) -> eyre::Result<Vec<[u8; 16]>> {
        let data = self.recv_block_bytes(from)?;
        let (blocks, _) = data.as_chunks::<16>();
        Ok(blocks.to_vec())
    }

    /// Receives 16-byte blocks like [`Self::recv_blocks`], but returns them as their concatenated bytes, without copying them out of the received message. The length is a multiple of 16.
    #[inline(always)]
    fn recv_block_bytes(&self, from: PartyID) -> eyre::Result<Bytes> {
        let data = self.recv(from.into())?;
        check_block_message(&data)?;
        Ok(data)
    }
}

impl<N: Network> Rep3NetworkExt for N {}

/// Checks that a message consists of whole 16-byte blocks.
fn check_block_message(data: &[u8]) -> eyre::Result<()> {
    if !data.len().is_multiple_of(16) {
        eyre::bail!(
            "Malformed block message: {} bytes is not a multiple of 16",
            data.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_messages_must_be_whole_blocks() {
        assert!(check_block_message(&[]).is_ok());
        assert!(check_block_message(&[0; 32]).is_ok());
        assert!(check_block_message(&[0; 31]).is_err());
        assert!(check_block_message(&[0; 8]).is_err());
    }
}
