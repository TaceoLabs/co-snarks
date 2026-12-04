// Parts of this file are adapted from swanky (https://github.com/GaloisInc/swanky),
// rev 5ff648457218b74da9d8323b7ca47166ff5be4b3. Copyright © 2019-2022 Galois, Inc.
// Licensed under the MIT license, see THIRD_PARTY_NOTICES in the mpc-core crate root.

//! Evaluator
//!
//! This module contains the implementation of the evaluator for the replicated 3-party garbled circuits as described in [ABY3](https://eprint.iacr.org/2018/403.pdf). Thereby, the whole garbled circuit is buffered before given to the network.
//!
//! This file is heavily inspired by [fancy-garbling](https://github.com/GaloisInc/swanky/blob/5ff648457218b74da9d8323b7ca47166ff5be4b3/fancy-garbling/src/garble/evaluator.rs)

use super::fancy::{BinaryBundle, Block, Fancy, FancyBinary, GcError, WireMod2, output_tweak};
use super::{CircuitHasher, circuits::FancyBinaryConstant};
use crate::protocols::rep3::{id::PartyID, network::Rep3NetworkExt};
use bytes::Bytes;
use mpc_net::Network;

/// This struct implements the evaluator for replicated 3-party garbled circuits as described in [ABY3](https://eprint.iacr.org/2018/403.pdf).
pub struct Rep3Evaluator<'a, N: Network> {
    net: &'a N,
    current_output: usize,
    current_gate: usize,
    /// The received circuit: its blocks, concatenated
    circuit: Bytes,
    current_circuit_element: usize,
    const_zero: Option<WireMod2>,
    const_one: Option<WireMod2>,
}

impl<'a, N: Network> Rep3Evaluator<'a, N> {
    /// Create a new evaluator.
    pub fn new(net: &'a N) -> Self {
        let id = PartyID::try_from(net.id()).expect("valid id");
        if id != PartyID::ID0 {
            panic!("Evaluator should be PartyID::ID0")
        }

        Self {
            net,
            current_output: 0,
            current_gate: 0,
            circuit: Bytes::new(),
            current_circuit_element: 0,
            const_zero: None,
            const_one: None,
        }
    }

    /// Get a gate from the circuit.
    fn get_block_from_circuit(&mut self) -> eyre::Result<Block> {
        let start = 16 * self.current_circuit_element;
        let Some(block) = self.circuit.get(start..start + 16) else {
            eyre::bail!("Too few gates in circuits.",);
        };
        let block = Block::from(<[u8; 16]>::try_from(block).expect("16 bytes"));
        self.current_circuit_element += 1;
        Ok(block)
    }

    /// Receive the garbled circuit from the garblers.
    pub fn receive_circuit(&mut self) -> eyre::Result<()> {
        debug_assert!(self.circuit.is_empty());
        self.circuit = self.net.recv_block_bytes(PartyID::ID1)?;
        self.current_circuit_element = 0;

        let is_hash = CircuitHasher::hash(&self.circuit);
        let should_hash: Vec<u8> = self.net.recv_from(PartyID::ID2)?;

        if should_hash != is_hash {
            eyre::bail!("Inconsistent Garbled Circuits: Hashes do not match!",);
        }

        Ok(())
    }

    /// The current non-free gate index of the garbling computation.
    fn current_gate(&mut self) -> usize {
        let current = self.current_gate;
        self.current_gate += 1;
        current
    }

    /// The current output index of the garbling computation.
    fn current_output(&mut self) -> usize {
        let current = self.current_output;
        self.current_output += 1;
        current
    }

    /// Outputs the values to the evaluator.
    fn output_evaluator(&mut self, x: &[WireMod2]) -> eyre::Result<Vec<bool>> {
        let result = self.outputs(x)?;
        match result {
            Some(outputs) => {
                let mut res = Vec::with_capacity(outputs.len());
                for val in outputs {
                    if val >= 2 {
                        eyre::bail!("Value is not a bool");
                    }
                    res.push(val == 1);
                }
                Ok(res)
            }
            None => Err(eyre::eyre!("No output received")),
        }
    }

    /// Outputs the values to the garbler.
    fn output_garbler(&mut self, x: &[WireMod2]) -> eyre::Result<()> {
        let mut blocks = Vec::with_capacity(x.len());
        for val in x {
            blocks.push(<[u8; 16]>::from(val.as_block()));
        }
        // The evaluator is ID0, so ID1 and ID2 are the other two parties. This
        // serializes once and enqueues on the non-blocking send queues, so no
        // threads are needed.
        self.net.send_both_blocks(blocks)?;

        Ok(())
    }

    /// Outputs the values to the garbler with id1.
    fn output_garbler_id1(&mut self, x: &[WireMod2]) -> eyre::Result<()> {
        let mut blocks = Vec::with_capacity(x.len());
        for val in x {
            blocks.push(<[u8; 16]>::from(val.as_block()));
        }
        self.net.send_blocks(PartyID::ID1, blocks)?;

        Ok(())
    }

    /// Outputs the value to all parties
    pub fn output_all_parties(&mut self, x: &[WireMod2]) -> eyre::Result<Vec<bool>> {
        // Garbler's to evaluator
        let res = self.output_evaluator(x)?;

        // Evaluator to garbler
        self.output_garbler(x)?;

        Ok(res)
    }

    /// Outputs the value to parties ID0 and ID1
    pub fn output_to_id0_and_id1(&mut self, x: &[WireMod2]) -> eyre::Result<Vec<bool>> {
        // Garbler's to evaluator
        let res = self.output_evaluator(x)?;

        // Evaluator to garbler
        self.output_garbler_id1(x)?;

        Ok(res)
    }

    /// Read `n` `Block`s from the channel.
    #[inline(always)]
    fn read_blocks_from_circuit(&mut self, n: usize) -> eyre::Result<Vec<Block>> {
        (0..n).map(|_| self.get_block_from_circuit()).collect()
    }

    /// Read a Wire from the reader.
    pub fn read_wire_from_circuit(&mut self) -> eyre::Result<WireMod2> {
        let block = self.get_block_from_circuit()?;
        Ok(WireMod2::from_block(block))
    }

    /// Receive a bundle of wires over the established channel.
    pub fn receive_bundle_from_circuit(
        &mut self,
        n: usize,
    ) -> eyre::Result<BinaryBundle<WireMod2>> {
        let mut wires = Vec::with_capacity(n);
        for _ in 0..n {
            let wire = WireMod2::from_block(self.get_block_from_circuit()?);
            wires.push(wire);
        }

        Ok(BinaryBundle::new(wires))
    }

    /// Evaluates an 'and' gate given two inputs wires and two half-gates from the garbler.
    ///
    /// Outputs C = A & B
    ///
    /// Used internally as a subroutine to implement 'and' gates for `FancyBinary`.
    fn evaluate_and_gate(
        &mut self,
        a: &WireMod2,
        b: &WireMod2,
        gate0: &Block,
        gate1: &Block,
    ) -> WireMod2 {
        let gate_num = self.current_gate();
        super::fancy::evaluate_and_gate(gate_num, a, b, gate0, gate1)
    }
}

impl<N: Network> Fancy for Rep3Evaluator<'_, N> {
    type Item = WireMod2;

    fn constant(&mut self, _: u16) -> Result<WireMod2, GcError> {
        Ok(self.read_wire_from_circuit()?)
    }

    fn output(&mut self, x: &WireMod2) -> Result<Option<u16>, GcError> {
        let q = 2;
        let i = self.current_output();

        // Receive the output ciphertext from the garbler
        let ct = self.read_blocks_from_circuit(q as usize)?;

        // Attempt to brute force x using the output ciphertext
        let mut decoded = None;
        for k in 0..q {
            let hashed_wire = x.hash(output_tweak(i, k));
            if hashed_wire == ct[k as usize] {
                decoded = Some(k);
                break;
            }
        }

        if let Some(output) = decoded {
            Ok(Some(output))
        } else {
            Err(GcError::DecodingFailed)
        }
    }
}

impl<N: Network> FancyBinary for Rep3Evaluator<'_, N> {
    /// Negate is a noop for the evaluator
    fn negate(&mut self, x: &Self::Item) -> Result<Self::Item, GcError> {
        Ok(*x)
    }

    fn xor(&mut self, x: &Self::Item, y: &Self::Item) -> Result<Self::Item, GcError> {
        Ok(*x ^ *y)
    }

    fn and(&mut self, a: &Self::Item, b: &Self::Item) -> Result<Self::Item, GcError> {
        let gate0 = self.get_block_from_circuit()?;
        let gate1 = self.get_block_from_circuit()?;
        Ok(self.evaluate_and_gate(a, b, &gate0, &gate1))
    }
}

impl<N: Network> FancyBinaryConstant for Rep3Evaluator<'_, N> {
    fn const_zero(&mut self) -> Result<Self::Item, GcError> {
        let zero = match self.const_zero {
            Some(zero) => zero,
            None => {
                let zero = <Self as Fancy>::constant(self, 0)?;
                self.const_zero = Some(zero);
                zero
            }
        };
        Ok(zero)
    }

    fn const_one(&mut self) -> Result<Self::Item, GcError> {
        let one = match self.const_one {
            Some(one) => one,
            None => {
                let one = <Self as Fancy>::constant(self, 1)?;
                self.const_one = Some(one);
                one
            }
        };
        Ok(one)
    }
}
