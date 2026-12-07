pragma circom 2.2.2;

include "poseidon2.circom";

template Main(n) {
    signal input in[n];
    signal output out[n];

    out <== Poseidon2(n)(in);
}

component main = Main(12);
