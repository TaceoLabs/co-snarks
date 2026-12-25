pragma circom 2.0.0;

// A right shift of which both operands are inputs, so that it is not folded at compile time.

template ShiftRight() {
    signal input in[2];
    signal output out;
    out <-- in[0] >> in[1];
}

component main = ShiftRight();
