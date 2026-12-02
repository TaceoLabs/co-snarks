pragma circom 2.0.0;

// A left shift of which both operands are inputs, so that it is not folded at compile time.

template ShiftLeft() {
    signal input in[2];
    signal output out;
    out <-- in[0] << in[1];
}

component main = ShiftLeft();
