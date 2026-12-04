pragma circom 2.0.0;

include "libs/pointbits.circom";

// A square root inside the branch of an if with a secret-shared condition.
// in[0] selects the branch, in[1] is the value.

template SharedIfSqrt() {
    signal input in[2];
    signal output out;
    var res = 0;
    if (in[0] == 1) {
        res = sqrt(in[1]);
    } else {
        res = in[1] + 2;
    }
    out <-- res;
}

component main = SharedIfSqrt();
