pragma circom 2.0.0;

// Divisions inside the branches of an if with a secret-shared condition.
// in[0] selects the branch, in[1] is the dividend, in[2] the divisor of the integer
// division and the modulo operation, in[3] that of the division in the field.

template SharedIfDivision() {
    signal input in[4];
    signal output out[3];
    var quotient = 0;
    var remainder = 0;
    var fraction = 0;
    if (in[0] == 1) {
        quotient = in[1] \ in[2];
        remainder = in[1] % in[2];
    } else {
        fraction = in[1] / in[3];
    }
    out[0] <-- quotient;
    out[1] <-- remainder;
    out[2] <-- fraction;
}

component main = SharedIfDivision();
