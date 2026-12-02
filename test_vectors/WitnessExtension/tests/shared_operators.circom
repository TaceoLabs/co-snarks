pragma circom 2.0.0;

// The operators of unconstrained assignments on secret-shared values.
// in[0] and in[1] are arbitrary field elements, in[2] is a shift below 254,
// and in[3] is a divisor, which is not zero.

template SharedOperators() {
    signal input in[4];
    signal output out[36];
    out[0] <-- in[0] < in[1];
    out[1] <-- in[0] <= in[1];
    out[2] <-- in[0] > in[1];
    out[3] <-- in[0] >= in[1];
    out[4] <-- in[0] == in[1];
    out[5] <-- in[0] != in[1];
    out[6] <-- in[0] < 5;
    out[7] <-- 5 <= in[1];
    out[8] <-- 5 > in[0];
    out[9] <-- in[1] >= 5;
    out[10] <-- in[0] == 5;
    out[11] <-- in[0] >> 3;
    out[12] <-- in[0] >> 253;
    out[13] <-- in[0] << 3;
    out[14] <-- 3 << in[2];
    out[15] <-- in[0] & in[1];
    out[16] <-- in[0] | in[1];
    out[17] <-- in[0] ^ in[1];
    out[18] <-- in[0] & 1023;
    out[19] <-- in[0] | 1023;
    out[20] <-- 1023 ^ in[0];
    out[21] <-- in[0] ** 5;
    out[22] <-- 5 < in[1];
    out[23] <-- 5 >= in[0];
    out[24] <-- in[0] \ 10;
    out[25] <-- in[0] % 10;
    out[26] <-- in[0] \ 1024;
    out[27] <-- in[1] % 1024;
    out[28] <-- in[0] \ 7059779437489773633646340506914701874769131765994106666166191815402473914367;
    out[29] <-- in[1] % 10944121435919637611123202872628637544274182200208017171849102093287904247808;
    out[30] <-- in[0] \ in[3];
    out[31] <-- in[0] % in[3];
    out[32] <-- in[1] \ in[3];
    out[33] <-- in[1] % in[3];
    out[34] <-- 123456789123456789123456789 \ in[3];
    out[35] <-- 123456789123456789123456789 % in[3];
}

component main = SharedOperators();
