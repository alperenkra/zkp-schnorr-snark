pragma circom 2.1.6;

include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";

/*
 * Privacy-preserving age check.
 *
 * Statement proven: "I know a birth date and a salt such that
 *   (1) Poseidon(birthDate, salt) equals the public commitment, and
 *   (2) the holder is at least minAge years old on currentDate."
 *
 * Dates are encoded as YYYYMMDD integers (e.g. 20040315).  With this encoding
 * "at least N years old on date D" is exactly  birthDate + N * 10000 <= D,
 * so month and day are handled correctly without any calendar arithmetic.
 *
 * The commitment would be issued once by a trusted party (e.g. e-Devlet after
 * checking an ID card).  The verifier learns only that the check passed, never
 * the birth date.  The salt stops a dictionary attack over the ~40,000
 * plausible birth dates.
 */
template AgeCheck(DATE_BITS) {
    // private inputs
    signal input birthDate;
    signal input salt;

    // public inputs
    signal input currentDate;
    signal input minAge;
    signal input commitment;

    // Range checks: comparators are only sound for inputs below 2^n.
    component birthBits = Num2Bits(DATE_BITS);
    birthBits.in <== birthDate;
    component currentBits = Num2Bits(DATE_BITS);
    currentBits.in <== currentDate;
    component ageBits = Num2Bits(8);
    ageBits.in <== minAge;

    // (1) the birth date is the committed one
    component hash = Poseidon(2);
    hash.inputs[0] <== birthDate;
    hash.inputs[1] <== salt;
    hash.out === commitment;

    // (2) birthDate + minAge * 10000 <= currentDate
    component oldEnough = LessEqThan(DATE_BITS + 1);
    oldEnough.in[0] <== birthDate + minAge * 10000;
    oldEnough.in[1] <== currentDate;
    oldEnough.out === 1;
}

// 2^25 > 99991231, so every YYYYMMDD date fits in 25 bits.
component main {public [currentDate, minAge, commitment]} = AgeCheck(25);
