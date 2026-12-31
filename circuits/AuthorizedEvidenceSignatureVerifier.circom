pragma circom 2.1.6;
include "../node_modules/circomlib/circuits/eddsamimc.circom";

// Proves knowledge of an EdDSA-MiMC signature by sensorPublicKey on M = hashHi * 2^128 + hashLo (mod r).
// The contract derives both limbs from the stored SHA-256 hash, so each is below 2^128.
template AuthorizedEvidenceSignatureVerifier() {
    signal input hashHi;
    signal input hashLo;
    signal input sensorPublicKey[2];
    signal input sensorSignatureR[2];
    signal input sensorSignatureS;

    component sig = EdDSAMiMCVerifier();
    sig.enabled <== 1;
    sig.Ax <== sensorPublicKey[0];
    sig.Ay <== sensorPublicKey[1];
    sig.R8x <== sensorSignatureR[0];
    sig.R8y <== sensorSignatureR[1];
    sig.S <== sensorSignatureS;
    sig.M <== hashHi * 340282366920938463463374607431768211456 + hashLo;
}
component main {public [hashHi, hashLo, sensorPublicKey]} = AuthorizedEvidenceSignatureVerifier();
