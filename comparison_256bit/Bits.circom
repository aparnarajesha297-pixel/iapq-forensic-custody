pragma circom 2.1.6;
include "../node_modules/circomlib/circuits/eddsamimc.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
template AuthorizedEvidenceSignatureVerifier() {
    signal input expectedHashBits[256];
    signal input sensorPublicKey[2];
    signal input sensorSignatureR[2];
    signal input sensorSignatureS;
    component bitsToField = Bits2Num(256);
    for (var i = 0; i < 256; i++) {
        bitsToField.in[i] <== expectedHashBits[i];
    }
    component sigVerifier = EdDSAMiMCVerifier();
    sigVerifier.enabled <== 1;
    sigVerifier.Ax <== sensorPublicKey[0];
    sigVerifier.Ay <== sensorPublicKey[1];
    sigVerifier.R8x <== sensorSignatureR[0];
    sigVerifier.R8y <== sensorSignatureR[1];
    sigVerifier.S <== sensorSignatureS;
    sigVerifier.M <== bitsToField.out;
}
component main {public [expectedHashBits, sensorPublicKey]} = AuthorizedEvidenceSignatureVerifier();
