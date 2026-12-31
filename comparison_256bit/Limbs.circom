pragma circom 2.1.6;
include "../node_modules/circomlib/circuits/eddsamimc.circom";
template L(){ signal input hashHi; signal input hashLo; signal input sensorPublicKey[2]; signal input sensorSignatureR[2]; signal input sensorSignatureS;
 component v=EdDSAMiMCVerifier(); v.enabled<==1; v.Ax<==sensorPublicKey[0]; v.Ay<==sensorPublicKey[1]; v.R8x<==sensorSignatureR[0]; v.R8y<==sensorSignatureR[1]; v.S<==sensorSignatureS; v.M<==hashHi*340282366920938463463374607431768211456+hashLo; }
component main {public [hashHi,hashLo,sensorPublicKey]} = L();
