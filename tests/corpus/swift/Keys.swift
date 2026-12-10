import CryptoKit

let signing = P256.Signing.PrivateKey() // QSCS-EXPECT[PQC002]
let agreement = Curve25519.KeyAgreement.PrivateKey() // QSCS-EXPECT[PQC005]
let edKey = Curve25519.Signing.PrivateKey() // QSCS-EXPECT[PQC003]
let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary // QSCS-EXPECT[PQC001]
let kem = try MLKEM768.PrivateKey() // QSCS-EXPECT[PQC010]
