using System.Security.Cryptography;

class C {
    void Keys() {
        using RSA rsa = RSA.Create(1024); // QSCS-EXPECT[PQC009]
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384); // QSCS-EXPECT[PQC002]
        using var dh = ECDiffieHellman.Create(); // QSCS-EXPECT[PQC002]
        using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // QSCS-EXPECT[PQC010]
        var proto = SslProtocols.Tls11; // QSCS-EXPECT[PQC008]
        var good = SslProtocols.Tls13;
        var des = TripleDES.Create(); // QSCS-EXPECT[PQC018]
        var sha = SHA1.Create(); // QSCS-EXPECT[PQC012]
    }
}
