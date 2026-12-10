import java.security.KeyPairGenerator;
import javax.crypto.Cipher;

public class Crypto {
    static final String ALG = "RSA";  // QSCS-EXPECT[PQC001]
    void keys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");  // QSCS-EXPECT[PQC009]
        kpg.initialize(1024);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");  // QSCS-EXPECT[PQC002]
        ec.initialize(new ECGenParameterSpec("secp256r1"));  // QSCS-EXPECT[PQC002]
        KeyPairGenerator ed = KeyPairGenerator.getInstance("Ed25519");  // QSCS-EXPECT[PQC003]
        KeyPairGenerator mlkem = KeyPairGenerator.getInstance("ML-KEM-768");  // QSCS-EXPECT[PQC010]
        KeyAgreement ka = KeyAgreement.getInstance("XDH");  // QSCS-EXPECT[PQC005]
        Signature s = Signature.getInstance("SHA256withECDSA");  // QSCS-EXPECT[PQC002]
        Signature old = Signature.getInstance("SHA1withRSA");  // QSCS-EXPECT[PQC012,PQC001]
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");  // QSCS-EXPECT[PQC001]
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");  // QSCS-EXPECT[PQC018,PQC011]
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");  // QSCS-EXPECT[PQC011]
        Cipher des = Cipher.getInstance("DESede/CBC/PKCS5Padding");  // QSCS-EXPECT[PQC018]
        SSLContext tls = SSLContext.getInstance("TLSv1.3");
        SSLContext legacy = SSLContext.getInstance("TLSv1");  // QSCS-EXPECT[PQC008]
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        MessageDigest md5 = MessageDigest.getInstance("MD5");  // QSCS-EXPECT[PQC012]
        String description = "Responsive design";
    }
}
