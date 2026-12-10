"""Cryptographic knowledge base: algorithms, aliases, curves and OIDs.

This module is data only. Detectors map text, AST nodes, config values and
certificate OIDs onto the canonical algorithm ids defined here, and the
classifier turns (algorithm, parameter, function) into a finding class.
"""
from __future__ import annotations

from dataclasses import dataclass

# ---------------------------------------------------------------- statuses
BROKEN = "broken"                    # classically weak / disallowed today
QV = "quantum-vulnerable"            # secure today, broken by a CRQC (Shor)
HYBRID = "hybrid"                    # classical + PQC combination
PQC = "pqc"                          # NIST-standardised post-quantum
DRAFT = "pqc-draft"                  # obsolete pre-standard PQC names
PRESTD = "pqc-prestandard"           # selected by NIST, standard not final
SYM = "symmetric"                    # symmetric, Grover only
LHASH = "legacy-hash"                # MD5 / SHA-1
LEGACY_PROTO = "legacy-protocol"     # SSL / TLS 1.0 / TLS 1.1

# ---------------------------------------------------------------- functions
KE = "key-establishment"
SIG = "signature"
UNSPEC = "unspecified"
HASH = "hash"
CIPHER = "symmetric-encryption"
PROTOCOL = "protocol"


@dataclass(frozen=True)
class Algorithm:
    id: str
    name: str
    rule: str
    status: str
    function: str
    primitive: str                  # CycloneDX algorithmProperties.primitive
    family: str | None = None       # CycloneDX 1.7 algorithmFamily (registry)
    asset: str = "algorithm"        # CycloneDX assetType


def _a(*args, **kw) -> Algorithm:
    return Algorithm(*args, **kw)


ALGORITHMS: dict[str, Algorithm] = {a.id: a for a in [
    _a("RSA", "RSA", "PQC001", QV, UNSPEC, "pke"),
    _a("RSA-OAEP", "RSA-OAEP", "PQC001", QV, KE, "pke", "RSAES-OAEP"),
    _a("RSA-PKCS1-ENC", "RSAES-PKCS1-v1_5", "PQC001", QV, KE, "pke", "RSAES-PKCS1"),
    _a("RSA-PSS", "RSASSA-PSS", "PQC001", QV, SIG, "signature", "RSASSA-PSS"),
    _a("RSA-PKCS1-SIG", "RSASSA-PKCS1-v1_5", "PQC001", QV, SIG, "signature", "RSASSA-PKCS1"),
    _a("EC", "Elliptic-curve cryptography", "PQC002", QV, UNSPEC, "other"),
    _a("ECDSA", "ECDSA", "PQC002", QV, SIG, "signature", "ECDSA"),
    _a("ECDH", "ECDH", "PQC002", QV, KE, "key-agree", "ECDH"),
    _a("ECIES", "ECIES", "PQC002", QV, KE, "pke", "ECIES"),
    _a("EDDSA", "EdDSA", "PQC003", QV, SIG, "signature", "EdDSA"),
    _a("FFDH", "Finite-field Diffie-Hellman", "PQC004", QV, KE, "key-agree", "FFDH"),
    _a("X25519", "X25519", "PQC005", QV, KE, "key-agree", "ECDH"),
    _a("X448", "X448", "PQC005", QV, KE, "key-agree", "ECDH"),
    _a("DSA", "DSA", "PQC006", BROKEN, SIG, "signature", "DSA"),
    _a("ML-KEM", "ML-KEM", "PQC010", PQC, KE, "kem", "ML-KEM"),
    _a("ML-DSA", "ML-DSA", "PQC010", PQC, SIG, "signature", "ML-DSA"),
    _a("SLH-DSA", "SLH-DSA", "PQC010", PQC, SIG, "signature", "SLH-DSA"),
    _a("LMS", "LMS/HSS", "PQC010", PQC, SIG, "signature", "LMS"),
    _a("XMSS", "XMSS", "PQC010", PQC, SIG, "signature", "XMSS"),
    _a("HYBRID-KEM", "Hybrid ML-KEM key exchange", "PQC014", HYBRID, KE, "kem", "ML-KEM"),
    _a("HYBRID-SIG", "Composite ML-DSA signature", "PQC014", HYBRID, SIG, "signature", "Composite-ML-DSA"),
    _a("SNTRUP-HYBRID", "sntrup761x25519 hybrid (non-NIST)", "PQC014", HYBRID, KE, "kem"),
    _a("KYBER", "Kyber (pre-standard draft of ML-KEM)", "PQC015", DRAFT, KE, "kem"),
    _a("KYBER-HYBRID", "X25519Kyber768Draft00 (obsolete hybrid draft)", "PQC015", DRAFT, KE, "kem"),
    _a("DILITHIUM", "Dilithium (pre-standard draft of ML-DSA)", "PQC015", DRAFT, SIG, "signature"),
    _a("SPHINCS+", "SPHINCS+ (pre-standard draft of SLH-DSA)", "PQC015", DRAFT, SIG, "signature"),
    _a("FN-DSA", "FN-DSA / Falcon", "PQC020", PRESTD, SIG, "signature", "Falcon"),
    _a("HQC", "HQC", "PQC020", PRESTD, KE, "kem", "HQC"),
    _a("MD5", "MD5", "PQC012", LHASH, HASH, "hash", "MD5"),
    _a("MD4", "MD4", "PQC012", LHASH, HASH, "hash", "MD4"),
    _a("SHA-1", "SHA-1", "PQC012", LHASH, HASH, "hash", "SHA-1"),
    _a("DES", "DES", "PQC018", BROKEN, CIPHER, "block-cipher", "DES"),
    _a("3DES", "Triple DES", "PQC018", BROKEN, CIPHER, "block-cipher", "3DES"),
    _a("RC4", "RC4", "PQC018", BROKEN, CIPHER, "stream-cipher", "RC4"),
    _a("RC2", "RC2", "PQC018", BROKEN, CIPHER, "block-cipher", "RC2"),
    _a("BLOWFISH", "Blowfish", "PQC018", BROKEN, CIPHER, "block-cipher", "Blowfish"),
    _a("ECB", "ECB block-cipher mode", "PQC018", BROKEN, CIPHER, "block-cipher"),
    _a("NULL-CIPHER", "NULL cipher", "PQC018", BROKEN, CIPHER, "other"),
    _a("AES", "AES", "PQC011", SYM, CIPHER, "block-cipher", "AES"),
    _a("CHACHA20", "ChaCha20", "PQC011", SYM, CIPHER, "stream-cipher", "ChaCha20"),
    _a("ASCON", "Ascon", "PQC011", SYM, CIPHER, "ae", "Ascon"),
    _a("SSLv2", "SSL 2.0", "PQC008", LEGACY_PROTO, PROTOCOL, "other", asset="protocol"),
    _a("SSLv3", "SSL 3.0", "PQC008", LEGACY_PROTO, PROTOCOL, "other", asset="protocol"),
    _a("TLS1.0", "TLS 1.0", "PQC008", LEGACY_PROTO, PROTOCOL, "other", asset="protocol"),
    _a("TLS1.1", "TLS 1.1", "PQC008", LEGACY_PROTO, PROTOCOL, "other", asset="protocol"),
]}

RSA_FAMILY = {"RSA", "RSA-OAEP", "RSA-PKCS1-ENC", "RSA-PSS", "RSA-PKCS1-SIG"}
EC_FAMILY = {"EC", "ECDSA", "ECDH", "ECIES"}
SIZED_FAMILY = RSA_FAMILY | {"DSA", "FFDH"}
PROTOCOL_VERSIONS = {"SSLv2": "2.0", "SSLv3": "3.0", "TLS1.0": "1.0", "TLS1.1": "1.1"}

# ---------------------------------------------------------------- curves
# canonical name -> (CycloneDX 1.7 ellipticCurve id, approx classical bits)
CURVES: dict[str, tuple[str, int]] = {
    "P-192": ("nist/P-192", 96),
    "P-224": ("nist/P-224", 112),
    "P-256": ("nist/P-256", 128),
    "P-384": ("nist/P-384", 192),
    "P-521": ("nist/P-521", 256),
    "secp256k1": ("secg/secp256k1", 128),
    "brainpoolP256r1": ("brainpool/brainpoolP256r1", 128),
    "brainpoolP384r1": ("brainpool/brainpoolP384r1", 192),
    "brainpoolP512r1": ("brainpool/brainpoolP512r1", 256),
    "Curve25519": ("other/Curve25519", 128),
    "Curve448": ("other/Curve448", 224),
    "Ed25519": ("other/Ed25519", 128),
    "Ed448": ("other/Ed448", 224),
}

CURVE_ALIASES: dict[str, str] = {}
for _canon, _names in {
    "P-192": ["P-192", "secp192r1", "prime192v1", "nistp192"],
    "P-224": ["P-224", "secp224r1", "nistp224"],
    "P-256": ["P-256", "secp256r1", "prime256v1", "nistp256", "CurveP256", "ECC_NIST_P256", "NIST P-256", "NIST256p", "P256"],
    "P-384": ["P-384", "secp384r1", "nistp384", "CurveP384", "ECC_NIST_P384", "NIST P-384", "NIST384p", "P384"],
    "P-521": ["P-521", "secp521r1", "nistp521", "CurveP521", "ECC_NIST_P521", "NIST P-521", "NIST521p", "P521"],
    "secp256k1": ["secp256k1", "ECC_SECG_P256K1", "P-256K", "SECP256K1"],
    "brainpoolP256r1": ["brainpoolP256r1"],
    "brainpoolP384r1": ["brainpoolP384r1"],
    "brainpoolP512r1": ["brainpoolP512r1"],
}.items():
    for _n in _names:
        CURVE_ALIASES[_n.lower()] = _canon
CURVE_ALIASES.update({"nist192p": "P-192", "nist224p": "P-224"})

WEAK_CURVES = {"P-192"}

# Key-exchange group names (TLS / OpenSSL / SSH) used by config detectors.
CLASSICAL_GROUPS = {
    "x25519", "x448", "p-256", "p-384", "p-521", "prime256v1", "secp256r1", "secp384r1", "secp521r1",
    "secp256k1", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192", "curvep256",
    "curvep384", "curvep521", "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1",
    "brainpoolp256r1tls13", "brainpoolp384r1tls13", "brainpoolp512r1tls13",
    "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1",
}
PQ_GROUP_MARKERS = ("mlkem", "ml-kem", "ml_kem", "kyber", "sntrup", "xwing", "x-wing", "hqc", "frodo")

# ---------------------------------------------------------------- aliases


@dataclass(frozen=True)
class Alias:
    text: str
    alg: str
    param: str | None = None
    cs: bool = False          # case-sensitive
    weak: bool = False        # ambiguous: requires crypto context in file
    function: str | None = None


ALIASES: list[Alias] = []


def _add(alg: str, texts, param=None, cs=False, weak=False, function=None):
    for t in texts:
        ALIASES.append(Alias(t, alg, param, cs, weak, function))


# RSA
_add("RSA", ["RSA", "rsaEncryption", "RSACryptoServiceProvider", "RSACng", "RSAOpenSsl"])
_add("RSA-OAEP", ["RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512", "RSA_OAEP", "RSAES-OAEP", "OAEP",
                  "RSA_PKCS1_OAEP_PADDING", "EncryptOAEP", "DecryptOAEP", "PKCS1_OAEP", "RSA_DECRYPT_OAEP"])
_add("RSA-PKCS1-ENC", ["RSA1_5"], cs=True)
_add("RSA-PKCS1-ENC", ["RSAES-PKCS1-v1_5", "RSA_PKCS1_PADDING", "EncryptPKCS1v15", "DecryptPKCS1v15",
                       "openssl_public_encrypt", "openssl_private_decrypt", "publicEncrypt", "privateDecrypt"])
_add("RSA-PKCS1-ENC", ["kRSA"], cs=True)
_add("RSA-PSS", ["RSASSA-PSS", "RSA-PSS", "RSA_PSS", "SignPSS", "VerifyPSS", "RSA_SIGN_PSS"])
_add("RSA-PSS", ["PS256", "PS384", "PS512"], cs=True)
_add("RSA-PKCS1-SIG", ["RS256", "RS384", "RS512", "aRSA"], cs=True)
_add("RSA-PKCS1-SIG", ["RSASSA-PKCS1-v1_5", "RSA-SHA1", "RSA-SHA256", "RSA-SHA384", "RSA-SHA512",
                       "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa", "SignPKCS1v15", "VerifyPKCS1v15", "RSA_SIGN_PKCS1"])
# Elliptic curve
_add("ECDSA", ["ECDSA", "ecdsa-with-SHA256", "ecdsa-with-SHA384", "ecdsa-with-SHA512", "ecdsa-with-SHA1",
               "ECDsaCng", "ECDsaOpenSsl"])
_add("ECDSA", ["ES256", "ES384", "ES512", "ES256K", "aECDSA"], cs=True)
for _c, _cv in (("nistp256", "P-256"), ("nistp384", "P-384"), ("nistp521", "P-521")):
    _add("ECDSA", [f"ecdsa-sha2-{_c}", f"ecdsa-sha2-{_c}-cert-v01@openssh.com"], param=_cv)
    _add("ECDH", [f"ecdh-sha2-{_c}"], param=_cv)
_add("ECDSA", ["sk-ecdsa-sha2-nistp256@openssh.com"], param="P-256")
_add("ECDSA", ["P256.Signing"], param="P-256")
_add("ECDSA", ["P384.Signing"], param="P-384")
_add("ECDSA", ["P521.Signing"], param="P-521")
_add("ECDH", ["P256.KeyAgreement"], param="P-256")
_add("ECDH", ["P384.KeyAgreement"], param="P-384")
_add("ECDH", ["P521.KeyAgreement"], param="P-521")
_add("ECDH", ["ECDH", "ECDHE", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW", "ECDiffieHellman",
              "ECDiffieHellmanCng", "ECDiffieHellmanOpenSsl", "createECDH", "EECDH", "kEECDH", "AECDH"])
_add("ECDH", ["ecdh.P256"], param="P-256")
_add("ECDH", ["ecdh.P384"], param="P-384")
_add("ECDH", ["ecdh.P521"], param="P-521")
_add("ECIES", ["ECIES"])
_add("EC", ["ECC", "elliptic curve", "elliptic-curve", "EllipticCurve", "id-ecPublicKey", "OPENSSL_KEYTYPE_EC",
            "EVP_PKEY_EC", "PKey::EC", "kSecAttrKeyTypeEC", "kSecAttrKeyTypeECSECPrimeRandom", "ECGenParameterSpec",
            "ECParameterSpec", "ECPrivateKey", "ECPublicKey", "EC_KEY_new_by_curve_name", "EC_KEY_generate_key",
            "mbedtls_ecp", "wc_ecc_make_key"])
_add("EC", ["elliptic.P256"], param="P-256")
_add("EC", ["elliptic.P384"], param="P-384")
_add("EC", ["elliptic.P521"], param="P-521")
_add("EC", ["elliptic.P224"], param="P-224")
_add("ECDSA", ["EC_SIGN_P256_SHA256"], param="P-256")
_add("ECDSA", ["EC_SIGN_P384_SHA384"], param="P-384")
_add("ECDSA", ["EC_SIGN_SECP256K1_SHA256"], param="secp256k1")
for _alias, _canon in CURVE_ALIASES.items():
    weak = _alias in {"p256", "p384", "p521"}
    _add("EC", [_alias], param=_canon, weak=weak)
# Edwards / Montgomery
_add("EDDSA", ["Ed25519", "ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
               "EC_SIGN_ED25519", "Curve25519.Signing", "crypto_sign", "sodium_crypto_sign", "EVP_PKEY_ED25519",
               "ed25519_dalek"], param="Ed25519")
_add("EDDSA", ["Ed448", "EVP_PKEY_ED448"], param="Ed448")
_add("EDDSA", ["EdDSA"])
_add("X25519", ["X25519", "Curve25519", "Curve25519.KeyAgreement", "curve25519-sha256", "curve25519-sha256@libssh.org",
                "crypto_box", "crypto_kx", "crypto_scalarmult", "sodium_crypto_box", "sodium_crypto_kx",
                "EVP_PKEY_X25519", "x25519_dalek"])
_add("X25519", ["XDH"], cs=True)
_add("X448", ["X448", "Curve448", "EVP_PKEY_X448"])
# Finite-field DH
_add("FFDH", ["Diffie-Hellman", "DiffieHellman", "diffie_hellman", "Diffie Hellman", "createDiffieHellman",
              "dhparam", "dhKeyAgreement", "EVP_PKEY_DH", "OPENSSL_KEYTYPE_DH", "DH_generate_parameters",
              "DH_generate_parameters_ex", "DHParameterSpec", "diffie-hellman-group-exchange-sha256",
              "diffie-hellman-group-exchange-sha1"])
_add("FFDH", ["DHE", "EDH", "kEDH", "kDHE"], cs=True)
_add("FFDH", ["DH", "MODP"], cs=True, weak=True)
for _n in ("2048", "3072", "4096", "6144", "8192"):
    _add("FFDH", [f"ffdhe{_n}"], param=_n)
_add("FFDH", ["diffie-hellman-group1-sha1"], param="1024")
_add("FFDH", ["diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256"], param="2048")
_add("FFDH", ["diffie-hellman-group16-sha512"], param="4096")
_add("FFDH", ["diffie-hellman-group18-sha512"], param="8192")
# DSA
_add("DSA", ["DSA"], cs=True)
_add("DSA", ["ssh-dss", "OPENSSL_KEYTYPE_DSA", "EVP_PKEY_DSA", "DSACryptoServiceProvider", "dsa-with-sha256"])


# PQC (programmatically generated spellings)
def _pqc(alg: str, base_variants, params):
    for b in base_variants:
        _add(alg, [b])
        for p in params:
            for sep in ("-", "_", ""):
                _add(alg, [f"{b}{sep}{p}"], param=p)


_pqc("ML-KEM", ["ML-KEM", "ML_KEM", "MLKEM", "id-alg-ml-kem"], ["512", "768", "1024"])
_pqc("ML-DSA", ["ML-DSA", "ML_DSA", "MLDSA", "id-ml-dsa"], ["44", "65", "87"])
_pqc("SLH-DSA", ["SLH-DSA", "SLH_DSA", "SLHDSA"], [])
_add("SLH-DSA", ["SlhDsa", "SLH-DSA-SHA2-128s", "SLH_DSA_SHA2_128S", "SLH-DSA-SHAKE-128s"])
_add("XMSS", ["XMSS", "XMSSMT", "XMSS^MT"])
_add("LMS", ["HSS/LMS", "LMS_SHA256", "LMOTS"])
_add("LMS", ["LMS"], cs=True, weak=True)
_add("HYBRID-KEM", ["X25519MLKEM768", "x25519_mlkem768", "X25519_MLKEM768", "mlkem768x25519-sha256",
                    "mlkem768x25519", "X25519-ML-KEM-768"], param="X25519MLKEM768")
_add("HYBRID-KEM", ["SecP256r1MLKEM768", "p256_mlkem768", "mlkem768nistp256-sha256", "SecP256r1-ML-KEM-768"],
     param="SecP256r1MLKEM768")
_add("HYBRID-KEM", ["SecP384r1MLKEM1024", "p384_mlkem1024", "mlkem1024nistp384-sha384", "SecP384r1-ML-KEM-1024"],
     param="SecP384r1MLKEM1024")
_add("HYBRID-KEM", ["X448MLKEM1024", "x448_mlkem1024"], param="X448MLKEM1024")
_add("HYBRID-KEM", ["X-Wing", "XWing", "KEM_XWING"], param="X-Wing")
_add("HYBRID-SIG", ["CompositeMLDsa", "Composite-ML-DSA", "ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com"])
_add("SNTRUP-HYBRID", ["sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "sntrup761x25519"])
_add("KYBER-HYBRID", ["X25519Kyber768Draft00", "X25519Kyber768", "x25519_kyber768", "xyber768d00",
                      "p256_kyber768", "X25519Kyber512Draft00"])
_pqc("KYBER", ["Kyber", "CRYSTALS-Kyber"], ["512", "768", "1024"])
_pqc("DILITHIUM", ["Dilithium", "CRYSTALS-Dilithium"], ["2", "3", "5"])
_add("SPHINCS+", ["SPHINCS+", "SPHINCSPLUS", "SPHINCS", "sphincs_plus"])
_add("FN-DSA", ["FN-DSA", "FN_DSA", "FNDSA", "Falcon-512", "Falcon-1024", "Falcon512", "Falcon1024", "FALCON_512",
                "FALCON_1024"])
_add("HQC", ["HQC-128", "HQC-192", "HQC-256", "HQC128", "HQC192", "HQC256"])
_add("HQC", ["HQC"], cs=True, weak=True)
# Hashes
_add("MD5", ["MD5", "md5WithRSAEncryption"])
_add("MD4", ["MD4"])
_add("SHA-1", ["SHA-1", "SHA1", "SHA_1", "sha1WithRSAEncryption"])
# Broken symmetric
_add("3DES", ["3DES", "TripleDES", "Triple-DES", "DESede", "DES3", "DES-EDE3", "DES_EDE3", "des-ede3-cbc", "DES-CBC3",
              "DES_ede3_cbc", "TDEA", "DES-EDE", "3DES_EDE"])
_add("DES", ["DES-CBC", "DES_CBC", "des-ecb", "DESCryptoServiceProvider", "DES_ecb_encrypt"])
_add("DES", ["DES"], cs=True, weak=True)
_add("RC4", ["RC4", "ARCFOUR", "ARC4", "RC4_128"])
_add("RC2", ["RC2", "ARC2", "RC2CryptoServiceProvider"])
_add("BLOWFISH", ["Blowfish", "BLOWFISH"], cs=True, weak=True)
_add("BLOWFISH", ["BF-CBC", "BF_cbc_encrypt"])
_add("ECB", ["MODE_ECB", "AES/ECB", "aes-128-ecb", "aes-192-ecb", "aes-256-ecb", "AES_ECB", "CipherMode.ECB",
             "EVP_aes_128_ecb", "EVP_aes_256_ecb", "Aes128Ecb"])
_add("ECB", ["ECB"], cs=True, weak=True)
_add("NULL-CIPHER", ["eNULL", "NULL-SHA", "NULL-MD5"], cs=True)
# Symmetric
for _n in ("128", "192", "256"):
    _add("AES", [f"AES-{_n}", f"AES_{_n}", f"AES{_n}", f"AES {_n}", f"aes{_n}gcm"], param=_n)
_add("AES", ["AES"], cs=True, weak=True)
_add("CHACHA20", ["ChaCha20", "ChaCha20-Poly1305", "XChaCha20", "CHACHA20_POLY1305", "chacha20poly1305"])
_add("ASCON", ["Ascon", "Ascon-128", "Ascon-AEAD128"])
# Things that look like matches but are not: map to None to consume them.
NON_MATCHES = ["rsa_bits", "ssl_ecdh_curve", "ecdh_curve", "ecdh_curves", "ecdhCurve", "set_ecdh_curve", "ssl_ecdh_auto",
               "ecdh_auto", "SSLv23", "PROTOCOL_SSLv23", "SHA1PRNG", "MD5SUM", "md5sum", "sha1sum", "RSA_NO_PADDING_DUMMY",
               "AESGCM_PLACEHOLDER"]

# ---------------------------------------------------------------- OIDs
OIDS: dict[str, tuple[str, str | None]] = {
    "1.2.840.113549.1.1.1": ("RSA", None),
    "1.2.840.113549.1.1.7": ("RSA-OAEP", None),
    "1.2.840.113549.1.1.10": ("RSA-PSS", None),
    "1.2.840.113549.1.1.4": ("RSA-PKCS1-SIG", "MD5"),
    "1.2.840.113549.1.1.5": ("RSA-PKCS1-SIG", "SHA-1"),
    "1.2.840.113549.1.1.11": ("RSA-PKCS1-SIG", "SHA-256"),
    "1.2.840.113549.1.1.12": ("RSA-PKCS1-SIG", "SHA-384"),
    "1.2.840.113549.1.1.13": ("RSA-PKCS1-SIG", "SHA-512"),
    "1.2.840.10045.2.1": ("EC", None),
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"),
    "1.2.840.10045.4.3.2": ("ECDSA", "SHA-256"),
    "1.2.840.10045.4.3.3": ("ECDSA", "SHA-384"),
    "1.2.840.10045.4.3.4": ("ECDSA", "SHA-512"),
    "1.3.101.110": ("X25519", None),
    "1.3.101.111": ("X448", None),
    "1.3.101.112": ("EDDSA", "Ed25519"),
    "1.3.101.113": ("EDDSA", "Ed448"),
    "1.2.840.10040.4.1": ("DSA", None),
    "1.2.840.10040.4.3": ("DSA", "SHA-1"),
    "2.16.840.1.101.3.4.3.2": ("DSA", "SHA-256"),
    "1.2.840.113549.1.3.1": ("FFDH", None),
    "1.2.840.10046.2.1": ("FFDH", None),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", "44"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", "65"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", "87"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM", "512"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM", "768"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM", "1024"),
}
for _i, _p in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = ("SLH-DSA", _p)

CURVE_OIDS = {
    "1.2.840.10045.3.1.1": "P-192",
    "1.3.132.0.33": "P-224",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

# ---------------------------------------------------------------- helpers


def nist_quantum_level(alg_id: str, param: str | None) -> int | None:
    """NIST PQC security category (0 = none) for CycloneDX nistQuantumSecurityLevel."""
    a = ALGORITHMS.get(alg_id)
    if a is None:
        return None
    if a.status in (QV, BROKEN, LHASH):
        return 0
    p = (param or "").upper()
    table = {
        "ML-KEM": {"512": 1, "768": 3, "1024": 5},
        "ML-DSA": {"44": 2, "65": 3, "87": 5},
        "AES": {"128": 1, "192": 3, "256": 5},
    }
    if alg_id in table:
        return table[alg_id].get(p)
    if alg_id == "SLH-DSA":
        for k, v in (("128", 1), ("192", 3), ("256", 5)):
            if k in p:
                return v
    if alg_id == "HYBRID-KEM":
        return 5 if "1024" in p else 3
    return None


def key_bits(param: str | None) -> int | None:
    if param and param.isdigit():
        return int(param)
    return None


def is_undersized(alg_id: str, param: str | None) -> bool:
    bits = key_bits(param)
    if alg_id in SIZED_FAMILY and bits is not None and bits < 2048:
        return True
    if alg_id in EC_FAMILY and param in WEAK_CURVES:
        return True
    return False
