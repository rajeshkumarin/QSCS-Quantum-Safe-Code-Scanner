import hashlib
import ssl
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding  # QSCS-EXPECT[PQC001]
from cryptography.hazmat.primitives.asymmetric import x25519  # QSCS-EXPECT[PQC005]

LEGACY_BITS = 1024


def make_keys():
    """Create keys. Mentions TLSv1.2 and RSA in a docstring."""  # QSCS-EXPECT[PQC001]
    weak = rsa.generate_private_key(public_exponent=65537, key_size=LEGACY_BITS)  # QSCS-EXPECT[PQC009]
    strong = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # QSCS-EXPECT[PQC001]
    curve_key = ec.generate_private_key(ec.SECP384R1())  # QSCS-EXPECT[PQC002]
    shared = x25519.X25519PrivateKey.generate()  # QSCS-EXPECT[PQC005]
    ct = strong.public_key().encrypt(b"k", padding.OAEP(mgf=None, algorithm=None, label=None))  # QSCS-EXPECT[PQC001]
    return weak, curve_key, shared, ct


def digests(data):
    etag = hashlib.md5(data, usedforsecurity=False).hexdigest()
    sig = hashlib.sha1(data).hexdigest()  # QSCS-EXPECT[PQC012]
    ok = hashlib.sha256(data).hexdigest()
    return etag, sig, ok


def tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    legacy = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # QSCS-EXPECT[PQC008]
    ctx.set_ecdh_curve("prime256v1")  # QSCS-EXPECT[PQC016,PQC002]
    capped = ssl.create_default_context()
    capped.maximum_version = ssl.TLSVersion.TLSv1_2  # QSCS-EXPECT[PQC017]
    return ctx, legacy, capped


def tokens(payload, key):
    signed = jwt.encode(payload, key, algorithm="ES256")  # QSCS-EXPECT[PQC002]
    hmac_tok = jwt.encode(payload, "secret", algorithm="HS256")
    return signed, hmac_tok


def unrelated():
    description = "versatile parser for the ecosystem"
    note = "Use TLS 1.3 everywhere"
    return description, note
