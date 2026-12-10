#include <openssl/ssl.h>
#include <openssl/rsa.h> // QSCS-EXPECT[PQC001]

void setup(SSL_CTX *ctx, BIGNUM *e) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION); // QSCS-EXPECT[PQC008]
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256"); // QSCS-EXPECT[PQC016,PQC005,PQC002]
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519"); // QSCS-EXPECT[PQC014,PQC005]
    SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES256-GCM-SHA384:!RC4:!MD5"); // QSCS-EXPECT[PQC002]
    EVP_PKEY *pk = EVP_PKEY_new();
    EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); // QSCS-EXPECT[PQC002]
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // QSCS-EXPECT[PQC002]
    RSA *r = RSA_new(); RSA_generate_key_ex(r, 1024, e, NULL); // QSCS-EXPECT[PQC009]
    /* Legacy note: RSA_PKCS1_PADDING was removed here. */ // QSCS-EXPECT[PQC001]
}
