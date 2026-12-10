<?php
$res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 1024]); // QSCS-EXPECT[PQC009]
$ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); // QSCS-EXPECT[PQC002]
openssl_sign($data, $sig, $res, OPENSSL_ALGO_SHA256);
$jwt = JWT::encode($payload, $key, 'RS256'); // QSCS-EXPECT[PQC001]
$enc = openssl_encrypt($data, 'des-ecb', $key); // QSCS-EXPECT[PQC018]
$h = hash('sha1', $input); // QSCS-EXPECT[PQC012]
$h2 = hash('sha256', $input);
sodium_crypto_box($msg, $nonce, $kp); // QSCS-EXPECT[PQC005]
$sig = sodium_crypto_sign_detached($msg, $sk); // QSCS-EXPECT[PQC003]
