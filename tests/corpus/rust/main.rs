use rsa::{RsaPrivateKey, RsaPublicKey}; // QSCS-EXPECT[PQC001]
use p256::ecdsa::SigningKey; // QSCS-EXPECT[PQC002]

fn main() {
    let key = RsaPrivateKey::new(&mut rng, 2048).unwrap(); // QSCS-EXPECT[PQC001]
    let sk = ed25519_dalek::SigningKey::generate(&mut rng); // QSCS-EXPECT[PQC003]
    let groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]; // QSCS-EXPECT[PQC014]
    let label = "parsable";
}
