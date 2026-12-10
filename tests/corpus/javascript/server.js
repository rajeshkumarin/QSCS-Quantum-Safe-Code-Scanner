const crypto = require('crypto');
const tls = require('tls');

const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // QSCS-EXPECT[PQC009]
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }); // QSCS-EXPECT[PQC002]
const kem = crypto.generateKeyPairSync('ml-kem-768'); // QSCS-EXPECT[PQC010]
const ecdh = crypto.createECDH('prime256v1'); // QSCS-EXPECT[PQC002]
const sign = crypto.createSign('RSA-SHA256'); // QSCS-EXPECT[PQC001]
const hash = crypto.createHash('md5').update(body).digest('hex'); // QSCS-EXPECT[PQC012]
const ok = crypto.createHash('sha256');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv); // QSCS-EXPECT[PQC011]
const weak = crypto.createCipheriv('des-ede3-cbc', key, iv); // QSCS-EXPECT[PQC018]
const server = tls.createServer({ minVersion: 'TLSv1', ecdhCurve: 'P-256:X25519' }); // QSCS-EXPECT[PQC008,PQC016,PQC002,PQC005]
const modern = tls.createServer({ minVersion: 'TLSv1.3' });
const token = jwt.sign(payload, key, { algorithm: 'RS256' }); // QSCS-EXPECT[PQC001]
const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']); // QSCS-EXPECT[PQC002]
const description = 'parsable versatile ecosystem';
