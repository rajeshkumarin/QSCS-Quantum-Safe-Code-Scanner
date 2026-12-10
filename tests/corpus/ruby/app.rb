require 'openssl'

key = OpenSSL::PKey::RSA.new(1024) # QSCS-EXPECT[PQC009]
ec = OpenSSL::PKey::EC.generate('secp384r1') # QSCS-EXPECT[PQC002]
ctx = OpenSSL::SSL::SSLContext.new
ctx.min_version = OpenSSL::SSL::TLS1_1_VERSION # QSCS-EXPECT[PQC008]
digest = OpenSSL::Digest::SHA256.new
