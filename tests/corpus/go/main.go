package main

import (
	"crypto/ecdsa" // QSCS-EXPECT[PQC002]
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa" // QSCS-EXPECT[PQC001]
	"crypto/tls"
)

func keys() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048) // QSCS-EXPECT[PQC001]
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // QSCS-EXPECT[PQC002]
	_ = k
	_ = e
}

func servers() *tls.Config {
	pq := &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} // QSCS-EXPECT[PQC014,PQC005]
	classic := &tls.Config{
		MinVersion:       tls.VersionTLS10, // QSCS-EXPECT[PQC008]
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}, // QSCS-EXPECT[PQC016,PQC002,PQC005]
	}
	capped := &tls.Config{MaxVersion: tls.VersionTLS12} // QSCS-EXPECT[PQC017]
	_ = classic
	_ = capped
	return pq
}
