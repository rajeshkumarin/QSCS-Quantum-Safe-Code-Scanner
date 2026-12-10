"""Rule metadata. Rule ids are stable: never reuse a retired id."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    explanation: str
    recommendation: str


_R = Rule
RULES: dict[str, Rule] = {r.id: r for r in [
    _R("PQC001", "RSA",
       "RSA is broken by a cryptographically relevant quantum computer (Shor's algorithm). NIST IR 8547 deprecates "
       "it after 2030 and disallows it after 2035 at every key size. RSA key transport/encryption is exposed to "
       "harvest-now-decrypt-later today.",
       "Confirm what the RSA key protects. Move key establishment to ML-KEM (or hybrid X25519MLKEM768) and "
       "signatures to ML-DSA/SLH-DSA once the protocol and ecosystem support it."),
    _R("PQC002", "Elliptic-curve cryptography (ECDSA / ECDH / ECIES)",
       "Elliptic-curve discrete-log systems are broken by Shor's algorithm; 2025-2026 resource estimates place "
       "256-bit curves at least as close to a quantum break as RSA-2048. Deprecated after 2030, disallowed after 2035.",
       "Inventory signing versus key-agreement use. Prefer hybrid ML-KEM key exchange now; plan ML-DSA signatures."),
    _R("PQC003", "EdDSA (Ed25519 / Ed448)",
       "EdDSA relies on elliptic-curve discrete logs and is not post-quantum secure.",
       "Plan migration of signing and identity keys to ML-DSA or SLH-DSA (or composite ML-DSA during transition)."),
    _R("PQC004", "Finite-field Diffie-Hellman",
       "Classical Diffie-Hellman key establishment is broken by Shor's algorithm and recorded traffic can be "
       "decrypted later.",
       "Replace with hybrid or pure ML-KEM key establishment where the protocol supports it."),
    _R("PQC005", "X25519 / X448 key agreement",
       "X25519/X448 are elliptic-curve Diffie-Hellman and are not post-quantum secure on their own.",
       "Use the hybrid X25519MLKEM768 group (default in OpenSSL 3.5+, Go 1.24+, current browsers) instead of X25519 alone."),
    _R("PQC006", "DSA",
       "DSA signature generation is no longer approved (FIPS 186-5) and DSA is also quantum-vulnerable.",
       "Remove DSA keys and signatures; migrate to ML-DSA (or ECDSA/EdDSA only as a short-term step)."),
    _R("PQC008", "Legacy SSL/TLS protocol version",
       "SSL 2.0/3.0 and TLS 1.0/1.1 are obsolete and insecure today, independent of quantum risk. US federal "
       "policy requires TLS 1.3 support by 2 Jan 2030 (OMB M-26-15).",
       "Disable these versions; require TLS 1.2 minimum and enable TLS 1.3, which is needed for hybrid PQ key exchange."),
    _R("PQC009", "Undersized key or weak curve",
       "RSA/DSA/DH keys below 2048 bits and curves below 224 bits are disallowed today, before any quantum threat.",
       "Replace the key now. For new keys go straight to a post-quantum or hybrid scheme where supported."),
    _R("PQC010", "NIST post-quantum algorithm (ML-KEM / ML-DSA / SLH-DSA / LMS / XMSS)",
       "A FIPS 203/204/205 or SP 800-208 algorithm is referenced. This is positive inventory; the parameter set "
       "decides compliance (CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87).",
       "Verify the parameter set, library provenance and version, and correct protocol integration."),
    _R("PQC011", "Symmetric cipher",
       "Symmetric ciphers are only weakened by Grover's algorithm. AES-256 is the long-term choice; CNSA 2.0 "
       "requires AES-256.",
       "Prefer AES-256 (GCM) or ChaCha20-Poly1305 with correct nonce handling."),
    _R("PQC012", "Legacy hash (MD5 / SHA-1)",
       "MD5 and SHA-1 have practical collision attacks and are disallowed for signatures. Non-security uses "
       "(checksums, cache keys) may be acceptable.",
       "Use SHA-256/384 (SHA-384/512 for CNSA 2.0) for any security purpose; mark non-security uses explicitly "
       "(e.g. usedforsecurity=False)."),
    _R("PQC013", "Private key material in repository",
       "A private key appears to be stored in the repository. QSCS never prints key contents.",
       "Treat as a potential secret exposure: remove it, purge history, and rotate/revoke the key."),
    _R("PQC014", "Hybrid post-quantum mechanism",
       "A hybrid classical+ML-KEM key exchange or composite signature is in use. This is the recommended transition "
       "state under NIST/OMB guidance (positive inventory).",
       "Keep it enabled. Check the parameter set against your profile (CNSA 2.0 expects ML-KEM-1024)."),
    _R("PQC015", "Obsolete pre-standard PQC name (Kyber / Dilithium / SPHINCS+ / Kyber drafts)",
       "Pre-standard draft algorithms and codepoints (for example X25519Kyber768Draft00) are not interoperable with "
       "the final FIPS 203/204/205 standards and are being removed from browsers and libraries.",
       "Migrate to ML-KEM / ML-DSA / SLH-DSA and the final IANA codepoints (X25519MLKEM768)."),
    _R("PQC016", "Post-quantum key exchange disabled or not enabled",
       "The configuration pins classical-only key-exchange groups or a classical-only TLS policy. With OpenSSL 3.5+, "
       "an explicit group list replaces the default that leads with X25519MLKEM768, so this actively turns PQ off.",
       "Add X25519MLKEM768 first in the group list (or remove the override), or select a PQ TLS policy."),
    _R("PQC017", "TLS 1.3 not enabled",
       "Hybrid post-quantum key exchange requires TLS 1.3. A TLS 1.2 maximum or a protocol list without TLS 1.3 "
       "blocks PQ migration; OMB M-26-15 requires TLS 1.3 by 2 Jan 2030.",
       "Enable TLS 1.3."),
    _R("PQC018", "Broken symmetric cipher or mode (DES / 3DES / RC4 / RC2 / Blowfish / ECB / NULL)",
       "These ciphers or modes are insecure today, independent of quantum risk.",
       "Replace with AES-GCM or ChaCha20-Poly1305."),
    _R("PQC020", "Pre-standard post-quantum algorithm (FN-DSA / HQC)",
       "FN-DSA (FIPS 206) and HQC are selected by NIST but their standards are not final; implementations may change.",
       "Use only for experimentation until the final standard is published; track parameter changes."),
    _R("DEP001", "Cryptographic library dependency",
       "A cryptographic library is declared. Presence is inventory, not proof of use.",
       "Confirm the version and which algorithms the application invokes."),
    _R("DEP002", "Library version cannot do post-quantum cryptography",
       "The declared version is below the first release with native ML-KEM/ML-DSA or hybrid TLS support.",
       "Upgrade to at least the listed minimum version before planning PQ migration."),
    _R("DEP003", "Language runtime cannot do post-quantum cryptography",
       "The targeted runtime version predates native ML-KEM/hybrid TLS (for example Go < 1.24, .NET < 10, JDK < 24).",
       "Plan a runtime upgrade; it is a prerequisite for native PQ support."),
    _R("DEP004", "Library without post-quantum support",
       "This library implements only classical public-key algorithms and has no post-quantum roadmap in its "
       "released versions.",
       "Plan a replacement or wrapper that can use ML-KEM/ML-DSA (for example the platform crypto library)."),
]}

RETIRED = {"PQC007": "TLS cipher configuration (merged into algorithm rules in 1.0.0)"}
