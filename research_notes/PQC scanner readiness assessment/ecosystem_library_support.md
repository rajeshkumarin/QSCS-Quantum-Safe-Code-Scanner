# PQC Ecosystem and Library Support (as of 10 Dec 2026): identifiers and minimum versions for a source-code scanner

Method note: 19 search/fetch calls. Items marked **[verified]** were confirmed against a primary source fetched or quoted this session. Items marked **[known, not re-fetched]** come from well-established prior knowledge with the canonical primary URL given. The scanner team should spot-check those before hard-coding them. Items marked **[UNCONFIRMED]** need checking.

---

## 1. Hybrid TLS key exchange: identifiers, IETF status, adoption, browser defaults

### Takeaway
X25519MLKEM768 (0x11EC / 4588) is the de-facto standard hybrid TLS 1.3 group. It is on by default in Chrome, Edge, Firefox, Apple OS 26, OpenSSL 3.5+, Go 1.24+, and JDK 27 (backported to JDK 25). Datatracker reports draft-ietf-tls-ecdhe-mlkem as published RFC 10024, but I could not confirm that number on rfc-editor.org. By the end of 2025 more than half of human HTTPS traffic to Cloudflare was PQ-protected.

### Cited Findings
**Identifiers a scanner should match (TLS supported_groups):**

| Name in code/config | Codepoint | Class | Notes |
|---|---|---|---|
| `X25519MLKEM768` | 0x11EC (4588) | hybrid | client share 1216 bytes (1184 ML-KEM + 32 X25519); 64-byte shared secret — [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem) **[verified]** |
| `SecP256r1MLKEM768` | 0x11EB (4587) | hybrid | same draft; codepoint **[known, not re-fetched]** — [IANA TLS params](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) |
| `SecP384r1MLKEM1024` | 0x11ED (4589) | hybrid | same draft; codepoint **[known, not re-fetched]** — IANA as above |
| `MLKEM512` / `MLKEM768` / `MLKEM1024` | 0x0200 / 0x0201 / 0x0202 | pure PQC | draft-ietf-tls-mlkem **[known, not re-fetched]** — [datatracker](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) |
| `X25519Kyber768Draft00` (a.k.a. `x25519_kyber768`, Firefox `xyber768d00`) | 0x6399 (25497) | obsolete pre-standard hybrid (Kyber round 3) | treat as "legacy PQ draft – migrate"; Firefox 132 replaced xyber768d00 with mlkem768x25519 — [Bugzilla 1918484](https://bugzilla.mozilla.org/show_bug.cgi?id=1918484) **[verified]**; codepoint **[known, not re-fetched]** |
| `X448MLKEM1024` | OpenSSL-specific / non-IANA-final **[UNCONFIRMED codepoint]** | hybrid | present in OpenSSL; FIPS provider advertises it `fips=no` (3.6.5, 29 Sep 2026) — [OpenSSL 3.6 notes](https://openssl-library.org/news/openssl-3.6-notes/) **[verified]** |

**IETF status:**
- draft-ietf-tls-ecdhe-mlkem went through -03 (Nov 2025), -04 (Feb 2026) and -05 (May 2026). The Datatracker page for -05 reads "Became RFC 10024 (Proposed Standard)" — [datatracker -05](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/05/) **[verified on datatracker; RFC Editor page not checked]**.
- draft-ietf-tls-hybrid-design is the framework for concatenating hybrid key shares. JEP 527 says the IETF TLS WG "has developed a framework" for this — [JEP 527](https://openjdk.org/jeps/527). Its own RFC status is **[UNCONFIRMED]**.
- draft-ietf-tls-mlkem (pure ML-KEM) RFC status as of Dec 2026: **[UNCONFIRMED]**.

**Adoption (Cloudflare Radar):**
- 2025 Year in Review (published 15 Dec 2025, data from 1 Jan to 2 Dec 2025): 52% of human HTTPS traffic was PQ-encrypted — [Cloudflare blog](https://blog.cloudflare.com/radar-2025-year-in-review/). The share was about 29% in January 2025 — [BetaNews](https://betanews.com/2025/12/16/cloudflare-report-shows-how-ai-bots-encryption-and-growing-attacks-shaped-the-internet-in-2025/). The rise is attributed partly to iOS 26 turning hybrid TLS on by default — [SiliconANGLE](https://siliconangle.com/2025/12/15/cloudflare-ai-bots-post-quantum-adoption-ddos-campaigns-defined-2025-internet-trends/).
- 27 Feb 2026: Radar added a Post-Quantum page. It shows the share of origins supporting X25519MLKEM768 (from daily TLS 1.3 scans), a host test tool, and API endpoints such as `/post_quantum/tls/support` — [Cloudflare changelog](https://developers.cloudflare.com/changelog/post/2026-02-27-radar-pq-key-transparency/).
- Mozilla reports that 52% of Firefox TLS handshakes are PQ-protected — [Mozilla blog](https://blog.mozilla.org/en/mozilla/post-quantum-transition/).

**Browser and OS defaults:**
- Firefox: `security.tls.enable_kyber=true` by default on desktop from Firefox 132 — [Bugzilla 1919097](https://bugzilla.mozilla.org/show_bug.cgi?id=1919097). HTTP/3 (`network.http.http3.enable_kyber`) is on by default from about 135/136 — [Bugzilla 1941041](https://bugzilla.mozilla.org/show_bug.cgi?id=1941041). The enterprise policy is `PostQuantumKeyAgreementEnabled` — [Firefox admin docs](https://firefox-admin-docs.mozilla.org/reference/policies/postquantumkeyagreementenabled/). The ML-KEM share for WebRTC DTLS stopped being sent by default in 146 builds — [Bugzilla 2047968](https://bugzilla.mozilla.org/show_bug.cgi?id=2047968).
- Chrome: X25519Kyber768 shipped in Chrome 124 on desktop — [blink-dev Intent to Ship](https://groups.google.com/a/chromium.org/g/blink-dev/c/6xfaov3Z4yo). The switch to X25519MLKEM768 in Chrome 131 is **[known, not re-fetched]** — [Chromium blog / security.googleblog.com](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html). Edge follows Chromium **[inferred]**.
- Apple: in iOS/iPadOS/macOS/tvOS/watchOS 26, "URLSession and Network framework… enable [quantum-secure TLS] by default for all systems, services and apps that use them" — [Apple Platform Security](https://support.apple.com/guide/security/secc7c82e533/web) **[verified]**. That Apple page does not name X25519MLKEM768. A June 2025 NIST pqc-forum post said the ClientHello would carry X25519MLKEM768 key shares — [pqc-forum](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/E9daYYNVihM) (secondhand).

### Inferences
- Scanner rule: any `*MLKEM*` / `*mlkem*` group name means hybrid or PQC. `Kyber`, `kyber768`, `X25519Kyber768Draft00` or `0x6399` means a deprecated draft, which should be flagged for migration. A config that pins groups to only `X25519`, `P-256`/`prime256v1`/`secp256r1`, `P-384`, or `ffdhe*` means classical, and it suppresses the library's PQ default.
- Explicit group pinning is the main way modern stacks become "classical" again, so config scanning matters as much as version scanning.

### Gaps
- I did not confirm the RFC 10024 number on rfc-editor.org. I also did not confirm the RFC status of draft-ietf-tls-mlkem or draft-ietf-tls-hybrid-design.
- I did not obtain a Dec 2026 Cloudflare Radar global figure. Check radar.cloudflare.com/post-quantum live.
- I did not re-verify Safari's identifier or the exact Chrome/Edge versions this session.

---

## 2. TLS libraries: OpenSSL, BoringSSL, AWS-LC/s2n, wolfSSL, liboqs/oqs-provider, rustls, ring, Bouncy Castle

### Takeaway
OpenSSL 3.5.0 (8 Apr 2025, LTS) is the minimum OpenSSL for native ML-KEM, ML-DSA and SLH-DSA, and its default keyshares are `X25519MLKEM768` and `X25519`. Any OpenSSL 1.1.1, 3.0, 3.1, 3.2, 3.3 or 3.4 cannot do native PQC (3.0 to 3.4 can only do it with oqs-provider). rustls has X25519MLKEM768 with aws-lc-rs. ring has no ML-KEM support.

### Cited Findings
- **OpenSSL 3.5.0 [8 Apr 2025]:** "Support for PQC algorithms (ML-KEM, ML-DSA and SLH-DSA)". The default supported-groups list was changed "to include and prefer hybrid PQC KEM groups", and the default keyshares became "X25519MLKEM768 and X25519" — [OpenSSL 3.5 notes](https://openssl-library.org/news/openssl-3.5-notes/) **[verified]**.
- **OpenSSL 3.6.0 [1 Oct 2025]:** added LMS signature verification (SP 800-208) in both the default and FIPS providers. 3.6.5 (29 Sep 2026) added a FIPS indicator, and X448MLKEM1024 is `fips=no` — [OpenSSL 3.6 notes](https://openssl-library.org/news/openssl-3.6-notes/) **[verified]**.
- **OpenSSL 4.0 / 4.1:** these exist (the 3.6 notes page links "Vulnerabilities 4.0" and "Vulnerabilities 4.1"), but the 4.0 notes URL returned 404, so their contents are **[UNCONFIRMED]** — [OpenSSL 3.6 notes](https://openssl-library.org/news/openssl-3.6-notes/).
- **OpenSSL config and API identifiers [known, not re-fetched]:** `openssl.cnf` `[system_default_sect] Groups = X25519MLKEM768:X25519:...`; `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")`; `openssl s_client -groups X25519MLKEM768`; `EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL)`; `EVP_PKEY_encapsulate`; `openssl genpkey -algorithm ML-DSA-65`; algorithm names `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH-DSA-SHA2-128s` … `SLH-DSA-SHAKE-256f`. Source: [OpenSSL 3.5 man pages](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/).
- **nginx:** `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` (works when nginx is linked to OpenSSL ≥3.5, AWS-LC or BoringSSL). Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519`. HAProxy: `curves X25519MLKEM768:X25519` **[known, not re-fetched]**.
- **Bouncy Castle (Java):** 1.79 (Oct 2024) added ML-KEM, ML-DSA and SLH-DSA OIDs, the provider and the lightweight API. 1.80 (Jan 2025) changed private-key encodings and added keytool compatibility. 1.81 (Jun 2025) added ML-KEM-only and hybrid ML-KEM/classical TLS in BCJSSE. BC C# .NET 2.6.1 had ML-KEM-only TLS, with hybrid still in progress — [BC 1.79](https://bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79/), [BC 1.80](https://www.bouncycastle.org/resources/pqc-and-lightweight-cryptography-updates-bouncy-castle-1-80-java/), [BC 1.81](https://www.bouncycastle.org/resources/bouncy-castle-releases-java-1-81-and-c-net-2-6-1/) **[verified]**. The LTS line (2.73.x) carries ML-KEM and hybrid TLS — [BC LTS 2.73.8](https://www.bouncycastle.org/resources/new-release-bouncy-castle-java-lts-2-73-8/).
- **rustls:** X25519MLKEM768 "is available when using the aws-lc-rs provider". Standalone `MLKEM768` "is not currently enabled by default out of conservatism" (docs for 0.23.48) — [rustls defaults manual](https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs) **[verified]**. The `rustls-post-quantum` crate's functionality moved into core rustls in 0.23.22, and the `prefer-post-quantum` feature controls whether ML-KEM is ranked first — [rustls-post-quantum docs](https://docs.rs/rustls-post-quantum). A third-party report says rustls 0.23.44 turned on ML-DSA certificate verification by default with aws-lc-rs — [hwbusters](https://hwbusters.com/news/rustls-turns-on-post-quantum-ml-dsa-certificates-by-default-and-the-web-pki-still-cant-use-them/) (secondary).
- **AWS:** AWS KMS, ACM and Secrets Manager endpoints support ML-KEM hybrid TLS — [AWS Security Blog](https://aws.amazon.com/blogs/security/ml-kem-post-quantum-tls-now-supported-in-aws-kms-acm-and-secrets-manager). AWS-LC and s2n-tls are the underlying libraries. Their exact minimum versions are **[UNCONFIRMED]**.
- **BoringSSL** (`SSL_GROUP_X25519_MLKEM768`, Chrome's stack), **wolfSSL** (5.7.x ML-KEM, `WOLFSSL_ML_KEM`), **liboqs ≥0.10 / oqs-provider ≥0.6** (OpenSSL 3.x provider exposing `X25519MLKEM768`, `mlkem768`, `mldsa65`, etc.) and **ring** (no ML-KEM/ML-DSA): all **[known, not re-fetched]**. Version floors should be checked against the projects' changelogs.

### Inferences
- For dependency scanning, `openssl < 3.5.0` (system, Docker base image, `cryptography` wheel, Node, Python ssl) means no native PQC. The presence of `oqs-provider` or `liboqs` is a PQC-ready signal.
- In Rust, `rustls` with the `ring` provider means classical. `rustls` ≥0.23.22 with `aws-lc-rs` means hybrid-capable. Whether 0.23.x enables X25519MLKEM768 in the default group list without `prefer-post-quantum` is not settled: the docs text is ambiguous and should be treated as "available, maybe not first".

### Gaps
- I could not fetch the OpenSSL 4.0 release notes (404).
- Exact BoringSSL, AWS-LC, s2n-tls, wolfSSL and liboqs/oqs-provider minimum versions were not verified this session.
- No official rustls CHANGELOG entry confirms which version made X25519MLKEM768 default or preferred.

---

## 3. Language runtimes and APIs

### Takeaway
PQC is built into the standard libraries of Go (1.24+), Java (24+ for primitives, 27 and 25u for hybrid TLS), .NET 10, Node.js (24.7+ / OpenSSL 3.5), Python `cryptography` (48+ with OpenSSL 3.5) and Apple CryptoKit (OS 26). Each exposes distinct API names that a scanner can match.

### Cited Findings
**Go**
- Go 1.24 (Feb 2025) added `crypto/mlkem` (`mlkem.GenerateKey768`, `GenerateKey1024`, `DecapsulationKey768`, `EncapsulationKey768.Encapsulate()`), and `crypto/tls` enabled `X25519MLKEM768` by default (`tls.X25519MLKEM768` CurveID; GODEBUG `tlsmlkem=0` disables it) — [Go 1.24 notes](https://go.dev/doc/go1.24) **[known, not re-fetched]**. Go 1.23 had `x25519Kyber768Draft00` behind GODEBUG `tlskyber` **[known, not re-fetched]**.
- Go 1.26 changes **[verified]** — [Go 1.26 notes](https://go.dev/doc/go1.26):
  - "The hybrid `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` post-quantum key exchanges are now enabled by default". They can be disabled with `Config.CurvePreferences` or GODEBUG `tlssecpmlkem=0`.
  - New `crypto/hpke` package (RFC 9180, "including support for post-quantum hybrid KEMs").
  - New `crypto.Encapsulator` and `crypto.Decapsulator` interfaces, plus `DecapsulationKey768.Encapsulator()`.
  - New `crypto/mlkem/mlkemtest` package (`Encapsulate768`, `Encapsulate1024`).
  - About 18% faster ML-KEM.
  - No ML-DSA in the stdlib is mentioned.

**Java (OpenJDK)**
- JDK 24 (Mar 2025): JEP 496 (ML-KEM) and JEP 497 (ML-DSA). JCA names are `KeyPairGenerator.getInstance("ML-KEM")` / `"ML-KEM-768"`, `KEM.getInstance("ML-KEM")`, `KeyPairGenerator.getInstance("ML-DSA")` / `"ML-DSA-65"`, `Signature.getInstance("ML-DSA")`, and `NamedParameterSpec.ML_KEM_768` / `ML_DSA_65` — [JEP 496](https://openjdk.org/jeps/496), [JEP 497](https://openjdk.org/jeps/497) **[known, not re-fetched]**. JDK 25 LTS (Sep 2025) includes them.
- JEP 527 "Post-Quantum Hybrid Key Exchange for TLS 1.3" is Completed for JDK 27. SunJSSE adds `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Only X25519MLKEM768 is at the front of the default named groups, and clients send both X25519MLKEM768 and x25519 key shares. Pure ML-KEM is out of scope — [JEP 527](https://openjdk.org/jeps/527), [inside.java](https://inside.java/2026/02/17/tls-post-quantum-hybrid-key-exchange/), [release note JDK-8377391](https://bugs.openjdk.org/browse/JDK-8377391) **[verified]**. Oracle says JDK 27 GA is September 2026 and that the feature comes to JDK 25 with the October 2026 CPU — [Oracle Java blog](https://blogs.oracle.com/java/?p=379) (the backport version, e.g. 25.0.1/25.0.2, is **[UNCONFIRMED]**). The config property is `jdk.tls.namedGroups` **[known]**.

**.NET**
- .NET 10 (Nov 2025) adds `System.Security.Cryptography.MLKem`, `MLDsa`, `SlhDsa` and `CompositeMLDsa`, each with a static `IsSupported`. `MLDsa`, `SlhDsa` and `CompositeMLDsa` are `[Experimental("SYSLIB5006")]`. `MLKem` is not experimental as a type, but some of its methods are. On Linux these need OpenSSL 3.5+, on Windows they need CNG support, and macOS is not supported in .NET 10. CompositeMLDsa follows draft-08 at GA — [.NET 10 libraries what's new](https://learn.microsoft.com/dotnet/core/whats-new/dotnet-10/libraries), [.NET blog](https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/), [CompositeMLDsa breaking change](https://learn.microsoft.com/dotnet/core/compatibility/cryptography/10.0/composite-mldsa-draft-08), [Duende guide](https://duendesoftware.com/blog/20260514-post-quantum-cryptography-in-dotnet-10) **[verified]**. The API shape is `MLKem.GenerateKey(MLKemAlgorithm.MLKem768)`, `MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65)` [API docs](https://learn.microsoft.com/dotnet/api/system.security.cryptography.mlkem). Earlier previews existed as `net-9.0-pp`.

**Python (pyca/cryptography)**
- 47.0.0 (24 Apr 2026): ML-KEM and ML-DSA modules, but only on AWS-LC or BoringSSL builds, so they are not usable in standard wheels.
- 48.0.0: ML-KEM and ML-DSA on OpenSSL ≥3.5.0, so they are available in wheels.
- 49.0.0 (12 Jun 2026): ML-DSA X.509 certificate, CSR and CRL signing and verification, plus external-mu.
- Unreleased (50/51): `MLDSAMuHasher`, default X.509 verification of ML-DSA-44/65/87, and composite `MLDSA44Ed25519` key classes.
- SLH-DSA was not supported as of 48.
- Sources: [cryptography changelog](https://cryptography.io/en/latest/changelog), [48.0.0 announcement](https://www.mail-archive.com/cryptography-dev@python.org/msg00921.html), [Trail of Bits](https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/) **[verified]**. Module paths such as `cryptography.hazmat.primitives.asymmetric.mlkem` / `mldsa` (e.g. `MLKEM768PrivateKey`, `MLDSA65PrivateKey`) are **[UNCONFIRMED — check API docs]**.

**Node.js**
- ML-KEM in WebCrypto arrived in v24.7.0 (PR #59569) — [webcrypto.json v24.7.0](https://r2.nodejs.org/docs/v24.7.0/api/webcrypto.json) **[verified]**.
- `node:crypto` key types: `'ml-dsa-44'|'ml-dsa-65'|'ml-dsa-87'`, `'ml-kem-512'|'ml-kem-768'|'ml-kem-1024'`, and `'slh-dsa-*'`, all footnoted as requiring OpenSSL 3.5. APIs are `crypto.generateKeyPair('ml-kem-768')`, `crypto.encapsulate()` and `crypto.decapsulate()`. WebCrypto names are `'ML-DSA-44'` and `'ML-KEM-768'` — [Node crypto docs](https://nodejs.org/api/crypto.html), [Node webcrypto docs](https://nodejs.org/download/nightly/v28.0.0-nightly20261205c67d87c926/docs/api/webcrypto.md) **[verified for names]**.
- The exact version for ML-DSA in `node:crypto` (believed to be v24.6/24.7) and for `encapsulate` is **[UNCONFIRMED]**. A DEV post attributes both to v24.7.0 — [DEV](https://dev.to/zaheetdev/nodejs-v2470-released-post-quantum-cryptography-modern-webcrypto-and-more-1df9) (secondary). Node's TLS inherits OpenSSL 3.5's default `X25519MLKEM768` group once Node bundles OpenSSL 3.5 (Node 24.x / 25+) **[inferred]**.

**Apple CryptoKit**
- PQC support arrived in iOS/iPadOS/macOS/tvOS/watchOS 26: ML-KEM-768 and ML-KEM-1024 for KEM, and ML-DSA-65 and ML-DSA-87 for signatures — [Apple Platform Security](https://support.apple.com/guide/security/secc7c82e533/web) **[verified]**. Swift type names (`MLKEM768`, `MLKEM1024`, `MLDSA65`, `MLDSA87`, `XWingMLKEM768X25519` for HPKE) are **[known from WWDC25, not re-fetched]**.

**Others (not verified this session)**
- PHP openssl ext: no dedicated ML-KEM API is known. It relies on OpenSSL 3.5 via generic `openssl_pkey_new` **[UNCONFIRMED]**.
- Rust crates: `ml-kem`, `ml-dsa` (RustCrypto), `pqcrypto-mlkem`, `oqs`, `aws-lc-rs` (`aws_lc_rs::kem::ML_KEM_768`) **[known, not re-fetched]**.
- Android/Conscrypt: **[UNCONFIRMED]**.

### Inferences
Scanner API signatures that indicate PQC or hybrid use:
- Go: `crypto/mlkem`, `tls.X25519MLKEM768`, `tls.SecP256r1MLKEM768`, `crypto/hpke`.
- Java: `"ML-KEM"`, `"ML-DSA"`, `"SLH-DSA"`, `NamedParameterSpec.ML_*`, `jdk.tls.namedGroups=...MLKEM...`.
- .NET: `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa`, `SYSLIB5006`.
- Python: `hazmat...mlkem` / `mldsa`.
- Node: `'ml-kem-*'`, `'ml-dsa-*'`, `encapsulate(`.
- Swift: `MLKEM768`, `MLDSA65`.

Strong classical-only signals:
- Go `CurvePreferences` lists without MLKEM, or `GODEBUG=tlsmlkem=0`.
- Java `jdk.tls.namedGroups` without MLKEM.

### Gaps
- The JDK 25 backport build number is not confirmed.
- The exact Node.js versions for ML-DSA and `encapsulate` are not confirmed.
- The pyca module paths are not confirmed.
- I did not research PHP, Android/Conscrypt, Ruby, or Rust crate versions.

---

## 4. SSH (OpenSSH)

### Takeaway
OpenSSH 10.0 (9 Apr 2025) made `mlkem768x25519-sha256` the default key exchange. By late 2026 OpenSSH warns about non-PQ key exchange on both the client (10.1) and the server (10.5), and it supports the hybrid PQ signature `ssh-mldsa44-ed25519` (non-experimental from 10.6).

### Cited Findings
All from the [OpenSSH release notes](https://www.openssh.org/releasenotes.html) **[verified]** unless marked otherwise:
- 10.0 (2025-04-09): "the hybrid post-quantum algorithm mlkem768x25519-sha256 is now used by default for key agreement."
- 10.1 (2025-10-06): ssh(1) warns when a non-PQ key agreement is negotiated. The new option is `WarnWeakCrypto`.
- 10.3 (2026-04-02): sntrup761 keying performance improvements.
- 10.4 (2026-07-06): experimental composite ML-DSA-44 + Ed25519 signatures, not enabled by default.
- 10.5 (2026-08-11): sshd `WarnWeakCrypto`, on by default, logs clients that use non-PQ key agreement.
- 10.6 (2026-10-06): the hybrid `ssh-mldsa44-ed25519` signature algorithm is enabled. Keys from the experimental build must be regenerated.
- 10.6p2 (2026-11-05): `ssh-mldsa44-ed25519` is allowed as a CA signature algorithm.
- Earlier history **[known, not re-fetched; same release-notes page]**: 9.0 (2022-04-08) made `sntrup761x25519-sha512@openssh.com` the default. 9.9 (2024-09) added `mlkem768x25519-sha256`. 9.9 also added `sntrup761x25519-sha512` without the `@openssh.com` suffix.

Config forms a scanner should parse: `KexAlgorithms` in `sshd_config` / `ssh_config` (e.g. `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`), `HostKeyAlgorithms` / `PubkeyAcceptedAlgorithms` / `CASignatureAlgorithms` containing `ssh-mldsa44-ed25519`, and `WarnWeakCrypto`. libssh, Paramiko and Go x/crypto/ssh need separate checks.

### Inferences
- KexAlgorithms lists that contain only `curve25519-sha256`, `ecdh-sha2-nistp*` or `diffie-hellman-group*` mean classical. If the list contains `sntrup761x25519-sha512*` or `mlkem768x25519-sha256`, classify it as hybrid.
- OpenSSH < 9.0 cannot do PQ key exchange at all. OpenSSH < 10.6 cannot do PQ host or user signatures.

### Gaps
- I did not re-quote the 9.0 and 9.9 notes. Paramiko, libssh, Go x/crypto/ssh (`mlkem768x25519-sha256` support) and Dropbear were not researched.

---

## 5. PKI/certificates, JOSE/COSE, messaging protocols, service mesh, cloud KMS

### Takeaway
ML-DSA in X.509 is standardised as RFC 9881 (Oct 2025). JOSE/COSE ML-DSA `alg` names are `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, from a draft in the RFC Editor queue. Composite signatures are still drafts. Cloud KMS ML-DSA support is GA at AWS (Jun 2025) and Google (Jul 2026). WebPKI (CA/B Forum and public CAs) still does not issue PQ certificates.

### Cited Findings
- **RFC 9881** (Proposed Standard, Oct 2025): ML-DSA-44/65/87 in X.509 certificates and CRLs. Parameters MUST be absent, and the ctx is the empty string — [RFC Editor](https://www.rfc-editor.org/info/rfc9881) **[verified]**. OIDs are 2.16.840.1.101.3.4.3.17 / .18 / .19 (id-ml-dsa-44/65/87) **[known, not re-fetched]**.
- ML-KEM in X.509 (draft-ietf-lamps-kyber-certificates): RFC number **[UNCONFIRMED]**. OIDs are 2.16.840.1.101.3.4.4.1/.2/.3 **[known]**. SLH-DSA in X.509 is RFC 9909 **[UNCONFIRMED]**.
- **Composite ML-DSA:** .NET 10 implements draft-08 — [MS Learn](https://learn.microsoft.com/dotnet/core/compatibility/cryptography/10.0/composite-mldsa-draft-08). pyca is adding `MLDSA44Ed25519` — [cryptography changelog](https://cryptography.io/en/latest/changelog). OpenSSH has `ssh-mldsa44-ed25519` — [OpenSSH](https://www.openssh.org/releasenotes.html). The RFC status of draft-ietf-lamps-pq-composite-sigs is **[UNCONFIRMED]**.
- **JOSE/COSE (draft-ietf-cose-dilithium):** `alg` values are `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. Temporary IANA registrations ran from 2025-04-24 to 2026-04-24. The IANA action reached RFC-Ed-Ack on 2025-11-18 — [W3C webauthn list](https://lists.w3.org/Archives/Public/public-webauthn/2025Apr/0127.html), [datatracker history](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/history/) **[verified]**. COSE alg integers (-48/-49/-50) are **[known, not re-fetched]**. JOSE composite drafts are at draft-prabel-jose-pq-composite-sigs — [draft](https://www.ietf.org/archive/id/draft-prabel-jose-pq-composite-sigs-00.html).
- **AWS KMS:** ML-DSA since June 2025. Key specs are `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87`, and the SigningAlgorithm is `ML_DSA_SHAKE_256` (FIPS 140-3 L3 HSMs) — [AWS What's New](https://aws.amazon.com/about-aws/whats-new/2025/06/aws-kms-post-quantum-ml-dsa-digital-signatures) **[verified]**. KMS, ACM and Secrets Manager support ML-KEM hybrid TLS endpoints — [AWS Security Blog](https://aws.amazon.com/blogs/security/ml-kem-post-quantum-tls-now-supported-in-aws-kms-acm-and-secrets-manager). CloudHSM ML-DSA is in preview — [AWS PQC](https://aws.amazon.com/security/post-quantum-cryptography/).
- **Google Cloud KMS:** GA in July 2026 for ML-DSA-44/65/87, SLH-DSA-SHA2-128s and ML-KEM. ML-KEM had been in preview since October 2025 — [Google Cloud blog](https://cloud.google.com/blog/products/identity-security/future-proofing-data-integrity-quantum-safe-digital-signatures-in-cloud-kms), [SecurityBrief](https://securitybrief.co.uk/story/google-brings-quantum-safe-signatures-to-cloud-kms). Algorithm enums (e.g. `PQ_SIGN_ML_DSA_65`) are **[UNCONFIRMED]**.
- **Messaging:** Signal PQXDH (2023) and SPQR/Triple Ratchet (2025), Apple iMessage PQ3 (iOS 17.4, 2024): **[known, not re-fetched]** — [Signal PQXDH spec](https://signal.org/docs/specifications/pqxdh/), [Apple Security Research PQ3](https://security.apple.com/blog/imessage-pq3/).

### Inferences
- Certificate and keystore scanning should treat OIDs 2.16.840.1.101.3.4.3.17–.19 (ML-DSA), 2.16.840.1.101.3.4.3.20–.31 (SLH-DSA) and 2.16.840.1.101.3.4.4.1–.3 (ML-KEM) as PQC. JOSE headers with `"alg":"ML-DSA-*"` are PQC. Classical JWT algs are `RS*`, `PS*`, `ES*` and `EdDSA`.
- Most production TLS server certificates will remain classical (RSA/ECDSA) in Dec 2026 even on "PQC-ready" stacks. A scanner should therefore classify "hybrid KEX + classical auth" separately from full PQC.

### Gaps
- CA/Browser Forum ballots on PQ certificates and Let's Encrypt PQ plans: not researched. No PQ WebPKI issuance is known.
- Azure Key Vault / Managed HSM PQC status: no results found.
- Kubernetes, Istio and Envoy: not researched. They inherit Go (k8s, Istio control plane) and BoringSSL (Envoy) defaults, so a Go ≥1.24 build implies X25519MLKEM768 **[inferred, unverified]**.
- The RFC numbers for ML-KEM and SLH-DSA certificates and for composite signatures were not confirmed.

---

## 6. Minimum versions table (for dependency flagging)

### Takeaway
The table below gives the minimum version each ecosystem needs for ML-KEM, hybrid TLS and ML-DSA. Anything below the listed floor should be flagged as "cannot do PQC (natively)".

### Cited Findings
| Ecosystem | ML-KEM | Hybrid TLS (X25519MLKEM768) | ML-DSA | Source / confidence |
|---|---|---|---|---|
| OpenSSL | 3.5.0 (8 Apr 2025) | 3.5.0, default keyshare | 3.5.0 (SLH-DSA too) | [OpenSSL 3.5](https://openssl-library.org/news/openssl-3.5-notes/) verified |
| OpenSSL + oqs-provider | 3.0+ with oqs-provider | yes | yes | known, not re-fetched |
| Go | 1.24 (`crypto/mlkem`) | 1.24 default; 1.26 adds SecP256r1MLKEM768/SecP384r1MLKEM1024 default | not in stdlib | [Go 1.26](https://go.dev/doc/go1.26) verified; 1.24 known |
| Java (OpenJDK) | 24 (JEP 496); LTS 25 | 27 (JEP 527, default); 25 via Oct 2026 CPU | 24 (JEP 497); LTS 25 | [JEP 527](https://openjdk.org/jeps/527) verified; 496/497 known |
| Bouncy Castle Java | 1.79 | 1.81 (BCJSSE) | 1.79 | [BC](https://www.bouncycastle.org/resources/bouncy-castle-releases-java-1-81-and-c-net-2-6-1/) verified |
| .NET | 10 (+OpenSSL 3.5 on Linux / Windows CNG; no macOS) | via OS TLS stack (SChannel/OpenSSL) **[UNCONFIRMED]** | 10 (Experimental SYSLIB5006) | [MS Learn](https://learn.microsoft.com/dotnet/core/whats-new/dotnet-10/libraries) verified |
| Python `cryptography` | 47.0.0 (AWS-LC/BoringSSL only); 48.0.0 with OpenSSL ≥3.5 wheels | n/a (Python `ssl` follows linked OpenSSL ≥3.5) | 48.0.0; X.509 in 49.0.0 | [changelog](https://cryptography.io/en/latest/changelog) verified |
| Node.js | 24.7.0 (WebCrypto); needs OpenSSL 3.5 | follows bundled OpenSSL ≥3.5 **[inferred]** | ~24.6/24.7 **[UNCONFIRMED]** | [Node docs](https://r2.nodejs.org/docs/v24.7.0/api/webcrypto.json) |
| rustls | n/a | 0.23.22+ with aws-lc-rs (`prefer-post-quantum` to rank first) | ML-DSA cert verification reported default in 0.23.44 (secondary) | [rustls docs](https://docs.rs/rustls-post-quantum) |
| ring | none | none | none | known |
| Apple (CryptoKit / URLSession) | OS 26 | OS 26, default | OS 26 (ML-DSA-65/87) | [Apple](https://support.apple.com/guide/security/secc7c82e533/web) verified |
| Firefox | n/a | 132 (TLS), ~135/136 (HTTP/3) | n/a | Bugzilla verified |
| Chrome/Edge | n/a | 124 (Kyber draft), 131 (ML-KEM) | n/a | known |
| OpenSSH | 9.9 (mlkem768x25519-sha256); 9.0 sntrup761 hybrid | 10.0 default | 10.6 (`ssh-mldsa44-ed25519` hybrid) | [OpenSSH](https://www.openssh.org/releasenotes.html) verified (10.x) |
| AWS KMS | TLS endpoints Apr 2025 | yes | Jun 2025 | AWS verified |
| Google Cloud KMS | GA Jul 2026 | — | GA Jul 2026 (+SLH-DSA-SHA2-128s) | Google verified |

### Inferences
- Floors below which a scanner can flag "cannot do PQC" with high confidence: OpenSSL <3.5, Go <1.24, JDK <24 (no primitives) and JDK <25-Oct-2026-CPU/27 (no hybrid TLS), .NET <10, pyca cryptography <48 (on OpenSSL wheels), Node <24.7, OpenSSH <9.0 (no PQ KEX), BC Java <1.79, Apple OS <26.

### Gaps
- The wolfSSL, BoringSSL, AWS-LC, s2n-tls, liboqs, PHP, Ruby, Android/Conscrypt, Azure, libssh and Paramiko rows still need primary-source verification.
