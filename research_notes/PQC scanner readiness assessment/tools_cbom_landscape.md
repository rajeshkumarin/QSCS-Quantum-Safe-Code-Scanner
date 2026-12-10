# Cryptographic inventory / PQC-readiness scanning tools and the CBOM standard (as of 10 Dec 2026)

Method note: web search plus primary-source checks. CycloneDX schema details were pulled directly from the official schema files (bom-1.6.schema.json, bom-1.7.schema.json, cryptography-defs.json on the CycloneDX/specification GitHub master branch, fetched 2026-12-10). Repo release dates and star counts come from the GitHub REST API, queried 2026-12-10. Vendor capability claims mostly come from vendor or vendor-adjacent pages and are marked as such.

## Q1. CBOM standard: CycloneDX 1.6/1.7 crypto model, ECMA-424, SPDX 3.0, OMB/CISA reporting

### Takeaway
CycloneDX is the de facto CBOM format. Version 1.6 (April 2024, ECMA-424 1st ed., June 2024) introduced `cryptoProperties`. Version 1.7 (21 Oct 2025) is additive and backward compatible: it adds an algorithm-family registry, an elliptic-curve registry, `key-wrap`, more protocol types and much richer certificate lifecycle fields. US federal policy has moved from a one-off inventory (M-23-02, 2022) to a continuously updated, automated inventory (OMB M-26-15, June 2026). For a new scanner, CycloneDX 1.6 and 1.7 CBOM output is table stakes. Emitting 1.7 with registry-valid `algorithmFamily` values would set it apart from most small tools, which still emit only 1.6.

### Cited Findings
**Release timeline and standardisation**
- CycloneDX v1.6 was released 9 Apr 2024 and introduced the Cryptography Bill of Materials (CBOM) and attestations — [OWASP blog](https://owasp.org/blog/2024/04/09/CycloneDX-v1.6-Released)
- ECMA-424 1st edition (June 2024) corresponds to CycloneDX 1.6 — [ECMA-424 1st ed. PDF](https://ecma-international.org/wp-content/uploads/ECMA-424_1st_edition_june_2024.pdf)
- CycloneDX v1.7 was announced 21 Oct 2025. It adds a "standardized list of cryptographic algorithm families" and a "comprehensive list of elliptic curves", both usable independently of CycloneDX. The announcement said 1.7 "is expected to be ratified as ECMA-424, 2nd Edition in December 2025" — [CycloneDX news](https://cyclonedx.org/news/cyclonedx-v1.7-released)
- The current CycloneDX JSON reference describes v1.7 as released "as ECMA-424 2nd Edition" — [CycloneDX docs](https://cyclonedx.org/docs/1.7/json/). I did not find an ECMA press release or a 2nd-edition PDF that confirms ratification. Treat ratification as likely but unverified.
- FOSSA reports that 1.7 is fully backward compatible with 1.4–1.6 — [FOSSA](https://fossa.com/blog/whats-new-cyclone-dx-1-7/). An IBM PKIC talk (Oct 2025) says 1.7 adds algorithm definitions to handle the problem of one algorithm having several names — [PKIC slides](https://pkic.org/events/2025/pqc-conference-kuala-lumpur-my/THU_B_0900_basil-hess_advancing-cryptographic-transparency-cbom-standardization-in-cyclonedx_merged.pdf)

**CycloneDX 1.7 `cryptoProperties` model (from the official schema)** — [bom-1.7.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json)
- The component `type` is `cryptographic-asset`. `cryptoProperties` has the keys `assetType`, `algorithmProperties`, `certificateProperties`, `relatedCryptoMaterialProperties`, `protocolProperties` and `oid` ("The object identifier (OID) of the cryptographic asset").
- `assetType` enum: `algorithm`, `certificate`, `protocol`, `related-crypto-material`.
- `algorithmProperties`:
  - `primitive` enum: drbg, mac, block-cipher, stream-cipher, signature, hash, pke, xof, kdf, key-agree, kem, ae, combiner, key-wrap (new in 1.7), other, unknown.
  - `algorithmFamily`: new in 1.7. It must be a family identifier from the cryptography registry.
  - `parameterSetIdentifier`: string, for example "128" in AES128.
  - `curve` is deprecated in 1.7 in favour of the new `ellipticCurve`, which must reference the registry.
  - `executionEnvironment`: software-plain-ram, software-encrypted-ram, software-tee, hardware, other, unknown.
  - `implementationPlatform`: generic, x86_32/64, armv7-a/m, armv8-a/m, armv9-a/m, s390x, ppc64, ppc64le, and others.
  - `certificationLevel`: none, the FIPS 140-1/2/3 levels L1–L4, and CC EAL1–7+.
  - `mode`: cbc, ecb, ccm, gcm, cfb, ofb, ctr, other, unknown.
  - `padding`: pkcs5, pkcs7, pkcs1v15, oaep, raw, other, unknown.
  - `cryptoFunctions`: generate, keygen, encrypt, decrypt, digest, tag, keyderive, sign, verify, encapsulate, decapsulate, other, unknown.
  - `classicalSecurityLevel`: integer, in bits.
  - `nistQuantumSecurityLevel`: integer 0–6, where 0 means no NIST PQC category is met (range confirmed in the 1.6 schema).
- `certificateProperties`: 1.6 had subjectName, issuerName, notValidBefore, notValidAfter, signatureAlgorithmRef, subjectPublicKeyRef, certificateFormat and certificateExtension. 1.7 adds serialNumber, certificateFileExtension, fingerprint, certificateState, creation/activation/deactivation/revocation/destruction dates, certificateExtensions and relatedCryptographicAssets. This is from a diff of the 1.6 and 1.7 schemas.
- `relatedCryptoMaterialProperties.type` enum: private-key, public-key, secret-key, key, ciphertext, signature, digest, initialization-vector, nonce, seed, salt, shared-secret, tag, additional-data, password, credential, token, other, unknown. Other fields: id, state (pre-activation, active, suspended, deactivated, compromised, destroyed), algorithmRef, creation/activation/update/expiration dates, value, size, format, securedBy. 1.7 adds fingerprint and relatedCryptographicAssets.
- `protocolProperties.type` enum: tls, ssh, ipsec, ike, sstp, wpa, plus dtls, quic, eap-aka, eap-aka-prime, prins and 5g-aka (all new in 1.7). Other fields: version, cipherSuites[], ikev2TransformTypes and cryptoRefArray.
- The cryptography registry (`cryptography-defs.json`, lastUpdated 2026-02-24) lists 104 algorithm families and 15 elliptic-curve families/namespaces. Each family carries naming patterns such as `RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]` with a primitive. Families include ML-KEM, ML-DSA, Composite-ML-DSA, SLH-DSA, Falcon, XMSS, LMS, HQC, FrodoKEM, Classic-McEliece and BIKE, alongside classical, SM and GOST families — [cryptography-defs.json](https://raw.githubusercontent.com/CycloneDX/specification/master/schema/cryptography-defs.json)
- The CBOM Authoritative Guide (2nd edition, for 1.7) is a 40-page PDF. Its text could not be extracted for this note — [CBOM guide](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf)

**US government inventory reporting**
- OMB M-23-02 (Nov 2022) requires agencies to inventory active cryptographic systems and to report quantum-vulnerable systems to ONCD and CISA. Section II lists nine data items per system — [M-23-02](https://bidenwhitehouse.archives.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf)
- CISA's Sept 2024 "Strategy for Migrating to Automated PQC Discovery and Inventory Tools" covers automated cryptography discovery and inventory (ACDI) tools and integration with the CDM program. It notes that most of the nine M-23-02 items cannot be collected by currently available automated tools — [CISA strategy PDF](https://cisa.gov/sites/default/files/2024-09/Strategy-for-Migrating-to-Automated-PQC-Discovery-and-Inventory-Tools.pdf). The PDF was not read directly; this comes from the search summary.
- OMB M-26-15, "Execution of the Migration to Post-Quantum Cryptography", was issued June 2026. It treats a continuously updated, automated cryptographic inventory as the foundation of migration and requires migration plans within 120 days — [M-26-15 PDF](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf); [Zscaler summary](https://www.zscaler.com/blogs/product-insights/what-omb-memorandum-m-26-15-requires-your-agency-pqc-migration-plan); [PostQuantum.com](https://postquantum.com/security-pqc/omb-m-26-15-pqc-migration/). Secondary sources disagree on the EO number (14409 vs 14412) and on deadline dates. One source says the memo explicitly calls for a central CBOM. That claim is unverified against the PDF text.
- The CycloneDX CBOM announcement links CBOM to the M-23-02 inventory use case — [OWASP 2023 blog](https://owasp.org/blog/2023/10/03/CycloneDX-Cryptography-CBOM.html)
- Counterpoint: ISARA argues that layering CBOMs on top of discovery tools can add complexity and cost — [ISARA blog](https://isara.com/blog-posts/beyond-the-cbom-hype-setting-the-record-straight.html)

### Inferences
- The 1.7 additions (`algorithmFamily`, `ellipticCurve`, cert lifecycle, `key-wrap`, QUIC/DTLS) line up directly with what a repo scanner can see: certificate files, key files, TLS configs and library calls. Emitting them is cheap and would improve on the many small tools that emit only 1.6. Offer 1.6 as a fallback because downstream consumers such as Dependency-Track may lag.
- Normalising detected algorithm names to registry family patterns is the 1.7-native fix for the naming problem ("RSA/ECB/PKCS1Padding" vs "RSAES-PKCS1"). It is a good precision and deduplication feature.
- Federal buyers need continuous, automated inventory (M-26-15), so CI-friendly, deterministic and diffable CBOM output matters more than a one-shot report.

### Gaps
- SPDX 3.0 cryptography support: I found no source describing a crypto profile or crypto fields in SPDX 3.0. As far as I could find, SPDX has no CBOM-equivalent. This is unverified and needs a direct check of spdx.github.io/spdx-spec.
- ECMA-424 2nd edition: ratification (Dec 2025) is asserted by CycloneDX docs but not confirmed by an ECMA source.
- I did not read the exact M-26-15 text on CBOM or format requirements.
- CycloneDX "1.8" status as of Dec 2026 is unknown. Nothing turned up.

## Q2. Open-source tools

### Takeaway
The PQCA/Linux Foundation CBOMkit family is the reference open-source stack. Its components are sonar-cryptography (the AST rule engine for Java, Python and Go), cbomkit (the service), cbomkit-theia (containers and filesystems: certs, keys, OpenSSL config, java.security) and cbomkit-action (CI). All of them shipped releases this week. CodeQL has an experimental, data-flow-based "quantum" crypto model for Java/JCA and C++/OpenSSL. cdxgen offers a `cbom` command. Semgrep has no dedicated PQC ruleset. A long tail of small 2025–2026 PyPI, Go, Rust and .NET scanners already advertise "CBOM + SARIF + GitHub Action", so that combination alone does not differentiate.

### Cited Findings
**CBOMkit family (IBM donated it to the Linux Foundation PQCA; it now lives in the github.com/cbomkit org)**
- IBM donated the CBOM toolset to the Linux Foundation — [IBM Research blog](https://researcher.ibm.com/blog/cryptographic-cbom-linux-foundation); CBOMkit overview — [IBM Research](https://researcher.ibm.com/blog/quantum-safe-cbomkit)
- sonar-cryptography: latest release 1.8.0, published 2026-12-08; 111 stars — [GitHub API / releases](https://github.com/cbomkit/sonar-cryptography/releases). Language and library coverage:
  - Java: JCA and BouncyCastle lightweight API, both claimed at 100%.
  - Python: pyca/cryptography, 100%.
  - Go: the stdlib `crypto` package (except crypto/x509) and partial `golang.org/x/crypto` (hkdf, pbkdf2, sha3).
  - C#: `System.Security.Cryptography`, "not yet meant for production".
  - Java and Python ride on the SonarQube analyzers (AST-level rules) and Go uses SonarGo. The C# engine uses an ANTLR grammar with intra-file value tracking (literals, single-assignment locals, constants) and no cross-file resolution. Output is a CycloneDX `cbom.json` with evidence and occurrence locations, using spec 1.6 in its example. The compatibility table lists plugin 1.8.0 for SonarQube 26.1+ — [README](https://github.com/cbomkit/sonar-cryptography)
- sonar-cryptography 1.6.1 notes cut multi-GB heap use on large projects "by orders of magnitude". The 1.6.0 notes say C# was pulled before release — [releases](https://github.com/cbomkit/sonar-cryptography/releases). This points to real performance and scalability pain on large repos.
- cbomkit (service and UI): latest release 2.5.0, 2026-12-08, 196 stars — [GitHub](https://github.com/cbomkit/cbomkit). It scans Git repos for crypto invocations and produces a CBOM — [IBM Research](https://researcher.ibm.com/blog/quantum-safe-cbomkit)
- cbomkit-theia: latest release v1.3.0, 2026-12-09, 53 stars — [GitHub](https://github.com/cbomkit/cbomkit-theia). It scans directories and container images (Docker/OCI archives and dirs, registries, Singularity). Its plugins are:
  - `certificates`: X.509 signature algorithm and public key.
  - `secrets`: Gitleaks rules.
  - `opensslconf`: TLS versions and cipher suites.
  - `javasecurity`: checks a supplied CBOM against JDK `java.security` restrictions.
  - Output defaults to CycloneDX 1.7, with `--spec-version 1.6` available. `--bom` enriches an existing CBOM.
- cbomkit-action (GitHub Action): 22 stars, pushed 2026-12-09 — [github.com/cbomkit](https://github.com/cbomkit)

**CodeQL**
- 2023: GitHub, Microsoft and Santander used custom CodeQL queries to build an open crypto abstraction model and generate CBOMs across thousands of repos — [GitHub blog](https://github.blog/security/vulnerability-research/addressing-post-quantum-cryptography-with-codeql/)
- 2025–2026: `github/codeql` contains a shared, language-independent crypto model (`shared/quantum`) with language-specific models. Java has `java/ql/src/experimental/quantum/` with `PrintCBOMGraph.ql` and an `InventorySlices/` set of 14 queries, including KnownAsymmetricAlgorithm, KnownCipherAlgorithm, KnownEllipticCurveAlgorithm, KnownHashingOperation, KnownKeyDerivationAlgorithm, LikelyCryptoAPIFunction and UnknownOperationAlgorithm. C++ has `PrintCBOMGraph.ql` (OpenSSL). The directories were not found for Python or Go. The last commit touching shared/quantum was 2026-11-20 — [GitHub API listing](https://github.com/github/codeql/tree/main/java/ql/src/experimental/quantum); [PR #19574](https://github.com/github/codeql/pull/19574); [PR #20605](https://github.com/github/codeql/pull/20605). The merge of the initial work around May 2025 is from secondary reading of the PRs and unverified.
- CodeQL 2.20.4 deprecated the built-in experimental queries in favour of CodeQL Community Packs — [CodeQL changelog 2.20.4](https://codeql.github.com/docs/codeql-overview/codeql-changelog/codeql-cli-2.20.4/). How this applies to `experimental/quantum` is unclear.
- Trail of Bits publishes CodeQL queries for OpenSSL and crypto misuse — [ToB blog](https://blog.trailofbits.com/2023/12/22/catching-openssl-misuse-using-codeql/); [repo](https://github.com/trailofbits/codeql-queries)

**cdxgen (OWASP)**
- Latest release v13.9.0, 2026-11-27, ~1.15k stars; the repo moved to github.com/cdxgen/cdxgen — [GitHub](https://github.com/cdxgen/cdxgen)
- `--include-crypto` only "include[s] crypto libraries as components" in an SBOM (default false). CBOM generation is a separate `cbom` command, introduced in v10.3 for Java via the atom engine and later extended to `cbom -t python`. The current README describes CBOM as covering Java keystores and certificates plus JS/TS source-level algorithm inventory. `tracebom --trace-crypto` captures runtime crypto — [cdxgen README](https://raw.githubusercontent.com/CycloneDX/cdxgen/master/README.md); [unpkg 12.7.0 README](https://unpkg.com/@cyclonedx/cdxgen@12.7.0/README.md)
- A May 2024 issue reports a Python CBOM run that missed cryptography usages — [cdxgen issue #1047](https://redirect.github.com/CycloneDX/cdxgen/issues/1047). Resolution status unknown.

**Semgrep**
- The registry has generic weak-crypto and TLS rules, for example Python `weak-ssl-version` and Java weak-cipher rules, but I found no dedicated PQC or quantum-vulnerable ruleset — [Semgrep registry](https://registry.semgrep.dev/). A competing tool's blog claims Semgrep, Snyk, Bandit and gosec ship no PQ rules out of the box (vendor claim, unverified) — [foxguard blog](https://foxguard-322.pages.dev/blog/foxguard-0-8-0-pq-crypto-audit)
- Cycode says it released an open-source PQC SAST rule pack covering stdlib calls and in-house wrappers. The format and whether it is Semgrep-compatible are unverified — [Cycode](https://cycode.com/blog/post-quantum-readiness/)
- semgrep-rules repo: 1.3k stars, active (pushed 2026-12-06) — [GitHub](https://github.com/semgrep/semgrep-rules)

**Older and academic tools**
- Wind River crypto-detector: 170 stars, last push 2020-01-28, so effectively unmaintained. It is lexical/keyword-based — [GitHub](https://github.com/Wind-River/crypto-detector)
- CryptoGuard (Java and Android, data-flow slicing) — [arXiv 1806.06881](https://arxiv.org/abs/1806.06881). CogniCrypt/CryptoAnalysis (CrySL, Java) and others were evaluated in the "Why Crypto-detectors Fail" study below. I did not check their 2026 maintenance status.

**Long tail of 2025–2026 small scanners (self-described, unverified claims)**
- pqcheck (PyPI): source plus lockfiles, CycloneDX 1.6 CBOM plus SARIF 2.1.0 — [PyPI](https://pypi.org/project/pqcheck/)
- pqc-posture / qsafe (PyPI): zero-dependency, letter grade, GitHub Action, SARIF, CBOM, JSON — [PyPI](https://pypi.org/project/pqc-posture/); [qsafe](https://pypi.org/project/qsafe/)
- quantumshield-pqc (PyPI): CBOM 1.6, readiness scoring, SARIF — [PyPI](https://pypi.org/project/quantumshield-pqc/)
- pqswitch/scanner (Go): JSON and SARIF, Docker for CI — [GitHub](https://github.com/pqswitch/scanner)
- keylens/cbom (Rust): CBOM generator, GitHub Action, Rego policy checks — [GitHub](https://github.com/keylens/cbom)
- dotnet-cbom (NuGet): CycloneDX 1.6 CBOM, SARIF 2.1.0, CI gate — [NuGet](https://www.nuget.org/packages/PostQuantum.CryptographicBillOfMaterials.Cli)
- An oss-security post dated 2026-11-30 announces a tool that outputs CBOM 1.6, SARIF 2.1.0 and a migration plan. The tool name was not captured — [Openwall](https://www.openwall.com/lists/oss-security/2026/11/30/20)
- Mondoo offers a crypto-grep/CBOM utility ("xgrep cbom") — [Mondoo](https://mondoo.com/de/xgrep/cbom). Details not reviewed.

### Inferences
- Table stakes for an open-source PQC scanner in Dec 2026 are CycloneDX CBOM, SARIF, a GitHub Action or CI gate, and a readiness grade or score. At least six small projects claim all four.
- CBOMkit is the main open competitor and is actively maintained. Its weaknesses for a QSCS positioning:
  - It needs a SonarQube or Java toolchain.
  - Language coverage is narrow: Java, Python and Go, with C# immature, and nothing for JS/TS, Rust, C/C++, Ruby, PHP or Kotlin.
  - Repo-level certificate and config scanning sits in a separate tool (theia).
  - It has had heap and scale problems.
- A single pip-installable, read-only, cross-language scanner that combines code, config, certificate/key and lockfile findings in one CBOM is a plausible differentiator.
- CodeQL's quantum model is the precision benchmark (true data flow) but covers only Java/JCA and C++/OpenSSL experimentally, and users need CodeQL licensing for private repos.

### Gaps
- Release dates for the PyPI, Rust and Go long-tail tools, and their adoption (downloads, stars), were not checked.
- "pqcscan", QryptoCyber open tools, Microsoft and AWS open-source PQC scanners, and Keyfactor open tools: no concrete open-source scanner found in this pass. Unverified.
- PQCA projects beyond CBOMkit (for example liboqs/Open Quantum Safe, which are libraries rather than scanners) were not reviewed.

## Q3. Commercial tools

### Takeaway
Commercial offerings emphasise breadth across the estate: passive network sensors, host agents, certificate/PKI, KMS/HSM, and binary and filesystem scanning, plus remediation workflows. Consolidation is under way: Keyfactor acquired InfoSec Global and CipherInsights (May 2025), SandboxAQ acquired Cryptosense, and CyberArk acquired Venafi. Most claim CBOM output, but deep source-code SAST is a minority focus. IBM Quantum Safe Explorer is the main code-scanning product.

### Cited Findings
- IBM Quantum Safe Explorer scans source and object code for hard-coded algorithms, anti-patterns and API dependencies in DevSecOps pipelines and builds a CBOM. A Z/LinuxONE CLI was added — [IBM blog](https://www.ibm.com/new/product-blog/empowering-cios-to-accelerate-crypto-agility-with-ibm-quantum-safe-explorer); [IBM Community](https://community.ibm.com/community/user/blogs/vinaya-patil/2025/10/08/extending-quantum-safe-visibility-to-linuxone). IBM Guardium Quantum Safe / Guardium Data Security Center combines crypto in code, code vulnerabilities and network usage in one dashboard — [IBM newsroom Oct 2024](https://newsroom.ibm.com/2024-10-22-ibm-advances-secure-ai-quantum-safe-technology-with-ibm-guardium-data-security-center); [Quantum Computing Report](https://quantumcomputingreport.com/ibm-launches-unified-quantum-safe-software-suite-to-automate-enterprise-pqc-migration/). IBM Quantum Safe Remediator deploys and tests replacement patterns such as hybrid or proxy approaches — [QCecuring comparison, vendor-authored](https://www.qcecuring.com/blog/pqc-migration-tools-comparison)
- Keyfactor announced the acquisition of InfoSec Global (AgileSec Analytics for discovery and inventory; AgileSec Agility for centrally managing crypto without code changes) and CipherInsights (a passive network sensor originally from Quantum Xchange) on 13 May 2025. Both integrate with Keyfactor Command — [Keyfactor press release](https://www.keyfactor.com/press-releases/keyfactor-acquires-infosec-global-and-cipherinsights/); [BusinessWire](https://www.businesswire.com/news/home/20250513745017/en). InfoSec Global Federal had been added to the DHS CDM Approved Product List — [PR Newswire](https://prnewswire.com/news-releases/infosec-global-federal-added-to-department-of-homeland-security-continuous-diagnostics-and-mitigation-approved-product-list-302025932.html)
- The PostQuantum.com vendor matrix (published June 2025, modified Sept 2026) — [PostQuantum.com](https://postquantum.com/post-quantum/cryptographic-inventory-vendors/):
  - IBM Explorer/Advisor: code, binaries, runtime TLS and certs; CycloneDX-aligned CBOM.
  - Keyfactor AgileSec: libraries, configs, network (via CipherInsights) and certs.
  - SandboxAQ AQtive Guard: runtime hooks, filesystem, passive network and at-rest keys; acquired Cryptosense.
  - CryptoNext COMPASS: passive network, CBOM.
  - QryptoCyber: code, network and certs, with a "unified CBOM".
  - ISARA Advance: uses NDR/EDR data.
  - Tychon ACDI: host TLS and installed libraries, with Splunk/Elastic dashboards.
  - AppViewX AVX PQC Assessment: code, dependencies and certs; CBOM as CycloneDX or CSV.
  - PQStation QVision: code and certs.
  - The page discusses HSM/KMS coverage for no vendor.
- Other names that recur in comparisons are EncryptionConsulting CBOM Secure, QCecuring, Fortanix DSM, Crypto4A QxEDGE, PQShield PQPlatform and QuSecure QuProtect. Those comparisons are vendor-authored, and each ranks its own product first — [EncryptionConsulting](https://www.encryptionconsulting.com/cryptographic-inventory-vendors/); [QCecuring 2026](https://www.qcecuring.com/blog/best-cbom-cryptographic-discovery-tools-2026)
- Gartner published "Choose the Right Tools for Your Cryptographic Discovery Process" (Oct 2025). The content is paywalled and was not read — [Gartner](https://www.gartner.com/en/documents/7076398)
- techUK (Nov 2026): no single tool gives complete visibility, so organisations should combine tools — [techUK](https://www.techuk.org/insights/guest-insights/discovering-cryptography-tools-for-the-post-quantum-cryptography-transition)
- Palo Alto Networks and Zscaler publish M-26-15 readiness guidance and CBOM explainers that position their network visibility — [Palo Alto CBOM](https://www.paloaltonetworks.com/cyberpedia/what-is-a-cryptography-bill-of-materials); [Zscaler](https://www.zscaler.com/blogs/product-insights/what-omb-memorandum-m-26-15-requires-your-agency-pqc-migration-plan)

### Inferences
- Commercial value sits in runtime, network and estate coverage plus remediation and orchestration. An open, read-only repo scanner should not compete there. It should be the shift-left source of truth that feeds those platforms through standard CBOM. Interoperability with ingestion into Dependency-Track, Keyfactor or IBM is the pitch.
- Certificate and key parsing (algorithm, size, expiry) is where commercial tools are strongest. In a repo context, cheap file-level parsing of PEM/DER/JKS/PKCS#12 files is an expected feature.

### Gaps
- Venafi/CyberArk, Entrust, Thales, QuSecure, Cloudflare: product-specific scanning scope and output formats were not verified in this pass. CyberArk's acquisition of Venafi is from background knowledge, not a fetched source.
- No independent, published accuracy comparison of commercial tools was found.

## Q4. Practitioner expectations, benchmarks and the weaknesses of regex/lexical scanning

### Takeaway
Academic evaluations consistently show that crypto detectors miss cases and raise false alarms. "Why Crypto-detectors Fail" found 19 undocumented flaws across 9 tools, and NDSS 2024 found that many reported constant-key findings were false positives. Benchmarks exist (CryptoAPI-Bench, CamBench, MASC), but they target Java/JCA misuse detection, not PQC inventory. Practitioners expect:
- argument resolution, so that an algorithm name passed in a variable and key sizes are resolved;
- dependency and transitive awareness;
- certificate, key and config parsing;
- baselines and suppressions;
- SARIF and CBOM output;
- CI gating;
- performance on large repos, where CBOMkit itself struggled.
Pure regex scanning is known to break on indirection and context.

### Cited Findings
**Benchmarks and evaluations**
- CamBench (2022) is a crypto-API misuse detector benchmark. Its first version covers Java JCA and static analyses only — [arXiv 2204.06447](https://arxiv.org/abs/2204.06447)
- CryptoAPI-Bench has varying reported sizes: 171 cases (136 misuse, 35 correct) or 181 cases including correct cases for measuring the false-positive rate. On a 158-case subset, Oracle's Parfait reported 86.62% precision and 98.40% recall. CryptoGuard was earlier reported as the most effective tool on the benchmark — [arXiv 2007.06122 (Parfait industrial experience)](https://arxiv.org/pdf/2007.06122); [CryptoAPI-Bench listing](https://www.alphaxiv.org/benchmarks/university-of-wisconsin-madison/cryptoapi-bench)
- "Why Crypto-detectors Fail" (MASC mutation-based framework) evaluated 9 major crypto-detectors and found 19 unique, undocumented flaws that severely impair misuse discovery — [arXiv 2107.07065](https://arxiv.org/pdf/2107.07065)
- NDSS 2024: the first independent study of false alarms. A noticeable portion of the constant keys and passwords reported by two academic detectors were false positives caused by implementation bugs — [NDSS 2024 paper](https://www.ndss-symposium.org/wp-content/uploads/2024-1032-paper.pdf)
- A study of 936 open-source Java apps found 88.10% misuse crypto APIs, and argues static analysis must be conservative because it lacks context, which produces false positives — [arXiv 2209.11103](https://export.arxiv.org/pdf/2209.11103)
- LLM-based detection: one study reports LLM false-positive rates above 50%, even for GPT-4, and notes that static-pattern reliance leads to incomplete detection in complex cases — [arXiv 2407.16576](https://arxiv.org/html/2407.16576v1). Another reports high precision and recall on a 30-case MASC subset (e.g. GPT-4o-mini precision 96.7%, recall 100%), but the sample is very small — [arXiv 2411.09772](https://arxiv.org/pdf/2411.09772). See also [arXiv 2409.06561](https://arxiv.org/pdf/2409.06561)
- CryptoGuard: high-precision detection in massive Java projects uses on-demand data-flow slicing. Detecting constants and predictable values (passwords, seeds, IVs) requires tracking values to their API uses — [arXiv 1806.06881](https://arxiv.org/abs/1806.06881)

**Signals about what practitioners need**
- Scale and performance: sonar-cryptography 1.6.1 fixed multi-GB heap use on large projects — [releases](https://github.com/cbomkit/sonar-cryptography/releases)
- Value resolution: sonar-cryptography's C# engine tracks literals, single-assignment locals and constants within a file but not across files. This explicitly acknowledges that resolving an algorithm or key size passed in a variable is the hard part — [README](https://github.com/cbomkit/sonar-cryptography)
- Configuration and runtime policy: cbomkit-theia's `opensslconf` and `javasecurity` plugins show that config-level crypto (TLS versions, cipher suites, JDK disabled algorithms) is in scope for an inventory — [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia)
- Wrappers: Cycode markets detection of "in-house wrappers" as a feature, which implies that call-site-only matching misses them — [Cycode](https://cycode.com/blog/post-quantum-readiness/)
- Automation limits: CISA says most M-23-02 data items cannot be collected automatically, which argues for honest "unknown" fields and human-annotation hooks — [CISA strategy](https://cisa.gov/sites/default/files/2024-09/Strategy-for-Migrating-to-Automated-PQC-Discovery-and-Inventory-Tools.pdf)
- Prioritisation: M-26-15 directs agencies to prioritise high-value assets and highly sensitive data. Secondary summary — [Zscaler](https://www.zscaler.com/blogs/product-insights/what-omb-memorandum-m-26-15-requires-your-agency-pqc-migration-plan)
- SARIF and GitHub Code Scanning integration, plus CI gates, are universally advertised by new tools — [pqcheck](https://pypi.org/project/pqcheck/); [pqc-posture](https://pypi.org/project/pqc-posture/); [dotnet-cbom](https://www.nuget.org/packages/PostQuantum.CryptographicBillOfMaterials.Cli)

### Inferences
- Known weaknesses of regex/lexical scanning, synthesised from the above:
  - It cannot resolve an algorithm name or key size held in variables, constants or config, or passed across files.
  - It produces false positives from comments, docs, test fixtures, strings like "md5" in unrelated identifiers, and vendored code.
  - It misses in-house wrappers and aliasing imports (`from cryptography.hazmat.primitives.asymmetric import rsa as r`).
  - It cannot tell use from mere import, or encrypt from verify.
  - It has no notion of reachability or dependency provenance.
  This is inferred. I found no paper specifically evaluating regex-only crypto scanners.
- Feature tiers for QSCS:
  - Table stakes: CycloneDX 1.6 and 1.7 CBOM, SARIF 2.1.0, GitHub Action and exit-code gating, file and line evidence, suppressions, a baseline, PEM/DER cert and key parsing, multi-language detection, and a quantum-vulnerability classification (RSA/ECC/DH means vulnerable; AES-128 and SHA-256 raise Grover-margin notes).
  - Differentiators:
    - AST-based detection with intra- and cross-file constant propagation for key sizes and algorithm strings, across many languages.
    - Lockfile resolution that maps transitive crypto libraries to CBOM dependency edges.
    - Config parsers for nginx, Apache, sshd, java.security, openssl.cnf and Kubernetes TLS.
    - CBOM diffing between commits.
    - Registry-normalised `algorithmFamily`.
    - A published precision and recall on a public corpus, which no small tool appears to provide.
    - Speed on monorepos.
- Publishing a small labelled benchmark (multi-language, PQC-inventory oriented) would itself be differentiating. Existing benchmarks cover Java misuse, not inventory completeness.

### Gaps
- No published benchmark measures PQC inventory recall and precision across languages. CamBench, CryptoAPI-Bench and MASC are misuse-oriented and Java-centric.
- No head-to-head evaluation of CBOMkit vs CodeQL quantum vs cdxgen vs Semgrep was found.
- CamBench's numeric results were not extracted.
- I found no practitioner survey quantifying buyer feature priorities. The expectations above are inferred from tool feature sets and policy documents.
