# PQC standards, regulatory deadlines and threat timeline (as of 10 Dec 2026), for judging a source-code crypto-inventory scanner

Method note: I read the primary texts of EO 14412 (Federal Register, 25 Jun 2026) and OMB M-26-15 (24 Jun 2026) in full by extracting text from the PDFs. Everything else comes from search results, NIST and agency pages surfaced in search, and secondary summaries. Items marked **[background, not re-verified this session]** come from pre-2026 knowledge of primary documents. I did not re-fetch them, so check them before quoting them as authoritative.

## 1. NIST standards status (FIPS 203/204/205/206, HQC, IR 8547, SP 800-227)

### Takeaway
ML-KEM, ML-DSA and SLH-DSA (FIPS 203/204/205) have been final since August 2024. FN-DSA (FIPS 206) and HQC (expected as FIPS 207) were still not final in December 2026. NIST IR 8547 was **finalised on 27 Oct 2026**, and the final version is stricter than the draft: all quantum-vulnerable public-key algorithms at or above 112-bit strength (RSA, ECDSA, EdDSA, DH/MQV, ECDH, RSA-KEM) are **deprecated after 2030 and disallowed after 2035**. That includes RSA-3072, P-256 and Ed25519. The 2024 draft had deprecated only the 112-bit sets in 2030.

### Cited Findings
- The NIST PQC publications page lists "IR 8547 | Transition to Post-Quantum Cryptography Standards | Final | 10/27/2026" — [NIST CSRC PQC publications](https://csrc.nist.gov/Projects/post-quantum-cryptography/publications); final PDF at [NIST IR 8547 final](https://nps-ext.nist.gov/nps/nps_public_api/api/Publication/file/961337) (DOI 10.6028/NIST.IR.8547).
- Changes from draft to final, per a CSA research note summarising IR 8547 Tables 2 and 4:
  - Deprecation now covers all quantum-vulnerable public-key families, not only 112-bit parameters.
  - RSA signatures (FIPS 186), ECDSA (≥112-bit), EdDSA (≥128-bit), FFDH/MQV, ECDH/ECMQV (SP 800-56A) and RSA key establishment (SP 800-56B) are all "deprecated after 2030 / disallowed after 2035".
  - RSA-3072, P-256 and Ed25519 are covered. Under the draft they had appeared acceptable until 2035.
  — [CSA Research Note, 30 Oct 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)
- The CSA note's table scope says "≥112-bit classical". By inference RSA-2048 and P-256-class keys are deprecated in 2030 and disallowed in 2035. Keys below 112 bits (RSA-1024, P-192 and similar) are already disallowed under SP 800-131A — [CSA Research Note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/). The note does not name RSA-2048 explicitly, so this mapping is inferred.
- Other final IR 8547 changes, as reported by CSA:
  - It replaces SP 800-57 Pt 1's earlier plan to disallow 112-bit public-key schemes on 1 Jan 2031.
  - Composite hybrid key establishment (SP 800-56C) can be FIPS 140-validated if at least one component is NIST-approved, even if the other is disallowed.
  - **ML-KEM-768 is named the recommended default.**
  - NIST has no plans for more KEMs beyond HQC.
  - Ascon (SP 800-232) is added as an approved symmetric primitive.
  - "The few remaining 112-bit symmetric standards" are disallowed in 2030.
  - Hybrid TLS guidance is deferred to the next SP 800-52 revision.
  - A PIV migration section is added.
  — [CSA Research Note](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)
- Commentary that the final version applies 2030/2035 "regardless of key size", and that ML-KEM, ML-DSA and SLH-DSA should be used now rather than at the deadlines — [Pyramid Systems](https://pyramidsystems.com/insights/blog/nist-ir-8547-final-pqc-transition); [QuantumGate](https://quantumgate.ae/research-insights/nist-ir-8547-final/)
- The IR 8547 initial public draft (12 Nov 2024) was the background for the above. It deprecated 112-bit RSA/ECC after 2030 and disallowed all after 2035. It said AES-128/192/256 stay approved, and that 112-bit symmetric (e.g. SHA-224 in some uses, 2-key/3-key TDEA) would be disallowed after 2030 — [postquantum.com summary of IR 8547 ipd](https://postquantum.com/security-pqc/nist-ir-8547-ipd/) **[background; the symmetric specifics are from my pre-2026 knowledge and were not re-verified against the final]**
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) were published final on 13 Aug 2024 — [NIST PQC standardization page](https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization) **[background]**. The same page, updated 27 Oct 2026, still describes FIPS 206 as in development — [search snippet of NIST PQC page](https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization)
- FIPS 206 (FN-DSA/Falcon): the draft went to internal approval on 28 Aug 2025. As of April 2026 the Initial Public Draft had not been released, and the final was "expected late 2026 or early 2027". FN-DSA cannot yet satisfy FIPS 140-3 approved-algorithm requirements — [Encryption Consulting](https://www.encryptionconsulting.com/education-center/fn-dsa-fips-206/); [neuraparse 2026 status](https://neuraparse.com/blog/post-quantum-cryptography-standards-2026/). A Sept 2026 X post claims a NIST FN-DSA "plan" was released for feedback, but no primary source confirms it — [X post](https://x.com/P3b7_/status/2105296438615814333)
- HQC was selected on 11 Mar 2025 as the fifth algorithm, a code-based backup KEM to ML-KEM. NIST planned a draft standard in about a year and a final in 2027 — [NIST news, Mar 2025](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption); [NIST IR 8545](https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8545.pdf). An Aug 2026 discussion links a NIST FIPS 207 (HQC-KEM) presentation and a planned seed-only private-key format for its Initial Public Draft — [Hacker News thread](https://news.ycombinator.com/item?id=50747925). I could not confirm that the FIPS 207 IPD was published.
- SP 800-227 (Recommendations for KEMs): the draft comment period closed on 7 Mar 2025 — [NIST search result](https://csrc.nist.gov/Projects/post-quantum-cryptography/news). Final IR 8547 points to SP 800-227 for hybrid combiner guidance — [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/). My background knowledge is that SP 800-227 was finalised in Sept 2025; this was **not re-verified**.

### Inferences
- A scanner that flags only RSA-2048 or P-224 and lower as "2030 deprecated", and treats RSA-3072, P-256, P-384 or Ed25519 as fine until 2035, is aligned with the 2024 draft, not the Oct 2026 final. Under the final, every RSA/ECC/DH/EdDSA instance has the same 2030 deprecation and 2035 disallowance.
- The final allows hybrid (e.g. X25519MLKEM768) under FIPS. A scanner should therefore classify hybrid as compliant or transitional, not as "classical/vulnerable".
- ML-KEM-768 is NIST's default, but CNSA 2.0 requires ML-KEM-1024 (section 2). Rules should take a profile (NIST vs CNSA) when scoring PQC parameter sets.
- FN-DSA and HQC detections should be reported as "pre-standard / not FIPS-validated" rather than as approved PQC.

### Gaps
- I did not read the IR 8547 final PDF directly. Its exact symmetric and hash tables (SHA-1, SHA-224, TDEA, AES-128) and the precise wording on 112-bit symmetric come from secondary sources or are unknown.
- Whether the FIPS 206 IPD or FIPS 207 (HQC) IPD was published by Dec 2026 is unconfirmed.
- The final date of SP 800-227 is unconfirmed this session.
- The status of SP 800-131A Rev 3 (draft Oct 2024: SHA-1 disallowed after 2030, ECB and others) was not checked.

## 2. NSA CNSA 2.0 (algorithms, per-category deadlines, 2026 updates)

### Takeaway
CNSA 2.0 requires ML-KEM-1024, ML-DSA-87, LMS/XMSS (single-tree only) for software and firmware signing, AES-256 and SHA-384/512. It does not allow AES-128, SHA-256, ML-KEM-512/768, FN-DSA or HSS/XMSS^MT. Key dates:
- New NSS acquisitions must be CNSA 2.0 compliant from 1 Jan 2027 (CNSS Policy 15).
- Software/firmware signing and networking equipment: exclusive use by 2030.
- Browsers/servers/cloud, OS and niche equipment: exclusive use by 2033.
- Custom/legacy: replace by 2033.
- All NSS quantum-resistant by 2035.
A 2 Dec 2026 NSA/CISA/ONCD advisory (PP-26-4956) urged faster migration but reportedly set no new deadlines.

### Cited Findings
- The CNSA 2.0 FAQ v2.1 (Dec 2024) lists ML-KEM-1024 for key establishment at all classification levels. ML-DSA-87 is for all signatures, including firmware/software signing. HSS and XMSS^MT are not approved; only single-tree LMS and XMSS are allowed for software/firmware signing. NSA will not require hybrid. NSA does not plan to add future NIST PQC standards (e.g. FN-DSA, HQC) to CNSA 2.0 — [NSA CNSA 2.0 FAQ (media.defense.gov)](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF); [postquantum.com FAQ v2.1 summary](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/)
- Software and firmware signing: "begin transitioning immediately, support and prefer CNSA 2.0 by 2025, exclusively use by 2030" — [Entrust summary of NSA CSA](https://www.entrust.com/blog/2024/05/nsa-announces-update-to-commercial-national-security-algorithm-suite-2-0-and-quantum-computing-faq)
- Other categories:
  - Web browsers/servers/cloud services: exclusive by 2033.
  - Traditional networking equipment (VPNs, routers): exclusive by 2030.
  - Operating systems: exclusive by 2033.
  - Niche equipment: exclusive by 2033.
  - Custom applications and legacy equipment: update or replace by 2033.
  — [postquantum.com](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/)
- "Support and prefer" dates per category (2022 CSA, **[background]**): browsers/servers/cloud 2025; networking equipment 2026; OS 2027; niche equipment 2030. Symmetric: AES-256. Hash: SHA-384 or SHA-512 — [NSA CSA CNSA 2.0 Algorithms (Sept 2022)](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
- NSA advisory PP-26-4956 (2 Dec 2026, with CISA and ONCD) reportedly sets no new deadline. Its six actions: inventory cryptography; move to TLS 1.3; stand up PQ certificate authorities; reissue certificates and re-sign code; apply vendor updates; contain what cannot be fixed. Sources agree that 1 Jan 2027 is when new NSS acquisitions must be CNSA 2.0 compliant under CNSS Policy 15 — [quantumreadinesscheck summary](https://quantumreadinesscheck.com/news/nsa-cisa-oncd-post-quantum-advisory); [Encryption Consulting](https://www.encryptionconsulting.com/nsa-pqc-advisory-cnsa-2-0-2027-deadline/); [CASRAI](https://casrai.org/news/nsa-cisa-oncd-post-quantum-cryptography-cnsa-2-guidance-2026). Secondary sources disagree on the end dates: one gives "phase out non-supporting equipment by 31 Dec 2030, mandated use by 31 Dec 2031", another "all NSS by 2035". There are also differing dates for a reported Oct 2026 FAQ update — [same sources].
- One source reports NSA has said FN-DSA will not be added to CNSA 2.0 — [Encryption Consulting](https://www.encryptionconsulting.com/fn-dsa-compact-post-quantum-signatures/)

### Inferences
- Under a CNSA 2.0 profile a scanner should flag these as non-compliant:
  - AES-128 and AES-192
  - SHA-256 and SHA-224
  - ML-KEM-512/768
  - ML-DSA-44/65
  - SLH-DSA (not in CNSA 2.0 for general signing; LMS/XMSS cover firmware)
  - FN-DSA
  - HSS and XMSS^MT
  - RSA and ECC of any size

  Under a NIST profile, AES-128 and SHA-256 are acceptable.
- Code-signing and firmware-signing code paths deserve the highest urgency (2030 exclusive). A scanner that can tag crypto usage by context (signing vs TLS vs storage) would map directly to CNSA categories.

### Gaps
- I could not retrieve the primary NSA PP-26-4956 PDF, or confirm whether the CNSA 2.0 FAQ was revised in 2026.
- I could not confirm whether NSA changed the per-category dates in 2026.

## 3. US policy (NSM-10, QCCPA, OMB M-23-02 → M-26-15, CISA, EO 14306, EO 14412)

### Takeaway
On 22 June 2026, **EO 14412 "Securing the Nation Against Advanced Cryptographic Attacks"** made PQC binding. Federal HVAs and high-impact systems must use PQC for key establishment by **31 Dec 2030** and for signatures by **31 Dec 2031**. CISA must publish minimum CBOM elements "to enable the automated assessment of cryptographic assets" (within 270 days, about March 2027). The FAR must require contractor FIPS/PQC compliance by 31 Dec 2030. **OMB M-26-15 (24 Jun 2026)** implements the order. It explicitly names SAST for finding crypto functions in code, SCA/SBOM and network scanners, all feeding a central CBOM. It reaffirms **TLS 1.3 by 2 Jan 2030**, sets phases ending in full migration by 2035, and requires plans aligned with IR 8547 within 120 days (about 22 Oct 2026).

### Cited Findings
- EO 14412 of 22 June 2026, published 91 FR 38483 on 25 Jun 2026:
  - Policy: transition federal systems "to NIST-approved FIPS for PQC". Sec. 1 explicitly invokes harvest-now-decrypt-later: adversaries "collecting United States information now, and decrypting it later".
  - Sec. 4(a): PQC migration lead named within 30 days.
  - Sec. 4(b): within 90 days, OMB guidance requiring agencies to "(ii) transition all HVAs and high impact systems to use PQC for key establishment by December 31, 2030; (iii) … for digital signatures by December 31, 2031". National Security Systems are excluded.
  - Sec. 4(c): NIST pilot to be completed by 31 Dec 2027.
  - Sec. 5(c): annual NSA report on NSS migration.
  - Sec. 5(d): "Within 270 days … CISA, in coordination with … NIST, shall release public guidance describing … the minimum elements for a cryptographic bill of materials. These elements shall enable the automated assessment of the cryptographic assets utilized by a hardware or software element."
  - Sec. 6(b): CMVP to accelerate validations.
  - Sec. 6(c): FAR proposed rule within 180 days to "require covered contractors to comply by December 31, 2030, with NIST's FIPS, including all applicable FIPS incorporating PQC compliant algorithms".
  - Sec. 6(d): FAR VDP rule so that VDPs "incorporate reports of cryptographic vulnerabilities, including testing for lack of encryption and the use of non-FIPS approved algorithms".
  — [Federal Register, EO 14412](https://www.govinfo.gov/content/pkg/FR-2026-06-25/pdf/2026-12909.pdf)
- OMB M-26-15 "Execution of the Migration to Post-Quantum Cryptography" (24 Jun 2026, signed by Vought):
  - It fulfils OMB's QCCPA obligation and does not apply to NSS.
  - Action One: prioritized migration "mitigating as much quantum risk as feasible by December 31, 2030".
  - Action Two: PQC Migration Plan to OMB/ONCD within 120 days.
  - Priority systems: high-impact systems, HVAs, and highly sensitive or CRQC-vulnerable systems. Plans should include asymmetric/PKI logical access control systems and "data expected to remain mission-sensitive in 2030".
  - "Systems incapable of supporting PQC or hybrid cryptography must be identified and given priority for replacement or decommissioning."
  — [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- M-26-15 phases:
  - Phase 1 (2026–27): strategy, planning and discovery, including inventory.
  - Phase 2 (2027–28): pilots.
  - Phase 3 (2028–30): PQC key establishment for priority systems.
  - Phase 4 (2031): signature migration.
  - Phase 5 (2035): full migration.
  - "Agencies must align their plans with NIST IR 8547 … or successor document."
  — [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- M-26-15 Appendix A, automation: "This inventory should be created and maintained through automated tools wherever possible, including by use of Software Composition Analysis (SCA) to analyze SBOMs, Static/Dynamic Application Security Testing (SAST/DAST) to find cryptographic functions in code, and network scanners to detect protocols and cipher suites. This data should populate a central Cryptographic Bill of Materials (CBOM)…". Required plan contents include "the methodologies and automated tools used for the cryptographic inventory" — [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- M-26-15 quantum-vulnerable algorithm table:
  - ECDH and MQV (SP 800-56A)
  - ECDSA (FIPS 186-5)
  - DH and variants
  - RSA signatures and RSA key establishment (SP 800-56B)
  - DSA
  - "Other non-PQC asymmetric algorithms". Footnote: "treat as quantum-vulnerable any asymmetric algorithm that is not definitively known to be quantum-resistant."

  The table also carries the line "Symmetric-key-based protocols should also be avoided". It is ambiguous and probably a drafting artefact; note it verbatim and do not treat it as guidance to avoid AES — [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- M-26-15 on TLS: "Consistent with Executive Order 14306, agencies must support TLS protocol version 1.3 or a successor version as soon as practicable, but not later than January 2, 2030." It gives hybrid x25519 + ML-KEM-768 in key_share as the standard mechanism, and calls hybrid optional and risk-based ("an intricate and resource-intensive stopgap") — [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf). This resolves the conflict among secondary sources: the TLS 1.3 2030 date still stands alongside the EO 14412 dates.
- M-26-15 on crypto-agility: "Achieving cryptographic agility requires more than simply avoiding hardcoded algorithm names". It says algorithm choice "must be specified in external configuration files, not compiled into the application binary". It points to OpenSSL 3.x providers and Java JCA/JCE. For zero trust, it says JWT-issuing API gateways must issue and validate PQC-signed tokens, and TPM attestation must migrate — [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- M-26-15 points agencies to CISA's "Product Categories for Technologies That Use Post-Quantum Cryptography Standards" for procurement requirements — [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf); [CISA product categories](https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards)
- EO 14306 (June 2025) amended EO 14144. It kept the TLS 1.3 by 2 Jan 2030 requirement and directed CISA to publish a PQC product categories list — [Encryption Consulting on June 2025 amendments](https://www.encryptionconsulting.com/key-updates-from-the-june-2025-executive-order-amendments/) **[details partly background]**
- Background, not re-verified:
  - NSM-10 (4 May 2022) set the 2035 goal and required annual inventories.
  - The QCCPA (Pub. L. 117-260, 21 Dec 2022) requires OMB guidance and migration prioritisation. M-26-15 cites it as Pub. L. No. 117-260 §4(c).
  - OMB M-23-02 (18 Nov 2022) required annual inventories of quantum-vulnerable cryptography by May each year. For each system the inventory records: system/FISMA ID, the cryptographic algorithm and its key length/parameters, the service it provides (key establishment, signatures, etc.), the hardware/software/library implementing it, the operating environment, the data's protection lifetime ("time the data must remain protected"), and whether the system is an HVA or high-impact.
  — [OMB M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf)

### Inferences
- M-26-15 is the strongest US primary-source justification for a SAST crypto-inventory scanner. It names SAST as a recommended inventory tool and requires CBOM output.
- A scanner's report should be exportable to CBOM (e.g. CycloneDX CBOM) and ready to map to the forthcoming CISA minimum-element guidance (expected around March 2027).
- Context for severity: the EO's FAR clause (contractors complying with FIPS by 31 Dec 2030) and its VDP clause ("use of non-FIPS approved algorithms") make non-FIPS algorithms in vendor code a contractual issue, not only a best-practice one.
- Hard-coded algorithm names are explicitly called anti-agile. A "crypto-agility / hard-coded algorithm" finding category is directly supported by M-26-15.

### Gaps
- I could not confirm whether M-26-15 formally rescinds M-23-02. The extracted text does not say so, and the M-23-02 annual inventory fields may still apply.
- I did not fetch the content or date of CISA's product categories list or its automated discovery strategy.
- I did not confirm whether CISA's CBOM minimum-elements guidance or the FAR proposed rule (due around 19 Dec 2026) has been issued.

## 4. EU, UK and other national timelines

### Takeaway
The international timelines converge on three points. Plans and inventory are due 2026–2028. High-risk or priority systems are due around 2030–2031. Full migration is due by 2035. Australia is the outlier, with a cessation of traditional asymmetric crypto by the end of 2030.

### Cited Findings
- EU Coordinated Implementation Roadmap (NIS Cooperation Group, 23 Jun 2025):
  - By end-2026, member states start the transition, publish national roadmaps, begin inventories, and plan for high- and medium-risk use cases.
  - High-risk use cases (critical infrastructure such as energy, health, finance, transport) move "as soon as possible, no later than by the end of 2030".
  - Medium risk and all remaining systems should be done by 2035.
  - A second deliverable supplementing the roadmap is in progress.
  — [EC Digital Strategy PQC page](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography); [EC news](https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography); [roadmap PDF copy](https://www.key4biz.it/wp-content/uploads/2025/06/Roadmap_on_postquantum_cryptography_PzBJxNUYyeuEdVUacWL696DofZQ_117507.pdf). ENISA slides give conflicting 2030 day-dates (21/12 vs 31/12/2030) — [ENISA 2026 slides](https://www.enisa.europa.eu/sites/default/files/2026-04/NEW-Fabiana_Da_Pieve_EC-for-sharing.pdf)
- The CBOM recommendation in the EU context comes from vendor interpretation, not an official requirement — [Utimaco](https://utimaco.com/news/blog-posts/eus-roadmap-post-quantum-cryptography)
- UK NCSC (20 Mar 2025):
  - By 2028: discovery of the services needing upgrade, and a migration plan.
  - 2028–2031: highest-priority migrations.
  - By 2035: complete migration, tied to "deprecation of most quantum-vulnerable traditional PKC".
  — [NCSC PQC migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines). A PDF dated 2026-08 exists, suggesting a revision whose content I could not confirm — [NCSC PDF (2026-08)](https://www.ncsc.gov.uk/sites/default/files/2026-08/Timelines-for-migration-to-post-quantum-cryptography.pdf)
- Australia (ASD):
  - The ISM recommends "ceasing the use of traditional asymmetric cryptography by the end of 2030" (RSA, DH, ECDH, ECDSA).
  - Hybrid PQ/T is "not recommended, but not prohibited".
  - Milestones: a refined plan by end-2026, transition begun by end-2028, and completed by end-2030.
  — [ASD Planning for PQC](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography); [ASD PDF (Sept 2025, re-posted 2026-10)](https://www.cyber.gov.au/sites/default/files/2026-10/Planning%20for%20post-quantum%20cryptography%20%28September%202025%29.pdf)
- Dec 2024 reporting said ASD would also stop approving SHA-224/SHA-256 beyond 2030, implying a move to SHA-384/512 and AES-256 in line with CNSA-style choices — [The Register, 17 Dec 2024](https://www.theregister.com/2024/12/17/australia_dropping_crypto_keys/); [APNIC blog](https://blog.apnic.net/2025/01/10/first-penguin-advantage-in-cryptography/). The ASD pages I found did not confirm the SHA-256 or AES-128 points, so treat them as unverified.
- Canada (CCCS roadmap, June 2025) **[background, not re-verified]**: federal departments submit plans by April 2026, high-priority systems by end-2031, all systems by end-2035 — [Cyber Centre](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001)
- Germany BSI and France ANSSI **[background, not re-verified]**: both generally require or recommend hybrid PQ/T for transitional deployments. ANSSI recommends hybrid and does not allow standalone PQC in the near term except for hash-based signatures. BSI TR-02102-1 recommends ML-KEM-768/1024 in hybrid, along with FrodoKEM and Classic McEliece. This contrasts with NSA (hybrid not required) and ASD (hybrid not recommended).

### Inferences
- A scanner should support jurisdiction profiles. Under ASD, RSA/ECC carry a 2030 cessation, the same as NIST's 2030 deprecation, but ASD's is "cease" rather than "deprecated". Under EU, NCSC and Canada, the dates are 2030/2031 for high-risk systems and 2035 for everything else.
- Hybrid detection should not be scored identically everywhere. It is preferred by ANSSI and BSI, neutral for NIST and OMB, and discouraged by ASD.

### Gaps
- I did not research Japan (NISC/CRYPTREC), Singapore (CSA/MAS), India (DST/TEC), DORA or NIS2 specifics in this session.
- I did not verify whether the EU published its second deliverable in 2026.

## 5. Financial sector and industry

### Takeaway
PCI DSS v4.0 req. 12.3.3 already mandates an annually reviewed cryptographic inventory, effective 31 Mar 2025. The EU roadmap lists finance as a high-risk sector (2030). I did not verify sector bodies' 2026 statements this session.

### Cited Findings
- The EU roadmap lists finance among the high-risk critical-infrastructure sectors with a 2030 target — [EC PQC page](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography)
- HSBC has published a commentary on its quantum-timeline response — [HSBC Views](https://www.hsbc.com/news-and-views/views/hsbc-views/increasing-focus-on-quantum-timelines-demands-a-disciplined-response)
- PCI DSS v4.0 req. 12.3.3 **[background, not re-verified]**: cipher suites and protocols in use are documented and reviewed at least every 12 months. The review records protocols, purpose and location, monitors for industry deprecation of algorithms, and includes a documented response plan. It became mandatory on 31 Mar 2025 — [PCI SSC document library](https://www.pcisecuritystandards.org/document_library/)

### Inferences
- The PCI 12.3.3 fields (algorithm/protocol, purpose, location, deprecation tracking) map naturally onto a code scanner's output: algorithm, file and line, usage context, and deprecation status.

### Gaps
- I did not verify the G7 Cyber Expert Group statements (Sept 2024 statement; any 2026 roadmap), BIS Project Leap or BIS papers, Europol's Quantum Safe Financial Forum, or FS-ISAC PQC papers in this session.

## 6. Threat timeline

### Takeaway
Resource estimates fell sharply over 2025–2026:
- RSA-2048: under 1M noisy qubits in under a week (Gidney, May 2025).
- 256-bit ECC: around 1,200 logical qubits, and under 0.5M superconducting physical qubits with a runtime of minutes (Google, Mar 2026). Neutral-atom and trapped-ion designs claim about 10k–26k physical qubits at runtimes of days to weeks.

The GRI 2025 expert survey gives a 28–49% chance of a CRQC within 10 years and 51–70% within 15 years. ECC now looks no harder to break than RSA, and possibly easier.

### Cited Findings
- Gidney, arXiv 2505.15917 (21 May 2025): a 2048-bit RSA integer could be factored "in less than a week by a quantum computer with less than a million noisy qubits". The 2019 estimate was 20M qubits and 8 hours. Assumptions: 0.1% gate error, 1 µs surface-code cycle, 10 µs reaction time. The method builds on Chevignard et al. 2024 ((0.5+ε)n logical qubits) and cuts the Toffoli count by more than 100x — [arXiv 2505.15917](https://arxiv.org/abs/2505.15917); [Google Research](https://research.google/pubs/how-to-factor-2048-bit-rsa-integers-with-less-than-a-million-noisy-qubits/)
- Google Quantum AI (Babbush et al., Mar 2026), on secp256k1: circuits with about 1,200 logical qubits and 90M Toffoli gates, or 1,450 logical qubits and 70M Toffoli gates. That is under 0.5M physical superconducting qubits with a runtime of minutes. The circuits were withheld and a zero-knowledge proof was published instead — [IACR ePrint 2026/625](https://eprint.iacr.org/2026/625.pdf); [alphaXiv 2603.28846](https://www.alphaxiv.org/abs/2603.28846v1)
- Chevignard, Fouque and Schrottenloher (EUROCRYPT 2026): 1,193 logical qubits for 256-bit prime-curve ECDLP, against 2,124 in Häner et al. — [postquantum.com](https://postquantum.com/security-pqc/algorithm-quantum-ecc/)
- IonQ's trapped-ion blueprint for 256-bit ECDLP: 19,397 physical qubits, 25.7 days per attempt — [IonQ blog](https://www.ionq.com/blog/the-first-full-stack-blueprint-for-breaking-256-bit-elliptic-curve-signatures). A neutral-atom estimate (Cain et al., Mar 2026) gives about 10k–26k physical qubits and runtimes of about 10 days (via search summary). Further work exists on point-addition circuit optimisation — [arXiv 2606.02235](https://arxiv.org/pdf/2606.02235); [ECDLP challenges, arXiv 2508.14011](https://arxiv.org/pdf/2508.14011)
- Global Risk Institute / evolutionQ Quantum Threat Timeline Report 2025 (26 experts): CRQC "quite possible (28–49%) within 10 years" and "likely (51–70%) within 15". The 2024 edition put it at about 17% and 34% by 2034. Most respondents said covert efforts could shift the timeline by 2 or more years. Publication date is uncertain (late 2025 vs Mar/Apr 2026 in secondary sources) — [GRI report page](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/); [postquantum.com summary](https://postquantum.com/security-pqc/quantum-threat-timeline-report-2025/); [GRI 2024 exec summary](https://globalriskinstitute.org/mp-files/quantum-threat-timeline-report-2024-executive-summary.pdf)
- HNDL framing in policy:
  - EO 14412 Sec. 1 cites the risk of adversaries "collecting United States information now, and decrypting it later".
  - M-26-15 prioritises data "expected to remain mission-sensitive in 2030" and says "a CRQC is not yet known to exist, but … may yield a CRQC in the coming decade".
  — [EO 14412](https://www.govinfo.gov/content/pkg/FR-2026-06-25/pdf/2026-12909.pdf); [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)

### Inferences
- Key exchange and encryption (ECDH, RSA-KEM, DH) carry harvest-now-decrypt-later risk today and deserve higher priority than signatures. This matches the EO's split of 2030 for key establishment and 2031 for signatures.
- The 2026 ECC estimates undercut any rule set that treats ECC-256 as stronger than RSA-3072 against quantum attack. Both should carry equal quantum-vulnerability severity.

### Gaps
- I did not catalogue 2025–2026 hardware milestones (e.g. Google Willow follow-ons, IBM roadmap, Quantinuum Helios, Microsoft Majorana claims) in this session.
- I could not verify the Frontiers 2026 figure of 9,739 physical qubits for P-256 — [Frontiers](https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1914634/full)

## 7. Implications for a scanner: what to flag and at what priority

### Takeaway
Under the Oct 2026 IR 8547 and EO 14412 regime:
- All RSA, ECC, DH and EdDSA, at any key size, is quantum-vulnerable: deprecated after 2030, disallowed after 2035, with earlier dates for federal HVAs and high-impact systems (2030 for key establishment, 2031 for signatures).
- Classically broken primitives (MD5, SHA-1 for signatures, DES/3DES, RC4, RSA-1024 and below) should rank above quantum-vulnerable findings because they are already disallowed.
- AES-128 and SHA-256 are NIST-acceptable but not CNSA 2.0 compliant.
- TLS 1.2 and lower should be flagged against the 2 Jan 2030 TLS 1.3 mandate.

### Cited Findings
- All RSA/ECDSA/EdDSA/DH/ECDH/RSA-KEM at ≥112-bit strength: deprecated after 2030, disallowed after 2035 (IR 8547 final) — [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)
- M-26-15 tells agencies to treat any asymmetric algorithm not "definitively known to be quantum-resistant" as quantum-vulnerable. DSA, MQV and DH variants are explicitly listed — [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- TLS 1.3 or a successor is required by 2 Jan 2030 for federal agencies — [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
- CNSA 2.0 requires AES-256, SHA-384/512, ML-KEM-1024 and ML-DSA-87, with LMS/XMSS for firmware — [NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF); [NSA CSA](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
- 112-bit symmetric standards are to be disallowed in 2030 (IR 8547 final) — [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/)
- The EO's FAR VDP rule targets "use of non-FIPS approved algorithms" — [EO 14412](https://www.govinfo.gov/content/pkg/FR-2026-06-25/pdf/2026-12909.pdf)
- Background (SP 800-131A Rev 2/Rev 3 draft, **not re-verified**): 3DES/TDEA encryption has been disallowed since 1 Jan 2024. SHA-1 is disallowed for signature generation; the Rev 3 draft disallows SHA-1 entirely after 31 Dec 2030. MD5 is not approved. RSA below 2048 bits and ECC below 224 bits are disallowed — [NIST SP 800-131A](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)

### Inferences (suggested severity alignment)

| Finding | Status under the frameworks | Suggested priority |
|---|---|---|
| MD5, SHA-1 (signatures/integrity), DES, 3DES, RC4, RSA below 2048 bits, ECC below 224 bits, ECB mode | Already disallowed or classically broken under NIST | Critical / High, independent of PQC |
| RSA/DH/ECDH/ECIES key exchange or encryption (any size, including RSA-2048, RSA-3072, P-256, P-384, X25519) | Quantum-vulnerable with HNDL exposure. Deprecated 2030, disallowed 2035. Federal HVA PQC key establishment due 31 Dec 2030 | High |
| RSA/ECDSA/EdDSA/DSA signatures | Quantum-vulnerable without HNDL. Federal HVA signatures due 31 Dec 2031. Code and firmware signing: CNSA 2.0 exclusive by 2030 | Medium-High, raised to High for signing infrastructure |
| AES-128 | Acceptable under NIST | Info/Low under NIST; Medium under CNSA 2.0 |
| SHA-256 | Approved under NIST | Info under NIST; Medium under CNSA 2.0 (requires SHA-384/512) and possibly ASD (unverified) |
| SHA-224, 112-bit symmetric | Disallowed 2030 under NIST | Medium |
| TLS 1.0/1.1 | Classically deprecated | High |
| TLS 1.2 | Misses the federal 2 Jan 2030 TLS 1.3 mandate, and hybrid PQ key exchange is defined only for TLS 1.3 | Medium |
| ML-KEM/ML-DSA/SLH-DSA, or hybrid X25519MLKEM768 | Approved | Report as positive inventory; check parameter set against profile (e.g. ML-KEM-768 is NIST default but not CNSA 2.0) |
| FN-DSA, HQC | Not yet FIPS | Info: "pre-standard" |
| Hard-coded algorithm names or parameters | M-26-15 calls these anti-agile | Agility finding, Low-Medium |

### Gaps
- I did not confirm the final IR 8547 treatment of SHA-1, SHA-224, TDEA and AES-128. Confirm these against the final PDF's symmetric table before fixing severities.
