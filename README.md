# QSCS – Quantum-Safe Code Scanner

Version 1.0.0. A read-only, dependency-free scanner that inventories cryptography across source code, configuration,
certificates, keys and dependency manifests, classifies every finding for post-quantum (PQC) migration, and writes
terminal, JSON, HTML, SARIF 2.1.0 and CycloneDX 1.7/1.6 CBOM reports.

It is built for the 2026 migration drivers: NIST IR 8547 (RSA/ECC/DH/EdDSA deprecated after 2030, disallowed after
2035), EO 14412 (federal PQC key establishment by 2030-12-31, signatures by 2031-12-31), OMB M-26-15 (SAST feeding a
CBOM inventory; TLS 1.3 by 2030-01-02) and NSA CNSA 2.0.

## What it finds

| Area | Examples |
|---|---|
| Quantum-vulnerable public key | RSA (with key size), ECDSA/ECDH/ECIES (with curve), EdDSA, X25519/X448, finite-field DH, DSA |
| Post-quantum and hybrid | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, `X25519MLKEM768`, `mlkem768x25519-sha256`, composite ML-DSA, X-Wing |
| PQ turned off | Classical-only group lists (`ssl_ecdh_curve X25519:prime256v1`, `SSL_CTX_set1_groups_list`, Go `CurvePreferences`, `jdk.tls.namedGroups`, `KexAlgorithms`), `GODEBUG=tlsmlkem=0`, AWS ELB listeners without a `-PQ-` policy |
| Obsolete / pre-standard | Kyber/Dilithium/SPHINCS+ names, `X25519Kyber768Draft00`, FN-DSA, HQC |
| Broken today | RSA/DSA/DH < 2048, P-192, DES/3DES/RC4/RC2/Blowfish/ECB/NULL, SSL/TLS 1.0/1.1, TLS 1.3 not enabled |
| Hashes | MD5/SHA-1 calls (medium) vs. mere mentions (low); `usedforsecurity=False` is ignored |
| Certificates and keys | X.509 PEM/DER, public keys, SSH keys: algorithm, size, curve, validity, fingerprint. Private keys are reported by header only; their contents are never output |
| Dependencies | npm, PyPI, Go, Maven/Gradle, Cargo, NuGet, Composer, RubyGems manifests and lockfiles; versions below the first PQC-capable release (e.g. `cryptography` < 48, Bouncy Castle < 1.79, rustls < 0.23.22); runtimes below the PQC floor (Go < 1.24, .NET < 10, JDK < 24, Node < 24.7) |

Detection works in layers. Each layer feeds the next, and the most precise layer wins when two report the same line:

1. A comment-aware lexer for about 30 languages and config formats. Mentions in comments and docs are reported as `info`, never as risks.
2. Python `ast` analysis with import-alias and constant resolution, including `key_size`, curves, JWT algorithms and TLS versions.
3. Directive-aware config parsing (nginx, Apache, HAProxy, OpenSSH, openssl.cnf, java.security, Spring, Kubernetes, Terraform) that understands disable syntax: `-TLSv1`, `!MD5`, `OP_NO_*`, `disabledAlgorithms`.
4. Pattern detectors:
   - algorithm strings passed to crypto factories (`Cipher.getInstance("RSA/ECB/OAEP…")`, `createCipheriv('des-ede3-cbc')`)
   - IANA and OpenSSL cipher suites
   - protocol constants in every language
   - CLI usage (`openssl -newkey rsa:1024`, `ssh-keygen -t dsa`)
5. Separator-aware identifier matching: `_`, `.`, `-` and camelCase all count as boundaries. Short ambiguous names (`EC`, `DH`, `DES`, `P256`) only count inside crypto calls or as an exact string.
6. A minimal standard-library DER parser for certificates and keys.

## Install

Python 3.11+; no runtime dependencies.

```bash
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
python -m pip install .                                 # or: pip install "git+https://YOUR-GIT-HOST/qscs.git@v1.0.0"
qscs --version
```

## Usage

```bash
qscs .                                            # terminal summary (low severity and above)
qscs /path/to/repo -f all -o /tmp/qscs-report     # text + report.json, report.html, report.sarif, cbom.json
qscs . --profile cnsa2                            # CNSA 2.0 severities (ML-KEM-1024, ML-DSA-87, AES-256)
qscs . --exclude third_party --exclude '*.min.js' # extra excludes (also read from .qscsignore)
qscs . -f sarif --fail-on high                    # CI gate
qscs . --write-baseline qscs-baseline.json        # accept today's findings
qscs . --baseline qscs-baseline.json --new-only --fail-on high   # gate only new findings
qscs diff old/cbom.json new/cbom.json --fail-on-new-vulnerable   # compare inventories between commits
qscs rules                                        # list rule ids
qscs bench tests/corpus                           # measure precision/recall on a labelled corpus
```

Exit codes: `0` ok, `1` the `--fail-on` threshold was met, `2` invalid input or error.

`--fail-on` ignores findings below `--fail-min-confidence` (default `medium`), suppressed findings and, with
`--baseline`, unchanged findings.

The report directory is always excluded from the scan, and so is `qscs-report/`. Rescans never pick up their own
output.

## Classification and profiles

Each finding carries these fields:

- **status**: broken / quantum-vulnerable / hybrid / pqc / pqc-draft / pqc-prestandard / symmetric / legacy-hash
- **function**: key establishment, signature or unspecified
- **class**, from which the severity is derived
- **confidence**
- **detection channel**
- the **deadline** under the active profile

Profiles are data files in `src/qscs/data/profiles/`:

| Class | `nist` | `cnsa2` |
|---|---|---|
| Private key in repository | critical | critical |
| Broken today, legacy TLS, PQ explicitly disabled | high | high |
| Quantum-vulnerable key establishment (harvest-now-decrypt-later) | high | high |
| Quantum-vulnerable signature / unspecified | medium | high |
| PQ not enabled, TLS 1.3 not enabled, MD5/SHA-1 calls, PQC drafts, dependency/runtime below PQC floor | medium | medium (legacy hash: high) |
| ML-KEM-512/768, ML-DSA-44/65, SLH-DSA, AES-128/192, ChaCha20, hybrids without ML-KEM-1024 | info | medium |
| NIST PQC, hybrids, AES-256, dependency inventory | info | info |

Adjustments applied on top of the profile:

- Test, fixture and example paths are lowered one level.
- Comment, docstring and documentation mentions are always `info` with `low` confidence.
- Import lines, and classical groups listed next to a hybrid group, are treated as inventory (`info`).

## Suppressing reviewed findings

Inline (same line, or a comment-only line above). A reason is mandatory; without one the suppression is ignored and a
warning is printed:

```python
key = load_legacy_rsa()  # qscs: ignore[PQC001] reason="vendor HSM interop, migration ticket SEC-123"
```

`ignore[*]` suppresses every rule on that line. Suppressed findings remain in JSON/SARIF (as SARIF `inSource`
suppressions) so audits can see them.

**Baselines** (`--write-baseline`) store fingerprints made from the rule, path, algorithm and normalised evidence line,
not the line number. Moving code around therefore does not turn old findings into new ones.

**`.qscsignore`** at the scan root takes one glob per line, for example `third_party/` or `*.generated.go`.

## Outputs

- `report.json` (`qscs-report/1` schema): every finding with class, severity, confidence, deadline, snippet and fingerprint, plus a summary.
- `report.html`: self-contained, with a strict CSP and every value escaped.
- `report.sarif`: SARIF 2.1.0 with `security-severity`, `precision`, `partialFingerprints` and suppressions. Results are capped at GitHub's 25,000; the most severe are kept.
- `cbom.json`: CycloneDX 1.7 by default (`--cbom-version 1.6` for older consumers):
  - algorithm, protocol, certificate and key assets, plus library components with purls
  - registry-valid `algorithmFamily` and `ellipticCurve`
  - `nistQuantumSecurityLevel`
  - `evidence.occurrences` with file and line
- Output is deterministic: sorted keys, stable ordering, and no timestamp unless `--timestamp` is given. The same tree produces byte-identical reports.

Reports can contain source snippets. Store them as sensitive artifacts, or use `--no-snippets`.

## CI

- **GitHub:** the repository is a composite action (`action.yml`). Copy `examples/qscs-github.yml` into the scanned repository. It installs QSCS from the action itself, never from the scanned code, then uploads SARIF to code scanning and the reports as an artifact.
- **Jenkins:** see `examples/Jenkinsfile`. QSCS is installed from a pinned tag into a tool venv outside the workspace, and reports are written outside the scanned tree. Never run `pip install -e .` inside the repository being scanned: that installs and executes the target's code.

Recommended rollout:

1. Run informationally (`--fail-on never`).
2. Triage, suppress with reasons, and commit a baseline.
3. Gate new findings with `--baseline … --new-only --fail-on high`.

## Accuracy

`qscs bench tests/corpus` scores the tool against a labelled corpus. Every unlabelled line is expected to produce
nothing, so false positives count. The corpus covers Python, Java, Go, JavaScript, PHP, C, C#, Rust, Ruby, Swift, nine
config formats, real certificates (RSA, P-256, Ed25519, ML-DSA-65) and eight dependency formats. CI fails if precision
or recall drops below 0.97.

Current result: 171 labelled detections, precision 1.000, recall 1.000.

The same authors wrote the corpus and the rules, so this is a regression gate, not an independent accuracy claim. Tune
QSCS on your own repositories, and add every confirmed false positive or false negative to the corpus with a label.

As a scale check, the Python 3.15 standard library (about 2,400 files) scans in about 5 s with eight workers and under
130 MB of memory.

## Limitations

- QSCS is static evidence, not proof:
  - It cannot see runtime TLS negotiation, cloud-managed defaults, or algorithms chosen in code it cannot resolve: values built across functions or files, or outside Python, values beyond simple constants.
  - "Reachability" here means detected call sites, not proof that production traffic uses them.
- Dependency floors and policy names reflect vendor documentation as of December 2026; verify them before you enforce them.
  - Some of these floors are disputed. pyca/cryptography PQC support on OpenSSL wheels is reported as 48 by some sources and 49 by others.
  - The final NIST IR 8547 tables for SHA-1, SHA-224 and AES-128 have not been verified.
- A clean report does not prove PQ readiness. It also does not replace SCA tools such as OSV-Scanner, or scans of live endpoints.

## Rules

Run `qscs rules`:

- **PQC001–006:** RSA, ECC, EdDSA, DH, X25519/X448, DSA.
- **PQC008/009/017/018:** legacy protocols, undersized keys, TLS 1.3 not enabled, broken ciphers.
- **PQC010/014/015/020:** PQC, hybrid, obsolete drafts, pre-standard algorithms.
- **PQC011/012:** symmetric ciphers, legacy hashes.
- **PQC013:** private key material.
- **PQC016:** PQ key exchange disabled or not enabled.
- **DEP001–004:** dependency inventory, below the PQC floor, runtime below the floor, no PQC support.
- **PQC007** is retired and will not be reused.

## Development

```bash
python -m pip install -e ".[test]"
python -m pytest -q
python -m qscs bench tests/corpus --min-precision 0.97 --min-recall 0.97
```

`tests/schemas/` holds the official CycloneDX 1.6/1.7 and SARIF 2.1.0 schemas used for validation.
