# Changelog

## 1.0.0 (2026-12-10)

Rewrite of the 0.1.0 prototype.

### Fixed (0.1.0 defects)
- `TLSv1.2`/`TLSv1.3` were reported as legacy TLS.
- Cipher-suite names (`TLS_ECDHE_RSA_WITH_…`), snake_case/camelCase identifiers, `elliptic.P256()`,
  `ec.SECP384R1()`, secp384r1/secp521r1 produced no findings.
- Hybrid/PQC identifiers (`X25519MLKEM768`, `MLKEM768`, `mlkem768x25519-sha256`, .NET `MLKem`) were missed and hybrid
  group lists were reported as classical "high".
- Disable syntax (`-TLSv1`, `!MD5`, `OP_NO_TLSv1`) was reported as usage.
- `.csproj` files were never scanned.
- JSON secrets (`"password": "…"`) leaked into report snippets.
- `ENCRYPTED PRIVATE KEY`, OpenSSH, PGP and PuTTY private keys were not detected.
- Rescans re-ingested previous reports (finding counts grew on every run).
- The Jenkins example installed and executed the scanned repository.

### Added
- Classification model (status, function, class, confidence, deadline) with `nist` and `cnsa2` profiles.
- Comment-aware lexer, Python AST analysis, config/IaC analysis, certificate/key DER parser, lockfile parsers with PQC
  version floors.
- CycloneDX 1.7/1.6 CBOM output validated against the official schemas; SARIF with fingerprints and suppressions.
- Inline suppressions with mandatory reasons, line-shift-robust baselines, `--new-only`, `qscs diff`, `qscs bench`.
- Labelled multi-language corpus, schema/determinism/fuzz tests, GitHub Action, CI matrix.

### Changed
- Rule PQC006 is now DSA; PQC007 is retired. Python 3.11+ is required (stdlib `tomllib`).
