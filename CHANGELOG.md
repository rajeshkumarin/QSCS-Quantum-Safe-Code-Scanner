# Changelog

## 2.0.1 (2026-12-10)

Fixes from the first runs against real AWS and GCP accounts.

### Fixed
- GCP: an invalid asset type (`RegionTargetHttpsProxy`, `RegionSslCertificate`) made every Cloud Asset Inventory call fail.
- GCP: when Cloud Asset Inventory is disabled or not permitted, QSCS now falls back to read-only per-service list commands (compute SSL policies, proxies, certificates; Certificate Manager; Cloud SQL; Cloud KMS).
- AWS IoT Core: AWS-created default endpoints exist in every region. They are now reported only where IoT is used (things, registered CAs or custom endpoints), as one finding per region.
- Expired, revoked or failed ACM certificates are info ("delete it").

### Changed
- `--aws-profile`, `--gcp-scope` and `--azure-subscription` accept comma-separated lists; each writes its own snapshot file.
- "Not checked" groups identical failures and shows a count. A service that does not exist in a region, or an API that is not enabled in a project, is no longer a gap: they are counted as `not_offered_in_region` and `services_not_enabled`.
- Errors are re-classified from the stored message when a snapshot is analysed, so older snapshots benefit from classifier fixes.
- KMS key-ring discovery probes `global` first and stops on project-level errors.
- Text and HTML reports label each cloud scope (profile and account, or project).

## 2.0.0 (2026-12-10)

### Added: read-only cloud inventory
- `qscs cloud collect --cloud aws,gcp,azure` writes a `qscs-cloud-snapshot/1` snapshot using only allowlisted
  list/describe/get commands of the aws, gcloud and az CLIs (no shell, no secrets, no exports).
- `qscs scan --cloud ...` collects and analyses in one run; `--cloud-snapshot DIR` analyses offline; `--cloud-only`
  skips the code scan; `--sarif-include-cloud` adds cloud results to SARIF.
- AWS: ALB/NLB, Classic ELB, CloudFront, API Gateway, ACM, Private CA, KMS, IoT Core (domain configs, CAs), Transfer
  Family, RDS CA. GCP: Cloud Asset Inventory (SSL policies, proxies, certificates, Cloud KMS, Cloud SQL CA). Azure:
  Resource Graph (App Gateway, Storage, SQL, Redis, App Service, Front Door, API Management) and Key Vault.
- Failed checks are reported as "Not checked" in text, JSON and HTML; the HTML report has a code/cloud filter.
- New class `pq-not-available` for services with no post-quantum option (low under nist, medium under cnsa2).
- Vendor policy knowledge in `data/cloud/policies.json`.

### Changed
- Report JSON gains a `cloud` section; findings without a source line (cloud) have `line: 0` and no CBOM line.

### Code-scan tuning (from a first scan of a real multi-repo Rust/Terraform/Swift/Kotlin codebase)
- Added PQC016 for rustls built with only the `ring` backend (Cargo.toml features, `crypto::ring::default_provider()`).
- Added ELB policies set in ALB ingress annotations, Helm values and locals (`alb.ingress.kubernetes.io/ssl-policy`).
- Added Terraform `aws_acm_certificate` key type (RSA-2048 default), `aws_kms_key` key spec,
  `aws_cloudfront_distribution` minimum protocol, `google_compute_ssl_policy` minimum TLS (TLS 1.0 when unset), and
  `ephemeral`/`data` blocks.
- Added SwiftPM `Package.resolved`, Google Apps Script (`.gs`), SSH host key files (`ssh_host_*_key`, `*_key`),
  Cargo `[workspace.dependencies]` and `[dependencies.NAME]` tables.
- Cargo/npm caret requirements that also allow the post-quantum floor (`rustls = "0.23"`) are DEP002 at low
  confidence: the lockfile decides.
- Repeated bare references to one algorithm in a file, and lines next to a stronger config/certificate finding, are
  reported once; the rest are info. Manifest lines report the dependency finding only.
- Digests used to build names, labels or versions are info. `test-certs/`, `load-test/`, `test_ca/`, Rust `test.rs`
  and `tests.rs` count as test code.
- Fixed: algorithm names inside random tokens (site-verification strings, base64), e.g. "Rc4"; two versions of one
  crate in Cargo.lock reported on the same line; Cargo dependency lines pointing at the wrong line.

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
