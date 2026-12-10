"""One test per defect found in the v0.1.0 review."""
from conftest import rules_at, run


def test_tls12_and_tls13_are_not_legacy(repo):
    r = run(repo({"nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3;\n"}))
    assert r.findings == []


def test_tls10_is_legacy(repo):
    r = run(repo({"nginx.conf": "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n"}))
    assert rules_at(r, "nginx.conf", 1) == {"PQC008"}


def test_iana_cipher_suite_is_decomposed(repo):
    r = run(repo({"a.py": "c = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'\n"}))
    algs = {(f.algorithm, f.function) for f in r.findings}
    assert ("ECDH", "key-establishment") in algs
    assert ("RSA-PKCS1-SIG", "signature") in algs


def test_snake_and_camel_case_identifiers(repo):
    r = run(repo({"a.c": "generate_rsa_key();\nwc_MakeRsaKey(&k, 2048, e, &rng);\n"}))
    assert rules_at(r, "a.c", 1) == {"PQC001"}
    assert rules_at(r, "a.c", 2) == {"PQC001"}


def test_curve_aliases(repo):
    r = run(repo({"a.go": "c := elliptic.P256()\n", "b.py": "from cryptography.hazmat.primitives.asymmetric import ec\n"
                  "k = ec.generate_private_key(ec.SECP384R1())\nk2 = ec.generate_private_key(ec.SECP521R1())\n"}))
    params = {(f.file, f.param) for f in r.findings}
    assert ("a.go", "P-256") in params and ("b.py", "P-384") in params and ("b.py", "P-521") in params


def test_csproj_is_scanned(repo):
    r = run(repo({"App.csproj": '<Project><ItemGroup><PackageReference Include="Portable.BouncyCastle" '
                                'Version="1.9.0" /></ItemGroup></Project>\n'}))
    assert {"DEP001", "DEP004"} <= {f.rule_id for f in r.findings}


def test_json_secrets_are_redacted(repo):
    r = run(repo({"c.json": '{"password": "hunter2", "kty": "RSA", "api_key": "abc123"}\n'}))
    text = str(r.to_dict())
    assert "hunter2" not in text and "abc123" not in text
    assert any(f.rule_id == "PQC001" for f in r.findings)


def test_encrypted_and_openssh_private_keys_detected(repo):
    r = run(repo({
        "a.key": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nQUJD\n-----END ENCRYPTED PRIVATE KEY-----\n",
        "id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\nQUJD\n-----END OPENSSH PRIVATE KEY-----\n",
        "k.asc": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nQUJD\n-----END PGP PRIVATE KEY BLOCK-----\n",
    }))
    hit = {f.file for f in r.findings if f.rule_id == "PQC013"}
    assert hit >= {"a.key", "id_ed25519"}


def test_rescan_does_not_ingest_reports(repo, tmp_path):
    from qscs.cli import main
    root = repo({"a.py": "k = 'ECDSA'\n"})
    out = root / "qscs-report"
    counts = []
    for _ in range(3):
        assert main([str(root), "-f", "json,sarif,html,cbom", "-o", str(out)]) == 0
        counts.append(run(root, exclude_paths=[out]).to_dict()["summary"]["findings"])
    assert counts == [1, 1, 1]


def test_custom_output_dir_inside_target_is_excluded(repo):
    from qscs.cli import main
    import json
    root = repo({"a.py": "k = 'ECDSA'\n"})
    out = root / "reports" / "pqc"
    for _ in range(2):
        main([str(root), "-f", "json", "-o", str(out)])
    data = json.loads((out / "report.json").read_text())
    assert data["summary"]["findings"] == 1


def test_disablement_syntax_is_not_usage(repo):
    r = run(repo({"httpd.conf": "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLCipherSuite HIGH:!aNULL:!MD5:!RC4\n",
                  "a.py": "import ssl\nctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1\n"}))
    assert r.findings == []


def test_prose_blowfish_is_not_cipher_use(repo):
    r = run(repo({"emoji.py": 'EMOJI = {"blowfish": "\\U0001f421"}\n',
                  "c.py": "from Crypto.Cipher import Blowfish\nc = Blowfish.new(key, Blowfish.MODE_CBC)\n"}))
    assert not any(f.file == "emoji.py" for f in r.findings)
    assert "PQC018" in rules_at(r, "c.py", 2)


def test_hybrid_group_is_positive_not_classical_high(repo):
    r = run(repo({"nginx.conf": "ssl_ecdh_curve X25519MLKEM768:X25519;\n"}))
    sev = {f.rule_id: f.severity for f in r.findings}
    assert sev["PQC014"] == "info"
    assert "PQC016" not in sev
    assert sev.get("PQC005", "info") == "info"


def test_classical_group_pinning_is_flagged(repo):
    r = run(repo({"nginx.conf": "ssl_ecdh_curve X25519:prime256v1;\n"}))
    f = [f for f in r.findings if f.rule_id == "PQC016"]
    assert f and f[0].severity == "high"


def test_pqc_identifiers_detected(repo):
    r = run(repo({"a.go": "g := tls.X25519MLKEM768\n", "sshd_config": "KexAlgorithms mlkem768x25519-sha256\n",
                  "a.cs": "var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);\n",
                  "b.go": "g := \"X25519Kyber768Draft00\"\n"}))
    rules = {(f.file, f.rule_id) for f in r.findings}
    assert ("a.go", "PQC014") in rules and ("sshd_config", "PQC014") in rules
    assert ("a.cs", "PQC010") in rules and ("b.go", "PQC015") in rules


def test_self_scan_has_no_high_findings():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    r = run(root)
    bad = [f for f in r.active() if f.severity in ("critical", "high")]
    assert bad == [], [(f.file, f.line, f.rule_id) for f in bad][:10]


def test_algorithm_letters_inside_random_tokens_are_ignored(repo):
    r = run(repo({"dns.js": "TXT('@', 'google-site-verification=q8Zr-Rc4kT_9wXbA2LmPq7VnYc3HdE5fGjK1sUoIa0w'),\n"}))
    assert r.findings == []


def test_terraform_ephemeral_and_adjacent_lines_fold(repo):
    tf = 'ephemeral "tls_private_key" "k" {\n  algorithm   = "ECDSA"\n  ecdsa_curve = "P256"\n}\n'
    r = run(repo({"main.tf": tf}))
    sev = {(f.line, f.channel): f.severity for f in r.findings}
    assert sev[(2, "config")] == "medium"
    assert all(s == "info" for (ln, ch), s in sev.items() if ch != "config")


def test_repeated_bare_references_reported_once(repo):
    body = "".join(f'  path{i} = "ssh_host_rsa_key"\n' for i in range(5))
    r = run(repo({"m.tf": "locals {\n" + body + "}\n"}))
    sevs = sorted(f.severity for f in r.findings if f.algorithm == "RSA")
    assert sevs.count("medium") == 1 and sevs.count("info") == 4


def test_test_named_dirs_lower_severity_and_ssh_host_keys_found(repo):
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAAFAKE\n-----END OPENSSH PRIVATE KEY-----\n"
    r = run(repo({"test-certs/ssh_host_rsa_key": key, "docker/ssh_host_ecdsa_key": key}))
    sev = {f.file: f.severity for f in r.findings if f.rule_id == "PQC013"}
    assert sev == {"test-certs/ssh_host_rsa_key": "high", "docker/ssh_host_ecdsa_key": "critical"}


def test_digest_for_naming_is_not_security_use(repo):
    r = run(repo({"j.py": "from hashlib import sha1\nh = sha1()\nh.update(b'x')\njob_name = 'db-{}'.format(h.hexdigest())\n"}))
    assert {f.severity for f in r.findings if f.algorithm == "SHA-1"} == {"info"}


def test_swiftpm_package_resolved_inventory(repo):
    pr = '{"pins": [{"identity": "swift-crypto", "state": {"version": "3.1.0"}}], "version": 2}\n'
    r = run(repo({"Package.resolved": pr}))
    assert any(f.rule_id.startswith("DEP") and "swift-crypto" in (f.snippet or f.message) for f in r.findings)


def test_cargo_lock_duplicate_crates_get_own_lines(repo):
    lock = ('[[package]]\nname = "ring"\nversion = "0.16.20"\n\n[[package]]\nname = "ring"\nversion = "0.17.8"\n')
    r = run(repo({"Cargo.lock": lock}))
    assert sorted({f.line for f in r.findings if "ring" in (f.snippet or "")}) == [2, 6]


def test_terraform_md5_label_is_not_security_use(repo):
    r = run(repo({"main.tf": 'locals {\n  label_hash = md5(var.init_script)\n}\n'}))
    assert {f.severity for f in r.findings} <= {"info"}


def test_rustls_ring_backend_is_flagged(repo):
    toml = '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["ring"] }\n' \
           'ok-rustls = { version = "1", features = ["ring", "aws_lc_rs"] }\n'
    rs = "fn main() {\n    let _ = rustls::crypto::ring::default_provider().install_default();\n}\n"
    r = run(repo({"Cargo.toml": toml, "src/main.rs": rs}))
    assert "PQC016" in rules_at(r, "Cargo.toml", 2)
    assert "PQC016" not in rules_at(r, "Cargo.toml", 3)
    assert "PQC016" in rules_at(r, "src/main.rs", 2)


def test_gcp_ssl_policy_default_min_tls(repo):
    tf = 'resource "google_compute_ssl_policy" "a" {\n  profile = "COMPATIBLE"\n}\n' \
         'resource "google_compute_ssl_policy" "b" {\n  min_tls_version = "TLS_1_2"\n}\n'
    r = run(repo({"main.tf": tf}))
    assert "PQC008" in rules_at(r, "main.tf", 1)
    assert not any(f.line >= 4 for f in r.findings if f.rule_id == "PQC008")


def test_alb_ingress_annotation_policy(repo):
    r = run(repo({"locals.tf": 'locals {\n  a = {\n    "alb.ingress.kubernetes.io/ssl-policy" = "ELBSecurityPolicy-2016-08"\n  }\n}\n',
                  "ing.yaml": "metadata:\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: "
                              "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\n"}))
    assert {"PQC016", "PQC008"} <= rules_at(r, "locals.tf", 3)
    assert not {"PQC016", "PQC008"} & rules_at(r, "ing.yaml", 3)


def test_acm_kms_cloudfront(repo):
    tf = ('resource "aws_acm_certificate" "c" {\n  domain_name = "x"\n}\n'
          'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "ECC_NIST_P384"\n}\n'
          'resource "aws_cloudfront_distribution" "d" {\n  viewer_certificate {\n'
          '    minimum_protocol_version = "TLSv1_2016"\n  }\n}\n')
    r = run(repo({"main.tf": tf}))
    by = {(f.rule_id, f.line): f for f in r.findings}
    assert by[("PQC001", 1)].param == "2048"
    assert by[("PQC002", 5)].param == "P-384"
    assert ("PQC008", 9) in by


def test_cargo_caret_requirement_and_table_form(repo):
    toml = ('[package]\nname = "tls-setup"\n\n[dependencies]\np256 = { version = "0.13", features = ["ecdsa"] }\n'
            '\n[dependencies.rustls]\nversion = "0.23"\n')
    r = run(repo({"Cargo.toml": toml}))
    assert {f.confidence for f in r.findings if f.rule_id == "DEP002"} == {"low"}
    assert any(f.rule_id == "DEP001" and f.line == 7 for f in r.findings)
    assert {f.channel for f in r.findings if f.line == 5} == {"dependency"}
    r2 = run(repo({"x/Cargo.toml": '[dependencies]\nrustls = "0.21"\n'}))
    assert {f.confidence for f in r2.findings if f.rule_id == "DEP002" and f.file == "x/Cargo.toml"} == {"high"}


def test_rust_test_modules_are_test_code(repo):
    r = run(repo({"src/jwt/test.rs": "let rsa = openssl::rsa::Rsa::generate(2048).unwrap();\n"}))
    assert r.findings and all("test" in f.tags for f in r.findings)
