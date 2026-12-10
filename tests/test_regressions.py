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
