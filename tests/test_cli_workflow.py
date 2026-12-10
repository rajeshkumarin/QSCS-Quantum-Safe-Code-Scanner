import json

from qscs.cli import main


def test_exit_codes(repo, capsys):
    root = repo({"a.py": "k = 'ECDSA'\n", "b.conf": "ssl_protocols TLSv1;\n"})
    assert main([str(root)]) == 0
    assert main([str(root), "--fail-on", "high"]) == 1
    assert main([str(root / "missing")]) == 2
    assert main([str(root), "--format", "bogus"]) == 2


def test_fail_on_ignores_low_confidence(repo):
    root = repo({"README.md": "We still use RSA and SSLv3 somewhere.\n"})
    assert main([str(root), "--fail-on", "low"]) == 0


def test_inline_suppression_requires_reason(repo, capsys):
    root = repo({"a.py": "k = 'ECDSA'  # qscs: ignore[PQC002] reason=\"legacy interop SEC-1\"\n"
                         "j = 'ECDSA'  # qscs: ignore[PQC002]\n",
                 "b.conf": "# qscs: ignore[*] reason=\"vendor appliance\"\nssl_protocols TLSv1;\n"})
    assert main([str(root), "--fail-on", "info", "-f", "json", "-o", str(root.parent / "out")]) == 1
    data = json.loads((root.parent / "out" / "report.json").read_text())
    sup = {(f["file"], f["line"]): f.get("suppressed") for f in data["findings"]}
    assert sup[("a.py", 1)] == "legacy interop SEC-1"
    assert sup[("a.py", 2)] is None
    assert sup[("b.conf", 2)] == "vendor appliance"
    assert any("without reason" in w for w in data["warnings"])


def test_baseline_survives_line_shifts(repo, tmp_path):
    root = repo({"a.py": "x = 1\nk = 'ECDSA'\n"})
    base = tmp_path / "baseline.json"
    assert main([str(root), "--write-baseline", str(base), "-q"]) == 0
    (root / "a.py").write_text("x = 1\n\n\n# moved\nk = 'ECDSA'\n")
    assert main([str(root), "--baseline", str(base), "--new-only", "--fail-on", "low"]) == 0
    (root / "b.py").write_text("t = 'TLSv1'\n")
    assert main([str(root), "--baseline", str(base), "--new-only", "--fail-on", "low"]) == 1


def test_cbom_diff(repo, tmp_path, capsys):
    root = repo({"a.py": "k = 'ML-KEM-768'\n"})
    main([str(root), "-f", "cbom", "-o", str(tmp_path / "old")])
    (root / "b.py").write_text("r = 'RSA'\n")
    main([str(root), "-f", "cbom", "-o", str(tmp_path / "new")])
    capsys.readouterr()
    rc = main(["diff", str(tmp_path / "old" / "cbom.json"), str(tmp_path / "new" / "cbom.json"),
               "--fail-on-new-vulnerable"])
    out = capsys.readouterr().out
    assert rc == 1 and "+ RSA" in out


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    assert "PQC016" in capsys.readouterr().out
