import base64
import json
import random

from conftest import CORPUS, run
from qscs import bench
from qscs.detect.certs import DERError, parse_certificate
from qscs.lexer import LANGS, split_views
from qscs.output.cbom import to_cbom
from qscs.output.sarif import to_sarif


def test_corpus_accuracy():
    out = bench.run(CORPUS)
    total = out["by_group"]["TOTAL"]
    assert total["precision"] >= 0.97 and total["recall"] >= 0.97, "\n".join(out["errors"])
    for name, g in out["by_group"].items():
        assert g["precision"] >= 0.9 and g["recall"] >= 0.9, (name, g, out["errors"])


def test_private_key_body_never_in_any_output(repo):
    body = base64.b64encode(b"TOPSECRETKEYMATERIAL" * 8).decode()
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + \
          "\n-----END RSA PRIVATE KEY-----\n"
    r = run(repo({"k.pem": pem, "config/app.yaml": "tls:\n  key: |\n" + "".join("    " + ln + "\n" for ln in pem.splitlines())}))
    blob = json.dumps(r.to_dict()) + json.dumps(to_sarif(r)) + json.dumps(to_cbom(r))
    for i in range(0, len(body) - 16, 16):
        assert body[i:i + 16] not in blob
    assert {f.file for f in r.findings if f.rule_id == "PQC013"} == {"k.pem", "config/app.yaml"}


def test_der_parser_never_raises_unexpectedly():
    rng = random.Random(1234)
    from pathlib import Path
    seed = (CORPUS / "certs" / "rsa2048.der").read_bytes()
    for _ in range(3000):
        b = bytearray(seed)
        for _ in range(rng.randint(1, 8)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        if rng.random() < 0.3:
            b = b[: rng.randrange(len(b))]
        try:
            parse_certificate(bytes(b))
        except (DERError, IndexError, ValueError):
            pass


def test_lexer_preserves_layout_on_random_input():
    rng = random.Random(99)
    alphabet = "ab\"'`#/*\\\n -=<!>[]{}\t$"
    for lang in LANGS:
        for _ in range(200):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 200)))
            code, comm = split_views(text, lang)
            assert len(code) == len(text) == len(comm)
            assert code.count("\n") == text.count("\n") == comm.count("\n")


def test_scanner_survives_garbage_files(repo):
    rng = random.Random(7)
    files = {}
    for i, name in enumerate(["a.py", "b.java", "c.tf", "d.pem", "package.json", "pom.xml", "go.mod", "Cargo.toml",
                              "e.crt", "f.der", "App.csproj", "yarn.lock"]):
        files[name] = bytes(rng.randrange(1, 256) for _ in range(2000))
    r = run(repo(files))
    assert r.files_scanned + r.skipped.get("binary", 0) + r.skipped.get("error", 0) == len(files)
    assert r.skipped.get("error", 0) == 0, r.warnings
