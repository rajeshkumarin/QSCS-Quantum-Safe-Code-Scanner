import json

import pytest

from conftest import CORPUS, run, validator
from qscs.output import dumps
from qscs.output.cbom import to_cbom
from qscs.output.html import render as html_render
from qscs.output.sarif import to_sarif


@pytest.fixture(scope="module")
def corpus_result():
    return run(CORPUS)


def test_json_is_deterministic():
    a = dumps(run(CORPUS).to_dict())
    b = dumps(run(CORPUS, jobs=2).to_dict())
    assert a == b


@pytest.mark.parametrize("spec,schema", [("1.7", "bom-1.7.schema.json"), ("1.6", "bom-1.6.schema.json")])
def test_cbom_validates_against_official_schema(corpus_result, spec, schema):
    bom = to_cbom(corpus_result, spec)
    errors = sorted(validator(schema).iter_errors(bom), key=lambda e: list(e.path))
    assert errors == [], [(list(e.path), e.message[:200]) for e in errors[:5]]


def test_cbom_algorithm_families_are_registry_values(corpus_result):
    reg = json.loads((CORPUS.parent / "schemas" / "cryptography-defs.json").read_text())
    families = {a["family"] for a in reg["algorithms"]}
    bom = to_cbom(corpus_result, "1.7")
    used = {c["cryptoProperties"]["algorithmProperties"].get("algorithmFamily")
            for c in bom["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
    used.discard(None)
    assert used and used <= families


def test_cbom_has_certificates_and_libraries(corpus_result):
    bom = to_cbom(corpus_result)
    kinds = {c.get("cryptoProperties", {}).get("assetType", c["type"]) for c in bom["components"]}
    assert {"algorithm", "certificate", "related-crypto-material", "protocol", "library"} <= kinds
    names = {c["name"] for c in bom["components"]}
    assert "ML-DSA-65" in names and "X25519MLKEM768" in names


def test_sarif_validates(corpus_result):
    sarif = to_sarif(corpus_result)
    errors = list(validator("sarif-2.1.0.json").iter_errors(sarif))
    assert errors == [], [e.message[:200] for e in errors[:5]]
    res = sarif["runs"][0]["results"]
    assert all("qscsFingerprint/v1" in r["partialFingerprints"] for r in res)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert all(float(r["properties"]["security-severity"]) > 0 for r in rules)


def test_no_snippets_mode_has_no_snippets(corpus_result):
    d = corpus_result.to_dict(snippets=False)
    assert all("snippet" not in f for f in d["findings"])
    sarif = to_sarif(corpus_result, snippets=False)
    assert "snippet" not in json.dumps(sarif)


def test_html_escapes(repo):
    r = run(repo({"a.js": "const x = '<script>alert(1)</script>'; crypto.createHash('md5')\n"}))
    page = html_render(r)
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;" in page


def test_cnsa_profile_raises_parameter_findings(repo):
    root = repo({"a.java": 'KeyPairGenerator.getInstance("ML-KEM-768");\nKeyPairGenerator.getInstance("ML-KEM-1024");\n'})
    nist = {f.line: f.severity for f in run(root).findings}
    cnsa = {f.line: f.severity for f in run(root, profile="cnsa2").findings}
    assert nist == {1: "info", 2: "info"}
    assert cnsa == {1: "medium", 2: "info"}
