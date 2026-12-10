import json
from pathlib import Path

import pytest

from qscs.engine import ScanOptions, scan

HERE = Path(__file__).parent
CORPUS = HERE / "corpus"
SCHEMAS = HERE / "schemas"


def write(root: Path, files: dict) -> Path:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    return root


def run(root: Path, **kw):
    return scan(root, ScanOptions(**kw))


def rules_at(result, file: str, line: int) -> set:
    return {f.rule_id for f in result.findings if f.file == file and f.line == line}


@pytest.fixture
def repo(tmp_path):
    def make(files: dict) -> Path:
        return write(tmp_path / "repo", files)
    return make


def validator(schema_file: str):
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    reg = referencing.Registry()
    for f in SCHEMAS.glob("*.json"):
        s = json.loads(f.read_text("utf-8"))
        res = referencing.Resource.from_contents(s, default_specification=referencing.jsonschema.DRAFT7)
        reg = reg.with_resource(f.name, res)
        if "$id" in s:
            reg = reg.with_resource(s["$id"], res)
    schema = json.loads((SCHEMAS / schema_file).read_text("utf-8"))
    return jsonschema.Draft7Validator(schema, registry=reg)
