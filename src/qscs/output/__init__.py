"""Report writers. All output is deterministic: sorted keys, stable ordering, no timestamps unless requested."""
import json


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
