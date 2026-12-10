"""CycloneDX 1.7 (default) or 1.6 Cryptography Bill of Materials."""
from __future__ import annotations

import re
import uuid

from .. import __version__
from ..catalog import ALGORITHMS, CURVES, OIDS, PROTOCOL_VERSIONS, nist_quantum_level
from ..model import SEV_RANK, display_name

_FUNCS = {
    "kem": ["keygen", "encapsulate", "decapsulate"], "key-agree": ["keygen", "keyderive"],
    "pke": ["encrypt", "decrypt"], "signature": ["sign", "verify"], "hash": ["digest"],
    "block-cipher": ["encrypt", "decrypt"], "stream-cipher": ["encrypt", "decrypt"], "ae": ["encrypt", "decrypt"],
}
_PURL = {"npm": "npm", "pypi": "pypi", "go": "golang", "maven": "maven", "cargo": "cargo", "nuget": "nuget",
         "composer": "composer", "gem": "gem"}
_EXACT = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+][\w.]+)?$")
_EXCLUDE_CHANNELS = {"comment", "doc"}


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-").lower()


def _curve_id(param: str | None, alg: str) -> str | None:
    if alg == "X25519":
        return "other/Curve25519"
    if alg == "X448":
        return "other/Curve448"
    if param in CURVES:
        return CURVES[param][0]
    return None


def _purl(eco: str, name: str, version: str | None) -> str:
    t = _PURL[eco]
    if eco == "maven" and ":" in name:
        g, a = name.split(":", 1)
        path = f"{g}/{a}"
    elif eco == "npm" and name.startswith("@"):
        path = name.replace("@", "%40", 1)
    else:
        path = name
    ver = f"@{version}" if version and _EXACT.match(version) else ""
    return f"pkg:{t}/{path}{ver}"


def to_cbom(result, spec: str = "1.7", timestamp: str | None = None) -> dict:
    if spec not in ("1.6", "1.7"):
        raise ValueError("CycloneDX spec version must be 1.6 or 1.7")
    comps: dict[str, dict] = {}
    occ: dict[str, list] = {}
    worst: dict[str, str] = {}
    rules: dict[str, set] = {}
    libs: list[str] = []
    alg_of: dict[str, str] = {}

    def note(ref, f):
        o = {"location": f.file, "additionalContext": f"{f.rule_id} {f.severity}"}
        if f.line > 0:
            o["line"] = f.line
        occ.setdefault(ref, []).append(o)
        if ref not in worst or SEV_RANK[f.severity] < SEV_RANK[worst[ref]]:
            worst[ref] = f.severity
        rules.setdefault(ref, set()).add(f.rule_id)

    def algorithm_ref(alg_id: str, param: str | None) -> str:
        a = ALGORITHMS[alg_id]
        ref = "crypto/algorithm/" + _slug(alg_id + (f"-{param}" if param else ""))
        alg_of[ref] = alg_id
        if ref in comps:
            return ref
        if a.asset == "protocol":
            ver = PROTOCOL_VERSIONS[alg_id]
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": a.name,
                          "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                              "type": "tls" if alg_id.startswith("TLS") else "other", "version": ver}}}
            return ref
        props: dict = {"primitive": a.primitive, "cryptoFunctions": _FUNCS.get(a.primitive, ["unknown"])}
        if spec == "1.7" and a.family:
            props["algorithmFamily"] = a.family
        if param and not param.isdigit() and param not in CURVES and alg_id != "EDDSA":
            props["parameterSetIdentifier"] = param
        elif param and param.isdigit():
            props["parameterSetIdentifier"] = param
        curve = _curve_id(param if alg_id != "EDDSA" else param, alg_id)
        if curve:
            if spec == "1.7":
                props["ellipticCurve"] = curve
            else:
                props["curve"] = curve.split("/", 1)[1]
        if alg_id == "ECB":
            props["mode"] = "ecb"
        q = nist_quantum_level(alg_id, param)
        if q is not None:
            props["nistQuantumSecurityLevel"] = q
        comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": display_name(alg_id, param),
                      "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}}
        return ref

    for f in result.findings:
        if f.channel in _EXCLUDE_CHANNELS:
            continue
        ex = f.extras
        if f.rule_id == "DEP001":
            eco, name, ver = ex.get("ecosystem"), ex.get("package"), ex.get("version")
            if eco not in _PURL or not name:
                continue
            purl = _purl(eco, name, ver)
            ref = purl
            if ref not in comps:
                c = {"type": "library", "bom-ref": ref, "name": name, "purl": purl,
                     "properties": [{"name": "qscs:pqcSupport", "value": ex.get("pqc_support", "unknown")}]}
                if ver:
                    c["version"] = ver
                comps[ref] = c
                libs.append(ref)
            note(ref, f)
            continue
        if f.channel == "certificate" and "sha256_fingerprint" in ex and f.algorithm:
            cref = "crypto/certificate/" + ex["sha256_fingerprint"][:16]
            if f.match == "certificate public key":
                alg_ref = algorithm_ref(f.algorithm, f.param)
                key_ref = cref + "/public-key"
                comps.setdefault(key_ref, {"type": "cryptographic-asset", "bom-ref": key_ref,
                                           "name": f"public key ({display_name(f.algorithm, f.param)})",
                                           "cryptoProperties": {"assetType": "related-crypto-material",
                                                                "relatedCryptoMaterialProperties": {
                                                                    "type": "public-key", "algorithmRef": alg_ref}}})
                if f.param and f.param.isdigit():
                    comps[key_ref]["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] = int(f.param)
                sig_alg = OIDS.get(ex.get("signature_algorithm_oid", ""), (None, None))[0]
                cert = {"subjectName": f"CN={ex.get('certificate_subject') or ''}",
                        "issuerName": f"CN={ex.get('certificate_issuer') or ''}",
                        "notValidBefore": ex.get("not_before"), "notValidAfter": ex.get("not_after"),
                        "subjectPublicKeyRef": key_ref, "certificateFormat": "X.509"}
                if sig_alg:
                    cert["signatureAlgorithmRef"] = algorithm_ref(sig_alg, None)
                comps.setdefault(cref, {"type": "cryptographic-asset", "bom-ref": cref,
                                        "name": f"certificate {ex.get('certificate_subject') or cref[-16:]}",
                                        "cryptoProperties": {"assetType": "certificate",
                                                             "certificateProperties": cert}})
                note(cref, f)
                note(alg_ref, f)
            else:
                note(algorithm_ref(f.algorithm, f.param), f)
            continue
        if f.algorithm and f.algorithm in ALGORITHMS:
            note(algorithm_ref(f.algorithm, f.param), f)
            if ex.get("key_type") == "private-key":
                kref = "crypto/key/" + _slug(f"{f.file}-{f.line}")
                comps.setdefault(kref, {"type": "cryptographic-asset", "bom-ref": kref,
                                        "name": f"private key ({display_name(f.algorithm, f.param)})",
                                        "cryptoProperties": {"assetType": "related-crypto-material",
                                                             "relatedCryptoMaterialProperties": {
                                                                 "type": "private-key",
                                                                 "algorithmRef": algorithm_ref(f.algorithm, f.param)}}})
                note(kref, f)
    components = []
    for ref in sorted(comps):
        c = comps[ref]
        if ref in occ:
            seen, items = set(), []
            for o in sorted(occ[ref], key=lambda o: (o["location"], o.get("line", 0), o["additionalContext"])):
                k = (o["location"], o.get("line", 0), o["additionalContext"])
                if k not in seen:
                    seen.add(k)
                    items.append(o)
            c["evidence"] = {"occurrences": items}
            props = [p for p in c.get("properties", [])]
            props += [{"name": "qscs:severity", "value": worst[ref]},
                      {"name": "qscs:rules", "value": ",".join(sorted(rules[ref]))}]
            a = ALGORITHMS.get(alg_of.get(ref, ""))
            if a:
                props.append({"name": "qscs:status", "value": a.status})
            c["properties"] = props
        components.append(c)
    target_name = result.root.name or "target"
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "qscs:" + target_name + ":" + ",".join(sorted(comps)))
    bom = {
        "bomFormat": "CycloneDX", "specVersion": spec, "serialNumber": f"urn:uuid:{serial}", "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "qscs", "version": __version__}]},
            "component": {"type": "application", "bom-ref": "target", "name": target_name},
            "properties": [{"name": "qscs:profile", "value": result.profile_id}],
        },
        "components": components,
        "dependencies": [{"ref": "target", "dependsOn": sorted(libs)}] + [{"ref": r} for r in sorted(libs)],
    }
    if timestamp:
        bom["metadata"]["timestamp"] = timestamp
    return bom
