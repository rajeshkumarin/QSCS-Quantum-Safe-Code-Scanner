"""GCP: one read-only Cloud Asset Inventory call, then analysis of the snapshot."""
from __future__ import annotations

import re

from ..catalog import KE, SIG
from .common import Recorder, calls, cert_findings, cfind, policies

PROVIDER = "gcp"
ASSET_TYPES = [
    "compute.googleapis.com/SslPolicy",
    "compute.googleapis.com/TargetHttpsProxy",
    "compute.googleapis.com/TargetSslProxy",
    "compute.googleapis.com/SslCertificate",
    "certificatemanager.googleapis.com/Certificate",
    "cloudkms.googleapis.com/CryptoKey",
    "sqladmin.googleapis.com/Instance",
]
# direct read-only list commands used when Cloud Asset Inventory is unavailable: key -> (gcloud args, asset type)
DIRECT = {
    "compute.ssl-policies": (["compute", "ssl-policies", "list"], "compute.googleapis.com/SslPolicy"),
    "compute.target-https-proxies": (["compute", "target-https-proxies", "list"],
                                     "compute.googleapis.com/TargetHttpsProxy"),
    "compute.target-ssl-proxies": (["compute", "target-ssl-proxies", "list"], "compute.googleapis.com/TargetSslProxy"),
    "compute.ssl-certificates": (["compute", "ssl-certificates", "list"], "compute.googleapis.com/SslCertificate"),
    "certificate-manager.certificates": (["certificate-manager", "certificates", "list"],
                                         "certificatemanager.googleapis.com/Certificate"),
    "sql.instances": (["sql", "instances", "list"], "sqladmin.googleapis.com/Instance"),
}


def collect(runner, scope: str | None = None, workers: int = 8) -> dict:
    rec = Recorder(PROVIDER, runner, workers)
    if not scope:
        r = rec.call("config.get-value", ["gcloud", "config", "get-value", "project", "--quiet"])
        project = str(r.data).strip() if r.ok and r.data else ""
        if not project:
            rec.calls[-1].update({"ok": False, "error_kind": "auth",
                                  "error": "no --gcp-scope given and no default gcloud project configured"})
            return rec.snapshot({"scope": None})
        scope = f"projects/{project}"
    kind, _, ident = scope.partition("/")
    flag = {"projects": "--project", "organizations": "--organization", "folders": "--folder"}.get(kind)
    if not flag or not ident:
        raise ValueError("--gcp-scope must be projects/ID, organizations/NUM or folders/NUM")
    r = rec.call("asset.list", ["gcloud", "asset", "list", f"{flag}={ident}", "--content-type=resource",
                                "--asset-types=" + ",".join(ASSET_TYPES), "--format=json", "--quiet"], scope)
    if r.ok or kind != "projects":
        return rec.snapshot({"scope": scope, "method": "cloud-asset-inventory"})
    # Fallback: per-service list commands (project scope only)
    rec.calls[-1]["params"]["superseded"] = True
    pj = ["--project", ident, "--format=json", "--quiet"]

    def direct(item):
        key, (args, _t) = item
        rec.call(key, ["gcloud", *args, *pj], scope)
    rec.parallel(direct, list(DIRECT.items()))
    locs = rec.call("kms.locations", ["gcloud", "kms", "locations", "list", *pj], scope)
    loc_ids = [x.get("locationId") for x in (locs.data or [])] if locs.ok and isinstance(locs.data, list) else []

    def rings(loc):
        rr = rec.call("kms.keyrings", ["gcloud", "kms", "keyrings", "list", "--location", loc, *pj], scope,
                      {"location": loc})
        return [x.get("name") for x in (rr.data or [])] if rr.ok and isinstance(rr.data, list) else []
    # Probe "global" first: a project-level error (API disabled, no permission, billing off) applies to every
    # location, so record it once instead of once per location.
    ring_names = rings("global") if "global" in loc_ids else []
    if rec.calls[-1]["ok"] or "global" not in loc_ids:
        ring_names += [n for lst in rec.parallel(rings, [x for x in loc_ids if x != "global"]) for n in lst if n]

    def keys(ring):
        loc = ring.split("/locations/")[1].split("/")[0]
        rec.call("kms.keys", ["gcloud", "kms", "keys", "list", "--keyring", ring, "--location", loc, *pj], scope,
                 {"keyring": ring})
    rec.parallel(keys, ring_names)
    return rec.snapshot({"scope": scope, "method": "direct-list"})


def _assets_from_direct(snap: dict) -> list[dict]:
    """Convert fallback list output into the Cloud Asset shape the analyser understands."""
    out = []
    for key, (_args, atype) in DIRECT.items():
        for c in calls(snap, key):
            for item in c["data"] or []:
                link = item.get("selfLink") or ""
                if "/compute/v1/" in link:
                    name = "//compute.googleapis.com/" + link.split("/compute/v1/", 1)[1]
                elif atype.startswith("sqladmin"):
                    name = f"//sqladmin.googleapis.com/projects/{item.get('project')}/instances/{item.get('name')}"
                else:
                    name = f"//{atype.split('/')[0]}/{item.get('name')}"
                out.append({"name": name, "assetType": atype, "resource": {"data": item}})
    for c in calls(snap, "kms.keys"):
        for item in c["data"] or []:
            out.append({"name": "//cloudkms.googleapis.com/" + item.get("name", ""),
                        "assetType": "cloudkms.googleapis.com/CryptoKey", "resource": {"data": item}})
    return out


def _uri(asset_name: str) -> str:
    # //compute.googleapis.com/projects/p/global/sslPolicies/x -> gcp://compute/projects/p/global/sslPolicies/x
    m = re.match(r"//([\w-]+)\.googleapis\.com/(.*)", asset_name or "")
    return f"gcp://{m.group(1)}/{m.group(2)}" if m else f"gcp://{asset_name}"


def _tls_alg(v: str) -> str | None:
    return {"TLS_1_0": "TLS1.0", "TLS_1_1": "TLS1.1"}.get(v)


def analyze(snap: dict) -> list:
    pol = policies()["gcp"]["ssl_policy"]
    out = []

    def F(rule, uri, snippet, message, service, resource, **kw):
        out.append(cfind(rule, uri, snippet, message, provider=PROVIDER, service=service, resource=resource, **kw))

    assets = []
    for c in calls(snap, "asset.list"):
        assets.extend(c["data"] or [])
    assets.extend(_assets_from_direct(snap))
    for a in assets:
        t, name = a.get("assetType", ""), a.get("name", "")
        d = ((a.get("resource") or {}).get("data")) or {}
        uri = _uri(name)
        if t == "compute.googleapis.com/SslPolicy":
            ver = d.get("minTlsVersion") or pol["default_min_tls"]
            alg = _tls_alg(ver)
            if alg:
                F("PQC008", uri, f"minTlsVersion={ver} profile={d.get('profile', 'COMPATIBLE')}",
                  f"SSL policy {d.get('name')} allows {alg.replace('TLS', 'TLS ')}", "compute", name, algorithm=alg)
        elif t in ("compute.googleapis.com/TargetHttpsProxy", "compute.googleapis.com/TargetSslProxy"):
            if not d.get("sslPolicy"):
                F("PQC008", uri, "sslPolicy=(none) -> Google default (COMPATIBLE, TLS 1.0 minimum)",
                  f"Proxy {d.get('name')} has no SSL policy, so clients may still use TLS 1.0", "compute", name,
                  algorithm="TLS1.0")
        elif t == "compute.googleapis.com/SslCertificate":
            out.extend(cert_findings(d.get("certificate") or "", uri, f"{d.get('type', '').lower()} SSL certificate",
                                     provider=PROVIDER, service="compute", resource=name))
        elif t == "certificatemanager.googleapis.com/Certificate":
            out.extend(cert_findings(d.get("pemCertificate") or "", uri, "Certificate Manager certificate",
                                     provider=PROVIDER, service="certificatemanager", resource=name))
        elif t == "cloudkms.googleapis.com/CryptoKey":
            alg_s = ((d.get("versionTemplate") or {}).get("algorithm")) or ""
            f = _kms(alg_s, d.get("purpose", ""))
            if f:
                rule, alg, param, func = f
                F(rule, uri, f"algorithm={alg_s} purpose={d.get('purpose', '')}", None, "cloudkms", name,
                  algorithm=alg, param=param, function=func,
                  protection=(d.get("versionTemplate") or {}).get("protectionLevel"))
        elif t == "sqladmin.googleapis.com/Instance":
            ca = (d.get("serverCaCert") or {}).get("cert")
            if ca:
                out.extend(cert_findings(ca, uri, f"Cloud SQL server CA ({d.get('databaseVersion', '')})",
                                         provider=PROVIDER, service="sqladmin", resource=name))
    return out


def _kms(a: str, purpose: str):
    if a == "GOOGLE_SYMMETRIC_ENCRYPTION":
        return "PQC011", "AES", "256", None
    m = re.match(r"RSA_(SIGN|DECRYPT)_\w*?_(\d{4})", a)
    if m:
        return "PQC001", "RSA", m.group(2), SIG if m.group(1) == "SIGN" else KE
    m = re.match(r"EC_SIGN_(P256|P384|SECP256K1)", a)
    if m:
        return "PQC002", "ECDSA", {"P256": "P-256", "P384": "P-384", "SECP256K1": "secp256k1"}[m.group(1)], SIG
    if a.startswith("EC_SIGN_ED25519"):
        return "PQC003", "EDDSA", "Ed25519", SIG
    m = re.search(r"ML_DSA_(44|65|87)", a)
    if m:
        return "PQC010", "ML-DSA", m.group(1), SIG
    m = re.search(r"SLH_DSA", a)
    if m:
        return "PQC010", "SLH-DSA", None, SIG
    m = re.search(r"ML_KEM_(512|768|1024)", a)
    if m:
        return "PQC010", "ML-KEM", m.group(1), KE
    if "XWING" in a:
        return "PQC014", "HYBRID-KEM", "X-Wing", KE
    return None
