"""Azure: one read-only Resource Graph query plus Key Vault metadata, then analysis."""
from __future__ import annotations

import base64

from ..catalog import KE, SIG
from .common import Recorder, calls, cert_findings, cfind, policies

PROVIDER = "azure"
TYPES = [
    "microsoft.network/applicationgateways",
    "microsoft.storage/storageaccounts",
    "microsoft.sql/servers",
    "microsoft.dbforpostgresql/flexibleservers",
    "microsoft.dbformysql/flexibleservers",
    "microsoft.cache/redis",
    "microsoft.web/sites",
    "microsoft.cdn/profiles/customdomains",
    "microsoft.apimanagement/service",
    "microsoft.keyvault/vaults",
]
QUERY = ("Resources | where type in~ (" + ", ".join(f"'{t}'" for t in TYPES) + ") "
         "| project id, name, type, location, subscriptionId, properties")
VAULT_LIMIT = 200


def collect(runner, subscription: str | None = None, tenant: str | None = None, workers: int = 8) -> dict:
    rec = Recorder(PROVIDER, runner, workers)
    acct = rec.call("account.show", ["az", "account", "show", "-o", "json"])
    scope = {"subscription": subscription or ((acct.data or {}).get("id") if acct.ok else None),
             "tenant": tenant or ((acct.data or {}).get("tenantId") if acct.ok else None)}
    if not acct.ok:
        return rec.snapshot(scope)
    base = ["az", "graph", "query", "-q", QUERY, "--first", "1000", "-o", "json"]
    if subscription:
        base += ["--subscriptions", subscription]
    elif tenant:
        base += ["--management-groups", tenant]
    rows, token, page = [], None, 0
    while True:
        argv = base + (["--skip-token", token] if token else [])
        r = rec.call("graph.query", argv, "tenant", {"page": page})
        if not r.ok:
            break
        data = r.data or {}
        rows.extend(data.get("data") or [])
        token = data.get("skip_token") or data.get("skipToken")
        page += 1
        if not token or page > 50:
            break
    vaults = [x["name"] for x in rows if (x.get("type") or "").lower() == "microsoft.keyvault/vaults"][:VAULT_LIMIT]

    def vault(v):
        keys = rec.call("keyvault.key.list", ["az", "keyvault", "key", "list", "--vault-name", v, "-o", "json"],
                        v, {"vault": v})
        for k in (keys.data or []) if keys.ok else []:
            name = (k.get("kid") or k.get("name") or "").rstrip("/").split("/")[-1]
            rec.call("keyvault.key.show", ["az", "keyvault", "key", "show", "--vault-name", v, "--name", name,
                                           "-o", "json"], v, {"vault": v, "name": name})
        certs = rec.call("keyvault.certificate.list", ["az", "keyvault", "certificate", "list", "--vault-name", v,
                                                       "-o", "json"], v, {"vault": v})
        for c in (certs.data or []) if certs.ok else []:
            name = (c.get("id") or c.get("name") or "").rstrip("/").split("/")[-1]
            rec.call("keyvault.certificate.show", ["az", "keyvault", "certificate", "show", "--vault-name", v,
                                                   "--name", name, "-o", "json"], v, {"vault": v, "name": name})

    rec.parallel(vault, vaults)
    return rec.snapshot(scope)


def _uri(rid: str, *extra) -> str:
    return "azure:/" + (rid or "").lower() + "".join("/" + e for e in extra if e)


_MIN_TLS = {"TLS1_0": "TLS1.0", "TLS1_1": "TLS1.1", "1.0": "TLS1.0", "1.1": "TLS1.1", "TLS10": "TLS1.0",
            "TLSv1_0": "TLS1.0", "TLSv1_1": "TLS1.1", "TLS11": "TLS1.1"}


def analyze(snap: dict) -> list:
    pol = policies()["azure"]
    out = []

    def F(rule, uri, snippet, message, service, resource, **kw):
        out.append(cfind(rule, uri, snippet, message, provider=PROVIDER, service=service, resource=resource, **kw))

    def legacy(rid, name, svc, field, value, default_note=""):
        alg = _MIN_TLS.get(str(value))
        if alg:
            F("PQC008", _uri(rid), f"{field}={value}{default_note}", f"{name} allows {alg.replace('TLS', 'TLS ')}",
              svc, rid, algorithm=alg, confidence="medium" if default_note else "high")

    for c in calls(snap, "graph.query"):
        for r in (c["data"] or {}).get("data") or []:
            t, rid, name, p = (r.get("type") or "").lower(), r.get("id"), r.get("name"), r.get("properties") or {}
            if t == "microsoft.network/applicationgateways":
                sp = p.get("sslPolicy") or {}
                pname, minv = sp.get("policyName"), sp.get("minProtocolVersion")
                if pname in pol["appgw_legacy_policies"]:
                    F("PQC008", _uri(rid), f"sslPolicy.policyName={pname}", f"Application Gateway {name} policy "
                      f"{pname} allows legacy TLS", "network", rid, algorithm=pol["appgw_legacy_policies"][pname])
                elif minv:
                    legacy(rid, f"Application Gateway {name}", "network", "sslPolicy.minProtocolVersion", minv)
                elif not sp:
                    F("PQC008", _uri(rid), "sslPolicy=(none)", f"Application Gateway {name} has no SSL policy; "
                      "older gateways default to AppGwSslPolicy20150501 (TLS 1.0)", "network", rid,
                      algorithm="TLS1.0", confidence="low")
            elif t == "microsoft.storage/storageaccounts":
                v = p.get("minimumTlsVersion")
                legacy(rid, f"Storage account {name}", "storage", "minimumTlsVersion", v or "TLS1_0",
                       "" if v else " (not set)")
            elif t == "microsoft.sql/servers":
                legacy(rid, f"SQL server {name}", "sql", "minimalTlsVersion", p.get("minimalTlsVersion"))
            elif t == "microsoft.cache/redis":
                legacy(rid, f"Redis {name}", "cache", "minimumTlsVersion", p.get("minimumTlsVersion"))
            elif t == "microsoft.web/sites":
                legacy(rid, f"App Service {name}", "web", "siteConfig.minTlsVersion",
                       (p.get("siteConfig") or {}).get("minTlsVersion"))
            elif t == "microsoft.cdn/profiles/customdomains":
                legacy(rid, f"Front Door domain {name}", "cdn", "tlsSettings.minimumTlsVersion",
                       (p.get("tlsSettings") or {}).get("minimumTlsVersion"))
            elif t == "microsoft.apimanagement/service":
                cp = p.get("customProperties") or {}
                for k, v in cp.items():
                    if str(v).lower() == "true" and k.endswith(("Protocols.Tls10", "Protocols.Tls11")) \
                            and ".Backend." not in k:
                        alg = "TLS1.0" if k.endswith("Tls10") else "TLS1.1"
                        F("PQC008", _uri(rid), f"{k.rsplit('.', 2)[-2]}.{k.rsplit('.', 1)[-1]}=True",
                          f"API Management {name} allows {alg.replace('TLS', 'TLS ')}", "apimanagement", rid,
                          algorithm=alg)
    for c in calls(snap, "keyvault.key.show"):
        d = c["data"] or {}
        k = d.get("key") or {}
        kty, crv = (k.get("kty") or "").replace("-HSM", ""), k.get("crv")
        kid = k.get("kid") or ""
        uri = f"azure://keyvault/{c['params'].get('vault')}/keys/{c['params'].get('name')}"
        ops = set(k.get("keyOps") or [])
        func = SIG if ops and ops <= {"sign", "verify"} else KE if ops & {"encrypt", "decrypt", "wrapKey",
                                                                             "unwrapKey"} else None
        if kty == "RSA":
            bits = None
            try:
                n = k.get("n") or ""
                bits = str(len(base64.urlsafe_b64decode(n + "=" * (-len(n) % 4))) * 8) if n else None
            except ValueError:
                pass
            F("PQC001", uri, f"kty={k.get('kty')} size={bits or '?'}", None, "keyvault", kid, algorithm="RSA",
              param=bits, function=func)
        elif kty == "EC":
            F("PQC002", uri, f"kty={k.get('kty')} crv={crv}", None, "keyvault", kid,
              algorithm="ECDSA" if func == SIG else "EC", param=crv, function=func)
    for c in calls(snap, "keyvault.certificate.show"):
        d = c["data"] or {}
        uri = f"azure://keyvault/{c['params'].get('vault')}/certificates/{c['params'].get('name')}"
        found = cert_findings(d.get("cer") or "", uri, "Key Vault certificate", provider=PROVIDER,
                              service="keyvault", resource=d.get("id") or uri) if d.get("cer") else []
        if not found:
            kp = ((d.get("policy") or {}).get("keyProperties")) or {}
            kt = (kp.get("keyType") or "").replace("-HSM", "")
            if kt == "RSA":
                found = [cfind("PQC001", uri, f"keyType={kp.get('keyType')} keySize={kp.get('keySize')}", None,
                               provider=PROVIDER, service="keyvault", resource=d.get("id") or uri, algorithm="RSA",
                               param=str(kp.get("keySize") or "") or None, function=SIG)]
            elif kt == "EC":
                found = [cfind("PQC002", uri, f"keyType={kp.get('keyType')} curve={kp.get('curve')}", None,
                               provider=PROVIDER, service="keyvault", resource=d.get("id") or uri, algorithm="ECDSA",
                               param=kp.get("curve"), function=SIG)]
        out.extend(found)
    return out
