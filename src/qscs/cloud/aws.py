"""AWS: read-only collection with the aws CLI and analysis of the snapshot."""
from __future__ import annotations

import re

from ..catalog import KE, SIG
from .common import Recorder, calls, cert_findings, cfind, policies

PROVIDER = "aws"
ACM_KEY_TYPES = "RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"
KMS_LIMIT = 1000


def collect(runner, profile: str | None = None, regions: str | None = None, workers: int = 8) -> dict:
    rec = Recorder(PROVIDER, runner, workers)

    def aws(service, op, *args, region=None):
        argv = ["aws", service, op, *args, "--output", "json"]
        if profile:
            argv += ["--profile", profile]
        if region:
            argv += ["--region", region]
        return argv

    ident = rec.call("sts.get-caller-identity", aws("sts", "get-caller-identity", region="us-east-1"))
    account = (ident.data or {}).get("Account") if ident.ok else None
    scope = {"account": account, "profile": profile, "regions": []}
    if not ident.ok:
        return rec.snapshot(scope)  # no credentials: record the gap and stop
    if regions and regions != "all":
        region_list = [r.strip() for r in regions.split(",") if r.strip()]
    else:
        r = rec.call("ec2.describe-regions", aws("ec2", "describe-regions", "--filters",
                                                  "Name=opt-in-status,Values=opt-in-not-required,opted-in",
                                                  region="us-east-1"))
        region_list = sorted(x["RegionName"] for x in ((r.data or {}).get("Regions") or [])) if r.ok else ["us-east-1"]
    scope["regions"] = region_list
    rec.call("cloudfront.list-distributions", aws("cloudfront", "list-distributions", region="us-east-1"))
    rec.call("elbv2.describe-ssl-policies", aws("elbv2", "describe-ssl-policies", region=region_list[0]),
             scope=region_list[0])

    def per_region(rg):
        lbs = rec.call("elbv2.describe-load-balancers", aws("elbv2", "describe-load-balancers", region=rg), rg)
        for lb in ((lbs.data or {}).get("LoadBalancers") or []) if lbs.ok else []:
            if lb.get("Type") in ("application", "network"):
                arn = lb["LoadBalancerArn"]
                rec.call("elbv2.describe-listeners", aws("elbv2", "describe-listeners", "--load-balancer-arn", arn,
                                                         region=rg), rg, {"LoadBalancerArn": arn,
                                                                          "LoadBalancerName": lb.get("LoadBalancerName")})
        rec.call("elb.describe-load-balancers", aws("elb", "describe-load-balancers", region=rg), rg)
        rec.call("apigateway.get-domain-names", aws("apigateway", "get-domain-names", region=rg), rg)
        rec.call("apigatewayv2.get-domain-names", aws("apigatewayv2", "get-domain-names", region=rg), rg)
        rec.call("acm.list-certificates", aws("acm", "list-certificates", "--includes", f"keyTypes={ACM_KEY_TYPES}",
                                              region=rg), rg)
        rec.call("acm-pca.list-certificate-authorities", aws("acm-pca", "list-certificate-authorities", region=rg), rg)
        keys = rec.call("kms.list-keys", aws("kms", "list-keys", region=rg), rg)
        for k in (((keys.data or {}).get("Keys") or []) if keys.ok else [])[:KMS_LIMIT]:
            rec.call("kms.describe-key", aws("kms", "describe-key", "--key-id", k["KeyId"], region=rg), rg,
                     {"KeyId": k["KeyId"]})
        dcs = rec.call("iot.list-domain-configurations", aws("iot", "list-domain-configurations", region=rg), rg)
        for d in ((dcs.data or {}).get("domainConfigurations") or []) if dcs.ok else []:
            name = d.get("domainConfigurationName")
            rec.call("iot.describe-domain-configuration", aws("iot", "describe-domain-configuration",
                                                               "--domain-configuration-name", name, region=rg),
                     rg, {"name": name})
        if dcs.ok:
            rec.call("iot.list-things", aws("iot", "list-things", "--max-items", "1", region=rg), rg)
        cas = rec.call("iot.list-ca-certificates", aws("iot", "list-ca-certificates", region=rg), rg)
        for c in ((cas.data or {}).get("certificates") or []) if cas.ok else []:
            cid = c.get("certificateId")
            rec.call("iot.describe-ca-certificate", aws("iot", "describe-ca-certificate", "--certificate-id", cid,
                                                         region=rg), rg, {"certificateId": cid})
        srv = rec.call("transfer.list-servers", aws("transfer", "list-servers", region=rg), rg)
        for s in ((srv.data or {}).get("Servers") or []) if srv.ok else []:
            sid = s.get("ServerId")
            rec.call("transfer.describe-server", aws("transfer", "describe-server", "--server-id", sid, region=rg),
                     rg, {"ServerId": sid})
            rec.call("transfer.list-host-keys", aws("transfer", "list-host-keys", "--server-id", sid, region=rg),
                     rg, {"ServerId": sid})
        rec.call("rds.describe-db-instances", aws("rds", "describe-db-instances", region=rg), rg)

    rec.parallel(per_region, region_list)
    return rec.snapshot(scope)


# ------------------------------------------------------------------ analysis

def _uri(acct, region, *parts):
    return "aws://" + "/".join(str(p) for p in [acct or "unknown", region, *parts] if p)


def _ssl_policy_protocols(snap) -> dict:
    out = {}
    for c in calls(snap, "elbv2.describe-ssl-policies"):
        for p in (c["data"] or {}).get("SslPolicies") or []:
            out[p.get("Name")] = set(p.get("SslProtocols") or [])
    return out


def analyze(snap: dict) -> list:
    pol = policies()["aws"]
    acct = (snap.get("scope") or {}).get("account")
    out = []

    def F(rule, uri, snippet, message, service, resource, **kw):
        out.append(cfind(rule, uri, snippet, message, provider=PROVIDER, service=service, resource=resource, **kw))

    # ---- ALB / NLB listeners
    protos = _ssl_policy_protocols(snap)
    e = pol["elbv2"]
    legacy = re.compile(e["legacy_regex"])
    for c in calls(snap, "elbv2.describe-listeners"):
        lbname = c["params"].get("LoadBalancerName")
        for li in (c["data"] or {}).get("Listeners") or []:
            if li.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            arn, name = li.get("ListenerArn", ""), li.get("SslPolicy") or ""
            uri = _uri(acct, c["scope"], "elbv2", lbname, f"listener-{li.get('Port')}")
            snip = f"{li.get('Protocol')}:{li.get('Port')} SslPolicy={name}"
            p = protos.get(name)
            old = (p is not None and ("TLSv1" in p or "TLSv1.1" in p)) or (p is None and legacy.search(name))
            if old:
                F("PQC008", uri, snip, f"Listener policy {name} allows TLS 1.0/1.1", "elbv2", arn,
                  algorithm="TLS1.0", ssl_policy=name)
            if e["pq_marker"] in name:
                F("PQC014", uri, snip, f"Listener policy {name} offers hybrid ML-KEM key exchange", "elbv2", arn,
                  algorithm="HYBRID-KEM", param="X25519MLKEM768", ssl_policy=name)
            else:
                F("PQC016", uri, snip, f"Listener policy {name} has no hybrid ML-KEM key exchange; use "
                  f"{e['recommended']}", "elbv2", arn, klass="pq-not-enabled", ssl_policy=name)
            if p is not None and "TLSv1.3" not in p:
                F("PQC017", uri, snip, f"Listener policy {name} does not enable TLS 1.3", "elbv2", arn,
                  klass="tls12-max", ssl_policy=name)
    # ---- Classic ELB
    for c in calls(snap, "elb.describe-load-balancers"):
        for lb in (c["data"] or {}).get("LoadBalancerDescriptions") or []:
            for ld in lb.get("ListenerDescriptions") or []:
                lst = ld.get("Listener") or {}
                if lst.get("Protocol", "").upper() not in ("HTTPS", "SSL"):
                    continue
                uri = _uri(acct, c["scope"], "elb", lb.get("LoadBalancerName"), f"listener-{lst.get('LoadBalancerPort')}")
                names = ",".join(ld.get("PolicyNames") or []) or "default"
                snip = f"{lst.get('Protocol')}:{lst.get('LoadBalancerPort')} policies={names}"
                F("PQC016", uri, snip, pol["elb"]["note"], "elb", lb.get("LoadBalancerName"), klass="pq-not-enabled")
                F("PQC017", uri, snip, "Classic Load Balancer listeners cannot negotiate TLS 1.3", "elb",
                  lb.get("LoadBalancerName"), klass="tls12-max")
                if legacy.search(names) or names == "default":
                    F("PQC008", uri, snip, "Classic ELB policy allows TLS 1.0/1.1", "elb", lb.get("LoadBalancerName"),
                      algorithm="TLS1.0", confidence="medium" if names == "default" else "high")
    # ---- CloudFront
    cf = pol["cloudfront"]
    for c in calls(snap, "cloudfront.list-distributions"):
        for d in ((c["data"] or {}).get("DistributionList") or {}).get("Items") or []:
            vc = d.get("ViewerCertificate") or {}
            ver = "TLSv1" if vc.get("CloudFrontDefaultCertificate") else vc.get("MinimumProtocolVersion", "")
            if ver in cf["legacy"]:
                uri = _uri(acct, "global", "cloudfront", d.get("Id"))
                F("PQC008", uri, f"MinimumProtocolVersion={ver}", f"CloudFront distribution {d.get('DomainName')} "
                  f"allows {cf['legacy'][ver].replace('TLS', 'TLS ')}" + (" (default *.cloudfront.net certificate)"
                                                   if vc.get("CloudFrontDefaultCertificate") else ""),
                  "cloudfront", d.get("ARN") or d.get("Id"), algorithm=cf["legacy"][ver])
    # ---- API Gateway custom domains
    ag = pol["apigateway"]

    def apigw(uri, name, policy, resource):
        snip = f"SecurityPolicy={policy}"
        if policy in ag["legacy"]:
            F("PQC008", uri, snip, f"API Gateway domain {name} allows TLS 1.0", "apigateway", resource,
              algorithm=ag["legacy"][policy])
        if ag["pq_marker"] in (policy or ""):
            F("PQC014", uri, snip, f"API Gateway domain {name} uses a post-quantum policy", "apigateway", resource,
              algorithm="HYBRID-KEM")
        else:
            F("PQC016", uri, snip, f"API Gateway domain {name}: {policy or 'default'} has no hybrid ML-KEM key "
              f"exchange; consider {ag['recommended']}", "apigateway", resource, klass="pq-not-enabled",
              confidence=ag["confidence"])
    for c in calls(snap, "apigateway.get-domain-names"):
        for d in (c["data"] or {}).get("items") or []:
            apigw(_uri(acct, c["scope"], "apigateway", d.get("domainName")), d.get("domainName"),
                  d.get("securityPolicy") or "TLS_1_0", d.get("domainNameArn") or d.get("domainName"))
    for c in calls(snap, "apigatewayv2.get-domain-names"):
        for d in (c["data"] or {}).get("Items") or []:
            for cfg in d.get("DomainNameConfigurations") or []:
                apigw(_uri(acct, c["scope"], "apigatewayv2", d.get("DomainName")), d.get("DomainName"),
                      cfg.get("SecurityPolicy") or "TLS_1_2", d.get("DomainNameArn") or d.get("DomainName"))
    # ---- ACM certificates
    for c in calls(snap, "acm.list-certificates"):
        for s in (c["data"] or {}).get("CertificateSummaryList") or []:
            alg, param = _acm_key(s.get("KeyAlgorithm", ""))
            if not alg:
                continue
            uri = _uri(acct, c["scope"], "acm", s.get("DomainName"))
            snip = f"{s.get('KeyAlgorithm')} {s.get('Type', '')} inUse={s.get('InUse')} notAfter={s.get('NotAfter', '')}"
            extra = {}
            if s.get("Status") in ("EXPIRED", "REVOKED", "FAILED", "VALIDATION_TIMED_OUT", "INACTIVE"):
                extra = {"non_security_use": True, "note": f"certificate is {s.get('Status')}: delete it"}
            F("PQC001" if alg == "RSA" else "PQC002", uri, snip, None, "acm", s.get("CertificateArn"),
              algorithm=alg, param=param, function=SIG, not_after=str(s.get("NotAfter", "")) or None,
              status=s.get("Status"), **extra)
    # ---- Private CA
    for c in calls(snap, "acm-pca.list-certificate-authorities"):
        for ca in (c["data"] or {}).get("CertificateAuthorities") or []:
            if ca.get("Status") == "DELETED":
                continue
            cfg = ca.get("CertificateAuthorityConfiguration") or {}
            ka, sa = cfg.get("KeyAlgorithm", ""), cfg.get("SigningAlgorithm", "")
            alg, param = _pca_key(ka)
            if not alg:
                continue
            cn = ((cfg.get("Subject") or {}).get("CommonName")) or ca.get("Arn", "").rsplit("/", 1)[-1]
            uri = _uri(acct, c["scope"], "acm-pca", cn)
            rule = {"RSA": "PQC001", "ECDSA": "PQC002", "ML-DSA": "PQC010"}[alg]
            F(rule, uri, f"KeyAlgorithm={ka} SigningAlgorithm={sa} {ca.get('Type', '')}",
              f"Private CA {cn} ({ca.get('Type', '').lower()}) signs with {ka}; every certificate it issues "
              "inherits this", "acm-pca", ca.get("Arn"), algorithm=alg, param=param, function=SIG,
              not_after=str(ca.get("NotAfter", "")) or None)
    # ---- KMS
    for c in calls(snap, "kms.describe-key"):
        md = (c["data"] or {}).get("KeyMetadata") or {}
        if md.get("KeyState") in ("PendingDeletion", "PendingReplicaDeletion"):
            continue
        spec, usage = md.get("KeySpec") or md.get("CustomerMasterKeySpec") or "", md.get("KeyUsage", "")
        uri = _uri(acct, c["scope"], "kms", md.get("KeyId"))
        snip = f"KeySpec={spec} KeyUsage={usage} {md.get('KeyManager', '')}"
        func = SIG if usage == "SIGN_VERIFY" else KE if usage in ("ENCRYPT_DECRYPT", "KEY_AGREEMENT") else None
        m = re.match(r"RSA_(\d+)$|ECC_NIST_P(\d+)$|ECC_SECG_P256K1$|ML_DSA_(\d+)$", spec)
        if m and m.group(1):
            F("PQC001", uri, snip, None, "kms", md.get("Arn"), algorithm="RSA", param=m.group(1), function=func)
        elif m and m.group(2):
            F("PQC002", uri, snip, None, "kms", md.get("Arn"), algorithm="ECDSA" if func == SIG else "EC",
              param=f"P-{m.group(2)}", function=func)
        elif spec == "ECC_SECG_P256K1":
            F("PQC002", uri, snip, None, "kms", md.get("Arn"), algorithm="ECDSA", param="secp256k1", function=func)
        elif m and m.group(3):
            F("PQC010", uri, snip, None, "kms", md.get("Arn"), algorithm="ML-DSA", param=m.group(3), function=SIG)
        elif spec == "SYMMETRIC_DEFAULT" and md.get("KeyManager") == "CUSTOMER":
            F("PQC011", uri, snip, "KMS symmetric key (AES-256-GCM)", "kms", md.get("Arn"), algorithm="AES",
              param="256")
    # ---- IoT Core
    io = pol["iot"]
    in_use = set()  # regions where IoT Core is actually used: things, registered CAs or custom endpoints
    for c in calls(snap, "iot.list-things"):
        if (c["data"] or {}).get("things"):
            in_use.add(c["scope"])
    for c in calls(snap, "iot.list-ca-certificates"):
        if (c["data"] or {}).get("certificates"):
            in_use.add(c["scope"])
    groups: dict = {}
    for c in calls(snap, "iot.describe-domain-configuration"):
        d = c["data"] or {}
        if d.get("domainConfigurationStatus") == "DISABLED":
            continue
        name = d.get("domainConfigurationName") or c["params"].get("name") or ""
        if not name.startswith("iot:"):
            in_use.add(c["scope"])
        given = (d.get("tlsConfig") or {}).get("securityPolicy")
        sp = given or io["default_policy"]
        # AWS-created default endpoints (iot:Data-ATS, iot:CredentialProvider, iot:Jobs) share one finding per region
        key = (c["scope"], sp, "default" if name.startswith("iot:") else name)
        g = groups.setdefault(key, {"names": [], "domains": [], "arns": [], "given": given})
        g["names"].append(name)
        g["domains"].append(d.get("domainName", ""))
        g["arns"].append(d.get("domainConfigurationArn") or name)
    for (region, sp, kind), g in sorted(groups.items()):
        if kind == "default" and region not in in_use:
            continue  # default endpoints exist in every region; ignore where IoT is unused
        name = ", ".join(sorted(g["names"]))
        uri = _uri(acct, region, "iot", "domain", "default" if kind == "default" else kind)
        snip = f"securityPolicy={sp}{'' if g['given'] else ' (default)'} endpoints={name}"
        arn = ",".join(sorted(g["arns"]))
        if re.search(io["legacy_regex"], sp):
            F("PQC008", uri, snip, f"IoT Core endpoint {name} allows TLS 1.0/1.1", "iot", arn, algorithm="TLS1.0")
        if re.search(io["tls12_max_regex"], sp):
            F("PQC017", uri, snip, f"IoT Core endpoint {name} policy {sp} does not enable TLS 1.3", "iot", arn,
              klass="tls12-max")
        if io["pq_marker"] in sp:
            F("PQC014", uri, snip, f"IoT Core endpoint {name} uses a post-quantum policy", "iot", arn,
              algorithm="HYBRID-KEM")
        elif io["pq_available"]:
            F("PQC016", uri, snip, f"IoT Core endpoint {name}: {sp} has no hybrid ML-KEM", "iot", arn,
              klass="pq-not-enabled")
        else:
            F("PQC016", uri, snip, f"IoT Core endpoint {name}: {io['note']}", "iot", arn, klass="pq-not-available",
              confidence="medium")
    for c in calls(snap, "iot.describe-ca-certificate"):
        cd = (c["data"] or {}).get("certificateDescription") or {}
        cid = cd.get("certificateId") or c["params"].get("certificateId")
        out.extend(cert_findings(cd.get("certificatePem") or "", _uri(acct, c["scope"], "iot", "ca", cid),
                                 f"IoT registered CA ({cd.get('status', '').lower()})", provider=PROVIDER,
                                 service="iot", resource=cd.get("certificateArn") or cid))
    # ---- Transfer Family (SFTP)
    tr = pol["transfer"]
    for c in calls(snap, "transfer.describe-server"):
        s = (c["data"] or {}).get("Server") or {}
        sid, sp = s.get("ServerId") or c["params"].get("ServerId"), s.get("SecurityPolicyName") or ""
        uri = _uri(acct, c["scope"], "transfer", sid)
        snip = f"SecurityPolicyName={sp} Protocols={','.join(s.get('Protocols') or [])}"
        if tr["pq_marker"] in sp:
            F("PQC014", uri, snip, f"Transfer server {sid} uses a post-quantum SSH policy", "transfer", s.get("Arn"),
              algorithm="HYBRID-KEM")
        elif "SFTP" in (s.get("Protocols") or ["SFTP"]):
            F("PQC016", uri, snip, f"Transfer server {sid}: {sp} has no hybrid ML-KEM SSH key exchange; use "
              f"{tr['recommended']}", "transfer", s.get("Arn"), klass="pq-not-enabled")
    for c in calls(snap, "transfer.list-host-keys"):
        sid = c["params"].get("ServerId")
        for hk in (c["data"] or {}).get("HostKeys") or []:
            t = hk.get("Type", "")
            alg, param, rule = (("RSA", None, "PQC001") if "rsa" in t else ("ECDSA", "P-" + t[-3:], "PQC002")
                                if "ecdsa" in t else ("EDDSA", "Ed25519", "PQC003") if "ed25519" in t else
                                (None, None, None))
            if alg:
                F(rule, _uri(acct, c["scope"], "transfer", sid, "host-key", hk.get("HostKeyId")), f"host key {t}",
                  None, "transfer", hk.get("Arn") or sid, algorithm=alg, param=param, function=SIG)
    # ---- RDS / Aurora server CA
    ca_map = pol["rds"]["ca"]
    for c in calls(snap, "rds.describe-db-instances"):
        for db in (c["data"] or {}).get("DBInstances") or []:
            ca = db.get("CACertificateIdentifier") or ""
            if ca not in ca_map:
                continue
            alg, param = ca_map[ca]
            uri = _uri(acct, c["scope"], "rds", db.get("DBInstanceIdentifier"))
            msg = None
            if ca in pol["rds"]["expired"]:
                msg = f"RDS instance {db.get('DBInstanceIdentifier')} uses expired CA {ca}"
            F("PQC001" if alg == "RSA" else "PQC002", uri, f"CACertificateIdentifier={ca} engine={db.get('Engine')}",
              msg, "rds", db.get("DBInstanceArn"), algorithm=alg, param=param, function=SIG)
    return out


def _acm_key(k: str):
    m = re.match(r"RSA[-_](\d+)$", k)
    if m:
        return "RSA", m.group(1)
    m = re.match(r"EC[-_](?:prime|secp)(\d+)", k)
    if m:
        return "ECDSA", f"P-{m.group(1)}"
    return None, None


def _pca_key(k: str):
    if k.startswith("ML_DSA_"):
        return "ML-DSA", k.rsplit("_", 1)[-1]
    return _acm_key(k)
