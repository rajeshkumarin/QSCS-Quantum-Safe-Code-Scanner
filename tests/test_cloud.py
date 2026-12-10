"""Cloud inventory: read-only allowlist, collection with fake CLIs, analysis and report integration."""
import base64
import json

import pytest
from conftest import CORPUS, validator

from qscs import cli
from qscs.cloud import CloudOptions, collect
from qscs.cloud import runner as cloud_runner
from qscs.cloud.runner import CallResult, NotAllowed, check_allowed, command_path
from qscs.engine import ScanOptions, scan
from qscs.output.cbom import to_cbom
from qscs.output.html import render as render_html
from qscs.output.sarif import to_sarif

EC_PEM = (CORPUS / "certs" / "ec256.crt").read_text()
RSA_PEM = (CORPUS / "certs" / "rsa2048.crt").read_text()
DENIED = CallResult(False, error_kind="access-denied", error="An error occurred (AccessDeniedException)")


def _arg(argv, flag):
    return argv[argv.index(flag) + 1] if flag in argv else None


# ------------------------------------------------------------------ fake CLIs

def fake_aws(argv):
    check_allowed(argv)
    path = command_path(argv)
    region = _arg(argv, "--region")
    if path == ("sts", "get-caller-identity"):
        return CallResult(True, {"Account": "111122223333", "Arn": "arn:aws:sts::111122223333:assumed-role/audit"})
    if path == ("cloudfront", "list-distributions"):
        return CallResult(True, {"DistributionList": {"Items": [
            {"Id": "E1", "DomainName": "d1.cloudfront.net", "ViewerCertificate": {"CloudFrontDefaultCertificate": True}},
            {"Id": "E2", "DomainName": "d2.cloudfront.net",
             "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021", "ACMCertificateArn": "arn:x"}}]}})
    if path == ("elbv2", "describe-ssl-policies"):
        return CallResult(True, {"SslPolicies": [
            {"Name": "ELBSecurityPolicy-2016-08", "SslProtocols": ["TLSv1", "TLSv1.1", "TLSv1.2"]},
            {"Name": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "SslProtocols": ["TLSv1.2", "TLSv1.3"]}]})
    if path == ("elbv2", "describe-load-balancers"):
        return CallResult(True, {"LoadBalancers": [
            {"LoadBalancerArn": "arn:lb/app/old", "LoadBalancerName": "old", "Type": "application"},
            {"LoadBalancerArn": "arn:lb/app/new", "LoadBalancerName": "new", "Type": "application"},
            {"LoadBalancerArn": "arn:lb/gwy/g", "LoadBalancerName": "g", "Type": "gateway"}]})
    if path == ("elbv2", "describe-listeners"):
        lb = _arg(argv, "--load-balancer-arn")
        pol = "ELBSecurityPolicy-2016-08" if lb.endswith("old") else "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
        return CallResult(True, {"Listeners": [
            {"ListenerArn": lb + "/l443", "Protocol": "HTTPS", "Port": 443, "SslPolicy": pol},
            {"ListenerArn": lb + "/l80", "Protocol": "HTTP", "Port": 80}]})
    if path == ("elb", "describe-load-balancers"):
        return CallResult(True, {"LoadBalancerDescriptions": [{"LoadBalancerName": "classic", "ListenerDescriptions": [
            {"Listener": {"Protocol": "HTTPS", "LoadBalancerPort": 443}, "PolicyNames": []}]}]})
    if path == ("apigateway", "get-domain-names"):
        return CallResult(True, {"items": [{"domainName": "api.example.com", "securityPolicy": "TLS_1_0"}]})
    if path == ("apigatewayv2", "get-domain-names"):
        return CallResult(True, {"Items": []})
    if path == ("acm", "list-certificates"):
        assert "keyTypes=" in " ".join(argv)  # without --includes ACM lists only RSA_2048
        return CallResult(True, {"CertificateSummaryList": [
            {"CertificateArn": "arn:acm/1", "DomainName": "a.example.com", "KeyAlgorithm": "RSA-2048", "InUse": True},
            {"CertificateArn": "arn:acm/2", "DomainName": "b.example.com", "KeyAlgorithm": "EC-prime256v1"}]})
    if path == ("acm-pca", "list-certificate-authorities"):
        return CallResult(True, {"CertificateAuthorities": [
            {"Arn": "arn:pca/1", "Status": "ACTIVE", "Type": "ROOT", "CertificateAuthorityConfiguration": {
                "KeyAlgorithm": "EC_secp384r1", "SigningAlgorithm": "SHA384WITHECDSA",
                "Subject": {"CommonName": "vehicle-root"}}}]})
    if path == ("kms", "list-keys"):
        return CallResult(True, {"Keys": [{"KeyId": k} for k in ("k-rsa", "k-ec", "k-mldsa", "k-sym", "k-del")]})
    if path == ("kms", "describe-key"):
        kid = _arg(argv, "--key-id")
        md = {"k-rsa": {"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"},
              "k-ec": {"KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY"},
              "k-mldsa": {"KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY"},
              "k-sym": {"KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT", "KeyManager": "CUSTOMER"},
              "k-del": {"KeySpec": "RSA_4096", "KeyUsage": "SIGN_VERIFY", "KeyState": "PendingDeletion"}}[kid]
        return CallResult(True, {"KeyMetadata": {"KeyId": kid, "Arn": f"arn:kms/{kid}", **md}})
    if path == ("iot", "list-domain-configurations"):
        return CallResult(True, {"domainConfigurations": [{"domainConfigurationName": "iot:Data-ATS"},
                                                          {"domainConfigurationName": "legacy"}]})
    if path == ("iot", "describe-domain-configuration"):
        name = _arg(argv, "--domain-configuration-name")
        tls = {} if name == "iot:Data-ATS" else {"securityPolicy": "IoTSecurityPolicy_TLS12_1_0_2016_01"}
        return CallResult(True, {"domainConfigurationName": name, "tlsConfig": tls, "domainName": f"{name}.iot"})
    if path == ("iot", "list-things"):
        return CallResult(True, {"things": [{"thingName": "car-1"}]})
    if path == ("iot", "list-ca-certificates"):
        return CallResult(True, {"certificates": [{"certificateId": "ca1"}]})
    if path == ("iot", "describe-ca-certificate"):
        return CallResult(True, {"certificateDescription": {"certificateId": "ca1", "status": "ACTIVE",
                                                            "certificatePem": EC_PEM}})
    if path == ("transfer", "list-servers"):
        return DENIED
    if path == ("rds", "describe-db-instances"):
        return CallResult(True, {"DBInstances": [{"DBInstanceIdentifier": "db1", "Engine": "aurora-postgresql",
                                                  "CACertificateIdentifier": "rds-ca-rsa2048-g1"}]})
    raise AssertionError(f"unexpected call {argv}")


def fake_gcp(argv):
    check_allowed(argv)
    assert command_path(argv) == ("asset", "list") and "--project=p1" in argv
    pre = "//compute.googleapis.com/projects/p1/global/"
    return CallResult(True, [
        {"name": pre + "sslPolicies/old", "assetType": "compute.googleapis.com/SslPolicy",
         "resource": {"data": {"name": "old", "profile": "COMPATIBLE"}}},
        {"name": pre + "sslPolicies/modern", "assetType": "compute.googleapis.com/SslPolicy",
         "resource": {"data": {"name": "modern", "profile": "MODERN", "minTlsVersion": "TLS_1_2"}}},
        {"name": pre + "targetHttpsProxies/px", "assetType": "compute.googleapis.com/TargetHttpsProxy",
         "resource": {"data": {"name": "px"}}},
        {"name": pre + "sslCertificates/c1", "assetType": "compute.googleapis.com/SslCertificate",
         "resource": {"data": {"name": "c1", "type": "MANAGED", "certificate": RSA_PEM}}},
        {"name": "//cloudkms.googleapis.com/projects/p1/locations/global/keyRings/r/cryptoKeys/s",
         "assetType": "cloudkms.googleapis.com/CryptoKey",
         "resource": {"data": {"purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "EC_SIGN_P256_SHA256"}}}},
        {"name": "//cloudkms.googleapis.com/projects/p1/locations/global/keyRings/r/cryptoKeys/pq",
         "assetType": "cloudkms.googleapis.com/CryptoKey",
         "resource": {"data": {"purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65"}}}},
    ])


_RSA_N = base64.urlsafe_b64encode(b"\xc5" + b"\x01" * 255).decode().rstrip("=")


def fake_az(argv):
    check_allowed(argv)
    path = command_path(argv)
    if path == ("account", "show"):
        return CallResult(True, {"id": "sub-1", "tenantId": "t-1"})
    if path == ("graph", "query"):
        sub = "/subscriptions/sub-1/resourceGroups/rg/providers"
        return CallResult(True, {"data": [
            {"id": f"{sub}/Microsoft.Network/applicationGateways/agw", "name": "agw",
             "type": "microsoft.network/applicationgateways",
             "properties": {"sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"}}},
            {"id": f"{sub}/Microsoft.Storage/storageAccounts/st", "name": "st",
             "type": "microsoft.storage/storageaccounts", "properties": {"minimumTlsVersion": "TLS1_2"}},
            {"id": f"{sub}/Microsoft.Sql/servers/sql", "name": "sql", "type": "microsoft.sql/servers",
             "properties": {"minimalTlsVersion": "1.0"}},
            {"id": f"{sub}/Microsoft.KeyVault/vaults/kv1", "name": "kv1", "type": "microsoft.keyvault/vaults",
             "properties": {}}]})
    if path == ("keyvault", "key", "list"):
        return CallResult(True, [{"kid": "https://kv1.vault.azure.net/keys/sign"}])
    if path == ("keyvault", "key", "show"):
        return CallResult(True, {"key": {"kid": "https://kv1.vault.azure.net/keys/sign/1", "kty": "RSA-HSM",
                                         "n": _RSA_N, "keyOps": ["sign", "verify"]}})
    if path == ("keyvault", "certificate", "list"):
        return DENIED
    raise AssertionError(f"unexpected call {argv}")


def fake_all(argv):
    return {"aws": fake_aws, "gcloud": fake_gcp, "az": fake_az}[argv[0]](argv)


@pytest.fixture
def snapshot(tmp_path):
    opts = CloudOptions(providers=["aws", "gcp", "azure"], aws_regions="ap-northeast-1", gcp_scope="projects/p1")
    d = tmp_path / "snap"
    collect(opts, d, runner=fake_all)
    return d


def _by(result, rule, needle):
    return [f for f in result.findings if f.rule_id == rule and needle in f.file]


# ------------------------------------------------------------------ tests

@pytest.mark.parametrize("argv", [
    ["aws", "s3", "rm", "s3://b/k"], ["aws", "ec2", "terminate-instances", "--instance-ids", "i-1"],
    ["aws", "kms", "schedule-key-deletion", "--key-id", "k"], ["aws", "secretsmanager", "get-secret-value"],
    ["aws", "acm", "export-certificate"], ["gcloud", "compute", "instances", "delete", "x"],
    ["az", "keyvault", "secret", "show"], ["az", "group", "delete", "-n", "rg"], ["sh", "-c", "aws sts get-caller-identity"],
])
def test_allowlist_refuses_anything_not_read_only(argv):
    with pytest.raises(NotAllowed):
        check_allowed(argv)


def test_allowlist_only_contains_read_verbs():
    for cmds in cloud_runner.ALLOWED.values():
        for c in cmds:
            assert c[-1].split("-")[0] in ("list", "describe", "get", "show", "query"), c
            assert not any(w in c for w in ("secret", "secretsmanager", "export-certificate", "decrypt"))


def test_missing_cli_is_a_gap_not_a_crash(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    r = cloud_runner.run(["aws", "sts", "get-caller-identity", "--output", "json"])
    assert not r.ok and r.error_kind == "cli-missing"
    d = tmp_path / "snap"
    collect(CloudOptions(providers=["aws"]), d)
    snap = json.loads((d / "aws.json").read_text())
    assert snap["calls"][0]["error_kind"] == "cli-missing" and len(snap["calls"]) == 1


def test_aws_findings(snapshot):
    r = scan(".", ScanOptions(cloud_snapshot=snapshot, code=False))
    old = "elbv2/old/listener-443"
    assert {f.rule_id for f in r.findings if old in f.file} == {"PQC008", "PQC016", "PQC017"}
    new = [f for f in r.findings if "elbv2/new" in f.file]
    assert [f.rule_id for f in new] == ["PQC014"] and new[0].severity == "info"
    assert not any("listener-80" in f.file or "/g/" in f.file for f in r.findings)
    assert _by(r, "PQC008", "cloudfront/E1") and not _by(r, "PQC008", "cloudfront/E2")
    assert _by(r, "PQC008", "apigateway/api.example.com")
    assert {(f.algorithm, f.param) for f in r.findings if "/acm/" in f.file} == {("RSA", "2048"), ("ECDSA", "P-256")}
    pca = _by(r, "PQC002", "acm-pca/vehicle-root")[0]
    assert pca.param == "P-384" and pca.severity == "medium"
    kms = {f.file.rsplit("/", 1)[-1]: f for f in r.findings if "/kms/" in f.file}
    assert set(kms) == {"k-rsa", "k-ec", "k-mldsa", "k-sym"}  # PendingDeletion skipped
    assert kms["k-mldsa"].rule_id == "PQC010" and kms["k-mldsa"].severity == "info"
    ats = [f for f in r.findings if f.file.endswith("iot/domain/default")]
    assert [f.klass for f in ats] == ["pq-not-available"] and ats[0].severity == "low"
    assert {f.rule_id for f in r.findings if "domain/legacy" in f.file} == {"PQC008", "PQC016", "PQC017"}
    assert _by(r, "PQC002", "iot/ca/ca1")[0].param == "P-256"
    assert _by(r, "PQC001", "rds/db1")[0].param == "2048"
    assert all(f.channel == "cloud" and f.line == 0 and f.file.startswith("aws://111122223333/") for f in r.findings
               if f.extras["provider"] == "aws")
    gaps = r.cloud["not_checked"]
    assert [(g["provider"], g["check"], g["reason"]) for g in gaps] == [
        ("aws", "transfer.list-servers", "access-denied"), ("azure", "keyvault.certificate.list", "access-denied")]


def test_gcp_findings(snapshot):
    r = scan(".", ScanOptions(cloud_snapshot=snapshot, code=False))
    assert _by(r, "PQC008", "sslPolicies/old") and not _by(r, "PQC008", "sslPolicies/modern")
    assert _by(r, "PQC008", "targetHttpsProxies/px")
    assert _by(r, "PQC001", "sslCertificates/c1")[0].param == "2048"
    assert _by(r, "PQC002", "cryptoKeys/s")[0].param == "P-256"
    assert _by(r, "PQC010", "cryptoKeys/pq")[0].algorithm == "ML-DSA"


def test_azure_findings(snapshot):
    r = scan(".", ScanOptions(cloud_snapshot=snapshot, code=False))
    assert _by(r, "PQC008", "applicationgateways/agw")
    assert _by(r, "PQC008", "servers/sql") and not [f for f in r.findings if "storageaccounts/st" in f.file]
    k = _by(r, "PQC001", "keyvault/kv1/keys/sign")[0]
    assert k.param == "2048" and k.function == "signature"


def test_code_and_cloud_in_one_report(snapshot, repo):
    root = repo({"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                         "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"})
    r = scan(root, ScanOptions(cloud_snapshot=snapshot))
    chans = {f.channel for f in r.findings}
    assert "cloud" in chans and len(chans) > 1
    d = r.to_dict()
    assert {p["provider"] for p in d["cloud"]["providers"]} == {"aws", "gcp", "azure"}
    html = render_html(r)
    assert 'data-k="cloud"' in html and "Not checked" in html and "transfer.list-servers" in html
    sarif = to_sarif(r)
    assert not any(x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith(("aws:", "gcp:"))
                   for x in sarif["runs"][0]["results"])
    assert len(to_sarif(r, include_cloud=True)["runs"][0]["results"]) > len(sarif["runs"][0]["results"])
    errors = sorted(validator("bom-1.7.schema.json").iter_errors(to_cbom(r, "1.7")), key=str)
    assert errors == []


def test_cloud_analysis_is_deterministic_and_baselinable(snapshot, tmp_path):
    a = scan(".", ScanOptions(cloud_snapshot=snapshot, code=False)).to_dict()
    b = scan(".", ScanOptions(cloud_snapshot=snapshot, code=False)).to_dict()
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    from qscs.suppress import write_baseline
    res = scan(".", ScanOptions(cloud_snapshot=snapshot, code=False))
    write_baseline(res.findings, tmp_path / "base.json")
    again = scan(".", ScanOptions(cloud_snapshot=snapshot, code=False, baseline=tmp_path / "base.json"))
    assert {f.baseline_state for f in again.findings} == {"unchanged"}


def test_cli_cloud_collect_and_scan(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cloud_runner, "run", fake_all)
    snap = tmp_path / "s"
    assert cli.main(["cloud", "collect", "--cloud", "all", "--aws-regions", "ap-northeast-1",
                     "--gcp-scope", "projects/p1", "-o", str(snap)]) == 0
    assert sorted(p.name for p in snap.iterdir()) == ["aws.json", "azure.json", "gcp.json"]
    out = tmp_path / "rep"
    rc = cli.main(["scan", "--cloud-snapshot", str(snap), "--cloud-only", "-f", "json,html", "-o", str(out),
                   "--fail-on", "high", "--quiet"])
    assert rc == 1  # legacy TLS in the fixtures is high
    rep = json.loads((out / "report.json").read_text())
    assert rep["target"] == "(cloud only)" and rep["summary"]["files_scanned"] == 0
    rc = cli.main(["scan", str(tmp_path), "--cloud", "gcp", "--gcp-scope", "projects/p1", "-o", str(out), "--quiet"])
    assert rc == 0 and (out / "cloud-snapshot" / "gcp.json").exists()
    assert "Cloud gcp projects/p1:" in capsys.readouterr().out
    assert cli.main(["scan", "--cloud-only", "-o", str(out)]) == 2


def test_bad_gcp_scope_and_provider(tmp_path):
    with pytest.raises(ValueError):
        collect(CloudOptions(providers=["gcp"], gcp_scope="p1"), tmp_path, runner=fake_all)
    from qscs.cloud import parse_providers
    with pytest.raises(ValueError):
        parse_providers("aws,oracle")


def test_multiple_profiles_write_separate_snapshots(tmp_path):
    d = tmp_path / "s"
    collect(CloudOptions(providers=["aws"], aws_profile="a, b", aws_regions="ap-northeast-1"), d, runner=fake_all)
    assert sorted(p.name for p in d.iterdir()) == ["aws-a.json", "aws-b.json"]
    r = scan(".", ScanOptions(cloud_snapshot=d, code=False))
    assert len(r.cloud["providers"]) == 2


def test_iot_defaults_skipped_where_unused_and_missing_service_is_not_a_gap(tmp_path):
    def runner(argv):
        path, region = command_path(argv), _arg(argv, "--region")
        if region == "eu-west-1" and path[0] == "iot":
            if path == ("iot", "list-domain-configurations"):
                return CallResult(True, {"domainConfigurations": [{"domainConfigurationName": "iot:Data-ATS"},
                                                                  {"domainConfigurationName": "iot:Jobs"}]})
            if path == ("iot", "describe-domain-configuration"):
                return CallResult(True, {"domainConfigurationName": _arg(argv, "--domain-configuration-name")})
            return CallResult(True, {"things": [], "certificates": []})
        if region == "ap-northeast-3" and path[0] == "iot":
            return cloud_runner.CallResult(False, error_kind="not-in-region", error='aws: [ERROR]: Could not connect '
                                           'to the endpoint URL: "https://iot.ap-northeast-3.amazonaws.com/x"')
        return fake_aws(argv)
    d = tmp_path / "s"
    collect(CloudOptions(providers=["aws"], aws_regions="ap-northeast-1,eu-west-1,ap-northeast-3"), d, runner=runner)
    r = scan(".", ScanOptions(cloud_snapshot=d, code=False))
    iot = sorted({f.file for f in r.findings if "/iot/domain/" in f.file})
    assert iot == ["aws://111122223333/ap-northeast-1/iot/domain/default",
                   "aws://111122223333/ap-northeast-1/iot/domain/legacy"]
    assert not any(g["scope"] == "ap-northeast-3" and g["check"].startswith("iot") for g in r.cloud["not_checked"])
    assert r.cloud["providers"][0]["not_offered_in_region"] == 2


def test_not_in_region_error_classification():
    msg = 'aws: [ERROR]: Could not connect to the endpoint URL: "https://iot.ap-northeast-3.amazonaws.com/x"'
    assert cloud_runner._classify(msg) == "not-in-region"
    assert cloud_runner._classify('Could not connect to the endpoint URL: "http://127.0.0.1:9/"') == "unavailable"


def test_gcp_falls_back_to_direct_lists(tmp_path):
    def runner(argv):
        check_allowed(argv)
        path = command_path(argv)
        if path == ("asset", "list"):
            return CallResult(False, error_kind="service-disabled", error="Cloud Asset API has not been used")
        if path == ("compute", "ssl-policies", "list"):
            return CallResult(True, [{"name": "old", "profile": "COMPATIBLE", "selfLink":
                                      "https://www.googleapis.com/compute/v1/projects/p2/global/sslPolicies/old"}])
        if path == ("compute", "ssl-certificates", "list"):
            return CallResult(True, [{"name": "c", "type": "MANAGED", "certificate": EC_PEM, "selfLink":
                                      "https://www.googleapis.com/compute/v1/projects/p2/global/sslCertificates/c"}])
        if path == ("certificate-manager", "certificates", "list"):
            return CallResult(False, error_kind="service-disabled", error="API not enabled on project")
        if path == ("kms", "locations", "list"):
            return CallResult(True, [{"locationId": "global"}, {"locationId": "asia-northeast1"}])
        if path == ("kms", "keyrings", "list"):
            loc = _arg(argv, "--location")
            return CallResult(True, [{"name": f"projects/p2/locations/{loc}/keyRings/r"}] if loc == "global" else [])
        if path == ("kms", "keys", "list"):
            return CallResult(True, [{"name": "projects/p2/locations/global/keyRings/r/cryptoKeys/sign",
                                      "purpose": "ASYMMETRIC_SIGN",
                                      "versionTemplate": {"algorithm": "RSA_SIGN_PKCS1_2048_SHA256"}}])
        if path == ("sql", "instances", "list"):
            return CallResult(False, error_kind="access-denied", error="PERMISSION_DENIED")
        return CallResult(True, [])
    d = tmp_path / "s"
    collect(CloudOptions(providers=["gcp"], gcp_scope="projects/p2"), d, runner=runner)
    r = scan(".", ScanOptions(cloud_snapshot=d, code=False))
    assert _by(r, "PQC008", "sslPolicies/old")
    assert _by(r, "PQC002", "sslCertificates/c")[0].param == "P-256"
    assert _by(r, "PQC001", "cryptoKeys/sign")[0].param == "2048"
    # the superseded Asset call and a disabled API are not gaps; a permission error is
    assert [g["check"] for g in r.cloud["not_checked"]] == ["sql.instances"]
    assert r.cloud["providers"][0]["services_not_enabled"] == ["certificate-manager.certificates [projects/p2]"]
