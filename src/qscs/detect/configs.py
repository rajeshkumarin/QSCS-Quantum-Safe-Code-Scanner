"""Directive-aware configuration checks.

* Key-exchange group lists (nginx, Apache, HAProxy, openssl.cnf, Node, Java,
  OpenSSL C API, Python ssl, Go, rustls): a list that names only classical
  groups replaces the OpenSSL 3.5+ / Go / JDK default that leads with
  X25519MLKEM768, so it actively disables post-quantum key exchange.
* SSH KexAlgorithms replacement lists without an ML-KEM/sntrup hybrid.
* TLS protocol lists without TLS 1.3.
* Go GODEBUG switches that turn hybrid key exchange off.
* Terraform: AWS load-balancer listeners (missing or classical ssl_policy),
  tls_private_key key sizes and curves.
"""
from __future__ import annotations

import re
import tomllib

from ..catalog import CLASSICAL_GROUPS, CURVE_ALIASES, PQ_GROUP_MARKERS
from ..model import Finding

_GROUP_KEYS = (r"ssl_ecdh_curve|ssl_conf_command\s+(?:Groups|Curves)|SSLOpenSSLConfCmd\s+(?:Curves|Groups)|"
               r"ssl-default-(?:bind|server)-curves|ecdh_?curves?|ecdhCurve|named_?groups|namedGroups|"
               r"curve_?preferences|CurvePreferences|kx_?groups|supported_?groups|set1_groups_list|"
               r"set1_curves_list|set1_groups|set1_curves|set_ecdh_curve|setNamedGroups|\bcurves|\bgroups|\bGroups|"
               r"\bCurves")
_GROUP_LINE = re.compile(r"(?i)(?P<key>" + _GROUP_KEYS + r")['\"]?\s*(?:=>|[:=(,]|\s)\s*(?P<val>[^;#\n]*)")
_GO_CURVES = re.compile(r"CurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{(?P<val>[^}]*)\}", re.S)
_GODEBUG = re.compile(r"(?i)\b(tlsmlkem|tlssecpmlkem|tlskyber)\s*=\s*0\b")
_KEX = re.compile(r"(?im)^\s*KexAlgorithms\s*[= ]\s*(?P<val>\S+)")
_PROTO_LIST = re.compile(r"(?i)(?P<key>ssl_protocols|SSLProtocol|SSLProxyProtocol|enabled[-_.]?protocols|"
                         r"ssl[-_]protocols|tls[-_.]?versions|jdk\.tls\.(?:client|server)\.protocols|"
                         r"ssl-default-bind-options|protocols)['\"]?\s*(?:=>|[:=]|\s)\s*(?P<val>[^;#\n]*)")
_TLS_TOKEN = re.compile(r"(?i)([+-]?)(?:TLS|TLSv)[ _]?v?1(?:[._]([0-3]))?(?![0-9]|[._][0-9])|([+-]?)\ball\b")

_TOKEN = re.compile(r"[A-Za-z0-9_@.\-]+")


def _norm_group(tok: str) -> str:
    t = tok.strip().strip("'\"").lower()
    if t.startswith("tls."):
        t = t[4:]
    return t


def _group_tokens(val: str):
    groups, pq = [], False
    for raw in _TOKEN.findall(val):
        for piece in re.split(r"[:,]", raw):
            t = _norm_group(piece)
            if not t:
                continue
            if any(mk in t for mk in PQ_GROUP_MARKERS):
                pq = True
                groups.append(piece)
            elif t in CLASSICAL_GROUPS or t in CURVE_ALIASES or t in ("curvep256", "curvep384", "curvep521"):
                groups.append(piece)
    return groups, pq


def _f(rule, line_no, col, match, klass, confidence="high", message=None, **extras):
    f = Finding(rule, "", line_no, col + 1, match.strip()[:120], channel="config", klass=klass,
                confidence=confidence, message=message)
    f.extras.update(extras)
    return f


def detect_configs(code_text: str, lang: str, rel: str) -> list[Finding]:
    out: list[Finding] = []
    lines = code_text.split("\n")
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        # key-exchange group lists
        for m in _GROUP_LINE.finditer(line):
            groups, pq = _group_tokens(m.group("val"))
            if groups and not pq:
                out.append(_f("PQC016", i, m.start(), m.group(0), "pq-downgrade",
                              message="Classical-only key-exchange groups pinned (" + ", ".join(groups) +
                              "); this overrides post-quantum defaults such as X25519MLKEM768",
                              groups=", ".join(groups)))
            if groups:
                break
        # TLS protocol lists without TLS 1.3
        pm = _PROTO_LIST.search(line)
        if pm:
            enabled, has_all, has_any = set(), False, False
            for t in _TLS_TOKEN.finditer(pm.group("val")):
                has_any = True
                if t.group(3) is not None or t.group(0).lower().lstrip("+-") == "all":
                    has_all = t.group(3) != "-" and not t.group(0).startswith("-")
                    continue
                v = t.group(2) or "0"
                if t.group(1) == "-":
                    enabled.discard(v)
                else:
                    enabled.add(v)
            if has_any and enabled and "3" not in enabled and not has_all:
                out.append(_f("PQC017", i, pm.start(), pm.group(0), "tls12-max",
                              message="TLS protocol list does not enable TLS 1.3, which hybrid post-quantum key "
                                      "exchange requires"))
        # ELB policies set outside aws_lb_listener (ALB ingress annotations, helm values, locals)
        em = _ELB_LINE.search(line)
        if em:
            out.extend(_elb_policy(em.group("v"), i, em.group("k")))
        # GODEBUG
        for m in _GODEBUG.finditer(line):
            out.append(_f("PQC016", i, m.start(), m.group(0), "pq-downgrade",
                          message=f"Go GODEBUG {m.group(1)}=0 disables hybrid ML-KEM key exchange"))
    # SSH KexAlgorithms
    for m in _KEX.finditer(code_text):
        val = m.group("val")
        line_no = code_text.count("\n", 0, m.start()) + 1
        has_pq = any(mk in val.lower() for mk in PQ_GROUP_MARKERS)
        if val.startswith("-") and has_pq:
            out.append(_f("PQC016", line_no, 0, m.group(0), "pq-downgrade",
                          message="KexAlgorithms removes the post-quantum hybrid key exchange"))
        elif not val.startswith(("+", "-", "^")) and not has_pq:
            out.append(_f("PQC016", line_no, 0, m.group(0), "pq-downgrade",
                          message="KexAlgorithms replaces the OpenSSH default (mlkem768x25519-sha256 since 10.0) "
                                  "with classical-only key exchange"))
    # Go CurvePreferences spanning lines
    for m in _GO_CURVES.finditer(code_text):
        groups, pq = _group_tokens(m.group("val"))
        line_no = code_text.count("\n", 0, m.start()) + 1
        if groups and not pq and not any(f.line == line_no and f.rule_id == "PQC016" for f in out):
            out.append(_f("PQC016", line_no, 0, "CurvePreferences", "pq-downgrade",
                          message="Go tls.Config.CurvePreferences lists only classical curves (" + ", ".join(groups) +
                                  "), disabling the default X25519MLKEM768", groups=", ".join(groups)))
    if lang == "hcl":
        out.extend(_terraform(code_text))
    if lang == "rust":
        for m in _RUSTLS_RING.finditer(code_text):
            out.append(_f("PQC016", code_text.count("\n", 0, m.start()) + 1, 0, m.group(0), "pq-not-enabled",
                          message="rustls ring crypto provider has no ML-KEM, so TLS stays classical-only; "
                                  "use the aws-lc-rs provider (X25519MLKEM768 by default)"))
    if rel.lower().endswith("cargo.toml"):
        out.extend(_cargo_rustls(code_text))
    return out


_ELB_LINE = re.compile(r"(?i)(?P<k>[\w./-]*ssl[-_]?policy|SslPolicy)['\"]?\s*[:=]\s*['\"]?(?P<v>ELBSecurityPolicy[\w-]*)")
_RUSTLS_RING = re.compile(r"\b(?:rustls::)?crypto::ring::(?:default_provider|DEFAULT_CIPHER_SUITES)\b")
_AWS_FEATURES = {"aws_lc_rs", "aws-lc-rs", "prefer-post-quantum", "fips"}


def _cargo_rustls(text: str) -> list[Finding]:
    """rustls (or a wrapper crate) built with only the ring backend cannot negotiate X25519MLKEM768."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    tables = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        tables.append(data.get(key) or {})
    tables.append((data.get("workspace") or {}).get("dependencies") or {})
    out = []
    for deps in tables:
        for name, spec in deps.items():
            if "rustls" not in name or not isinstance(spec, dict):
                continue
            feats = {str(x) for x in spec.get("features") or []}
            if "ring" in feats and not feats & _AWS_FEATURES:
                m = re.search(rf'(?m)^[ \t]*{re.escape(name)}[ \t]*=', text)
                ln = text.count("\n", 0, m.start()) + 1 if m else 1
                out.append(_f("PQC016", ln, 0, f'{name} features = ["ring"]', "pq-not-enabled", confidence="medium",
                              message=f"{name} is built with the ring backend, which has no ML-KEM; TLS key "
                                      "exchange stays classical. Use the aws-lc-rs backend", crate=name))
    return out


# ------------------------------------------------------------------ terraform
_RES = re.compile(r'(?m)^[ \t]*(?:resource|ephemeral|data)\s+"(?P<type>[\w-]+)"\s+"(?P<name>[\w-]+)"\s*\{')
_ATTR = re.compile(r'(?m)^[ \t]*(?P<k>[\w]+)[ \t]*=[ \t]*"?(?P<v>[^"\n]*)"?')
_LEGACY_ELB = re.compile(r"2016-08|TLS-1-0|TLS-1-1|TLS13-1-0|TLS13-1-1|FS-2018-06|FS-1-1|2015-0[35]")


def _block(text: str, start: int) -> tuple[str, int]:
    depth, i, n = 0, start, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1], i + 1
        i += 1
    return text[start:], n


def _elb_policy(name: str, ln: int, res: str) -> list[Finding]:
    out = []
    if not name.startswith("ELBSecurityPolicy"):
        return out
    if "-PQ-" not in name:
        out.append(_f("PQC016", ln, 0, name, "pq-not-enabled", resource=res, ssl_policy=name,
                      message=f"{res}: ssl_policy {name} has no hybrid ML-KEM key exchange; use a "
                              "*-PQ-* policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"))
    if _LEGACY_ELB.search(name):
        f = _f("PQC008", ln, 0, name, None, resource=res, ssl_policy=name,
               message=f"{res}: ssl_policy {name} allows TLS 1.0/1.1")
        f.algorithm = "TLS1.0"
        out.append(f)
    return out


_KMS_SPEC = re.compile(r"^(RSA)_(\d+)$|^ECC_NIST_P(\d+)$|^ECC_SECG_P256K1$|^ML_DSA_(\d+)$|^SM2$")
_CF_LEGACY = {"SSLv3": "SSLv3", "TLSv1": "TLS1.0", "TLSv1_2016": "TLS1.0", "TLSv1.1_2016": "TLS1.1"}


def _terraform(text: str) -> list[Finding]:
    out = []
    for m in _RES.finditer(text):
        rtype, rname = m.group("type"), m.group("name")
        body, _ = _block(text, m.end() - 1)
        base_line = text.count("\n", 0, m.start()) + 1
        attrs = {}
        for a in _ATTR.finditer(body):
            attrs.setdefault(a.group("k"), (a.group("v").strip(), base_line + body.count("\n", 0, a.start())))
        res = f"{rtype}.{rname}"
        if rtype in ("aws_lb_listener", "aws_alb_listener"):
            proto = attrs.get("protocol", ("", 0))[0].upper()
            if proto not in ("HTTPS", "TLS"):
                continue
            pol = attrs.get("ssl_policy")
            if pol is None:
                out.append(_f("PQC016", base_line, 0, m.group(0), "pq-not-enabled",
                              message=f"{res}: no ssl_policy, so AWS applies ELBSecurityPolicy-2016-08 (classical "
                                      "key exchange, allows TLS 1.0). Set a *-PQ-* policy", resource=res))
                f = _f("PQC008", base_line, 0, m.group(0), None, resource=res,
                       message=f"{res}: default ELBSecurityPolicy-2016-08 allows TLS 1.0/1.1")
                f.algorithm = "TLS1.0"
                out.append(f)
                continue
            name, ln = pol
            out.extend(_elb_policy(name, ln, res))
        elif rtype == "aws_acm_certificate" and "certificate_body" not in attrs and "private_key" not in attrs \
                and "certificate_authority_arn" not in attrs:
            spec, ln = attrs.get("key_algorithm", ("RSA_2048", base_line))
            m2 = re.match(r"(RSA|EC)_(?:prime|secp)?(\d+)", spec)
            if m2:
                rule, alg = ("PQC001", "RSA") if m2.group(1) == "RSA" else ("PQC002", "ECDSA")
                f = _f(rule, ln, 0, f"key_algorithm = {spec}", None, resource=res,
                       message=f"{res}: ACM certificate key {spec}" + (" (default)" if "key_algorithm" not in attrs
                                                                        else ""))
                f.algorithm = alg
                f.param = m2.group(2) if alg == "RSA" else f"P-{m2.group(2)}"
                out.append(f)
        elif rtype == "aws_kms_key":
            spec, ln = attrs.get("customer_master_key_spec") or attrs.get("key_spec") or ("SYMMETRIC_DEFAULT", base_line)
            m2 = _KMS_SPEC.match(spec)
            f = None
            if m2 and m2.group(1):
                f = _f("PQC001", ln, 0, f"key_spec = {spec}", None, resource=res)
                f.algorithm, f.param = "RSA", m2.group(2)
            elif m2 and m2.group(3):
                f = _f("PQC002", ln, 0, f"key_spec = {spec}", None, resource=res)
                f.algorithm, f.param = "ECDSA", f"P-{m2.group(3)}"
            elif spec == "ECC_SECG_P256K1":
                f = _f("PQC002", ln, 0, f"key_spec = {spec}", None, resource=res)
                f.algorithm, f.param = "ECDSA", "secp256k1"
            elif m2 and m2.group(4):
                f = _f("PQC010", ln, 0, f"key_spec = {spec}", None, resource=res)
                f.algorithm, f.param = "ML-DSA", m2.group(4)
            elif spec == "SYMMETRIC_DEFAULT":
                f = _f("PQC011", ln, 0, f"key_spec = {spec}", None, resource=res,
                       message=f"{res}: KMS symmetric key (AES-256-GCM)")
                f.algorithm, f.param = "AES", "256"
            if f is not None:
                out.append(f)
        elif rtype == "aws_cloudfront_distribution":
            ver, ln = attrs.get("minimum_protocol_version", ("", base_line))
            if ver in _CF_LEGACY:
                f = _f("PQC008", ln, 0, f"minimum_protocol_version = {ver}", None, resource=res,
                       message=f"{res}: CloudFront minimum_protocol_version {ver} allows legacy TLS")
                f.algorithm = _CF_LEGACY[ver]
                out.append(f)
        elif rtype in ("google_compute_ssl_policy", "google_compute_region_ssl_policy"):
            ver, ln = attrs.get("min_tls_version", ("TLS_1_0 (default)", base_line))
            if ver.startswith(("TLS_1_0", "TLS_1_1")):
                f = _f("PQC008", ln, 0, f"min_tls_version = {ver}", None, resource=res,
                       message=f"{res}: minimum TLS version {ver} allows TLS 1.0/1.1")
                f.algorithm = "TLS1.0" if ver.startswith("TLS_1_0") else "TLS1.1"
                out.append(f)
        elif rtype == "tls_private_key":
            alg, ln = attrs.get("algorithm", ("", base_line))
            alg_u = alg.upper()
            if alg_u == "RSA":
                bits = attrs.get("rsa_bits", ("2048", ln))[0]
                f = _f("PQC001", ln, 0, f'algorithm = "{alg}"', None, resource=res)
                f.algorithm, f.param = "RSA", bits if bits.isdigit() else "2048"
                out.append(f)
            elif alg_u == "ECDSA":
                curve = attrs.get("ecdsa_curve", ("P224", ln))[0]
                f = _f("PQC002", ln, 0, f'algorithm = "{alg}"', None, resource=res)
                f.algorithm = "ECDSA"
                f.param = CURVE_ALIASES.get(curve.lower(), {"p224": "P-224"}.get(curve.lower(), curve))
                out.append(f)
            elif alg_u == "ED25519":
                f = _f("PQC003", ln, 0, f'algorithm = "{alg}"', None, resource=res)
                f.algorithm, f.param = "EDDSA", "Ed25519"
                out.append(f)
    return out
