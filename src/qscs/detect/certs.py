"""Certificate, public-key and private-key analysis (standard library only).

A bounds-checked DER reader extracts only public metadata: algorithm OIDs,
curve, RSA modulus size, validity dates, subject/issuer common names and a
SHA-256 fingerprint. Private-key bodies are never decoded into output: for
private keys only the algorithm and size are derived, and the evidence
snippet is the PEM header line.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct

from ..catalog import CURVE_OIDS, OIDS
from ..model import Finding

PEM_RX = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)(?:-----END \1-----|\Z)", re.S)
PRIVATE_HEADERS = ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY",
                   "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "ENCRYPTED PRIVATE KEY", "SSH2 ENCRYPTED PRIVATE KEY",
                   "ML-DSA PRIVATE KEY", "ML-KEM PRIVATE KEY")
SSH_PUB_RX = re.compile(r"(?<![\w-])(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|"
                        r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-mldsa44-ed25519)"
                        r"\s+(AAAA[0-9A-Za-z+/]{20,}={0,3})")
PUTTY_RX = re.compile(r"^PuTTY-User-Key-File-\d+:", re.M)
_SSH_ALG = {"ssh-rsa": ("RSA", None), "ssh-dss": ("DSA", None), "ssh-ed25519": ("EDDSA", "Ed25519"),
            "sk-ssh-ed25519@openssh.com": ("EDDSA", "Ed25519"), "ecdsa-sha2-nistp256": ("ECDSA", "P-256"),
            "ecdsa-sha2-nistp384": ("ECDSA", "P-384"), "ecdsa-sha2-nistp521": ("ECDSA", "P-521"),
            "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA", "P-256"), "ssh-mldsa44-ed25519": ("HYBRID-SIG", None)}


class DERError(ValueError):
    pass


def _tlv(b: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end)."""
    if i + 2 > len(b):
        raise DERError("truncated")
    tag = b[i]
    ln = b[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or j + n > len(b):
            raise DERError("bad length")
        ln = int.from_bytes(b[j:j + n], "big")
        j += n
    if j + ln > len(b):
        raise DERError("overrun")
    return tag, j, j + ln


def _children(b: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        t, s, e = _tlv(b, i)
        out.append((t, s, e))
        i = e
        if len(out) > 4096:
            raise DERError("too many elements")
    return out


def _oid(b: bytes) -> str:
    if not b:
        raise DERError("empty oid")
    parts = [b[0] // 40, b[0] % 40] if b[0] < 80 else [2, b[0] - 80]
    v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _int_bits(b: bytes) -> int:
    b = b.lstrip(b"\x00")
    return len(b) * 8 - (8 - b[0].bit_length()) if b else 0


def _alg_id(b: bytes, s: int, e: int) -> tuple[str, str | None]:
    kids = _children(b, s, e)
    if not kids or kids[0][0] != 0x06:
        raise DERError("no oid")
    oid = _oid(b[kids[0][1]:kids[0][2]])
    param = None
    if len(kids) > 1 and kids[1][0] == 0x06:
        param = _oid(b[kids[1][1]:kids[1][2]])
    return oid, param


def parse_spki(b: bytes, s: int, e: int) -> dict:
    kids = _children(b, s, e)
    oid, poid = _alg_id(b, kids[0][1], kids[0][2])
    alg, param = OIDS.get(oid, (None, None))
    info = {"oid": oid, "algorithm": alg, "param": param}
    if alg == "EC" and poid:
        info["param"] = CURVE_OIDS.get(poid, poid)
    if alg in ("RSA", "RSA-PSS") and len(kids) > 1 and kids[1][0] == 0x03:
        bs, be = kids[1][1] + 1, kids[1][2]  # skip unused-bits byte
        rk = _children(b, bs, be)
        if rk and rk[0][0] == 0x30:
            ints = _children(b, rk[0][1], rk[0][2])
            if ints and ints[0][0] == 0x02:
                info["param"] = str(_int_bits(b[ints[0][1]:ints[0][2]]))
    return info


def _time(b: bytes, t: int, s: int, e: int) -> str:
    v = b[s:e].decode("ascii", "replace")
    try:
        if t == 0x17:  # UTCTime YYMMDDHHMMSSZ
            yy = int(v[0:2])
            year = 1900 + yy if yy >= 50 else 2000 + yy
            return f"{year:04d}-{v[2:4]}-{v[4:6]}T{v[6:8]}:{v[8:10]}:{v[10:12]}Z"
        return f"{v[0:4]}-{v[4:6]}-{v[6:8]}T{v[8:10]}:{v[10:12]}:{v[12:14]}Z"
    except (ValueError, IndexError):
        return v


def _cn(b: bytes, s: int, e: int) -> str | None:
    try:
        for _t, rs, re_ in _children(b, s, e):           # SET
            for _t2, as_, ae in _children(b, rs, re_):     # SEQUENCE
                k = _children(b, as_, ae)
                if len(k) == 2 and k[0][0] == 0x06 and _oid(b[k[0][1]:k[0][2]]) == "2.5.4.3":
                    return b[k[1][1]:k[1][2]].decode("utf-8", "replace")[:128]
    except DERError:
        return None
    return None


def parse_certificate(der: bytes) -> dict:
    t, s, e = _tlv(der, 0)
    if t != 0x30:
        raise DERError("not a sequence")
    top = _children(der, s, e)
    tbs = _children(der, top[0][1], top[0][2])
    idx = 1 if tbs and tbs[0][0] == 0xA0 else 0
    sig_oid, _ = _alg_id(der, tbs[idx + 1][1], tbs[idx + 1][2])
    issuer = tbs[idx + 2]
    validity = _children(der, tbs[idx + 3][1], tbs[idx + 3][2])
    subject = tbs[idx + 4]
    spki = parse_spki(der, tbs[idx + 5][1], tbs[idx + 5][2])
    return {
        "spki": spki,
        "signature_oid": sig_oid,
        "signature": OIDS.get(sig_oid, (None, None)),
        "not_before": _time(der, *validity[0]),
        "not_after": _time(der, *validity[1]),
        "subject_cn": _cn(der, subject[1], subject[2]),
        "issuer_cn": _cn(der, issuer[1], issuer[2]),
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def parse_private_key_alg(label: str, der: bytes) -> tuple[str | None, str | None]:
    """Only the algorithm and size; never returns key material."""
    try:
        t, s, e = _tlv(der, 0)
        kids = _children(der, s, e)
        if label == "PRIVATE KEY" and len(kids) >= 3 and kids[1][0] == 0x30:
            oid, poid = _alg_id(der, kids[1][1], kids[1][2])
            alg, param = OIDS.get(oid, (None, None))
            if alg == "EC" and poid:
                param = CURVE_OIDS.get(poid)
            if alg == "RSA" and kids[2][0] == 0x04:
                inner = _children(der, kids[2][1], kids[2][2])
                if inner:
                    ints = _children(der, inner[0][1], inner[0][2])
                    if len(ints) > 1:
                        param = str(_int_bits(der[ints[1][1]:ints[1][2]]))
            return alg, param
        if label == "RSA PRIVATE KEY" and len(kids) > 1:
            return "RSA", str(_int_bits(der[kids[1][1]:kids[1][2]]))
        if label == "EC PRIVATE KEY":
            for k in kids:
                if k[0] == 0xA0:
                    inner = _children(der, k[1], k[2])
                    if inner and inner[0][0] == 0x06:
                        return "EC", CURVE_OIDS.get(_oid(der[inner[0][1]:inner[0][2]]))
            return "EC", None
        if label == "DSA PRIVATE KEY":
            return "DSA", None
    except (DERError, IndexError):
        pass
    return {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA"}.get(label), None


def _ssh_blob_bits(blob: bytes) -> str | None:
    try:
        n = struct.unpack(">I", blob[:4])[0]
        i = 4 + n
        n = struct.unpack(">I", blob[i:i + 4])[0]  # e
        i += 4 + n
        n = struct.unpack(">I", blob[i:i + 4])[0]  # modulus
        return str(_int_bits(blob[i + 4:i + 4 + n]))
    except (struct.error, IndexError):
        return None


def _b64(body: str) -> bytes | None:
    lines = [ln.strip() for ln in body.strip().splitlines() if ln.strip() and ":" not in ln]
    try:
        return base64.b64decode("".join(lines), validate=False)
    except (binascii.Error, ValueError):
        return None


def _finding(rule_alg, param, line, match, snippet, function=None, confidence="high", **extras) -> Finding:
    from ..catalog import ALGORITHMS
    a = ALGORITHMS[rule_alg]
    f = Finding(a.rule, "", line, 1, match, snippet=snippet, channel="certificate", algorithm=rule_alg, param=param,
                function=function, confidence=confidence)
    f.extras.update({k: v for k, v in extras.items() if v is not None})
    return f


def _fam(a: str | None) -> str | None:
    from ..catalog import EC_FAMILY, RSA_FAMILY
    return "RSA" if a in RSA_FAMILY else "EC" if a in EC_FAMILY else a


def _cert_findings(info: dict, line: int, label: str) -> list[Finding]:
    out = []
    spki = info["spki"]
    alg = spki["algorithm"]
    cn = info.get("subject_cn")
    snip = f"{label} subject CN={cn or '?'} notAfter={info['not_after']}"
    meta = {"certificate_subject": cn, "certificate_issuer": info.get("issuer_cn"),
            "not_before": info["not_before"], "not_after": info["not_after"], "sha256_fingerprint": info["sha256"],
            "signature_algorithm_oid": info["signature_oid"], "public_key_oid": spki["oid"]}
    if alg:
        func = "signature" if alg in ("RSA", "EC") else None
        out.append(_finding(alg, spki["param"], line, f"{label} public key", snip, function=func, **meta))
    sig_alg, hash_name = info["signature"]
    if hash_name in ("SHA-1", "MD5"):
        out.append(_finding("SHA-1" if hash_name == "SHA-1" else "MD5", None, line, f"{label} signature hash",
                            snip, **meta))
    if sig_alg and _fam(sig_alg) != _fam(alg):
        out.append(_finding(sig_alg, None, line, f"{label} signature", snip, function="signature", **meta))
    return out


def detect_keys(text: str, rel: str) -> tuple[list[Finding], list[tuple[int, int]]]:
    """Return findings and (start_line, end_line) ranges to blank for other detectors."""
    out: list[Finding] = []
    mask: list[tuple[int, int]] = []
    for m in PEM_RX.finditer(text):
        label = m.group(1).strip()
        line = text.count("\n", 0, m.start()) + 1
        end_line = text.count("\n", 0, m.end()) + 1
        mask.append((line, end_line))
        header = f"-----BEGIN {label}-----"
        if label in PRIVATE_HEADERS or label.endswith("PRIVATE KEY") or "PRIVATE KEY" in label:
            der = _b64(m.group(2)) if label not in ("OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK") and \
                "ENCRYPTED" not in label else None
            alg, param = parse_private_key_alg(label, der) if der else (None, None)
            f = Finding("PQC013", "", line, 1, header, snippet=header, channel="secret", klass="secret",
                        confidence="high")
            if "ENCRYPTED" in label or "Proc-Type: 4,ENCRYPTED" in m.group(2):
                f.extras["encrypted"] = True
            if alg:
                f.extras["key_algorithm"] = alg + (f" {param}" if param else "")
            out.append(f)
            if alg:
                k = _finding(alg, param, line, f"{label}", header, key_type="private-key")
                out.append(k)
            continue
        der = _b64(m.group(2))
        if not der:
            continue
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                out.extend(_cert_findings(parse_certificate(der), line, "certificate"))
            elif label == "PUBLIC KEY":
                t, s, e = _tlv(der, 0)
                spki = parse_spki(der, s, e)
                if spki["algorithm"]:
                    out.append(_finding(spki["algorithm"], spki["param"], line, label, header, key_type="public-key",
                                        public_key_oid=spki["oid"]))
            elif label == "RSA PUBLIC KEY":
                t, s, e = _tlv(der, 0)
                ints = _children(der, s, e)
                out.append(_finding("RSA", str(_int_bits(der[ints[0][1]:ints[0][2]])), line, label, header,
                                    key_type="public-key"))
            elif label in ("DH PARAMETERS", "X9.42 DH PARAMETERS"):
                t, s, e = _tlv(der, 0)
                ints = _children(der, s, e)
                out.append(_finding("FFDH", str(_int_bits(der[ints[0][1]:ints[0][2]])), line, label, header))
            elif label == "EC PARAMETERS":
                t, s, e = _tlv(der, 0)
                curve = CURVE_OIDS.get(_oid(der[s:e])) if t == 0x06 else None
                out.append(_finding("EC", curve, line, label, header))
            elif label == "CERTIFICATE REQUEST":
                t, s, e = _tlv(der, 0)
                info = _children(der, *_children(der, s, e)[0][1:])
                spki = parse_spki(der, info[2][1], info[2][2])
                if spki["algorithm"]:
                    out.append(_finding(spki["algorithm"], spki["param"], line, label, header))
        except (DERError, IndexError, ValueError):
            continue  # unparseable block: ignore rather than guess
    for m in SSH_PUB_RX.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        alg, param = _SSH_ALG[m.group(1)]
        if alg == "RSA":
            try:
                param = _ssh_blob_bits(base64.b64decode(m.group(2)))
            except (binascii.Error, ValueError):
                param = None
        f = _finding(alg, param, line, m.group(1), m.group(1) + " AAAA... (public key)", function="signature",
                     key_type="ssh-public-key")
        if m.group(1) == "ssh-rsa":
            f.algorithm = "RSA-PKCS1-SIG"
        out.append(f)
        mask.append((line, line))
    for m in PUTTY_RX.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(Finding("PQC013", "", line, 1, "PuTTY-User-Key-File", snippet="PuTTY-User-Key-File",
                           channel="secret", klass="secret", confidence="high"))
        mask.append((line, len(text.splitlines())))
    return out, mask


def detect_binary_der(data: bytes, rel: str) -> list[Finding]:
    low = rel.lower()
    if low.endswith((".p12", ".pfx", ".jks", ".keystore", ".bks")):
        return [Finding("PQC013", "", 1, 1, "keystore", snippet="(binary keystore)", channel="secret", klass="secret",
                        confidence="medium", message="Binary keystore (PKCS#12/JKS) in repository; it usually "
                        "contains private keys")]
    try:
        return _cert_findings(parse_certificate(data), 1, "certificate")
    except (DERError, IndexError, ValueError):
        return []
