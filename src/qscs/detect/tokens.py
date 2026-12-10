"""Identifier-aware token detection for any language.

Uses separator-aware boundaries: ``_``, ``.``, ``-``, ``/`` and camelCase
transitions count as word boundaries, so ``TLS_ECDHE_RSA_WITH``,
``generate_rsa_key`` and ``wc_MakeRsaKey`` match, while ``TLSv1.2`` is not
mistaken for TLS 1.0. Special patterns (cipher suites, protocol versions,
algorithm strings passed to crypto factories, key sizes) run first and mask
their spans so a token is never reported twice.
"""
from __future__ import annotations

import re

from ..catalog import (ALIASES, ALGORITHMS, CURVE_ALIASES, EC_FAMILY, KE, NON_MATCHES, SIG, SIZED_FAMILY, Alias)
from ..model import Finding

# ------------------------------------------------------------------ alias index
_BY_TEXT: dict[str, list[Alias]] = {}
for _al in ALIASES:
    _BY_TEXT.setdefault(_al.text.lower(), []).append(_al)
_NON = {t.lower() for t in NON_MATCHES}
_ALL_TEXTS = sorted(set(list(_BY_TEXT) + list(_NON)), key=len, reverse=True)


def _trie_regex(words) -> str:
    """Prefix-factored alternation; greedy optional tails keep longest-match semantics."""
    trie: dict = {}
    for w in words:
        node = trie
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = True

    def emit(node) -> str:
        end = "" in node
        alts = [re.escape(ch) + emit(sub) for ch, sub in sorted(node.items()) if ch != ""]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        if end:
            return "(?:" + body + ")?" if len(alts) == 1 else body + "?"
        return body
    return emit(trie)


_RX = re.compile(_trie_regex(_ALL_TEXTS), re.IGNORECASE)

CRYPTO_CONTEXT = re.compile(
    r"(?i)crypt|cipher|openssl|(?<![a-z])ssl|(?<![a-z])tls(?![a-z])|x509|(?<![a-z])jwt|(?<![a-z])jose(?![a-z])|"
    r"(?<![a-z])jwk|signature|keypair|key_pair|(?<![a-z])pkey|(?<![a-z])nacl(?![a-z])|sodium|bouncycastle|"
    r"keystore|(?<![a-z])kms(?![a-z])|(?<![a-z])hsm(?![a-z])|certificate|elliptic|ecdsa|ecdh|(?<![a-z])rsa|"
    r"security\.|mbedtls|wolfssl")

_NEG_PREFIX = re.compile(r"(?:^|[\s:,\"'(\[=;])[!-]$")
_NO_PREFIX = re.compile(r"(?i)(?:^|[^A-Za-z0-9])(?:SSL_OP_|OP_)?NO_$")
_DISABLE_CTX = re.compile(
    r"(?i)disabled?_?algorithms|disabledalgorithms|disabled[_-]?(?:ciphers|protocols|groups)|disallow|"
    r"blacklist|blocklist|denylist|forbidden|\bdeny\b|insecure_?algorithms|weak_?algorithms")
_NON_SECURITY = re.compile(
    r"(?i)checksum|etag|content-md5|cache|fingerprint|non[-_ ]?security|usedforsecurity\s*=\s*false|"
    r"not (?:used )?for security|integrity|dedup|hash_?file|md5sum|sha1sum|git")
_MAX_CTX = re.compile(r"(?i)max(?:imum)?[_ -]?(?:tls[_ -]?|ssl[_ -]?|protocol[_ -]?)?version|maxversion|"
                      r"max_proto|ssl-max-ver|maximum_version")
_SIG_HINT = re.compile(r"(?i)sign|verif|signature|\bjws\b|\bjwt\b")
_KE_HINT = re.compile(r"(?i)encrypt|decrypt|\boaep\b|wrap|encapsulat|key_?agreement|keyexchange|key_exchange|"
                      r"\bkex\b|shared_?secret|derive")


def boundary_ok(line: str, s: int, e: int) -> bool:
    if s > 0:
        p, c = line[s - 1], line[s]
        if p.isalnum() and not (p.islower() and c.isupper()):
            return False
    if e < len(line):
        p, c = line[e - 1], line[e]
        if c.isalnum():
            nxt_lower = e + 1 < len(line) and line[e + 1].islower()
            if not (c.isupper() and (p.islower() or p.isdigit() or nxt_lower)):
                return False
    return True


def is_disabled(line: str, s: int) -> bool:
    before = line[:s]
    if _NEG_PREFIX.search(before) or _NO_PREFIX.search(before):
        return True
    m = _DISABLE_CTX.search(before)
    return bool(m)


def _weak_position(line: str, s: int, e: int) -> bool:
    """Ambiguous short names count only as a whole string literal or as an API identifier."""
    left = line[s - 1] if s > 0 else ""
    right = line[e:e + 2]
    if left in "\"'" and right[:1] in ("\"", "'"):
        return True
    if right.startswith(("::", "(", ".")) or left == ".":
        return True
    return False


_TOKCH = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-")


def _in_random_token(line: str, s: int, e: int) -> bool:
    """True when [s, e) sits inside a long, high-entropy run (tokens, base64), not an identifier."""
    a, b = s, e
    while a > 0 and line[a - 1] in _TOKCH:
        a -= 1
    while b < len(line) and line[b] in _TOKCH:
        b += 1
    tok = line[a:b]
    if len(tok) < 20 or e - s > len(tok) // 2:
        return False
    if not (any(c.isupper() for c in tok) and any(c.islower() for c in tok) and any(c.isdigit() for c in tok)):
        return False
    cls = [0 if c.isdigit() else 1 if c.isupper() else 2 if c.islower() else 3 for c in tok]
    changes = sum(1 for x, y in zip(cls, cls[1:]) if x != y)
    return changes >= 0.4 * len(tok)


def find_aliases(line: str, allow_weak: bool):
    """Yield (start, end, alias) for catalog aliases in line."""
    pos = 0
    n = len(line)
    while pos < n:
        m = _RX.search(line, pos)
        if not m:
            return
        s, e = m.span()
        txt = m.group(0)
        if not boundary_ok(line, s, e):
            pos = s + 1
            continue
        key = txt.lower()
        if key in _NON:
            pos = e
            continue
        cand = None
        weak_ok = allow_weak and _weak_position(line, s, e)
        for al in _BY_TEXT.get(key, ()):
            if al.cs and al.text != txt:
                continue
            if al.weak and not weak_ok:
                continue
            cand = al
            break
        if cand is None:
            pos = s + 1
            continue
        if _in_random_token(line, s, e):
            pos = e  # e.g. "RC4" inside a site-verification token or base64 blob
            continue
        if txt == "rsa" and s > 0 and line[s - 1] in "'\"" and line[e:e + 1] in ("'", '"'):
            pos = e  # bare 'rsa' literal (e.g. format flags) is ambiguous outside crypto calls
            continue
        yield s, e, cand
        pos = e


# ------------------------------------------------------------------ special patterns
_FACTORY = re.compile(
    r"(?P<cls>[A-Za-z_][\w:]*\.)?(?P<fn>getInstance|createCipheriv|createDecipheriv|createSign|createVerify|createHash|"
    r"createHmac|generateKeyPairSync|generateKeyPair|EVP_get_cipherbyname|EVP_get_digestbyname|openssl_encrypt|"
    r"openssl_decrypt|openssl_digest|hash_hmac|hash_file|hash|hashlib\.new|Digest|Cipher)\s*\(\s*"
    r"(?:\$?[\w.\[\]>-]+\s*,\s*)?(?P<q>['\"])(?P<s>[^'\"\n]{1,100})(?P=q)")
_WITH_SIG = re.compile(r"(?i)^(?P<h>[a-z0-9-]*?)with(?P<a>rsaandmgf1|rsa/pss|rsassa-pss|rsa|ecdsa|plain-ecdsa|"
                       r"cvc-ecdsa|dsa|ed25519|ed448)")
_ALGO_STRINGS = {
    "rsa": ("RSA", None), "rsa-pss": ("RSA-PSS", None), "rsassa-pss": ("RSA-PSS", None), "dsa": ("DSA", None),
    "ec": ("EC", None), "ecdsa": ("ECDSA", None), "ecdh": ("ECDH", None), "dh": ("FFDH", None),
    "diffiehellman": ("FFDH", None), "x25519": ("X25519", None), "x448": ("X448", None), "xdh": ("X25519", None),
    "ed25519": ("EDDSA", "Ed25519"), "ed448": ("EDDSA", "Ed448"), "eddsa": ("EDDSA", None),
    "des": ("DES", None), "desede": ("3DES", None), "tripledes": ("3DES", None), "des-ede3-cbc": ("3DES", None),
    "des-ede3": ("3DES", None), "des3": ("3DES", None), "rc4": ("RC4", None), "arcfour": ("RC4", None),
    "rc2": ("RC2", None), "blowfish": ("BLOWFISH", None), "bf-cbc": ("BLOWFISH", None), "md5": ("MD5", None),
    "md4": ("MD4", None), "sha1": ("SHA-1", None), "sha-1": ("SHA-1", None), "sha": ("SHA-1", None),
    "hmacmd5": ("MD5", None), "hmacsha1": ("SHA-1", None), "aes": ("AES", None),
}
_HASH_ONLY_FNS = {"createHash", "createHmac", "hash", "hash_hmac", "hash_file", "hashlib.new", "openssl_digest",
                  "EVP_get_digestbyname", "Digest"}

_IANA_SUITE = re.compile(r"(?<![A-Za-z0-9])(?:TLS|SSL)_(?P<kx>[A-Z0-9]+(?:_[A-Z0-9]+)*?)_WITH_(?P<c>[A-Z0-9_]+)")
_OSSL_SUITE = re.compile(r"(?<![A-Za-z0-9-])(?P<s>(?:ECDHE|DHE|EDH|ECDH|ADH|AECDH)-(?:[A-Z0-9]+-?)+)(?![A-Za-z0-9])")
_PROTO_RXS = [
    (re.compile(r"(?i)(?<![A-Za-z0-9])TLSv1(?:\.1)?_20\d\d"), lambda m: "1" if ".1" in m.group(0) else "0"),
    (re.compile(r"VersionTLS1([0-3])\b"), lambda m: m.group(1)),
    (re.compile(r"SslProtocols\.(Ssl2|Ssl3|Tls13|Tls12|Tls11|Tls)\b"),
     lambda m: {"Ssl2": "s2", "Ssl3": "s3", "Tls": "0", "Tls11": "1", "Tls12": "2", "Tls13": "3"}[m.group(1)]),
    (re.compile(r"(?i)(?<![A-Za-z0-9])SSL[ _]?v?([23])(?:[._]0)?(?![0-9])"), lambda m: "s" + m.group(1)),
    (re.compile(r"(?i)(?<![A-Za-z0-9])(?:TLS|DTLS)[ _]?v?1(?:[._]([0-3]))?(?![0-9]|[._][0-9])"),
     lambda m: m.group(1) or "0"),
    (re.compile(r"(?i)(?<![A-Za-z0-9])(?:min(?:imum)?_?tls_?version|ssl-min-ver|MinProtocol)\s*[:=]?\s*['\"]?"
                r"(?:TLS_?|TLSv)?1[._]?([0-3])['\"]?"), lambda m: m.group(1)),
]
_SSH_KEYGEN = re.compile(r"ssh-keygen\b[^\n]*?-t\s+(rsa|dsa|ecdsa|ed25519|ecdsa-sk|ed25519-sk)\b(?:[^\n]*?-b\s+(\d{3,5}))?")
_OPENSSL_CLI = re.compile(r"(?:-newkey\s+(rsa|ec|dsa|ed25519|ed448)(?::(\d{3,5}))?|\b(genrsa|gendsa|dhparam)\b"
                          r"(?:\s+-\S+(?:\s+(?!\d)\S+)?)*\s+(\d{3,5})?)")
_RSA_SIZED = re.compile(r"(?i)(?<![A-Za-z0-9])rsa[-_: ]?(\d{3,5})(?![0-9])")
_SIZE_HINTS = [
    re.compile(r"(?i)(?:key_?size|keysize|key_?length|keylength|modulus_?length|modulusLength|rsa_?bits|"
               r"private_key_bits|num_?bits|key_?bits|\bbits|\bsize)['\"]?\s*(?:=>|[:=])?\s*['\"]?(\d{3,5})\b"),
    re.compile(r"(?:initialize|generate|newkeys|GenerateKey|generate_key|RSA_generate_key(?:_ex)?|RSA\.Create|"
               r"RSACryptoServiceProvider|RSA\.new|RSAKey\.generate|DSAKey\.generate|generate_parameters)"
               r"\s*\([^)\n]*?(?<![\w.])(\d{3,5})(?![\w.])"),
    re.compile(r"[(,]\s*(\d{3,5})\s*[,)]"),
]
_PLAUSIBLE = {512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384}


def _mask(buf: list, s: int, e: int) -> None:
    for k in range(s, e):
        buf[k] = " "


def _mk(rule_alg: str, line_no: int, col: int, match: str, param=None, function=None, channel="code",
        confidence="medium", **extras) -> Finding:
    a = ALGORITHMS[rule_alg]
    f = Finding(a.rule, "", line_no, col + 1, match, channel=channel, algorithm=rule_alg, param=param,
                function=function, confidence=confidence)
    if extras:
        f.extras.update(extras)
    return f


def parse_algorithm_string(s: str, fn: str | None, cls: str | None) -> list[tuple[str, str | None, str | None]]:
    """Map a string passed to a crypto factory (JCA transformation, Node cipher name...)."""
    out: list[tuple[str, str | None, str | None]] = []
    low = s.strip().lower()
    cls = (cls or "").rstrip(".").split(".")[-1].split(":")[-1]
    func = None
    if cls == "Signature" or fn in ("createSign", "createVerify"):
        func = SIG
    elif cls in ("KeyAgreement", "Cipher") or fn in ("createCipheriv", "createDecipheriv"):
        func = KE
    m = _WITH_SIG.match(low)
    if m:
        h, a = m.group("h"), m.group("a")
        if h in ("sha1", "sha-1", "md5", "md2", "sha"):
            out.append(("MD5" if h.startswith("md") else "SHA-1", None, None))
        alg = {"rsaandmgf1": "RSA-PSS", "rsa/pss": "RSA-PSS", "rsassa-pss": "RSA-PSS", "rsa": "RSA-PKCS1-SIG",
               "dsa": "DSA", "ed25519": "EDDSA", "ed448": "EDDSA"}.get(a, "ECDSA")
        out.append((alg, "Ed25519" if a == "ed25519" else ("Ed448" if a == "ed448" else None), SIG))
        return out
    parts = low.split("/")
    name = parts[0]
    if fn in _HASH_ONLY_FNS:
        if name in ("md5", "md4", "sha1", "sha-1", "sha", "md5-sha1", "ripemd160"):
            out.append(_ALGO_STRINGS.get(name, ("MD5", None)) + (None,))
        return out
    if name.startswith(("rsa", "ec", "ed", "x25519", "x448", "dsa", "dh", "ml-", "slh-")) or name in _ALGO_STRINGS:
        if name in _ALGO_STRINGS:
            alg, param = _ALGO_STRINGS[name]
            if alg in ("MD5", "MD4", "SHA-1") and fn not in ("getInstance",):
                return out
            if alg == "RSA" and len(parts) >= 3:
                pad = parts[2]
                alg = "RSA-OAEP" if "oaep" in pad else "RSA-PKCS1-ENC" if "pkcs1" in pad else alg
                func = KE
            out.append((alg, param, func))
            if alg not in ("RSA", "RSA-OAEP", "RSA-PKCS1-ENC") and len(parts) >= 2 and parts[1] == "ecb":
                out.append(("ECB", None, None))
            return out
    # Fallback: run the alias finder with weak aliases allowed (unambiguous inside a factory call).
    for _s, _e, al in find_aliases(s, allow_weak=True):
        out.append((al.alg, al.param, al.function or func))
    if len(parts) >= 2 and parts[1] == "ecb" and not name.startswith("rsa") and not any(o[0] == "ECB" for o in out):
        out.append(("ECB", None, None))
    return out


def _cipher_suite_findings(line_no: int, s: int, name: str, kx_parts: list[str], cipher: str) -> list[Finding]:
    out = []
    kx = kx_parts[0] if kx_parts else ""
    auth = kx_parts[1] if len(kx_parts) > 1 else ""
    ex = {"cipher_suite": name}
    if kx in ("ECDHE", "ECDH", "AECDH"):
        out.append(_mk("ECDH", line_no, s, name, function=KE, channel="pattern", confidence="high", **ex))
    elif kx in ("DHE", "DH", "EDH", "ADH"):
        out.append(_mk("FFDH", line_no, s, name, function=KE, channel="pattern", confidence="high", **ex))
    elif kx == "RSA":
        out.append(_mk("RSA-PKCS1-ENC", line_no, s, name, function=KE, channel="pattern", confidence="high", **ex))
    if auth == "RSA":
        out.append(_mk("RSA-PKCS1-SIG", line_no, s, name, function=SIG, channel="pattern", confidence="high", **ex))
    elif auth == "ECDSA":
        out.append(_mk("ECDSA", line_no, s, name, function=SIG, channel="pattern", confidence="high", **ex))
    elif auth == "DSS":
        out.append(_mk("DSA", line_no, s, name, function=SIG, channel="pattern", confidence="high", **ex))
    if kx in ("ADH", "AECDH") or auth.lower() == "anon":
        out.append(_mk("NULL-CIPHER", line_no, s, name, channel="pattern", confidence="high",
                       note="anonymous (unauthenticated) key exchange", **ex))
    c = cipher.upper()
    for tok, alg in (("3DES", "3DES"), ("DES_CBC3", "3DES"), ("DES-CBC3", "3DES"), ("RC4", "RC4"), ("RC2", "RC2"),
                     ("NULL", "NULL-CIPHER"), ("EXPORT", "NULL-CIPHER")):
        if tok in c:
            out.append(_mk(alg, line_no, s, name, channel="pattern", confidence="high", **ex))
            break
    else:
        if re.search(r"(?:^|[_-])DES(?:[_-]|$)", c):
            out.append(_mk("DES", line_no, s, name, channel="pattern", confidence="high", **ex))
    if c.endswith("MD5"):
        out.append(_mk("MD5", line_no, s, name, channel="pattern", confidence="high", **ex))
    return out


def detect_line(line: str, line_no: int, allow_weak: bool, disabled_line: bool = False) -> list[Finding]:
    """Detect findings on one code line. Returns findings (without file/snippet)."""
    out: list[Finding] = []
    if not line.strip():
        return out
    buf = list(line)
    # 1. factory calls with algorithm strings
    for m in _FACTORY.finditer(line):
        s0 = m.start("s")
        if disabled_line or is_disabled(line, m.start()):
            _mask(buf, s0, m.end("s"))
            continue
        parsed = parse_algorithm_string(m.group("s"), m.group("fn"), m.group("cls"))
        for alg, param, func in parsed:
            if ALGORITHMS[alg].function != "unspecified":
                func = None
            out.append(_mk(alg, line_no, s0, m.group("s"), param=param, function=func, confidence="high",
                           channel="pattern"))
        if parsed:
            _mask(buf, s0, m.end("s"))
    cur = "".join(buf)
    # 2. cipher suites
    for m in _IANA_SUITE.finditer(cur):
        if not (disabled_line or is_disabled(cur, m.start())):
            out.extend(_cipher_suite_findings(line_no, m.start(), m.group(0), m.group("kx").split("_"), m.group("c")))
        _mask(buf, *m.span())
    cur = "".join(buf)
    for m in _OSSL_SUITE.finditer(cur):
        parts = m.group("s").split("-")
        kx = [parts[0]] + ([parts[1]] if len(parts) > 1 and parts[1] in ("RSA", "ECDSA", "DSS", "PSK") else [])
        if not (disabled_line or is_disabled(cur, m.start())):
            out.extend(_cipher_suite_findings(line_no, m.start(), m.group("s"), kx, "-".join(parts[len(kx):])))
        _mask(buf, *m.span())
    cur = "".join(buf)
    # 3. protocol versions
    max_ctx = bool(_MAX_CTX.search(cur))
    for rx, ver in _PROTO_RXS:
        for m in rx.finditer(cur):
            v = ver(m)
            disabled = disabled_line or is_disabled(cur, m.start())
            if not disabled:
                if v in ("0", "1", "s2", "s3"):
                    alg = {"0": "TLS1.0", "1": "TLS1.1", "s2": "SSLv2", "s3": "SSLv3"}[v]
                    out.append(_mk(alg, line_no, m.start(), m.group(0), channel="pattern"))
                elif v == "2" and max_ctx:
                    f = Finding("PQC017", "", line_no, m.start() + 1, m.group(0), channel="pattern", klass="tls12-max",
                                confidence="medium")
                    out.append(f)
            _mask(buf, *m.span())
        cur = "".join(buf)
    # 4. CLI tools
    for m in _SSH_KEYGEN.finditer(cur):
        t = m.group(1)
        alg = {"rsa": "RSA", "dsa": "DSA", "ecdsa": "ECDSA", "ecdsa-sk": "ECDSA", "ed25519": "EDDSA",
               "ed25519-sk": "EDDSA"}[t]
        out.append(_mk(alg, line_no, m.start(1), t, param=m.group(2) if alg in ("RSA", "DSA") else
                       ("Ed25519" if alg == "EDDSA" else None), channel="pattern", confidence="high"))
        _mask(buf, m.start(1), m.end(1))
    cur = "".join(buf)
    for m in _OPENSSL_CLI.finditer(cur):
        if m.group(1):
            alg = {"rsa": "RSA", "ec": "EC", "dsa": "DSA", "ed25519": "EDDSA", "ed448": "EDDSA"}[m.group(1)]
            param = m.group(2) or ({"ed25519": "Ed25519", "ed448": "Ed448"}.get(m.group(1)))
            out.append(_mk(alg, line_no, m.start(1), m.group(0), param=param, channel="pattern", confidence="high"))
            _mask(buf, m.start(1), m.end(2) if m.group(2) else m.end(1))
        elif m.group(3):
            alg = {"genrsa": "RSA", "gendsa": "DSA", "dhparam": "FFDH"}[m.group(3)]
            out.append(_mk(alg, line_no, m.start(3), m.group(0).strip(), param=m.group(4), channel="pattern",
                           confidence="high"))
            _mask(buf, m.start(3), m.end(3))
    cur = "".join(buf)
    # 5. RSA with explicit size (RSA2048, RSA_1024, rsa:4096)
    for m in _RSA_SIZED.finditer(cur):
        if int(m.group(1)) in _PLAUSIBLE and not (disabled_line or is_disabled(cur, m.start())):
            out.append(_mk("RSA", line_no, m.start(), m.group(0), param=m.group(1)))
            _mask(buf, *m.span())
    cur = "".join(buf)
    # 6. aliases
    for s, e, al in find_aliases(cur, allow_weak):
        if disabled_line or is_disabled(cur, s):
            continue
        f = _mk(al.alg, line_no, s, cur[s:e], param=al.param, function=al.function,
                confidence="low" if al.weak else "medium")
        out.append(f)
    return _post_line(out, line, allow_weak)


def _post_line(out: list[Finding], line: str, allow_weak: bool) -> list[Finding]:
    if not out:
        return out
    # attach curves to EC-family findings that lack one
    curves = [f for f in out if f.algorithm == "EC" and f.param and f.param in CURVE_ALIASES.values()]
    others = [f for f in out if f.algorithm in EC_FAMILY and f.algorithm != "EC"]
    if curves and others:
        for o in others:
            if not o.param:
                o.param = curves[0].param
        out = [f for f in out if f not in curves]
    # function hints for unspecified RSA/EC
    sig_hint, ke_hint = bool(_SIG_HINT.search(line)), bool(_KE_HINT.search(line))
    for f in out:
        a = ALGORITHMS.get(f.algorithm or "")
        if a and a.function == "unspecified" and f.function is None:
            if sig_hint and not ke_hint:
                f.function = SIG
            elif ke_hint and not sig_hint:
                f.function = KE
        if a and a.status == "legacy-hash" and _NON_SECURITY.search(line):
            f.extras["non_security_use"] = True
    # key sizes
    sized = [f for f in out if f.algorithm in SIZED_FAMILY and not f.param]
    if sized:
        bits = key_size_on_line(line)
        if bits:
            for f in sized:
                f.param = str(bits)
    return out


def key_size_on_line(line: str) -> int | None:
    for rx in _SIZE_HINTS:
        for m in rx.finditer(line):
            v = int(m.group(1))
            if v in _PLAUSIBLE:
                return v
    return None


def has_crypto_context(text: str) -> bool:
    return bool(CRYPTO_CONTEXT.search(text))
