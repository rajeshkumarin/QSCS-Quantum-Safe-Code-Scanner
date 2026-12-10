"""Python analysis with the standard-library ``ast`` module.

Resolves import aliases to fully-qualified names, follows simple constants,
and extracts key sizes, curves, JWT algorithms and TLS versions from call
arguments. Also reports docstring line ranges so the token pass can treat
them as documentation.
"""
from __future__ import annotations

import ast

from ..catalog import CURVE_ALIASES, KE, SIG
from ..model import Finding

_ASYM = "cryptography.hazmat.primitives.asymmetric."
# qualified call -> (algorithm, param, options)
CALLS: dict[str, tuple] = {
    _ASYM + "rsa.generate_private_key": ("RSA", None, {"size": ("key_size", 1)}),
    _ASYM + "rsa.RSAPublicNumbers": ("RSA", None, {}),
    _ASYM + "rsa.RSAPrivateNumbers": ("RSA", None, {}),
    _ASYM + "ec.generate_private_key": ("EC", None, {"curve": ("curve", 0)}),
    _ASYM + "ec.derive_private_key": ("EC", None, {"curve": ("curve", 1)}),
    _ASYM + "ec.EllipticCurvePublicKey.from_encoded_point": ("EC", None, {"curve": ("curve", 0)}),
    _ASYM + "ec.ECDH": ("ECDH", None, {}),
    _ASYM + "ec.ECDSA": ("ECDSA", None, {}),
    _ASYM + "ed25519.Ed25519PrivateKey.generate": ("EDDSA", "Ed25519", {}),
    _ASYM + "ed25519.Ed25519PrivateKey.from_private_bytes": ("EDDSA", "Ed25519", {}),
    _ASYM + "ed25519.Ed25519PublicKey.from_public_bytes": ("EDDSA", "Ed25519", {}),
    _ASYM + "ed448.Ed448PrivateKey.generate": ("EDDSA", "Ed448", {}),
    _ASYM + "x25519.X25519PrivateKey.generate": ("X25519", None, {}),
    _ASYM + "x25519.X25519PrivateKey.from_private_bytes": ("X25519", None, {}),
    _ASYM + "x25519.X25519PublicKey.from_public_bytes": ("X25519", None, {}),
    _ASYM + "x448.X448PrivateKey.generate": ("X448", None, {}),
    _ASYM + "dh.generate_parameters": ("FFDH", None, {"size": ("key_size", 1)}),
    _ASYM + "dh.DHParameterNumbers": ("FFDH", None, {}),
    _ASYM + "dsa.generate_private_key": ("DSA", None, {"size": ("key_size", 0)}),
    _ASYM + "dsa.generate_parameters": ("DSA", None, {"size": ("key_size", 0)}),
    _ASYM + "padding.OAEP": ("RSA-OAEP", None, {}),
    _ASYM + "padding.PSS": ("RSA-PSS", None, {}),
    "Crypto.PublicKey.RSA.generate": ("RSA", None, {"size": ("bits", 0)}),
    "Crypto.PublicKey.RSA.import_key": ("RSA", None, {}),
    "Crypto.PublicKey.RSA.importKey": ("RSA", None, {}),
    "Crypto.PublicKey.RSA.construct": ("RSA", None, {}),
    "Crypto.PublicKey.ECC.generate": ("EC", None, {"curve": ("curve", None)}),
    "Crypto.PublicKey.ECC.import_key": ("EC", None, {}),
    "Crypto.PublicKey.DSA.generate": ("DSA", None, {"size": ("bits", 0)}),
    "Crypto.Cipher.PKCS1_OAEP.new": ("RSA-OAEP", None, {}),
    "Crypto.Cipher.PKCS1_v1_5.new": ("RSA-PKCS1-ENC", None, {}),
    "Crypto.Signature.pkcs1_15.new": ("RSA-PKCS1-SIG", None, {}),
    "Crypto.Signature.PKCS1_v1_5.new": ("RSA-PKCS1-SIG", None, {}),
    "Crypto.Signature.pss.new": ("RSA-PSS", None, {}),
    "Crypto.Signature.PKCS1_PSS.new": ("RSA-PSS", None, {}),
    "Crypto.Signature.DSS.new": ("ECDSA", None, {}),
    "Crypto.Signature.eddsa.new": ("EDDSA", None, {}),
    "Crypto.Cipher.DES.new": ("DES", None, {}),
    "Crypto.Cipher.DES3.new": ("3DES", None, {}),
    "Crypto.Cipher.ARC4.new": ("RC4", None, {}),
    "Crypto.Cipher.ARC2.new": ("RC2", None, {}),
    "Crypto.Cipher.Blowfish.new": ("BLOWFISH", None, {}),
    "Crypto.Cipher.AES.new": ("AES", None, {"mode": ("mode", 1)}),
    "nacl.signing.SigningKey": ("EDDSA", "Ed25519", {}),
    "nacl.signing.SigningKey.generate": ("EDDSA", "Ed25519", {}),
    "nacl.public.PrivateKey": ("X25519", None, {}),
    "nacl.public.PrivateKey.generate": ("X25519", None, {}),
    "nacl.public.Box": ("X25519", None, {}),
    "nacl.public.SealedBox": ("X25519", None, {}),
    "ecdsa.SigningKey.generate": ("ECDSA", None, {"curve": ("curve", None)}),
    "ecdsa.SigningKey.from_string": ("ECDSA", None, {"curve": ("curve", None)}),
    "ecdsa.VerifyingKey.from_string": ("ECDSA", None, {"curve": ("curve", None)}),
    "rsa.newkeys": ("RSA", None, {"size": ("nbits", 0)}),
    "paramiko.RSAKey.generate": ("RSA", None, {"size": ("bits", 0)}),
    "paramiko.ECDSAKey.generate": ("ECDSA", None, {}),
    "paramiko.DSSKey.generate": ("DSA", None, {"size": ("bits", 0)}),
    "paramiko.Ed25519Key": ("EDDSA", "Ed25519", {}),
    "hashlib.md5": ("MD5", None, {"security": True}),
    "hashlib.sha1": ("SHA-1", None, {"security": True}),
}
_PKEY_TYPES = {"TYPE_RSA": "RSA", "TYPE_DSA": "DSA", "TYPE_EC": "EC", "TYPE_DH": "FFDH"}
_SSL_PROTO = {"PROTOCOL_TLSv1": "TLS1.0", "PROTOCOL_TLSv1_1": "TLS1.1", "PROTOCOL_SSLv2": "SSLv2",
              "PROTOCOL_SSLv3": "SSLv3"}
_TLS_VERSION = {"TLSv1": "TLS1.0", "TLSv1_1": "TLS1.1", "SSLv3": "SSLv3"}
_JOSE = {
    "RS256": ("RSA-PKCS1-SIG", None), "RS384": ("RSA-PKCS1-SIG", None), "RS512": ("RSA-PKCS1-SIG", None),
    "PS256": ("RSA-PSS", None), "PS384": ("RSA-PSS", None), "PS512": ("RSA-PSS", None),
    "ES256": ("ECDSA", "P-256"), "ES384": ("ECDSA", "P-384"), "ES512": ("ECDSA", "P-521"),
    "ES256K": ("ECDSA", "secp256k1"), "EdDSA": ("EDDSA", None), "RSA-OAEP": ("RSA-OAEP", None),
    "RSA-OAEP-256": ("RSA-OAEP", None), "RSA1_5": ("RSA-PKCS1-ENC", None), "ECDH-ES": ("ECDH", None),
    "ML-DSA-44": ("ML-DSA", "44"), "ML-DSA-65": ("ML-DSA", "65"), "ML-DSA-87": ("ML-DSA", "87"),
}


class _Visitor(ast.NodeVisitor):
    def __init__(self):
        self.alias: dict[str, str] = {}
        self.consts: dict[str, object] = {}
        self.findings: list[Finding] = []
        self.doc_lines: set[int] = set()

    # -------- helpers
    def qual(self, node) -> str | None:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Call):
            return self.qual(node.func) and None
        if not isinstance(node, ast.Name):
            return None
        root = self.alias.get(node.id)
        if root is None:
            return None
        q = ".".join([root] + list(reversed(parts)))
        return q.replace("Cryptodome.", "Crypto.", 1) if q.startswith("Cryptodome.") else q

    def value(self, node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.consts:
            return self.consts[node.id]
        if isinstance(node, (ast.List, ast.Tuple)):
            return [self.value(e) for e in node.elts]
        return None

    def arg(self, call: ast.Call, kw: str | None, pos: int | None):
        for k in call.keywords:
            if k.arg == kw:
                return k.value
        if pos is not None and pos < len(call.args):
            return call.args[pos]
        return None

    def curve_of(self, node) -> str | None:
        if node is None:
            return None
        if isinstance(node, ast.Call):
            node = node.func
        name = None
        if isinstance(node, ast.Attribute):
            name = node.attr
        elif isinstance(node, ast.Name):
            name = node.id
        else:
            v = self.value(node)
            name = v if isinstance(v, str) else None
        if not name:
            return None
        return CURVE_ALIASES.get(name.lower(), name)

    def add(self, node, alg, param=None, function=None, match="", klass=None, rule=None, **extras):
        from ..catalog import ALGORITHMS
        a = ALGORITHMS.get(alg) if alg else None
        f = Finding(rule or (a.rule if a else "PQC017"), "", node.lineno, node.col_offset + 1, match, channel="ast",
                    algorithm=alg, param=param, function=function, confidence="high", klass=klass)
        f.extras.update(extras)
        self.findings.append(f)

    # -------- visitors
    def visit_Import(self, node):
        for n in node.names:
            if n.asname:
                self.alias[n.asname] = n.name
            else:
                root = n.name.split(".")[0]
                self.alias[root] = root
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module and not node.level:
            for n in node.names:
                self.alias[n.asname or n.name] = f"{node.module}.{n.name}"
        self.generic_visit(node)

    def visit_Assign(self, node):
        v = node.value
        if isinstance(v, ast.Constant) and isinstance(v.value, (str, int)):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.consts[t.id] = v.value
        for t in node.targets:
            if isinstance(t, ast.Attribute) and t.attr in ("minimum_version", "maximum_version"):
                q = self.qual(v) or ""
                ver = q.rsplit(".", 1)[-1] if q.startswith("ssl.TLSVersion.") else None
                if ver in _TLS_VERSION:
                    self.add(node, _TLS_VERSION[ver], match=ver)
                elif ver == "TLSv1_2" and t.attr == "maximum_version":
                    self.add(node, None, match=ver, klass="tls12-max", rule="PQC017")
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self._doc(node)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self._doc(node)
        self.generic_visit(node)

    def visit_Module(self, node):
        self._doc(node)
        self.generic_visit(node)

    def _doc(self, node):
        body = getattr(node, "body", None)
        if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
                and isinstance(body[0].value.value, str):
            d = body[0]
            self.doc_lines.update(range(d.lineno, (d.end_lineno or d.lineno) + 1))

    def visit_Attribute(self, node):
        q = self.qual(node)
        if q and q.startswith("ssl."):
            name = q.split(".")[-1]
            if name in _SSL_PROTO:
                self.add(node, _SSL_PROTO[name], match=name)
        self.generic_visit(node)

    def visit_Call(self, node):
        q = self.qual(node.func)
        if q:
            self._call(node, q)
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "set_ecdh_curve" and node.args:
            v = self.value(node.args[0])
            if isinstance(v, str) and "mlkem" not in v.lower():
                self.add(node, None, match=f"set_ecdh_curve({v!r})", klass="pq-downgrade", rule="PQC016",
                         groups=v)
        self.generic_visit(node)

    def _call(self, node: ast.Call, q: str):
        if q in CALLS:
            alg, param, opt = CALLS[q]
            match = q.rsplit(".", 2)[-2] + "." + q.rsplit(".", 1)[-1]
            if "size" in opt:
                v = self.value(self.arg(node, *opt["size"]) or ast.Constant(None))
                if isinstance(v, int):
                    param = str(v)
            if "curve" in opt:
                param = self.curve_of(self.arg(node, *opt["curve"])) or param
            if opt.get("security"):
                usf = self.arg(node, "usedforsecurity", None)
                if isinstance(usf, ast.Constant) and usf.value is False:
                    return
            if "mode" in opt:
                mode = self.arg(node, *opt["mode"])
                mq = (self.qual(mode) or "") if mode is not None else ""
                if mq.endswith("MODE_ECB"):
                    self.add(node, "ECB", match="AES.MODE_ECB")
            self.add(node, alg, param, match=match)
            return
        tail = q.rsplit(".", 1)[-1]
        if q == "hashlib.new" and node.args:
            v = self.value(node.args[0])
            if isinstance(v, str) and v.lower() in ("md5", "sha1", "md4"):
                usf = self.arg(node, "usedforsecurity", None)
                if not (isinstance(usf, ast.Constant) and usf.value is False):
                    self.add(node, {"md5": "MD5", "sha1": "SHA-1", "md4": "MD4"}[v.lower()], match=f"hashlib.new({v!r})")
        elif q.startswith("OpenSSL.crypto.PKey") and tail == "generate_key":
            pass
        elif q.endswith(("jwt.encode", "jwt.decode", "jws.sign", "jws.verify")) or q in ("jwt.encode", "jwt.decode"):
            for kw in ("algorithm", "algorithms"):
                v = self.value(self.arg(node, kw, None) or ast.Constant(None))
                for a in (v if isinstance(v, list) else [v]):
                    if isinstance(a, str) and a in _JOSE:
                        alg, param = _JOSE[a]
                        self.add(node, alg, param, function=SIG if alg not in ("RSA-OAEP", "RSA-PKCS1-ENC", "ECDH")
                                 else KE, match=a)
        elif q in ("ssl.SSLContext", "ssl.wrap_socket"):
            p = self.arg(node, "ssl_version" if tail == "wrap_socket" else "protocol", 0)
            pq = self.qual(p) if p is not None else None
            if pq and pq.split(".")[-1] in _SSL_PROTO:
                pass  # reported by visit_Attribute

    def generic_visit(self, node):
        # OpenSSL.crypto PKey().generate_key(crypto.TYPE_RSA, 1024)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "generate_key" \
                and len(node.args) >= 2:
            t = self.qual(node.args[0]) or ""
            name = t.rsplit(".", 1)[-1]
            if name in _PKEY_TYPES and t.startswith("OpenSSL."):
                bits = self.value(node.args[1])
                self.add(node, _PKEY_TYPES[name], str(bits) if isinstance(bits, int) else None,
                         match=f"generate_key({name})")
        super().generic_visit(node)


def analyze_python(text: str) -> tuple[list[Finding], set[int]] | None:
    """Return (findings, docstring_lines) or None if the file does not parse."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    v = _Visitor()
    try:
        v.visit(tree)
    except RecursionError:
        return None
    return v.findings, v.doc_lines
