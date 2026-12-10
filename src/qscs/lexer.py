"""Small multi-language lexer.

Splits a file into a *code view* (comments blanked, strings kept) and a
*comment view* (everything except comments blanked). Both views keep the
original line and column layout so findings point at the right place.
Unterminated single-line strings end at the newline, so prose apostrophes
cannot swallow a file.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass(frozen=True)
class LangSpec:
    name: str
    line: tuple = ()
    block: tuple = ()             # ((start, end), ...)
    strings: tuple = ('"', "'")  # single-line delimiters
    multi: tuple = ()             # multi-line delimiters (```, """)
    hash_needs_space: bool = False  # '#' starts a comment only at line start or after whitespace


C_LIKE = LangSpec("c", ("//",), (("/*", "*/"),))
LANGS = {
    "c": C_LIKE,
    "java": C_LIKE,
    "csharp": LangSpec("csharp", ("//",), (("/*", "*/"),)),
    "go": LangSpec("go", ("//",), (("/*", "*/"),), ('"', "'"), ("`",)),
    "js": LangSpec("js", ("//",), (("/*", "*/"),), ('"', "'"), ("`",)),
    "rust": LangSpec("rust", ("//",), (("/*", "*/"),), ('"',)),
    "swift": LangSpec("swift", ("//",), (("/*", "*/"),), ('"',), ('"""',)),
    "kotlin": LangSpec("kotlin", ("//",), (("/*", "*/"),), ('"', "'"), ('"""',)),
    "php": LangSpec("php", ("//", "#"), (("/*", "*/"),)),
    "python": LangSpec("python", ("#",), (), ('"', "'"), ('"""', "'''")),
    "ruby": LangSpec("ruby", ("#",), (("=begin", "=end"),), hash_needs_space=True),
    "shell": LangSpec("shell", ("#",), (), hash_needs_space=True),
    "hash": LangSpec("hash", ("#",), (), hash_needs_space=True),
    "ini": LangSpec("ini", ("#", ";"), (), hash_needs_space=True),
    "properties": LangSpec("properties", ("#", "!"), (), (), hash_needs_space=True),
    "hcl": LangSpec("hcl", ("#", "//"), (("/*", "*/"),), ('"',), (), hash_needs_space=True),
    "sql": LangSpec("sql", ("--",), (("/*", "*/"),), ("'", '"')),
    "xml": LangSpec("xml", (), (("<!--", "-->"),), ()),
    "json": LangSpec("json", (), (), ('"',)),
    "powershell": LangSpec("powershell", ("#",), (("<#", "#>"),), hash_needs_space=True),
    "lua": LangSpec("lua", ("--",), (("--[[", "]]"),)),
    "doc": LangSpec("doc"),
    "plain": LangSpec("plain", (), (), ()),
}

SUFFIX_LANG = {
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".hxx": "c", ".m": "c",
    ".mm": "c", ".java": "java", ".scala": "java", ".sc": "java", ".groovy": "java", ".gradle": "java",
    ".dart": "java", ".sol": "java", ".proto": "c", ".cs": "csharp", ".fs": "csharp", ".vb": "plain",
    ".go": "go", ".js": "js", ".gs": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".vue": "js",
    ".svelte": "js", ".rs": "rust", ".swift": "swift", ".kt": "kotlin", ".kts": "kotlin", ".php": "php",
    ".py": "python", ".pyi": "python", ".rb": "ruby", ".rake": "ruby", ".sh": "shell", ".bash": "shell",
    ".zsh": "shell", ".ksh": "shell", ".ps1": "powershell", ".psm1": "powershell", ".yaml": "hash", ".yml": "hash",
    ".toml": "hash", ".conf": "hash", ".cnf": "ini", ".cfg": "ini", ".ini": "ini", ".properties": "properties",
    ".security": "properties", ".env": "hash", ".tf": "hcl", ".tfvars": "hcl", ".hcl": "hcl", ".sql": "sql",
    ".xml": "xml", ".csproj": "xml", ".fsproj": "xml", ".vbproj": "xml", ".props": "xml", ".targets": "xml",
    ".config": "xml", ".plist": "xml", ".html": "xml", ".htm": "xml", ".json": "json", ".jsonc": "js",
    ".lua": "lua", ".pl": "hash", ".pm": "hash", ".r": "hash", ".ex": "hash", ".exs": "hash", ".erl": "plain",
    ".md": "doc", ".markdown": "doc", ".rst": "doc", ".txt": "doc", ".adoc": "doc",
    ".j2": "hash", ".tpl": "hash", ".service": "ini", ".lock": "plain", ".pem": "plain", ".crt": "plain",
    ".cer": "plain", ".key": "plain", ".pub": "plain", ".example": "hash", ".sample": "hash",
}
NAME_LANG = {
    "dockerfile": "hash", "containerfile": "hash", "makefile": "hash", "jenkinsfile": "java", "vagrantfile": "ruby",
    "gemfile": "ruby", "rakefile": "ruby", "podfile": "ruby", "sshd_config": "hash", "ssh_config": "hash",
    "authorized_keys": "plain", "known_hosts": "plain", ".htaccess": "hash", "caddyfile": "hash",
    "haproxy.cfg": "hash", "openssl.cnf": "ini", "java.security": "properties", ".env": "hash", "pipfile": "hash",
    "go.mod": "c", "go.sum": "plain", "cmakelists.txt": "hash", "build": "hash", "workspace": "hash",
}


def language_for(rel_path: str) -> str:
    p = PurePosixPath(rel_path)
    name = p.name.lower()
    if name in NAME_LANG:
        return NAME_LANG[name]
    if name.startswith(".env"):
        return "hash"
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        return "hash"
    if name.endswith((".sshd_config", ".ssh_config")):
        return "hash"
    return SUFFIX_LANG.get(p.suffix.lower(), "plain")


_START_CACHE: dict = {}


def _starts(spec: LangSpec):
    rx = _START_CACHE.get(spec.name)
    if rx is None:
        toks = [b[0] for b in spec.block] + list(spec.line) + list(spec.multi) + list(spec.strings)
        toks = sorted(set(toks), key=len, reverse=True)
        rx = re.compile("|".join(re.escape(t) for t in toks)) if toks else None
        _START_CACHE[spec.name] = rx
    return rx


_STR_RX: dict = {}


def _string_end(text: str, i: int, d: str) -> int:
    rx = _STR_RX.get(d)
    if rx is None:
        e = re.escape(d)
        rx = _STR_RX[d] = re.compile(r"(?:[^%s\\\n]|\\.)*(?:%s|(?=\n)|$)" % (e, e))
    m = rx.match(text, i + 1)
    return m.end() if m else len(text)


def split_views(text: str, lang: str) -> tuple[str, str]:
    """Return (code_view, comment_view) with identical layout to text."""
    spec = LANGS.get(lang, LANGS["plain"])
    if spec.name == "doc":
        return _blank(text), text
    rx = _starts(spec)
    if rx is None:
        return text, _blank(text)
    n = len(text)
    code = list(text)
    comm = [c if c == "\n" else " " for c in text]
    blocks = dict(spec.block)
    i = 0
    while i < n:
        m = rx.search(text, i)
        if not m:
            break
        i, tok = m.start(), m.group(0)
        if tok in blocks:
            if tok == "=begin" and i > 0 and text[i - 1] != "\n":
                i += 1
                continue
            j = text.find(blocks[tok], i + len(tok))
            j = n if j < 0 else j + len(blocks[tok])
            _move(code, comm, text, i, j)
            i = j
        elif tok in spec.line:
            if tok == "#" and spec.hash_needs_space and i > 0 and text[i - 1] not in " \t\n":
                i += 1
                continue
            if tok == "#" and spec.name == "php" and text.startswith("#[", i):
                i += 1
                continue
            j = text.find("\n", i)
            j = n if j < 0 else j
            _move(code, comm, text, i, j)
            i = j
        elif tok in spec.multi:
            j = text.find(tok, i + len(tok))
            i = n if j < 0 else j + len(tok)
        else:
            i = _string_end(text, i, tok)
    return "".join(code), "".join(comm)


def _move(code: list, comm: list, text: str, i: int, j: int) -> None:
    for k in range(i, j):
        c = text[k]
        if c != "\n":
            comm[k] = c
            code[k] = " "


def _blank(text: str) -> str:
    return "".join(c if c == "\n" else " " for c in text)
