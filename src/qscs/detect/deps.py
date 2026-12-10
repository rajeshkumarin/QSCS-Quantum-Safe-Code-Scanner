"""Manifest and lockfile parsing (standard library only).

Reports cryptographic libraries as inventory, versions below the first
post-quantum-capable release, libraries with no post-quantum support, and
language runtimes too old for native PQC.
"""
from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from functools import lru_cache
from importlib import resources
from pathlib import PurePosixPath

from ..model import Finding

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "pipfile.lock", "cargo.lock", "composer.lock", "gemfile.lock", "go.sum", "packages.lock.json",
             "gradle.lockfile", "bun.lock", "package.resolved"}
MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "pipfile", "setup.cfg", "go.mod", "cargo.toml",
             "composer.json", "gemfile", "pom.xml", "build.gradle", "build.gradle.kts", "packages.config",
             "directory.packages.props", "directory.build.props", "global.json"}


def is_dependency_file(rel: str) -> bool:
    name = PurePosixPath(rel).name.lower()
    return (name in LOCKFILES or name in MANIFESTS or name.endswith((".csproj", ".fsproj", ".vbproj"))
            or re.match(r"requirements[\w.-]*\.txt$", name) is not None)


def is_lockfile(rel: str) -> bool:
    return PurePosixPath(rel).name.lower() in LOCKFILES


@lru_cache(maxsize=None)
def package_db() -> dict:
    return json.loads(resources.files("qscs").joinpath("data", "packages.json").read_text("utf-8"))


def _ver(v: str | None) -> tuple:
    if not v:
        return ()
    m = re.search(r"\d+(?:\.\d+)*", v)
    return tuple(int(x) for x in m.group(0).split(".")) if m else ()


def caret_allows(req: str | None, floor: str) -> bool:
    """True if a caret-style requirement (Cargo bare/^, npm ^) can resolve to floor or later."""
    if not req or not re.match(r"^\s*\^?\s*\d", req):
        return False
    a, b = _ver(req), _ver(floor)
    if not a or not b:
        return False
    i = next((k for k, x in enumerate(a) if x != 0), len(a) - 1)  # first non-zero component is the breaking one
    upper = a[:i] + (a[i] + 1,)
    return b[:len(upper)] < upper and not version_below(floor, req)


def version_below(v: str | None, floor: str) -> bool | None:
    a, b = _ver(v), _ver(floor)
    if not a:
        return None
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


def _line_of(text: str, needle: str, default: int = 1) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else default


# ------------------------------------------------------------------ parsers -> (eco, name, version, line)

def _npm_json(text, name):
    out = []
    data = json.loads(text)
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        for k, v in (data.get("packages") or {}).items():
            if k.startswith("node_modules/") or "/node_modules/" in k:
                pkg = k.rsplit("node_modules/", 1)[-1]
                out.append(("npm", pkg, v.get("version"), _line_of(text, f'"{k}"')))
        if not out:
            def walk(deps):
                for pkg, v in (deps or {}).items():
                    out.append(("npm", pkg, v.get("version"), _line_of(text, f'"{pkg}"')))
                    walk(v.get("dependencies"))
            walk(data.get("dependencies"))
    else:
        for sect in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            for pkg, spec in (data.get(sect) or {}).items():
                out.append(("npm", pkg, spec if isinstance(spec, str) else None, _line_of(text, f'"{pkg}"')))
        node = (data.get("engines") or {}).get("node")
        if isinstance(node, str):
            out.append(("runtime", "node", node, _line_of(text, '"node"')))
    return out


def _yarn(text):
    out = []
    for m in re.finditer(r'(?m)^"?(@?[^@\s"]+)@[^\n]*:\s*\n(?:\s+[^\n]*\n)*?\s+version:?\s+"?([^"\s]+)', text):
        out.append(("npm", m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1))
    return out


def _pnpm(text):
    out = []
    for m in re.finditer(r"(?m)^\s{2,4}'?/?(@?[^@\s:'/][^@\s:']*)@(\d[^:(\s']*)", text):
        out.append(("npm", m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1))
    return out


def _requirements(text):
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>|<|!=)\s*([\w.*+-]+))?", line)
        if m and not line.lstrip().startswith(("#", "-")):
            out.append(("pypi", m.group(1), m.group(3), i))
    return out


def _pep508(spec: str):
    m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[=~<>!]=?\s*([\w.*+-]+))?", spec)
    return (m.group(1), m.group(2)) if m else (None, None)


def _pyproject(text):
    out = []
    data = tomllib.loads(text)
    for spec in (data.get("project") or {}).get("dependencies") or []:
        n, v = _pep508(spec)
        if n:
            out.append(("pypi", n, v, _line_of(text, spec)))
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    for sect in ("dependencies", "dev-dependencies"):
        for n, v in (poetry.get(sect) or {}).items():
            ver = v if isinstance(v, str) else (v.get("version") if isinstance(v, dict) else None)
            out.append(("pypi", n, ver, _line_of(text, n)))
    return out


def _toml_packages(text, eco):
    data = tomllib.loads(text)
    out = []
    for p in data.get("package") or []:
        n, v = p.get("name"), p.get("version")
        if not n:
            continue
        m = re.search(rf'(?m)^name = "{re.escape(n)}"\r?\nversion = "{re.escape(str(v))}"', text)
        line = text.count("\n", 0, m.start()) + 1 if m else _line_of(text, f'name = "{n}"')
        out.append((eco, n, v, line))
    return out


def _pipfile_lock(text):
    data = json.loads(text)
    out = []
    for sect in ("default", "develop"):
        for n, v in (data.get(sect) or {}).items():
            out.append(("pypi", n, (v or {}).get("version"), _line_of(text, f'"{n}"')))
    return out


def _pipfile(text):
    data = tomllib.loads(text)
    out = []
    for sect in ("packages", "dev-packages"):
        for n, v in (data.get(sect) or {}).items():
            out.append(("pypi", n, v if isinstance(v, str) else None, _line_of(text, n)))
    return out


def _gomod(text):
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*go\s+(\d+\.\d+(?:\.\d+)?)\s*(?://.*)?$", line)
        if m:
            out.append(("runtime", "go", m.group(1), i))
        m = re.match(r"\s*toolchain\s+go(\d+\.\d+(?:\.\d+)?)", line)
        if m:
            out.append(("runtime", "go-toolchain", m.group(1), i))
        m = re.match(r"\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/[\w./\-]+)\s+(v[\w.+\-]+)", line)
        if m:
            out.append(("go", m.group(1), m.group(2), i))
    return out


def _gosum(text):
    seen, out = set(), []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"([\w.\-]+\.[\w.\-]+/[\w./\-]+)\s+(v[^\s/]+)", line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            out.append(("go", m.group(1), m.group(2), i))
    return out


def _cargo_toml(text):
    data = tomllib.loads(text)
    out = []
    tables = [data.get(s) or {} for s in ("dependencies", "dev-dependencies", "build-dependencies")]
    tables.append((data.get("workspace") or {}).get("dependencies") or {})
    for deps in tables:
        for n, v in deps.items():
            ver = v if isinstance(v, str) else (v.get("version") if isinstance(v, dict) else None)
            m = re.search(rf'(?m)^[ \t]*(?:{re.escape(n)}[ \t]*=|\[[\w.-]*dependencies\.{re.escape(n)}\])', text)
            out.append(("cargo", n, ver, text.count("\n", 0, m.start()) + 1 if m else 1))
    return out


def _composer(text, name):
    data = json.loads(text)
    out = []
    if name == "composer.lock":
        for p in (data.get("packages") or []) + (data.get("packages-dev") or []):
            out.append(("composer", p.get("name"), p.get("version"), _line_of(text, f'"{p.get("name")}"')))
    else:
        for sect in ("require", "require-dev"):
            for n, v in (data.get(sect) or {}).items():
                out.append(("composer", n, v, _line_of(text, f'"{n}"')))
    return out


def _gemfile_lock(text):
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)", line)
        if m:
            out.append(("gem", m.group(1), m.group(2), i))
    return out


def _gemfile(text):
    return [("gem", m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1)
            for m in re.finditer(r"""(?m)^\s*gem\s+['"]([\w.\-]+)['"](?:\s*,\s*['"][~><=\s]*([\d.]+))?""", text)]


def _strip_ns(root):
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def _pom(text):
    out = []
    root = _strip_ns(ET.fromstring(text))
    props = {}
    pe = root.find("properties")
    if pe is not None:
        for c in pe:
            props[c.tag] = (c.text or "").strip()

    def res(v):
        if v and v.startswith("${"):
            return props.get(v[2:-1])
        return v
    for d in root.iter("dependency"):
        g, a, v = d.findtext("groupId"), d.findtext("artifactId"), d.findtext("version")
        if g and a:
            out.append(("maven", f"{g}:{a}", res(v), _line_of(text, f"<artifactId>{a}</artifactId>")))
    for key in ("maven.compiler.release", "maven.compiler.target", "maven.compiler.source", "java.version"):
        if key in props:
            out.append(("runtime", "java", props[key], _line_of(text, f"<{key}>")))
            break
    return out


def _gradle(text):
    out = []
    for m in re.finditer(r"""['"]([\w.\-]+):([\w.\-]+):([\w.+\-]+)['"]""", text):
        out.append(("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), text.count("\n", 0, m.start()) + 1))
    for m in re.finditer(r"(?:JavaVersion\.VERSION_(\d+)|JavaLanguageVersion\.of\((\d+)\)|jvmToolchain\((\d+)\))", text):
        out.append(("runtime", "java", next(g for g in m.groups() if g), text.count("\n", 0, m.start()) + 1))
    return out


def _gradle_lock(text):
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"([\w.\-]+):([\w.\-]+):([\w.+\-]+)=", line)
        if m:
            out.append(("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), i))
    return out


def _msbuild(text):
    out = []
    root = _strip_ns(ET.fromstring(text))
    for el in root.iter():
        if el.tag in ("PackageReference", "PackageVersion"):
            n = el.get("Include") or el.get("Update")
            v = el.get("Version") or el.findtext("Version")
            if n:
                out.append(("nuget", n, v, _line_of(text, f'"{n}"')))
        elif el.tag in ("TargetFramework", "TargetFrameworks") and el.text:
            for tfm in el.text.split(";"):
                m = re.match(r"net(\d+\.\d+)", tfm.strip())
                if m:
                    out.append(("runtime", "dotnet", m.group(1), _line_of(text, tfm.strip())))
                elif re.match(r"net(?:coreapp|standard)?\d", tfm.strip()) or tfm.strip().startswith("net4"):
                    out.append(("runtime", "dotnet", "4.0", _line_of(text, tfm.strip())))
    return out


def _packages_config(text):
    root = ET.fromstring(text)
    return [("nuget", p.get("id"), p.get("version"), _line_of(text, f'"{p.get("id")}"'))
            for p in root.iter("package") if p.get("id")]


def _nuget_lock(text):
    data = json.loads(text)
    out = []
    for _tfm, deps in (data.get("dependencies") or {}).items():
        for n, v in (deps or {}).items():
            out.append(("nuget", n, (v or {}).get("resolved"), _line_of(text, f'"{n}"')))
    return out


def _swiftpm(text):
    data = json.loads(text)
    pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    out = []
    for p in pins:
        n = p.get("identity") or p.get("package") or ""
        if n:
            out.append(("swift", n, (p.get("state") or {}).get("version"), _line_of(text, f'"{n}"')))
    return out


def parse_dependencies(rel: str, text: str) -> list[tuple]:
    name = PurePosixPath(rel).name
    low = name.lower()
    try:
        if low in ("package.json", "package-lock.json", "npm-shrinkwrap.json"):
            return _npm_json(text, low)
        if low == "yarn.lock":
            return _yarn(text)
        if low == "pnpm-lock.yaml":
            return _pnpm(text)
        if low.startswith("requirements") and low.endswith(".txt"):
            return _requirements(text)
        if low == "pyproject.toml":
            return _pyproject(text)
        if low in ("poetry.lock", "uv.lock"):
            return _toml_packages(text, "pypi")
        if low == "cargo.lock":
            return _toml_packages(text, "cargo")
        if low == "pipfile.lock":
            return _pipfile_lock(text)
        if low == "pipfile":
            return _pipfile(text)
        if low == "go.mod":
            return _gomod(text)
        if low == "go.sum":
            return _gosum(text)
        if low == "cargo.toml":
            return _cargo_toml(text)
        if low in ("composer.json", "composer.lock"):
            return _composer(text, low)
        if low == "gemfile.lock":
            return _gemfile_lock(text)
        if low == "gemfile":
            return _gemfile(text)
        if low == "pom.xml":
            return _pom(text)
        if low in ("build.gradle", "build.gradle.kts"):
            return _gradle(text)
        if low == "gradle.lockfile":
            return _gradle_lock(text)
        if low.endswith((".csproj", ".fsproj", ".vbproj")) or low in ("directory.packages.props",
                                                                     "directory.build.props"):
            return _msbuild(text)
        if low == "packages.config":
            return _packages_config(text)
        if low == "package.resolved":
            return _swiftpm(text)
        if low == "packages.lock.json":
            return _nuget_lock(text)
    except (ValueError, KeyError, TypeError, AttributeError, ET.ParseError, tomllib.TOMLDecodeError):
        return []
    return []


def _lookup(eco: str, name: str) -> dict | None:
    db = package_db().get(eco) or {}
    if name in db:
        return db[name]
    low = {k.lower(): v for k, v in db.items()}
    if eco in ("pypi", "nuget", "gem"):
        return low.get(name.lower().replace("_", "-")) or low.get(name.lower())
    if eco == "go":
        base = re.sub(r"/v\d+$", "", name)
        return db.get(base)
    return None


def detect_dependencies(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    seen = set()
    runtimes = package_db()["runtimes"]
    for eco, name, version, line in parse_dependencies(rel, text):
        if not name or (eco, name, version) in seen:
            continue
        seen.add((eco, name, version))
        ver = version if isinstance(version, str) else None
        if eco == "runtime":
            key = "go" if name.startswith("go") else name
            rt = runtimes.get(key)
            if rt and version_below(ver, rt["pqc_since"]):
                out.append(_dep("DEP003", line, f"{name} {ver}", "runtime-below-floor",
                                f"{name} {ver} allows a runtime below {rt['pqc_since']}; {rt['note']}",
                                ecosystem=eco, package=name, version=ver, pqc_since=rt["pqc_since"]))
            continue
        info = _lookup(eco, name)
        if info is None:
            continue
        ex = {"ecosystem": eco, "package": name, "version": ver, "pqc_support": info["kind"]}
        if info.get("note"):
            ex["note"] = info["note"]
        label = f"{name} {ver}" if ver else name
        out.append(_dep("DEP001", line, label, "dependency", f"Cryptographic library {label} ({eco})", **ex))
        if info["kind"] == "floor":
            below = version_below(ver, info["pqc_since"])
            caret = not is_lockfile(rel) and (eco == "cargo" and not (ver or "").lstrip().startswith(("=", "<", "~"))
                                              or eco == "npm" and (ver or "").lstrip().startswith("^"))
            loose = bool(below and caret and caret_allows(ver, info["pqc_since"]))
            if below:
                msg = (f"{label} is below {info['pqc_since']}, the first version with post-quantum support"
                       if not loose else
                       f"requirement {label} allows versions below {info['pqc_since']} but also "
                       f"{info['pqc_since']}+; the lockfile decides the resolved version")
                f = _dep("DEP002", line, label, "dependency-below-floor", msg, pqc_since=info["pqc_since"], **ex)
                if loose:
                    f.confidence = "low"
                out.append(f)
        elif info["kind"] == "classical":
            out.append(_dep("DEP004", line, label, "dependency-no-pqc",
                            f"{label} implements only classical public-key cryptography", **ex))
    return out


def _dep(rule, line, match, klass, message, **extras) -> Finding:
    f = Finding(rule, "", line, 1, match, channel="dependency", klass=klass, confidence="high", message=message)
    f.extras.update({k: v for k, v in extras.items() if v is not None})
    return f
