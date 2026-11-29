"""Manifest parsers: text -> (components, unresolved_count). Pure functions, no I/O.

A component is (ecosystem, name, version). Anything whose version can't be read
literally (BOM-managed Maven deps, unpinned requirements) is counted as unresolved
and NOT recorded - the inventory stays honest, so correlation yields "unknown".
"""
import json
import re

from defusedxml import ElementTree as ET

MANIFESTS = {"pom.xml", "package-lock.json", "requirements.txt"}
RUNTIME_FILES = {".tool-versions", ".java-version", ".gitlab-ci.yml"}  # plus Dockerfile, Dockerfile.*, *.Dockerfile
NON_PACKAGE = ("Runtime", "Container image")  # inventory evidence that is not a package, so never sent to OSV
SKIP_DIRS = ("node_modules/", "target/", "/test/", "/tests/")


def parse(filename: str, text: str, path: str = "", lookup=None):
    if filename == "pom.xml":
        return parse_pom(text, path, lookup)
    return {"package-lock.json": parse_package_lock, "requirements.txt": parse_requirements}[filename](text)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _kids(el) -> dict:
    return {_local(c.tag): (c.text or "").strip() for c in el}


def _interp(v: str, props: dict) -> str:
    for _ in range(8):  # nested ${} refs
        v2 = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v)
        if v2 == v:
            break
        v = v2
    return "" if "${" in v else v


def _effective(root, path: str | None, lookup, depth: int = 0):
    """Return (props, managed): inherited properties and 'group:artifact' -> version management.

    lookup(path, parent_gav) -> (pom_text, pom_path) | None finds a parent or imported BOM
    (in the same repo, or on Maven Central). Without it, only the pom itself is read.
    """
    props, managed = {}, {}
    parent = next((_kids(e) for e in root if _local(e.tag) == "parent"), {})
    if parent.get("artifactId") and lookup and depth < 6:
        found = lookup(path, {**parent, "version": _interp(parent.get("version", ""), {})})
        if found:
            props, managed = _effective(ET.fromstring(found[0]), found[1], lookup, depth + 1)
    for el in root:
        if _local(el.tag) == "properties":
            props.update(_kids(el))
    own = next((e.text.strip() for e in root if _local(e.tag) == "version" and e.text), parent.get("version", ""))
    props.update({"project.version": own, "pom.version": own, "project.parent.version": parent.get("version", "")})

    imports = []
    for el in root:
        if _local(el.tag) == "dependencyManagement":
            for deps in el:
                for d in deps:
                    f = _kids(d)
                    if f.get("scope") == "import" and f.get("type") == "pom":
                        imports.append(f)
                    elif f.get("artifactId"):
                        managed[f"{_interp(f.get('groupId', ''), props)}:{f['artifactId']}"] = f.get("version", "")
    for f in imports:  # imported BOMs only fill gaps; their versions resolve in the BOM's own scope
        gav = {"groupId": _interp(f.get("groupId", ""), props), "artifactId": f["artifactId"], "version": _interp(f.get("version", ""), props)}
        found = lookup(None, gav) if lookup and depth < 6 and gav["version"] else None
        if found:
            bprops, bmanaged = _effective(ET.fromstring(found[0]), found[1], lookup, depth + 1)
            for k, v in bmanaged.items():
                managed.setdefault(k, _interp(v, bprops) or v)
    return props, managed


def parse_pom(text: str, path: str = "", lookup=None):
    root = ET.fromstring(text)
    props, managed = _effective(root, path, lookup)
    parent = next((_kids(e) for e in root if _local(e.tag) == "parent"), {})

    out, unresolved = [], 0
    if parent.get("artifactId"):
        v = _interp(parent.get("version", ""), props)
        if v:
            out.append(("Maven", f"{parent['groupId']}:{parent['artifactId']}", v))
    for deps in (e for e in root if _local(e.tag) == "dependencies"):
        for d in deps:
            f = _kids(d)
            if not f.get("artifactId"):
                continue
            group = _interp(f.get("groupId", ""), props)
            v = _interp(f.get("version", "") or managed.get(f"{group}:{f['artifactId']}", ""), props)
            if v and group:
                out.append(("Maven", f"{group}:{f['artifactId']}", v))
            else:
                unresolved += 1
    return out, unresolved


def parse_package_lock(text: str):
    data = json.loads(text)
    out = set()
    for path, info in (data.get("packages") or {}).items():
        if path and info.get("version"):
            out.add(("npm", path.rsplit("node_modules/", 1)[-1], info["version"]))
    for name, info in (data.get("dependencies") or {}).items():  # lockfile v1
        if info.get("version"):
            out.add(("npm", name, info["version"]))
    return sorted(out), 0


def parse_requirements(text: str):
    out, unresolved = [], 0
    for line in text.splitlines():
        line = line.split("#")[0].split(";")[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-+!]+)", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(3)))
        else:
            unresolved += 1
    return out, unresolved


# ---- runtimes: what a repo says it is built for or shipped on (declared evidence, not proof of what is deployed) ----
_JAVA_IMAGE = re.compile(r"(?:temurin|openjdk|jdk|jre|corretto|semeru|zulu|liberica)[-:_]?(\d+(?:\.\d+)?)")
_IMAGE_RUNTIME = {"node": "Node.js", "python": "Python", "golang": "Go", "dotnet/aspnet": ".NET", "dotnet/sdk": ".NET", "dotnet/runtime": ".NET"}
_JAVA_NAME = re.compile(r"(?:^|/)java(\d+)")  # in-house images such as my-org/java21jre
_JAVA_BASES = ("java", "openjdk", "eclipse-temurin", "amazoncorretto", "ibm-semeru-runtimes", "azul/zulu-openjdk", "bellsoft/liberica-openjdk-debian", "maven", "gradle", "tomcat", "jetty")


def _java(v: str) -> str:
    v = v.strip()
    return v[2:].split(".")[0] if v.startswith("1.") else v.split(".")[0]  # 1.8 -> 8, 17.0.2 -> 17


def _image(ref: str, path: str):
    """Container image reference -> the image itself plus, when we can tell, the runtime inside it."""
    ref = ref.strip().strip("\"'")
    if not ref or ref == "scratch" or "$" in ref:
        return []
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "latest")
    parts = name.split("@")[0].split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]  # drop the registry host
    short = "/".join(parts[1:] if parts[0] == "library" else parts)
    out = [("Container image", short, tag or "latest")]
    java = _JAVA_IMAGE.search(tag) or (re.match(r"(\d+(?:\.\d+)?)", tag) if short.split("/")[-1] in _JAVA_BASES[:6] else None)
    if m := _JAVA_NAME.search(short):
        out.append(("Runtime", "Java", m.group(1)))
    elif java and (short in _JAVA_BASES or short.split("/")[-1] in _JAVA_BASES):
        out.append(("Runtime", "Java", _java(java.group(1))))
    elif short in _IMAGE_RUNTIME and (m := re.match(r"(\d+(?:\.\d+)?)", tag)):
        out.append(("Runtime", _IMAGE_RUNTIME[short], m.group(1)))
    return out


def parse_runtimes(filename: str, text: str, path: str = "", lookup=None):
    """Runtime evidence from one file: (ecosystem, name, version) tuples."""
    out = []
    if filename == "pom.xml":
        root = ET.fromstring(text)
        props = _effective(root, path, lookup)[0]  # inherits properties from the parent pom when it can be found
        vals = [props.get(k, "") for k in ("maven.compiler.release", "maven.compiler.source", "java.version", "maven.compiler.target")]
        for el in root.iter():
            if _local(el.tag) in ("release", "source") and (el.text or "").strip():
                vals.append(_interp(el.text.strip(), props))
        v = next((x for x in vals if x and re.match(r"\d", x)), "")
        if v:
            out.append(("Runtime", "Java", _java(v)))
    elif filename == ".java-version":
        if re.match(r"\d", text.strip()):
            out.append(("Runtime", "Java", _java(text.strip())))
    elif filename == ".tool-versions":
        names = {"java": "Java", "nodejs": "Node.js", "python": "Python", "golang": "Go"}
        for line in text.splitlines():
            parts = line.split("#")[0].split()
            if len(parts) >= 2 and parts[0] in names and (m := re.search(r"(\d+(?:\.\d+)*)", parts[1])):
                out.append(("Runtime", names[parts[0]], _java(m.group(1)) if parts[0] == "java" else m.group(1)))
    elif filename == ".gitlab-ci.yml":
        for m in re.finditer(r"^\s*(?:-\s*)?image:\s*(\S+)\s*$", text, re.M):
            out += _image(m.group(1), filename)
    else:  # Dockerfile: every FROM that is not a reference to an earlier stage
        stages = set()
        for m in re.finditer(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", text, re.M | re.I):
            if m.group(1).lower() not in stages:
                out += _image(m.group(1), filename)
            if m.group(2):
                stages.add(m.group(2).lower())
    return list(dict.fromkeys(out))


def is_runtime_file(name: str) -> bool:
    return name in RUNTIME_FILES or name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")
