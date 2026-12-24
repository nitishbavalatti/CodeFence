"""
Dependency manifests and install specs, parsed -- not grepped.

`has_dependency_declared` used to be `package in manifest_text`: a substring
test over the whole file, comments included. "flask" was therefore "declared"
by `flask-cors`, "requests" by a comment, and the single letter "a" by almost
anything, so both the install gate and the new-dependency check (CF006) were
close to useless. This module reads the manifests properly and validates what
an install SPEC actually asks pip to do.

Two different questions are kept apart:

* DISTRIBUTION name (what you `pip install`): exact match after PEP 503
  normalisation. `yaml` is not `pyyaml`; installing the PyPI project called
  `yaml` is installing something else.
* IMPORT/module name (what code `import`s): matched against distributions via
  normalisation, the usual `py`/`python-` prefixes, an explicit table for the
  well-known irregular names (yaml -> pyyaml, PIL -> pillow, ...) and a short
  list of true namespace packages (google-*, azure-*, ...).
"""

from __future__ import annotations

import configparser
import glob
import json
import os
import re
from dataclasses import dataclass

try:  # Python 3.11+
    import tomllib as _toml
except ModuleNotFoundError:  # pragma: no cover
    try:
        import tomli as _toml  # type: ignore[no-redef]
    except ModuleNotFoundError:
        _toml = None  # type: ignore[assignment]

MAX_MANIFEST_BYTES = 1_000_000
MAX_INCLUDE_DEPTH = 3

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_VERSION = r"[A-Za-z0-9.*+!_-]+"
_OP = r"(?:===|==|~=|!=|<=|>=|<|>)"
_SPEC = rf"{_OP}\s*{_VERSION}(?:\s*,\s*{_OP}\s*{_VERSION})*"
_REQ_RE = re.compile(
    rf"^(?P<name>{_NAME})\s*(?P<extras>\[[A-Za-z0-9._,\s-]*\])?\s*(?P<spec>{_SPEC})?\s*(?:;(?P<marker>.*))?$",
    re.DOTALL,
)
_NAME_AT_START_RE = re.compile(rf"^(?P<name>{_NAME})(?=$|[\s\[<>=!~;@,(])")

# PEP 508 environment-marker variables. Anything else in a marker (a call, an
# attribute access, a shell fragment) means this is not a plain requirement.
_MARKER_VARS = frozenset({
    "python_version", "python_full_version", "os_name", "sys_platform", "platform_release", "platform_system",
    "platform_version", "platform_machine", "platform_python_implementation", "implementation_name",
    "implementation_version", "extra",
})
_MARKER_TOKEN_RE = re.compile(
    r"""\s*(?:(?P<paren>[()])|(?P<op><=|>=|===|==|!=|~=|<|>)|(?P<str>'[A-Za-z0-9 ._*+!~<>=,-]*'|"[A-Za-z0-9 ._*+!~<>=,-]*")"""
    r"""|(?P<word>[A-Za-z_][A-Za-z0-9_.]*))"""
)
_MARKER_KEYWORDS = frozenset({"and", "or", "not", "in"})


def normalize_dist_name(name: str) -> str:
    """PEP 503: case-insensitive, runs of `-`, `_`, `.` are equivalent."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


# ----------------------------------------------------------------------------- install specs

@dataclass(frozen=True)
class RequirementSpec:
    name: str | None            # normalised distribution name, None if the spec is not a plain requirement
    error: str | None = None    # why it is not (shown to the human reviewing it)


def _marker_ok(marker: str) -> bool:
    """Linear in len(marker): never re-slices the remaining text (that was quadratic)."""
    pos = 0
    while True:
        m = _MARKER_TOKEN_RE.match(marker, pos)
        if not m:
            return marker[pos:].strip() == ""          # sliced once, at the end only
        word = m.group("word")
        if word and word not in _MARKER_VARS and word not in _MARKER_KEYWORDS:
            return False
        if m.end() == pos:                             # a zero-width match would loop forever
            return marker[pos:].strip() == ""
        pos = m.end()


# No legitimate requirement is anywhere near this long; refusing early keeps every later
# regex and scan bounded no matter what an agent submits.
MAX_REQUIREMENT_CHARS = 1024


def parse_requirement_spec(spec: str) -> RequirementSpec:
    """Validate that `spec` is a plain PEP 508 requirement -- a name, optional
    extras, optional version specifiers, optional environment marker -- and
    nothing that changes WHERE the package comes from or runs shell syntax."""
    if not isinstance(spec, str):
        return RequirementSpec(None, "not a string")
    # Only plain spaces at the ends are forgiven: stripping other whitespace/control characters
    # first would hide them from the control-character check below.
    text = spec.strip(" ")
    if not text:
        return RequirementSpec(None, "empty requirement")
    if len(text) > MAX_REQUIREMENT_CHARS:
        return RequirementSpec(None, f"requirement is too long (over {MAX_REQUIREMENT_CHARS} characters)")
    if any(ord(c) < 32 or ord(c) == 127 for c in text) or not text.isascii():
        return RequirementSpec(None, "contains control or non-ASCII characters")
    if text.startswith("-"):
        return RequirementSpec(None, "a pip option (changes how or where packages are installed), not a package")
    # URL / path checks look at the requirement part only; whatever follows a `;`
    # is an environment marker and is validated (and described) separately.
    head = text.partition(";")[0]
    if "://" in head or "@" in head:
        return RequirementSpec(None, "a URL / VCS / direct reference: installs something other than the declared package")
    if head.startswith((".", "~", "/")) or "/" in head or "\\" in head or re.match(r"^[A-Za-z]:", head):
        return RequirementSpec(None, "a filesystem path, not a package name")
    m = _REQ_RE.match(text)
    if not m:
        return RequirementSpec(None, "not a plain package requirement (name, extras, version specifiers)")
    marker = m.group("marker")
    if marker is not None and not _marker_ok(marker):
        return RequirementSpec(None, "its environment marker contains something other than PEP 508 marker syntax")
    return RequirementSpec(normalize_dist_name(m.group("name")))


# ----------------------------------------------------------------------------- manifests

def _read_limited(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            return fh.read(MAX_MANIFEST_BYTES).decode("utf-8", errors="ignore")
    except OSError:
        return None


def _inside(repo_real: str, path: str) -> bool:
    real = os.path.realpath(path)
    return real == repo_real or real.startswith(repo_real + os.sep)


def _name_of(requirement: str) -> str | None:
    """Distribution name at the start of a requirement string (lenient: used when
    READING a manifest, where markers/URLs must not stop us finding the name)."""
    m = _NAME_AT_START_RE.match(requirement.strip())
    return normalize_dist_name(m.group("name")) if m else None


def _parse_requirements_text(text: str, base_dir: str, repo_real: str, depth: int, seen: set[str]) -> set[str]:
    names: set[str] = set()
    for raw in text.splitlines():
        line = re.sub(r"\s+#.*$", "", raw.strip())
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith(("-r", "--requirement")):
            arg = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else line[2:].strip()
            arg = arg.lstrip("= ").strip()
            target = os.path.normpath(os.path.join(base_dir, arg))
            if depth < MAX_INCLUDE_DEPTH and arg and _inside(repo_real, target) and os.path.realpath(target) not in seen:
                seen.add(os.path.realpath(target))
                sub = _read_limited(target)
                if sub is not None:
                    names |= _parse_requirements_text(sub, os.path.dirname(target), repo_real, depth + 1, seen)
            continue
        if low.startswith(("-e", "--editable")) or "#egg=" in line:
            egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", line)
            if egg:
                names.add(normalize_dist_name(egg.group(1)))
            continue
        if line.startswith("-") or line.startswith((".", "/", "~")) or "://" in line.split("@")[0]:
            continue
        name = _name_of(line)
        if name:
            names.add(name)
    return names


def _names_from_requirement_list(items) -> set[str]:
    out: set[str] = set()
    for item in items or []:
        if isinstance(item, str):
            n = _name_of(item)
            if n:
                out.add(n)
    return out


def _poetry_names(table) -> set[str]:
    return {normalize_dist_name(k) for k in (table or {}) if isinstance(k, str) and k.lower() != "python"}


def _parse_pyproject(text: str) -> set[str]:
    if _toml is None:  # pragma: no cover
        return _lenient_quoted_requirements(text)
    try:
        data = _toml.loads(text)
    except Exception:
        return set()
    names: set[str] = set()
    project = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
    names |= _names_from_requirement_list(project.get("dependencies"))
    for group in (project.get("optional-dependencies") or {}).values():
        names |= _names_from_requirement_list(group)
    for group in (data.get("dependency-groups") or {}).values():
        names |= _names_from_requirement_list(group)
    names |= _names_from_requirement_list((data.get("build-system") or {}).get("requires"))
    tool = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
    poetry = tool.get("poetry", {}) if isinstance(tool.get("poetry"), dict) else {}
    names |= _poetry_names(poetry.get("dependencies")) | _poetry_names(poetry.get("dev-dependencies"))
    for grp in (poetry.get("group") or {}).values():
        if isinstance(grp, dict):
            names |= _poetry_names(grp.get("dependencies"))
    uv = tool.get("uv", {}) if isinstance(tool.get("uv"), dict) else {}
    names |= _names_from_requirement_list(uv.get("dev-dependencies"))
    pdm = tool.get("pdm", {}) if isinstance(tool.get("pdm"), dict) else {}
    for grp in (pdm.get("dev-dependencies") or {}).values():
        names |= _names_from_requirement_list(grp)
    return names


def _lenient_quoted_requirements(text: str) -> set[str]:  # pragma: no cover - only without a TOML parser
    return {n for s in re.findall(r"""["']([^"'\n]{1,200})["']""", text) if (n := _name_of(s))}


def _parse_pipfile(text: str) -> set[str]:
    if _toml is None:  # pragma: no cover
        return set()
    try:
        data = _toml.loads(text)
    except Exception:
        return set()
    names: set[str] = set()
    for section, table in data.items():
        if section.endswith("packages") and isinstance(table, dict):
            names |= _poetry_names(table)
    return names


def _parse_setup_py(text: str) -> set[str]:
    names: set[str] = set()
    for key in ("install_requires", "setup_requires", "tests_require", "extras_require"):
        # `install_requires=requires` with `requires = [...]` defined above: resolve the variable's literal.
        variable_forms = [
            re.search(rf"\b{re.escape(v)}\s*=\s*([\[{{])", text)
            for v in re.findall(rf"{key}\s*=\s*([A-Za-z_]\w*)\s*[,)\n]", text)
        ]
        for m in [*re.finditer(rf"{key}\s*=\s*([\[{{])", text), *[v for v in variable_forms if v]]:
            depth, i = 0, m.end() - 1
            while i < len(text):
                if text[i] in "[{":
                    depth += 1
                elif text[i] in "]}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            region = text[m.end(): i]
            # `extras_require={"dev": ["pytest"]}`: the KEYS ("dev") are extra names, not packages.
            for s_, colon in re.findall(r"""["']([^"'\n]{1,200})["']\s*(:?)""", region):
                if colon:
                    continue
                n = _name_of(s_)
                if n:
                    names.add(n)
    return names


def _parse_setup_cfg(text: str) -> set[str]:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cp.read_string(text)
    except configparser.Error:
        return set()
    names: set[str] = set()
    for section in cp.sections():
        if section == "options":
            for key in ("install_requires", "setup_requires", "tests_require"):
                for line in cp.get(section, key, fallback="").splitlines():
                    n = _name_of(line)
                    if n:
                        names.add(n)
        elif section == "options.extras_require":
            for _k, v in cp.items(section):
                for line in v.splitlines():
                    n = _name_of(line)
                    if n:
                        names.add(n)
    return names


def _parse_package_json(text: str) -> set[str]:
    try:
        data = json.loads(text)
    except ValueError:
        return set()
    names: set[str] = set()
    if isinstance(data, dict):
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            table = data.get(key)
            if isinstance(table, dict):
                names |= {normalize_dist_name(k) for k in table if isinstance(k, str)}
    return names


def declared_distributions(repo_root: str, dependency_files: list[str]) -> set[str]:
    """Normalised names of every distribution declared in the repo's manifests."""
    repo_real = os.path.realpath(repo_root)
    paths: list[str] = []
    for name in dependency_files:
        paths.append(os.path.join(repo_root, name))
    paths += sorted(glob.glob(os.path.join(repo_root, "requirements*.txt")))
    paths += sorted(glob.glob(os.path.join(repo_root, "requirements", "*.txt")))
    paths += sorted(glob.glob(os.path.join(repo_root, "constraints*.txt")))
    paths.append(os.path.join(repo_root, "setup.cfg"))

    names: set[str] = set()
    done: set[str] = set()
    for path in paths:
        real = os.path.realpath(path)
        if real in done or not os.path.isfile(path) or not _inside(repo_real, path):
            continue
        done.add(real)
        text = _read_limited(path)
        if text is None:
            continue
        base = os.path.basename(path).lower()
        try:
            if base.endswith(".txt"):
                names |= _parse_requirements_text(text, os.path.dirname(path), repo_real, 0, {real})
            elif base == "pyproject.toml":
                names |= _parse_pyproject(text)
            elif base == "pipfile":
                names |= _parse_pipfile(text)
            elif base == "setup.py":
                names |= _parse_setup_py(text)
            elif base == "setup.cfg":
                names |= _parse_setup_cfg(text)
            elif base == "package.json":
                names |= _parse_package_json(text)
        except Exception:  # a malformed manifest must never break a scan
            continue
    return names


# ----------------------------------------------------------------------------- import names

_MODULE_TO_DISTS: dict[str, tuple[str, ...]] = {
    "yaml": ("pyyaml",), "PIL": ("pillow", "pillow-simd"), "cv2": ("opencv-python", "opencv-python-headless", "opencv-contrib-python",
                                                                    "opencv-contrib-python-headless"),
    "sklearn": ("scikit-learn",), "skimage": ("scikit-image",), "bs4": ("beautifulsoup4",), "attr": ("attrs",), "attrs": ("attrs",),
    "dateutil": ("python-dateutil",), "jwt": ("pyjwt",), "dotenv": ("python-dotenv",), "OpenSSL": ("pyopenssl",),
    "Crypto": ("pycryptodome", "pycrypto", "pycryptodomex"), "Cryptodome": ("pycryptodomex",), "serial": ("pyserial",),
    "MySQLdb": ("mysqlclient",), "psycopg2": ("psycopg2", "psycopg2-binary"), "git": ("gitpython",), "magic": ("python-magic",),
    "docx": ("python-docx",), "pptx": ("python-pptx",), "fitz": ("pymupdf",), "zmq": ("pyzmq",), "jose": ("python-jose",),
    "multipart": ("python-multipart",), "markdown": ("markdown",), "lxml": ("lxml",), "usb": ("pyusb",), "wx": ("wxpython",),
    "gi": ("pygobject",), "Image": ("pillow",), "tomli_w": ("tomli-w",), "ruamel": ("ruamel-yaml",), "snappy": ("python-snappy",),
    "slugify": ("python-slugify",), "socks": ("pysocks",), "xdist": ("pytest-xdist",), "msgpack": ("msgpack", "msgpack-python"),
    "grpc": ("grpcio",), "google": ("protobuf", "googleapis-common-protos"), "yaml_include": ("pyyaml-include",),
}
# True namespace packages: many distributions share one top-level import name.
_NAMESPACE_MODULES = frozenset({
    "google", "azure", "jaraco", "zope", "backports", "ruamel", "sphinxcontrib", "opentelemetry", "oslo", "paste",
})


def module_is_declared(module: str, declared: set[str]) -> bool:
    """Is the top-level import `module` provided by a declared distribution?"""
    top = module.split(".")[0]
    norm = normalize_dist_name(top)
    if norm in declared:
        return True
    for dist in _MODULE_TO_DISTS.get(top, ()) + _MODULE_TO_DISTS.get(top.lower(), ()):
        if normalize_dist_name(dist) in declared:
            return True
    if f"py{norm}" in declared or f"python-{norm}" in declared:
        return True
    if top.lower() in _NAMESPACE_MODULES and any(d.startswith(norm + "-") for d in declared):
        return True
    return False
