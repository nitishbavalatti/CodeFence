"""
Incremental Architecture Graph cache.

`build_architecture_graph()` used to re-walk and re-parse every Python
file on every scan, even when only a handful of files had changed. This
module stores each file's parse result keyed by the SHA-256 of the file's
*content*, so an unchanged file is never re-parsed.

Design rules (each one has a test in tests/test_stage31_graph_cache.py):

* **Correctness over speed.** A file is reused only if the hash of the
  bytes read *right now* equals the stored hash. There is deliberately no
  mtime/size shortcut: a same-size edit within one mtime tick would be
  served stale, and a stale graph means a missed duplication or a missed
  missing-auth finding. We still read every file (cheap); we skip only the
  AST parse (expensive).
* **The cache never widens what the graph may contain.** The directory
  walk and the Confidentiality Boundary filter run first, on every build.
  A blocked file is never opened, hashed, looked up, or written here, and
  entries for files that are no longer visible (deleted, ignored, or newly
  blocked by a policy change) are pruned on the next build.
* **Output is identical to a cold build.** Same FileInfo objects, same
  graph equality; the cache is invisible except in `graph.cache_stats`.
* **Self-invalidating.** The cache is discarded when its format, the
  Python minor version (ast error text and unparse differ), or the
  *source of repo_intel.py itself* changes -- so editing the parser can
  never serve results produced by the old parser.
* **Best-effort.** A corrupt, unreadable, or unwritable cache degrades to
  a cold build; it can never fail a scan. Writes are atomic
  (temp file + os.replace), so concurrent scans cannot corrupt it.
* **Lives outside the repository** (user cache dir, one file per repo),
  not in `.codefence/`. The cache is trusted input to the security
  checks (missing-auth, duplication); keeping it out of the
  agent-writable workspace stops an agent from "pre-parsing" its own
  files to hide a function from CodeFence. Override the location with
  CODEFENCE_CACHE_DIR. (CodeFence's sandbox is a policy gate, not OS
  isolation -- see ARCHITECTURE_NOTES.md -- so this is a mitigation, not
  a hard guarantee against a hostile process running as the same user.)
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import sys
import tempfile
from dataclasses import asdict
from typing import Any

from codefence import repo_intel
from codefence.repo_intel import CacheStats, ClassInfo, FileInfo, FunctionInfo, _parse_source

CACHE_FORMAT_VERSION = 1


def default_cache_root() -> str:
    override = os.environ.get("CODEFENCE_CACHE_DIR")
    if override:
        return override
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = xdg if xdg else os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "codefence")


def graph_cache_path_for(repo_root: str) -> str:
    """One cache file per repository, named by a hash of its absolute path."""
    digest = hashlib.sha256(os.fsencode(os.path.abspath(repo_root))).hexdigest()[:16]
    return os.path.join(default_cache_root(), "graphs", f"{digest}.json")


@functools.lru_cache(maxsize=1)
def _parser_fingerprint() -> str:
    """Hash of repo_intel.py's own source. Any parser change invalidates
    every cache that was produced by the old parser."""
    try:
        with open(repo_intel.__file__, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:16]
    except OSError:  # pragma: no cover - e.g. zipapp; fall back to version
        from codefence import __version__

        return f"v{__version__}"


def _header() -> dict[str, Any]:
    return {
        "format": CACHE_FORMAT_VERSION,
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "parser": _parser_fingerprint(),
    }


def _info_from_dict(data: Any, rel_path: str) -> FileInfo | None:
    """Rebuild a FileInfo from stored JSON; None if anything is malformed
    (a malformed entry is simply a cache miss, never an error)."""
    try:
        if not isinstance(data, dict) or data.get("path") != rel_path:
            return None
        parse_error = data.get("parse_error")
        if parse_error is not None and not isinstance(parse_error, str):
            return None
        imports = data["imports"]
        if not isinstance(imports, list) or not all(isinstance(i, str) for i in imports):
            return None
        lazy = data["lazy_imports"]
        if not isinstance(lazy, list) or not all(isinstance(i, str) for i in lazy):
            return None
        type_only = data["type_only_imports"]
        if not isinstance(type_only, list) or not all(isinstance(i, str) for i in type_only):
            return None
        classes = [ClassInfo(**c) for c in data["classes"]]
        functions = [FunctionInfo(**f) for f in data["functions"]]
        # Every symbol must claim to live in THIS file. An entry whose
        # symbols point elsewhere (renamed/copied/tampered) is not trusted.
        if any(c.file != rel_path for c in classes) or any(f.file != rel_path for f in functions):
            return None
        return FileInfo(
            path=rel_path, imports=list(imports), lazy_imports=list(lazy),
            type_only_imports=list(type_only), classes=classes,
            functions=functions, parse_error=parse_error,
        )
    except (KeyError, TypeError, ValueError):
        return None


def _read_text_like_open(data: bytes) -> str:
    """Decode exactly as `open(path, "r", encoding="utf-8", errors="ignore")`
    would, including universal-newline translation, so a cached parse is
    byte-for-byte equivalent to a cold one."""
    return data.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")


class GraphCache:
    def __init__(self, path: str, entries: dict[str, dict], stats: CacheStats, dirty: bool) -> None:
        self.path = path
        self._entries = entries            # what was on disk
        self._live: dict[str, dict] = {}   # what this build actually used
        self.stats = stats
        self._dirty = dirty

    @classmethod
    def open(cls, path: str) -> "GraphCache":
        stats = CacheStats(enabled=True)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except FileNotFoundError:
            return cls(path, {}, stats, dirty=True)
        except (OSError, ValueError):
            stats.note = "cache unreadable or corrupt; rebuilt from scratch"
            return cls(path, {}, stats, dirty=True)

        if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
            stats.note = "cache malformed; rebuilt from scratch"
            return cls(path, {}, stats, dirty=True)
        if any(payload.get(k) != v for k, v in _header().items()):
            stats.note = "cache invalidated (format, Python version, or parser changed); rebuilt"
            return cls(path, {}, stats, dirty=True)
        files = {k: v for k, v in payload["files"].items() if isinstance(k, str) and isinstance(v, dict)}
        return cls(path, files, stats, dirty=False)

    def get_or_parse(self, repo_root: str, rel_path: str) -> FileInfo:
        from codefence import safeio

        result = safeio.read_regular_file(os.path.join(repo_root, rel_path))
        if result.data is None:
            # Unreadable / not a regular file / too large: report it, never cache it.
            self.stats.misses += 1
            return FileInfo(path=rel_path, parse_error=result.problem)
        raw = result.data

        digest = hashlib.sha256(raw).hexdigest()
        entry = self._entries.get(rel_path)
        if entry is not None and entry.get("sha256") == digest:
            info = _info_from_dict(entry.get("info"), rel_path)
            if info is not None:
                self.stats.hits += 1
                self._live[rel_path] = entry
                return info

        self.stats.misses += 1
        info = _parse_source(rel_path, safeio.decode_like_open(raw))
        self._live[rel_path] = {"sha256": digest, "info": asdict(info)}
        self._dirty = True
        return info

    def finish(self, live_paths: set[str]) -> None:
        """Drop entries for files this build did not see, and persist if
        anything changed. Never raises."""
        stale = set(self._entries) - set(self._live)
        self.stats.pruned = len(stale)
        if stale:
            self._dirty = True
        if not self._dirty:
            return
        payload = {**_header(), "files": self._live}
        try:
            directory = os.path.dirname(self.path) or "."
            os.makedirs(directory, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=".graph-", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, separators=(",", ":"))
                os.replace(tmp, self.path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        except OSError:
            self.stats.note = (self.stats.note + "; " if self.stats.note else "") + "cache not writable; not saved"


def clear_cache(path: str) -> bool:
    """Delete one repo's cache file. True if something was removed."""
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False


def cache_info(path: str) -> dict[str, Any]:
    info: dict[str, Any] = {"path": path, "exists": os.path.exists(path), "entries": 0, "bytes": 0}
    if info["exists"]:
        try:
            info["bytes"] = os.path.getsize(path)
            with open(path, "r", encoding="utf-8") as fh:
                info["entries"] = len(json.load(fh).get("files", {}))
        except (OSError, ValueError, AttributeError):
            info["note"] = "unreadable or corrupt"
    return info
