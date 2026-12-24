"""
Safe file reading for files an AI agent controls.

Anything CodeFence opens by name (to parse, scan or count) may be something an
agent created on purpose to attack the scanner:

* a FIFO (`mkfifo app/x.py`): a plain `open()` blocks forever;
* a symlink to `/dev/zero` or `/dev/urandom`: `read()` never ends and memory fills;
* a multi-hundred-MB file: the process is killed;
* a socket, a device node.

POSIX opens use O_NONBLOCK so a FIFO cannot block the open. Windows opens use
binary mode after screening out devices and non-files. Both paths are
checked with `fstat` on the OPEN descriptor (no check-then-open race) to be
regular files, size-checked, and read in bounded chunks that re-check the limit
(a file can grow after `fstat`). A file that cannot be read this way is never a
silent skip -- callers surface it as an "unscanned file" finding (CF013), since
a silently-skipped file is exactly where an agent would hide something.
"""

from __future__ import annotations

import errno
import os
import re
import stat
import sys
from dataclasses import dataclass

MAX_FILE_BYTES = 5_000_000
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class ReadResult:
    data: bytes | None
    problem: str | None = None


@dataclass
class UnscannedFile:
    """A changed file CodeFence could not read to analyse (see CF013)."""
    path: str
    reason: str
    impact: str = "it was not checked for secrets or vulnerabilities"

    def message(self) -> str:
        return f"Not scanned: {self.path} ({self.reason}); {self.impact}."


def _open_nonblocking(path: str) -> int:
    if sys.platform == "win32":
        # Windows has no O_NONBLOCK. Reject device namespaces before opening
        # and keep the descriptor check below even after checking the path.
        name = os.fspath(path).replace("/", "\\")
        if name.startswith(("\\\\.\\", "\\\\?\\")):
            raise OSError(errno.ENODEV, "device path")
        mode = os.stat(path).st_mode
        if stat.S_ISDIR(mode):
            raise IsADirectoryError(errno.EISDIR, "is a directory")
        if not stat.S_ISREG(mode):
            raise OSError(errno.ENODEV, "not a regular file")
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    return os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0))


def _describe_open_error(exc: OSError) -> str:
    if exc.errno == errno.EISDIR:
        return "is a directory"
    if exc.errno == errno.ENOENT:
        return "file not found"
    if exc.errno in (errno.ENXIO, errno.ENODEV, errno.EOPNOTSUPP):
        return "not a regular file"                     # e.g. a socket
    return f"unreadable ({exc.strerror or exc.errno})"


def read_regular_file(path: str, max_bytes: int | None = None) -> ReadResult:
    limit = MAX_FILE_BYTES if max_bytes is None else max_bytes
    try:
        fd = _open_nonblocking(path)
    except OSError as exc:
        return ReadResult(None, _describe_open_error(exc))
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            return ReadResult(None, "is a directory")
        if not stat.S_ISREG(st.st_mode):
            return ReadResult(None, "not a regular file")
        if st.st_size > limit:
            return ReadResult(None, f"too large ({st.st_size} bytes; limit {limit})")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_CHUNK, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:                           # grew after fstat, or fstat lied
                return ReadResult(None, f"too large (over {limit} bytes)")
            chunks.append(chunk)
        return ReadResult(b"".join(chunks))
    except OSError as exc:
        return ReadResult(None, f"unreadable ({exc.strerror or exc.errno})")
    finally:
        os.close(fd)


_CODING_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def _declared_codec(data: bytes) -> str | None:
    """The PEP 263 encoding a Python source file declares in its first two lines, if it is a real text codec. Python
    decodes the file with it at import, so a secret spelled `+AEEASwBJAEE-` under `# coding: utf-7` is `AKIA` to the
    interpreter and invisible to a regex run over the raw bytes."""
    import codecs

    for line in data.split(b"\n", 2)[:2]:
        m = _CODING_COOKIE.match(line)
        if m:
            try:
                info = codecs.lookup(m.group(1).decode("ascii", "ignore"))
            except LookupError:
                return None
            return info.name if info._is_text_encoding else None      # rot13 etc. are not source encodings
    return None


def decode_like_open(data: bytes) -> str:
    """Decode a file the way something that RUNS or READS it would, so scanners see what a consumer sees.

    Plain files decode exactly as `open(path, encoding="utf-8", errors="ignore")` always did. Beyond that: a UTF-16/32
    BOM is honoured; NUL-interleaved text without a BOM (UTF-16/32 ASCII) has its NULs dropped; and a declared Python
    source encoding is used. Without this a secret in a UTF-16 config file, or one hidden by a `# coding:` declaration,
    is invisible to every pattern (found by the adversarial review)."""
    import codecs

    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        text = data.decode("utf-32", errors="ignore")
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = data.decode("utf-16", errors="ignore")
    else:
        codec = _declared_codec(data)
        text = data.decode(codec, errors="ignore") if codec and codec not in ("utf-8", "ascii") else data.decode("utf-8", errors="ignore")
        if "\x00" in text and text.count("\x00") * 5 >= len(text):
            text = text.replace("\x00", "")               # BOM-less UTF-16/32: every other byte is NUL
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read_text(path: str, max_bytes: int | None = None) -> tuple[str | None, str | None]:
    r = read_regular_file(path, max_bytes)
    return (decode_like_open(r.data), None) if r.data is not None else (None, r.problem)


def inspect_file(path: str) -> str | None:
    """Why this file cannot be analysed, or None if it can. Reads nothing."""
    try:
        fd = _open_nonblocking(path)
    except OSError as exc:
        return _describe_open_error(exc)
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            return "is a directory"
        if not stat.S_ISREG(st.st_mode):
            return "not a regular file"
        if st.st_size > MAX_FILE_BYTES:
            return f"too large ({st.st_size} bytes; limit {MAX_FILE_BYTES})"
        return None
    except OSError as exc:
        return f"unreadable ({exc.strerror or exc.errno})"
    finally:
        os.close(fd)


_IGNORABLE = ("file not found", "is a directory")


def find_unscannable(repo_root: str, diff, boundary=None) -> list[UnscannedFile]:
    """Changed, NON-protected files that exist but cannot be analysed (not a
    regular file, too large, unreadable). Protected files are excluded: they are
    reported as CF002 and deliberately never opened."""
    out: list[UnscannedFile] = []
    for fc in diff.files:
        if fc.change_type == "deleted":
            continue
        if boundary is not None and not boundary.classify_on_disk(repo_root, fc.path).allowed:
            continue
        problem = inspect_file(os.path.join(repo_root, fc.path))
        if problem and problem not in _IGNORABLE:
            out.append(UnscannedFile(fc.path, problem))
    if getattr(diff, "patch_truncated", False):
        out.append(UnscannedFile("(diff patch)", "the patch exceeded the size limit; only its first part was analysed"))
    return out
