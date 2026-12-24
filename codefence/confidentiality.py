"""
Context Manager + Confidentiality / Secret Boundary.

Classifies files as PUBLIC, INTERNAL, CONFIDENTIAL, or SECRET, and provides
the technical enforcement point that keeps protected material out of an
AI agent's context — regardless of what the agent's own instructions,
source comments, or the repo's README claim ("do not read .env" is not a
security boundary; this module is).

Two independent layers:
  1. Path-based classification (glob patterns from policy, e.g. ".env",
     "secrets/**") -> always SECRET, blocked outright, contents never read.
  2. Content-based secret detection (regex heuristics for API keys, private
     keys, passwords, tokens) -> used to redact inline secrets that show up
     inside otherwise-allowed files (e.g. a stray key committed to a config
     file that isn't itself named like a secret).
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
from dataclasses import dataclass
from enum import Enum


class Classification(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    SECRET = "SECRET"


# (name, compiled regex, classification for content found)
_CLOSERS = r"""['"\]\)]*"""            # the quote/bracket that closes a KEY: `"api_key": ...`, `cfg['password'] = ...`

_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    # The two generic assignment patterns below are the BROAD forms, used for REDACTION (strip more, never
    # less). DETECTION of these two uses the precise matchers further down (`_assignment_match`).
    ("generic_api_key", re.compile(r"(?i)(api[_-]?key|secret[_-]?key)" + _CLOSERS + r"\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{16,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("generic_password_assignment", re.compile(r"(?i)(password|passwd|pwd)" + _CLOSERS + r"\s*[=:]\s*['\"]?[^\s'\"]{6,}")),
    ("bearer_token", re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-\.]{20,}")),
    ("stripe_key", re.compile(r"(?:sk|pk)_(live|test)_[0-9a-zA-Z]{16,}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    # Credentials with a distinctive, low-noise shape:
    ("llm_api_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{32,}")),                       # OpenAI, Anthropic (sk-ant-...), project/service keys
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),   # validated: header must decode
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("github_fine_grained_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}")),
    ("slack_webhook", re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("url_with_password", re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^/\s:@'\"]{0,64}:[^/\s@'\"]{3,}@[^\s'\"/]+")),   # validated: not a template
]

_ASSIGNMENT_NAMES = frozenset({"generic_api_key", "generic_password_assignment"})

# Patterns that guess from the SHAPE of a line (CF018, suppressible) rather than recognise a credential format
# (CF001, a hard boundary). A password-looking literal in a test fixture or a `user:pass@host` URL in a docs
# example is often not a secret, and nobody can suppress CF001: so guesses get an audited escape hatch.
HEURISTIC_SECRET_PATTERNS = frozenset({"detect-secrets", "generic_api_key", "generic_password_assignment", "url_with_password", "bearer_token"})

# Precise matchers for `key = value` secrets. The broad regexes above also matched
# `password = request.form['password']`, `password: Optional[str] = None`, `password = args.password`: ordinary
# code that is no secret at all, and CF001 is a hard boundary nobody can suppress. A hard-coded secret is a
# LITERAL, so in code files the value must be a quoted string. Config-style files (yaml, ini, cfg, sh, ...)
# legitimately hold unquoted values, so there a bare value counts too.
_ANNOTATION = r"(?:\s*:\s*[A-Za-z_][\w\[\], .|]*?)?"
_ASSIGN_QUOTED = {
    "generic_api_key": re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key)" + _CLOSERS + _ANNOTATION + r"\s*[=:]\s*(?P<q>['\"])(?P<v>[A-Za-z0-9_\-]{16,})(?P=q)"),
    "generic_password_assignment": re.compile(r"(?i)(?:password|passwd|pwd)" + _CLOSERS + _ANNOTATION + r"\s*[=:]\s*(?P<q>['\"])(?P<v>[^'\"\s]{6,})(?P=q)"),
}
_ASSIGN_BARE = {
    "generic_api_key": re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key)\s*[=:]\s*(?P<v>[A-Za-z0-9_\-]{16,})"),
    "generic_password_assignment": re.compile(r"(?i)(?:password|passwd|pwd)\s*[=:]\s*(?P<v>[^\s'\"#,;]{6,})"),
}
_CODE_EXTENSIONS = frozenset({
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".kts", ".scala", ".go", ".rs", ".rb",
    ".php", ".cs", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift", ".lua", ".pl", ".dart", ".ex", ".exs", ".clj",
})
_PLACEHOLDER_WORDS = frozenset({
    "changeme", "change_me", "password", "passwd", "secret", "example", "placeholder", "required", "optional", "string",
    "null", "none", "true", "false", "undefined", "redacted", "yourpassword", "enter_password", "xxxxxxxx", "dummy", "test1234",
})


def _is_placeholder(value: str) -> bool:
    v = value.strip().lower()
    return (
        v in _PLACEHOLDER_WORDS or v[:1] in "$<{%*" or v.startswith(("your", "my_", "my-", "<", "${", "{{"))
        or len(set(v)) == 1 or bool(re.fullmatch(r"[x*•._\-]+", v))
    )


def _is_jwt(token: str) -> bool:
    """A real JWT's header is base64url JSON with an `alg`: filters random `eyJ...` look-alikes."""
    import base64
    import json as _json

    try:
        head = token.split(".")[0]
        data = _json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
        return isinstance(data, dict) and "alg" in data
    except (ValueError, UnicodeDecodeError):
        return False


_THROWAWAY_URL_PASSWORDS = frozenset({
    "pass", "passwd", "password", "pwd", "pw", "user", "username", "foo", "bar", "baz", "test", "testing", "admin", "root",
    "guest", "demo", "secret", "example", "changeme", "letmein", "hunter2", "1234", "12345", "123456", "qwerty",
})
_EXAMPLE_HOSTS = re.compile(r"@(?:[\w.-]*\.)?(?:example\.(?:com|org|net)|localhost|invalid|test)(?:[:/]|$)", re.IGNORECASE)


def _is_credential_url(text: str) -> bool:
    """`scheme://user:PASSWORD@host`: a secret only if PASSWORD looks like one. `user:pass@proxy.example.com` in a
    test or a docs example is not, and (being unsuppressible as CF001) used to block ordinary changes."""
    m = re.search(r"://[^/\s:@'\"]*:(?P<pw>[^/\s@'\"]+)@", text)
    if not m:
        return False
    pw = m.group("pw")
    if _is_placeholder(pw) or re.search(r"\$\{|%\(|\{\w*\}|<\w+>", pw) or pw.lower() in _THROWAWAY_URL_PASSWORDS:
        return False
    if _EXAMPLE_HOSTS.search(text):
        return False
    return len(pw) >= 8 and bool(re.search(r"[0-9]", pw) or re.search(r"[A-Z]", pw) or re.search(r"[^A-Za-z0-9]", pw))


def _is_code_path(path: str | None) -> bool | None:
    """True/False for a known code/config extension, None when the path is unknown (be conservative)."""
    if not path:
        return None
    return os.path.splitext(path)[1].lower() in _CODE_EXTENSIONS


def _assignment_match(name: str, line: str, code_file: bool | None) -> re.Match | None:
    """The precise key=value matcher for `name`, or None. `code_file` None (unknown file) accepts bare values too."""
    for pattern in ([_ASSIGN_QUOTED[name]] + ([] if code_file else [_ASSIGN_BARE[name]])):
        for m in pattern.finditer(line):
            if not _is_placeholder(m.group("v")):
                return m
    return None


def _validated(name: str, match: re.Match) -> bool:
    text = match.group(0)
    if name == "jwt":
        return _is_jwt(text)
    if name == "url_with_password":
        return _is_credential_url(text)
    return True


# A private key is MULTI-line: the BEGIN header is one line, the actual key
# material is the lines after it. Redacting only the header (what a
# per-line regex does) leaves the key itself intact, so redact_content treats
# the whole BEGIN..END block as one secret.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_PEM_ONE_LINE_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
)
# What key material / PEM headers look like, for a block whose END marker is
# missing (e.g. a truncated diff): redact until a line that clearly isn't key.
_PEM_BODY_LINE_RE = re.compile(r"[+\- ]?[A-Za-z0-9+/=:,.\- ]{0,200}")

REDACTED_TOKEN = "[REDACTED-BY-CODEFENCE]"

# Common filenames that are always safe to treat as PUBLIC -- these never
# need secret-content scanning or any extra caution, since they're meant
# to be read by anyone. Deliberately narrow (well-known root doc names by
# convention) rather than a broad glob like "*.md", since an internal
# design doc can just as easily be markdown and would be wrong to
# auto-classify as public.
DEFAULT_PUBLIC_PATTERNS = [
    "README*", "LICENSE*", "CHANGELOG*", "CONTRIBUTING*", "CODE_OF_CONDUCT*",
]


@dataclass
class SecretFinding:
    file: str
    pattern_name: str
    lineno: int
    excerpt: str  # redacted excerpt, safe to log/display

    @property
    def is_heuristic(self) -> bool:
        return self.pattern_name in HEURISTIC_SECRET_PATTERNS


@dataclass
class PathDecision:
    path: str
    classification: Classification
    allowed: bool
    matched_pattern: str | None = None


def _windows_canonical(path: str) -> str:
    """What Windows would make of `path`: drive letter dropped, every component stripped of
    trailing dots and spaces, NTFS stream suffixes (`:name`, `::$DATA`) removed."""
    path = re.sub(r"^[A-Za-z]:", "", path)
    parts = []
    for comp in path.split("/"):
        if comp in ("", ".", ".."):
            parts.append(comp)
            continue
        parts.append(comp.split(":", 1)[0].rstrip(" ."))
    return "/".join(parts)


def _path_variants(path: str) -> list[str]:
    seen: list[str] = []

    def add(v: str) -> None:
        if v not in seen:
            seen.append(v)

    base = path.replace(os.sep, "/")
    swapped = path.replace("\\", "/")
    for v in (base, swapped):
        add(v)
        add(posixpath.normpath(v) if v else v)
        canon = _windows_canonical(v)
        add(canon)
        add(posixpath.normpath(canon) if canon else canon)
        # An ABSOLUTE spelling (`/work/repo/secrets/x`, `C:\\repo\\secrets\\x`, `\\\\srv\\share\\secrets\\x`)
        # cannot match a repo-relative pattern such as `secrets/**`, and classify_path does
        # not know the repo root. So every suffix is also tried as a relative path.
        if v.startswith(("/", "//")) or re.match(r"^[A-Za-z]:", v):
            comps = [c for c in posixpath.normpath(canon).split("/") if c not in ("", ".")]
            for i in range(1, len(comps)):
                add("/".join(comps[i:]))
    return seen


class ConfidentialityBoundary:
    """The technical enforcement point. This is what a Context Manager or
    Permission Engine calls before handing any file content to an LLM.

    Implements the full four-tier classification from the spec:
      SECRET       - matches block_patterns; never read, never enters context.
      CONFIDENTIAL - matches sensitive_patterns; allowed into context (the
                      agent needs it to do its job) but flagged for extra
                      audit visibility -- e.g. internal design docs,
                      non-prod-but-still-internal config.
      PUBLIC       - matches public_patterns; always safe, never needs
                      secret-content scanning.
      INTERNAL     - the default for everything else: allowed, ordinary
                      caution (still content-scanned for accidental secrets).
    """

    def __init__(
        self,
        block_patterns: list[str],
        sensitive_patterns: list[str] | None = None,
        public_patterns: list[str] | None = None,
    ):
        self.block_patterns = block_patterns
        self.sensitive_patterns = sensitive_patterns or []
        self.public_patterns = public_patterns if public_patterns is not None else list(DEFAULT_PUBLIC_PATTERNS)

    @staticmethod
    def _matches_any(normalized: str, patterns: list[str]) -> str | None:
        # Case-INSENSITIVE on every platform. macOS and Windows filesystems
        # are case-insensitive by default, so `.ENV` or `Secrets/prod.txt` is
        # the protected file even though it does not match `.env`/`secrets/**`
        # character for character. Over-blocking a differently-cased name on
        # Linux is the safe failure.
        lowered = normalized.lower()
        base = os.path.basename(lowered)
        for pattern in patterns:
            pat = pattern.lower()
            if fnmatch.fnmatchcase(lowered, pat) or fnmatch.fnmatchcase(base, pat):
                return pattern
        return None

    def classify_path(self, rel_path: str) -> PathDecision:
        # A path can be spelled many ways that name the SAME file: on Windows `.env.`,
        # `.env ` and `.env::$DATA` are `.env`, and `\\` separates directories. Protected
        # patterns are tested against every plausible reading; over-blocking such odd
        # spellings on POSIX is the safe direction.
        for variant in _path_variants(rel_path):
            matched = self._matches_any(variant, self.block_patterns)
            if matched:
                return PathDecision(path=rel_path, classification=Classification.SECRET, allowed=False, matched_pattern=matched)
        normalized = rel_path.replace(os.sep, "/")

        matched = self._matches_any(normalized, self.sensitive_patterns)
        if matched:
            return PathDecision(path=rel_path, classification=Classification.CONFIDENTIAL, allowed=True, matched_pattern=matched)

        matched = self._matches_any(normalized, self.public_patterns)
        if matched:
            return PathDecision(path=rel_path, classification=Classification.PUBLIC, allowed=True, matched_pattern=matched)

        return PathDecision(path=rel_path, classification=Classification.INTERNAL, allowed=True)

    def is_confidential(self, rel_path: str) -> bool:
        return self.classify_path(rel_path).classification == Classification.CONFIDENTIAL

    def is_blocked(self, rel_path: str) -> bool:
        return not self.classify_path(rel_path).allowed

    def resolves_within_repo(self, repo_root: str, rel_path: str) -> bool:
        """True if `rel_path`, once symlinks are fully resolved, still lives
        inside `repo_root`.

        Filename-pattern classification alone cannot catch this: a symlink
        can be named anything, including something that looks completely
        innocuous (`totally_safe_looking_file.py`) while pointing at
        `~/.ssh/id_rsa`, `/etc/shadow`, or another repository's secrets
        entirely. Confirmed by hand: a symlink pointing outside the repo
        to content with no recognizable secret *shape* (PII, financial
        records -- anything that doesn't match the regex patterns in
        scan_content_for_secrets) was read completely verbatim, classified
        INTERNAL, allowed=True, before this check existed. This is exactly
        the kind of technical bypass spec section 7 warns about: the
        boundary must be enforced by resolving where the path actually
        points, not by trusting its name.

        Deliberately returns True (no escape) for an already-absolute
        `rel_path` outside repo_root -- confirmed live as a real false
        positive: a sandbox command writing to an explicit external path
        like `/tmp/scratch.txt` (e.g. `echo hello > /tmp/scratch.txt`) is
        NOT a symlink trick, it's an unambiguous target the caller named
        directly. This check exists specifically to catch a RELATIVE,
        in-repo-looking path whose resolution secretly escapes the repo --
        not to answer the separate, broader question of whether agents
        should be allowed to touch arbitrary absolute paths at all (that's
        a different policy decision this method doesn't attempt to make).
        Mislabeling an explicit external target as "SECRET/CONFIDENTIAL"
        would be actively misleading about *why* something was blocked.
        """
        if os.path.isabs(rel_path):
            return True
        try:
            real_repo_root = os.path.realpath(repo_root)
            real_target = os.path.realpath(os.path.join(repo_root, rel_path))
        except OSError:
            return False
        return real_target == real_repo_root or real_target.startswith(real_repo_root + os.sep)

    def classify_on_disk(self, repo_root: str, rel_path: str) -> PathDecision:
        """Like classify_path, but additionally checks the path doesn't
        resolve (via symlink or otherwise) outside repo_root. This is the
        check any caller that's about to actually READ file content from
        disk should use -- classify_path alone is pure string matching and
        has no way to know about symlink escapes."""
        decision = self.classify_path(rel_path)
        if not decision.allowed:
            return decision
        if not self.resolves_within_repo(repo_root, rel_path):
            return PathDecision(
                path=rel_path, classification=Classification.SECRET, allowed=False,
                matched_pattern="<resolves outside repository root>",
            )
        # A link can stay INSIDE the repo and still point at a protected file:
        # `app/alias.txt -> ../secrets/prod.txt` has an innocent name and
        # resolves within the repo, so the two checks above both pass. Judge
        # the RESOLVED location too (this also covers symlinked directories
        # and chains of links, which realpath fully resolves).
        try:
            real_root = os.path.realpath(repo_root)
            resolved_rel = os.path.relpath(
                os.path.realpath(os.path.join(repo_root, rel_path)), real_root
            ).replace(os.sep, "/")
        except (OSError, ValueError):
            return PathDecision(
                path=rel_path, classification=Classification.SECRET, allowed=False,
                matched_pattern="<could not be resolved safely>",
            )
        if resolved_rel != rel_path.replace(os.sep, "/"):
            target = self.classify_path(resolved_rel)
            if not target.allowed:
                return PathDecision(
                    path=rel_path, classification=target.classification, allowed=False,
                    matched_pattern=f"<resolves to protected path {resolved_rel} ({target.matched_pattern})>",
                )
        return decision

    def filter_paths(self, rel_paths: list[str]) -> tuple[list[str], list[PathDecision]]:
        """Split a list of candidate context paths into (allowed, blocked_decisions).

        Pure filename-pattern classification -- does NOT check symlink
        escapes, since that requires filesystem access via a repo_root.
        Use filter_paths_on_disk when the paths correspond to real files
        about to be read.
        """
        allowed: list[str] = []
        blocked: list[PathDecision] = []
        for p in rel_paths:
            decision = self.classify_path(p)
            if decision.allowed:
                allowed.append(p)
            else:
                blocked.append(decision)
        return allowed, blocked

    def filter_paths_on_disk(self, repo_root: str, rel_paths: list[str]) -> tuple[list[str], list[PathDecision]]:
        """Same as filter_paths, but also blocks paths that resolve outside
        repo_root (symlink escapes) -- the check every real scan should use."""
        allowed: list[str] = []
        blocked: list[PathDecision] = []
        for p in rel_paths:
            decision = self.classify_on_disk(repo_root, p)
            if decision.allowed:
                allowed.append(p)
            else:
                blocked.append(decision)
        return allowed, blocked

    def scan_content_for_secrets(
        self, file_path: str, content: str, only_lines: set[int] | None = None,
    ) -> list[SecretFinding]:
        findings: list[SecretFinding] = []
        lines = content.splitlines()
        code_file = _is_code_path(file_path)
        for lineno, line in enumerate(lines, start=1):
            if only_lines is not None and lineno not in only_lines:
                continue                      # not added by this change
            for name, pattern in _SECRET_PATTERNS:
                if name in _ASSIGNMENT_NAMES:
                    match = _assignment_match(name, line, code_file)
                else:
                    match = pattern.search(line)
                    if match and not _validated(name, match):
                        match = None
                if match:
                    findings.append(
                        SecretFinding(
                            file=file_path, pattern_name=name, lineno=lineno,
                            excerpt=self._redact_line(line, match),
                        )
                    )
        return findings

    @staticmethod
    def _redact_line(line: str, match: re.Match) -> str:
        start, end = match.span()
        return line[:start] + REDACTED_TOKEN + line[end:]

    def redact_content(self, content: str, path: str | None = None) -> tuple[str, int]:
        """Return (redacted_content, num_redactions) — for allowed files that
        may still contain an inline secret CodeFence should strip before the
        agent (or an external reviewer) ever sees it.

        Single-line secrets are replaced in place. A PEM private key is
        redacted as a whole BEGIN..END block, not just its header line.

        `path`, when given, lets `key = value` redaction be precise for code files (a quoted literal is a
        secret; `password = request.form[...]` is code the agent needs to read). With no path the broad
        patterns apply: strip too much rather than too little.
        """
        code_file = _is_code_path(path)
        redactions = 0
        out_lines: list[str] = []
        in_pem = False
        for line in content.splitlines(keepends=True):
            newline = ""
            if line.endswith("\n"):
                newline = "\n"
                line = line[:-1]

            if in_pem:
                end = _PEM_END_RE.search(line)
                if end:
                    line = REDACTED_TOKEN + line[end.end():]      # END marker closes the block
                    in_pem = False
                elif _PEM_BODY_LINE_RE.fullmatch(line):
                    line = REDACTED_TOKEN                          # key material
                else:
                    in_pem = False                                 # no END marker, and this isn't key material

            if not in_pem:
                # A whole key on one line (e.g. "\\n"-escaped inside a string literal)
                line, n = _PEM_ONE_LINE_RE.subn(REDACTED_TOKEN, line)
                redactions += n
                begin = _PEM_BEGIN_RE.search(line)
                if begin:                                          # header with the body on following lines
                    line = line[:begin.start()] + REDACTED_TOKEN
                    redactions += 1
                    in_pem = True
                for name, pattern in _SECRET_PATTERNS:
                    if name in _ASSIGNMENT_NAMES and code_file:
                        quoted = _ASSIGN_QUOTED[name]
                        line, n = quoted.subn(lambda m: m.group(0) if _is_placeholder(m.group("v")) else REDACTED_TOKEN, line)
                    elif name in _ASSIGNMENT_NAMES:
                        # Unknown / config-style file: the broad pattern PLUS the precise literal matcher, which
                        # also covers forms the broad one cannot (an annotated literal: `password: str = 'x'`).
                        line, n1 = pattern.subn(REDACTED_TOKEN, line)
                        line, n2 = _ASSIGN_QUOTED[name].subn(lambda m: m.group(0) if _is_placeholder(m.group("v")) else REDACTED_TOKEN, line)
                        n = n1 + n2
                    elif name in ("jwt", "url_with_password"):
                        def _redact_if_valid(m: "re.Match[str]", nm: str = name) -> str:
                            return REDACTED_TOKEN if _validated(nm, m) else m.group(0)

                        line, n = pattern.subn(_redact_if_valid, line)
                    else:
                        line, n = pattern.subn(REDACTED_TOKEN, line)
                    redactions += n
            out_lines.append(line + newline)
        return "".join(out_lines), redactions

    def safe_read(self, repo_root: str, rel_path: str) -> tuple[str | None, PathDecision, list[SecretFinding]]:
        """The single call-site a Context Manager should use to read a file
        for agent context. Never returns content for a blocked path. Content
        that IS returned has inline secrets redacted."""
        decision = self.classify_on_disk(repo_root, rel_path)
        if not decision.allowed:
            return None, decision, []

        from codefence import safeio

        raw, _problem = safeio.read_text(os.path.join(repo_root, rel_path))
        if raw is None:                       # special file, too large, unreadable: never block on it
            return None, decision, []

        findings = self.scan_content_for_secrets(rel_path, raw)
        redacted, _ = self.redact_content(raw, path=rel_path)
        return redacted, decision, findings


# Extra shapes that only make sense in a COMMAND LINE or URL (never in code, where
# they would over-redact): HTTP auth headers, basic-auth credentials, and
# secret-looking query/flag parameters.
_AUDIT_EXTRA_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic|token|digest)\s+)[^\s'\"]+"),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)"),
    re.compile(r"(?i)\b((?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|passwd|password|pwd)=)[^&\s'\"]+"),
    re.compile(r"(?i)(\s(?:-u|--user|--password|--token)[ =])[^\s'\"]+"),
]


def redact_for_audit(text: str, boundary: "ConfidentialityBoundary | None" = None) -> str:
    """Redact a command / URL / target before it is persisted to the audit log.
    The audit DB is a local file that outlives the command; it must not become a
    store of the very secrets CodeFence exists to keep out of reach."""
    if not isinstance(text, str):
        return text
    b = boundary or ConfidentialityBoundary(block_patterns=[])
    out, _ = b.redact_content(text)
    for pattern in _AUDIT_EXTRA_PATTERNS:
        out = pattern.sub(lambda m: m.group(1) + REDACTED_TOKEN + (m.group(2) if m.lastindex and m.lastindex >= 2 else ""), out)
    return out
