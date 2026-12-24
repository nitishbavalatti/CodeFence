"""
Property-based (fuzz) tests: generated inputs against the security-critical
functions, asserting INVARIANTS rather than hand-picked cases.

Each property states something that must hold for EVERY input; hypothesis
searches for a counter-example and shrinks it to a minimal one.
"""

import os
import re
import subprocess
import tempfile

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from codefence.ci_integration import _code, _md_safe
from codefence.confidentiality import ConfidentialityBoundary
from codefence.dependencies import parse_requirement_spec
from codefence.network_control import NetworkPolicy, evaluate_network_request
from codefence.pipeline import printable
from codefence.sandbox import Decision, PermissionEngine, _split_command

FAST = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
SLOW = settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture])


# ------------------------------------------------------------------ network

_host_part = st.one_of(
    st.sampled_from(["pypi.org", "github.com", "evil.example", "localhost", "127.0.0.1", "2130706433", "0x7f000001", "[::1]", "169.254.169.254",
                     "a.github.com", "pypi.org.", "PYPI.ORG", "metadata.google.internal", "foo.localhost", "10.0.0.1", "0177.0.0.1"]),
    st.text(alphabet="abcdefABCDEF0123456789.-[]:", min_size=1, max_size=20),
)
_url = st.builds(
    lambda scheme, userinfo, host, port, path: f"{scheme}{userinfo}{host}{port}{path}",
    st.sampled_from(["http://", "https://", "", "//", "file://", "gopher://", "HTTP://", "ftp://"]),
    st.sampled_from(["", "u@", "u:p@", "pypi.org@", "evil.example\\@", "evil.example\\\\@", "x%40"]),
    _host_part,
    st.sampled_from(["", ":80", ":443", ":0", ":65536", ":abc"]),
    st.sampled_from(["", "/", "/x", "?q=1", "#f", "/a b", "\\x", "/\t", "/%2e%2e", "\x00", "\u202e"]),
)
POLICY = NetworkPolicy(allowed_domains=["pypi.org", "*.github.com"])


@FAST
@given(_url)
def test_network_evaluation_never_raises_and_only_allows_a_clean_allowlisted_url(url):
    d = evaluate_network_request(url, POLICY).decision
    assert d in (Decision.ALLOW, Decision.BLOCK, Decision.REVIEW)
    if d == Decision.ALLOW:
        # Independent, deliberately strict oracle: scheme?, host, optional numeric port, optional path -- nothing else.
        assert re.fullmatch(r"(?i)(https?://|//)?(pypi\.org\.?|([a-z0-9-]+\.)+github\.com\.?|github\.com\.?)(:\d{1,5})?([/?#][^\s\x00-\x1f\x7f]*)?", url.strip(" ")), url         # only the AUTHORITY must be clean


@FAST
@given(st.sampled_from(["http://", "https://", ""]), st.sampled_from(["127.0.0.1", "127.1", "2130706433", "0x7f000001", "0177.0.0.1", "[::1]", "[::ffff:127.0.0.1]",
                                                                         "169.254.169.254", "10.1.2.3", "192.168.0.1", "8.8.8.8", "[fd00::1]", "0.0.0.0"]),
       st.sampled_from(["", ":80", ":8080"]), st.sampled_from(["", "/", "/x"]))
def test_any_ip_literal_is_blocked_whatever_the_policy(scheme, ip, port, path):
    allowing_everything = NetworkPolicy(allowed_domains=["*", ip.strip("[]"), "*.*"])
    assert evaluate_network_request(f"{scheme}{ip}{port}{path}", allowing_everything).decision == Decision.BLOCK


# ------------------------------------------------------------------ path classification

_BLOCK = ConfidentialityBoundary(block_patterns=[".env", ".env.*", "secrets/**", "*.pem", "id_rsa*"])


def _mangle(draw, base):
    p = base
    if draw(st.booleans()):
        p = "".join(c.upper() if draw(st.booleans()) else c for c in p)
    prefix = draw(st.sampled_from(["", "./", "app/../", "a/b/../../", ".//", "x/../", "./app/../"]))
    suffix = draw(st.sampled_from(["", ".", " ", "..", ". ", "::$DATA", ":stream"]))
    return prefix + p + suffix


@st.composite
def _protected_path(draw):
    base = draw(st.sampled_from([".env", ".env.local", "secrets/prod.txt", "secrets/a/b.txt", "server.pem", "keys/id_rsa", "id_rsa.pub"]))
    p = _mangle(draw, base)
    if draw(st.booleans()):
        p = p.replace("/", "\\")
    return p


@FAST
@given(_protected_path())
def test_every_spelling_of_a_protected_path_is_blocked(path):
    assert not _BLOCK.classify_path(path).allowed, path


@FAST
@given(st.text(max_size=60))
def test_classification_never_raises_on_arbitrary_text(path):
    d = _BLOCK.classify_path(path)
    assert isinstance(d.allowed, bool)


@FAST
@given(st.sampled_from(["app/a.py", "docs/readme.md", "src/envelope.py", "lib/secretary.txt", "environment.yaml", "app/pem_utils.py"]))
def test_ordinary_paths_are_not_over_blocked(path):
    assert _BLOCK.classify_path(path).allowed, path


# ------------------------------------------------------------------ command line

_TOKENS = st.sampled_from(["ls", "cat", "echo", "grep", "-r", "-n", ".env", "secrets/prod.txt", "app/a.py", ";", "&&", "||", "|", "&", "$(", ")", "`",
                           "'", '"', "\\", ">", "<", "*", "?", "{", "}", ",", "[", "]", "$HOME", "$X", "\n", "~", "/etc/shadow", "..", ".e*", "git", "diff",
                           "show", "-p", "find", ".", "-delete", "-exec", "rm", "curl", "http://127.0.0.1/", "x",
                           "type", "cmd", "/c", "powershell", "-c", "bash", "sudo", "env", "secrets\\prod.txt", ".env.", ".env ", ".env::$DATA",
                           "Get-Content", "del", "copy", "C:\\repo\\.env", "SECRETS/PROD.TXT", "timeout", "5", "xargs", "FOO=bar"])
_cmd = st.lists(_TOKENS, min_size=0, max_size=12).map(lambda ts: " ".join(ts))
_TMP = tempfile.mkdtemp(prefix="cf-fuzz-")
os.makedirs(os.path.join(_TMP, "app"), exist_ok=True)
os.makedirs(os.path.join(_TMP, "secrets"), exist_ok=True)
for _f, _c in ((".env", "T=1\n"), ("secrets/prod.txt", "x\n"), ("app/a.py", "x=1\n")):
    with open(os.path.join(_TMP, _f), "w") as _fh:
        _fh.write(_c)
_ENGINE = PermissionEngine(protected_read_boundary=_BLOCK, repo_root=_TMP)


@FAST
@given(_cmd)
def test_command_evaluation_never_raises(cmd):
    assert _ENGINE.evaluate_command(cmd).decision in (Decision.ALLOW, Decision.BLOCK, Decision.REVIEW)
    _split_command(cmd)


@FAST
@given(_cmd)
def test_an_allowed_command_never_names_a_protected_file(cmd):
    if _ENGINE.evaluate_command(cmd).decision != Decision.ALLOW:
        return
    # Judge only commands that READ or WRITE file content. `ls .env` / `echo .env` merely name it.
    from codefence.sandbox import _FILE_READING_COMMANDS, _FILE_WRITE_OR_DELETE_COMMANDS, _command_key, _tokenize
    segments, _ = _split_command(cmd)
    for seg in segments or []:
        for tokens in _tokenize(seg):
            if _command_key(tokens[0]) in (_FILE_READING_COMMANDS | _FILE_WRITE_OR_DELETE_COMMANDS):
                protected = [t for t in tokens[1:] if not t.startswith("-") and not _BLOCK.classify_path(t).allowed]
                assert not protected, (cmd, seg, protected)
    assert "$(" not in cmd and "`" not in cmd and "<(" not in cmd and "$X" not in cmd and "$HOME" not in cmd, cmd


@FAST
@given(_cmd)
def test_an_allowed_command_contains_no_unquoted_chaining_operator_to_an_unlisted_program(cmd):
    if _ENGINE.evaluate_command(cmd).decision != Decision.ALLOW:
        return
    segments, opaque = _split_command(cmd)
    assert segments is not None and not opaque
    for seg in segments:
        first = seg.split()[0] if seg.split() else ""
        assert first in {"ls", "cat", "echo", "grep", "pytest", "python", "git", "find", "head", "tail", "wc", "black", "ruff", "mypy", "flake8", "pip",
                         "python3", "pwd", "which", "env", "true"} or first.startswith(("python", "pytest")), (cmd, seg)


# ------------------------------------------------------------------ requirement specs

_spec_chars = st.text(alphabet=st.characters(min_codepoint=0, max_codepoint=0x2FF), max_size=40)


@FAST
@given(st.one_of(_spec_chars, st.builds(lambda a, b: a + b, st.sampled_from(["requests", "flask==", "x[", "a;", "a @ ", "-e ", "./", "git+"]), _spec_chars)))
def test_requirement_parsing_never_raises_and_accepted_specs_are_plain(spec):
    r = parse_requirement_spec(spec)
    if r.error is None:
        assert r.name and re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", r.name)
        assert spec.isascii() and not re.search(r"[\x00-\x1f\x7f/\\@$`&|]|://", spec.partition(";")[0]), spec
        assert not spec.lstrip().startswith("-")


# ------------------------------------------------------------------ output safety

@FAST
@given(st.text(max_size=300))
def test_printable_output_has_no_control_characters(text):
    out = printable(text)
    assert not any((ord(c) < 32 and c not in "\n\t") or 0x7F <= ord(c) <= 0x9F or c.isprintable() is False and c not in "\n\t" for c in out)


@FAST
@given(st.text(max_size=300))
def test_markdown_neutralisation_leaves_nothing_active(text):
    out = _md_safe(text)
    assert "\n" not in out and "\r" not in out and not re.search(r"<[A-Za-z/!]", out)
    assert not re.search(r"@(?!\u200b)\S", out) and "://" not in out
    code = _code(text)
    assert "\n" not in code and code.startswith("`") and code.endswith("`")


# ------------------------------------------------------------------ redaction

_SECRETS = ["AKIAIOSFODNN7EXAMPLE", "sk_" "live_ABCDEFGHIJKLMNOPQRSTUVWX", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"]
_PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n-----END RSA PRIVATE KEY-----"


@FAST
@given(st.text(alphabet="abc \n\t=:\"'#/_-.", max_size=60), st.sampled_from(_SECRETS + [_PEM]), st.text(alphabet="abc \n\t=:\"'#/_-.", max_size=60),
       st.sampled_from(["", "+", "- ", "  ", "# ", "x = '", "> "]))
def test_redaction_removes_a_planted_secret_wherever_it_sits(pre, secret, post, prefix):
    text = pre + prefix + secret + post
    out, n = ConfidentialityBoundary(block_patterns=[]).redact_content(text)
    needle = "MIIEowIBAAKCAQEA" if "PRIVATE KEY" in secret else secret
    assert needle not in out and n >= 1
    again, _ = ConfidentialityBoundary(block_patterns=[]).redact_content(out)
    assert again == out                                                         # idempotent


# ------------------------------------------------------------------ real repository: any file name

_name_bytes = st.binary(min_size=1, max_size=16).filter(lambda b: b"/" not in b and b"\x00" not in b and b not in (b".", b"..") and b != b".git")


@SLOW
@given(_name_bytes)
def test_a_secret_in_a_file_with_ANY_name_is_found_and_the_scan_never_crashes(raw_name):
    from codefence.config import CodeFenceConfig
    from codefence.git_integration import get_diff
    from codefence.pipeline import run_validation

    with tempfile.TemporaryDirectory(prefix="cf-fuzz-repo-") as root:
        subprocess.run(["git", "init", "-q", root], check=True)
        CodeFenceConfig.load(root).write_default()
        with open(os.path.join(os.fsencode(root), b"ok.py"), "w") as fh:
            fh.write("x = 1\n")
        subprocess.run(["git", "-C", root, "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", root, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "b"], check=True, capture_output=True)
        try:
            with open(os.path.join(os.fsencode(root), raw_name), "w") as fh:
                fh.write("KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
        except OSError:
            return                                                              # the filesystem refused this name
        name = os.fsdecode(raw_name)
        if name.startswith(".codefence") or name == ".gitignore":
            return
        paths = [f.path for f in get_diff(root).files]
        assert name in paths, (raw_name, paths)
        assert os.path.exists(os.path.join(os.fsencode(root), os.fsencode(name)))
        res = run_validation(CodeFenceConfig.load(root), run_llm_review=False)
        assert res.decision == "REJECT", (raw_name, res.decision)
        text = res.render_text()
        assert "AKIAIOSFODNN7EXAMPLE" not in text


@FAST
@given(_cmd, st.sampled_from(["bash -c", "sh -c", "cmd /c", "powershell -c", "sudo", "env X=1", "timeout 5", "nohup", "env -i", "time"]))
def test_wrapping_a_command_never_makes_it_more_permitted(cmd, wrapper):
    base = _ENGINE.evaluate_command(cmd).decision
    wrapped = _ENGINE.evaluate_command(f"{wrapper} {cmd}").decision
    if base == Decision.BLOCK:
        assert wrapped == Decision.BLOCK, (wrapper, cmd)          # a wrapper cannot launder a blocked command
