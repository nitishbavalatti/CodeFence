"""
Environment robustness, found by the sixth re-audit's black-box integration probes.

* Non-UTF-8 terminals / locales (Windows legacy consoles, `LANG=C`, CI with PYTHONIOENCODING):
  CodeFence's OWN report text contains characters such as an em dash and emoji, so printing the
  verdict crashed with UnicodeEncodeError; and a non-ASCII file name was decoded as UTF-8 while
  Python's filesystem encoding was ASCII, so opening it crashed.
* Config files an agent can write (`.codefence/*.yaml`): a UTF-16 or otherwise non-UTF-8 file
  raised UnicodeDecodeError, which only `OSError` was caught for -- one malformed file took down
  every command, including the live permission hooks.
* `.codefence` existing as a FILE crashed `cf init` with a traceback.
* A missing bandit made the Python security scan silently not run while the verdict looked clean.
"""

import json
import os
import subprocess
import sys

import pytest
from click.testing import CliRunner

from codefence import safeio
from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.pipeline import run_validation

DUP = "class NewAuthService:\n    def logout(self):\n        return True\n"
LEAK = "KEY = 'AKIAIOSFODNN7EXAMPLE'\n"


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "add", "-f", ".codefence/policy.yaml")
    _git(root, "commit", "-qm", "base")
    return root


def _run_cf(repo, *args, env=None):
    e = {**os.environ, "CODEFENCE_CACHE_DIR": str(repo.parent / "cache"), **(env or {})}
    return subprocess.run([sys.executable, "-c", "from codefence.cli import main; main()", *args], cwd=repo, env=e, capture_output=True)


def _text(proc):
    return proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")


# ------------------------------------------------------------------ locale / terminal encoding

ENCODINGS = ["ascii", "latin-1", "cp437", "cp1252", "cp850"]


@pytest.mark.parametrize("enc", ENCODINGS)
def test_the_verdict_prints_on_a_terminal_that_cannot_encode_our_own_symbols(repo, enc):
    (repo / "app" / "café_new.py").write_text(DUP)
    r = _run_cf(repo, "scan", env={"PYTHONIOENCODING": enc})
    assert r.returncode == 2 and b"Traceback" not in r.stderr, _text(r)[-400:]
    assert b"CF005" in r.stdout


@pytest.mark.parametrize("enc", ENCODINGS)
def test_json_output_is_valid_under_any_terminal_encoding(repo, enc):
    (repo / "app" / "café_new.py").write_text(DUP)
    r = _run_cf(repo, "scan", "--json", env={"PYTHONIOENCODING": enc})
    assert b"Traceback" not in r.stderr, _text(r)[-400:]
    assert json.loads(r.stdout.decode("ascii", "replace"))["decision"] == "REVISE"


def test_a_non_ascii_file_name_is_really_scanned_when_the_filesystem_encoding_is_ascii(repo):
    """git prints the name as UTF-8 bytes; Python's fs encoding is ASCII. The name must round-trip
    (os.fsdecode) so the file is opened and scanned -- not crash, and not be silently skipped."""
    (repo / "app" / "naïve_日本.py").write_text(LEAK)
    env = {"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0", "PYTHONIOENCODING": "utf-8"}
    r = _run_cf(repo, "scan", env=env)
    assert b"Traceback" not in r.stderr, _text(r)[-600:]
    assert r.returncode == 1 and b"CF001" in r.stdout, _text(r)[-600:]


def test_the_same_file_name_works_in_a_normal_utf8_environment(repo):
    (repo / "app" / "naïve_日本.py").write_text(LEAK)
    r = _run_cf(repo, "scan", env={"PYTHONUTF8": "1"})
    assert r.returncode == 1 and b"CF001" in r.stdout


def test_the_hook_binaries_also_survive_a_narrow_terminal(repo):
    for sub, arg in (("check-read", ".env"), ("check-command", "cat .env")):
        r = _run_cf(repo, sub, arg, env={"PYTHONIOENCODING": "ascii"})
        assert r.returncode == 1 and b"Traceback" not in r.stderr, _text(r)


# ------------------------------------------------------------------ agent-writable config files

POLICY_MARK = "network:\n  allowed_domains: []\n  blocked_domains: []\n  resolve_dns: false\n"


def _policy_text(repo):
    text = (repo / ".codefence" / "policy.yaml").read_text()
    import re
    return re.sub(r"(?m)^network:\n(?:[ \t]+.*\n)+", POLICY_MARK, text)


def _commit_policy(repo, data: bytes):
    (repo / ".codefence" / "policy.yaml").write_bytes(data)
    _git(repo, "add", "-f", ".codefence/policy.yaml")
    _git(repo, "commit", "-qm", "policy", "--allow-empty")


def _variants(text):
    return {
        "utf8-bom": b"\xef\xbb\xbf" + text.encode(),
        "crlf": text.replace("\n", "\r\n").encode(),
        "utf16-le-bom": text.encode("utf-16"),
        "utf16-be-bom": b"\xfe\xff" + text.encode("utf-16-be"),
        "latin1-comment": ("# café\n" + text).encode("latin-1"),
    }


@pytest.mark.parametrize("kind", list(_variants("x")))
def test_a_policy_in_a_valid_alternative_encoding_is_read_correctly(repo, kind):
    text = _policy_text(repo)
    _commit_policy(repo, _variants(text)[kind])
    cfg = CodeFenceConfig.load(str(repo))
    assert cfg.get("network.resolve_dns") is False, kind          # the value in the file was really applied
    assert run_validation(cfg, run_llm_review=False).decision == "APPROVE"


@pytest.mark.parametrize("kind", ["nul-bytes", "binary-garbage"])
def test_a_corrupt_policy_is_refused_cleanly_never_a_crash(repo, kind):
    text = _policy_text(repo)
    data = {"nul-bytes": text.encode() + b"\x00\x00", "binary-garbage": bytes(range(256)) * 2}[kind]
    _commit_policy(repo, data)
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)      # must not raise
    assert res.decision == "REJECT" and "policy" in " ".join(res.reasons).lower()


def test_invalid_utf8_that_still_parses_is_just_a_policy_with_an_odd_key_not_a_crash(repo):
    """Decoded leniently (U+FFFD), `\xff\xfe\xfd: 1` is a valid mapping entry: an unknown key."""
    _commit_policy(repo, b"\xff\xfe\xfd: 1\n" + _policy_text(repo).encode())
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)      # must not raise
    assert res.decision in ("APPROVE", "REJECT")


@pytest.mark.parametrize("kind", ["nul-bytes", "binary-garbage", "utf16-le-bom"])
def test_a_malformed_working_tree_policy_cannot_crash_any_command(repo, kind):
    text = _policy_text(repo)
    data = {"nul-bytes": text.encode() + b"\x00", "binary-garbage": bytes(range(256)), "utf16-le-bom": text.encode("utf-16")}[kind]
    (repo / ".codefence" / "policy.yaml").write_bytes(data)
    for args in (["scan"], ["scan", "--trust-working-tree-policy"], ["status"], ["check-read", ".env"], ["check-command", "ls"], ["rules"]):
        r = _run_cf(repo, *args)
        assert b"Traceback" not in r.stderr, (kind, args, _text(r)[-400:])


def _exceptions(repo, data: bytes):
    (repo / ".codefence" / "exceptions.yaml").write_bytes(data)
    _git(repo, "add", "-f", ".codefence/exceptions.yaml")
    _git(repo, "commit", "-qm", "exceptions")


EXC = "exceptions:\n  - rule: CF013\n    path: data/model.bin\n    reason: model weights, reviewed\n"


@pytest.mark.parametrize("kind", ["utf8-bom", "crlf", "utf16-le-bom", "utf16-be-bom"])
def test_accepted_risk_exceptions_in_alternative_encodings_are_honoured(repo, monkeypatch, kind):
    monkeypatch.setattr(safeio, "MAX_FILE_BYTES", 5_000)
    _exceptions(repo, _variants(EXC)[kind])
    (repo / "data").mkdir()
    (repo / "data" / "model.bin").write_bytes(b"\0" * 6_000)
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert res.decision == "APPROVE" and [f["rule_id"] for f in res.findings["suppressed_findings"]] == ["CF013"], kind


@pytest.mark.parametrize("kind", ["nul-bytes", "binary-garbage"])
def test_corrupt_exceptions_never_crash_and_suppress_nothing(repo, monkeypatch, kind):
    monkeypatch.setattr(safeio, "MAX_FILE_BYTES", 5_000)
    _exceptions(repo, {"nul-bytes": EXC.encode() + b"\x00", "binary-garbage": bytes(range(256))}[kind])
    (repo / "data").mkdir()
    (repo / "data" / "model.bin").write_bytes(b"\0" * 6_000)
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert res.decision == "REVISE" and "CF013" in [f["rule_id"] for f in res.findings["rule_findings"]]


# ------------------------------------------------------------------ cf init edge cases

def test_init_when_dot_codefence_is_a_file_gives_a_clean_error(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    _git(root, "init", "-q")
    (root / ".codefence").write_text("i am a file")
    res = CliRunner().invoke(main, ["init", "--path", str(root)])
    assert res.exit_code != 0 and (res.exception is None or isinstance(res.exception, SystemExit)), repr(res.exception)
    assert ".codefence" in res.output


def test_scan_when_dot_codefence_is_a_file_does_not_crash(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    _git(root, "init", "-q")
    (root / "a.py").write_text("x = 1\n")
    (root / ".codefence").write_text("i am a file")
    res = CliRunner().invoke(main, ["scan", "--path", str(root)])
    assert res.exception is None or isinstance(res.exception, SystemExit), repr(res.exception)


# ------------------------------------------------------------------ a missing scanner must not look clean

def test_a_missing_bandit_is_a_visible_finding_when_python_changed(repo, monkeypatch):
    from codefence import procutil
    monkeypatch.setattr(procutil.shutil, "which", lambda name, *a, **k: None if name == "bandit" else "/usr/bin/" + name)
    (repo / "app" / "ok.py").write_text("def f():\n    return 1\n")
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    msgs = [f["message"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF013"]
    assert res.decision == "REVISE" and any("bandit" in m.lower() for m in msgs), msgs


def test_a_missing_bandit_is_irrelevant_when_no_python_changed(repo, monkeypatch):
    from codefence import procutil
    monkeypatch.setattr(procutil.shutil, "which", lambda name, *a, **k: None if name == "bandit" else "/usr/bin/" + name)
    (repo / "notes.txt").write_text("hello\n")
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert res.decision == "APPROVE" and "CF013" not in [f["rule_id"] for f in res.findings["rule_findings"]]


def test_a_missing_pip_audit_stays_a_visible_note_not_a_verdict(repo, monkeypatch):
    """pip-audit is also 'unavailable' when it simply cannot reach its vulnerability database
    (offline CI), so it must not turn every offline run into REVISE -- but it must be visible."""
    from codefence import procutil
    monkeypatch.setattr(procutil.shutil, "which", lambda name, *a, **k: None if name == "pip-audit" else "/usr/bin/" + name)
    (repo / "requirements.txt").write_text("requests==2.31.0\n")
    res = run_validation(CodeFenceConfig.load(str(repo)), run_llm_review=False)
    assert "skipped" in " ".join(res.reasons).lower() and "CF013" not in [f["rule_id"] for f in res.findings["rule_findings"]]


# ------------------------------------------------------------------ decode_config_bytes unit contract

def test_decode_config_bytes_contract():
    from codefence.yamlutil import decode_config_bytes as d
    assert d(b"a: 1\n") == "a: 1\n"
    assert d(b"\xef\xbb\xbfa: 1\n") == "a: 1\n"                       # UTF-8 BOM removed
    assert d("a: 1\n".encode("utf-16")) == "a: 1\n"                    # UTF-16 LE with BOM
    assert d(b"\xfe\xff" + "a: 1\n".encode("utf-16-be")) == "a: 1\n"   # UTF-16 BE with BOM
    assert d("# café\n".encode("utf-8")) == "# café\n"
    assert d(b"") == ""
    assert "\ufffd" in d(b"\xff\xfd\xfa not utf8")                       # lenient, never raises
    assert isinstance(d(bytes(range(256)) * 3), str)
    assert isinstance(d(b"\xff\xfe\x00"), str)                           # truncated UTF-16: falls back, no exception


@pytest.mark.parametrize("data", [b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00", b"\xef\xbb", b"\xef\xbb\xbf", b"\x00" * 10, b"\xd8\x00\xd8\x00"])
def test_decode_config_bytes_never_raises_on_edge_inputs(data):
    from codefence.yamlutil import decode_config_bytes
    assert isinstance(decode_config_bytes(data), str)
