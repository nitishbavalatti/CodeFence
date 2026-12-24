"""
File names are BYTES on Linux. Anything that reads them through text decoding
loses or crashes on some of them:

  * `subprocess.run(text=True)` applies universal-newline translation, so a
    path containing `\\r` was silently rewritten to a name that does not exist
    and the file was never scanned (a planted AWS key -> APPROVE);
  * the same call decodes strictly, so a name that is not valid UTF-8 raised
    UnicodeDecodeError and crashed the WHOLE scan.

Found by the third re-audit while testing terminal-escape injection.
"""

import json
import os
import subprocess

import pytest
from click.testing import CliRunner

from codefence.ci_integration import render_pr_comment_markdown
from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.git_integration import build_llm_safe_patch, get_diff
from codefence.pipeline import run_validation
from codefence.sarif import build_sarif, write_sarif

SECRET_LINE = "KEY = 'AKIAIOSFODNN7EXAMPLE'\n"

NAMES = [
    os.fsdecode(b"cr\rfake.py"),
    os.fsdecode(b"crlf\r\nfake.py"),
    os.fsdecode(b"bad\xffname.py"),                  # not valid UTF-8
    os.fsdecode(b"caf\xe9.py"),                      # Latin-1 'e acute' (valid on disk, invalid UTF-8)
    os.fsdecode(b"\xff\xfe.py"),
    os.fsdecode(b"mix\xc3\xa9\xffed.py"),            # valid + invalid UTF-8 in one name
    "plain.py",
]


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "ok.py").write_text("x = 1\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def _write(root, name, content=SECRET_LINE):
    with open(os.path.join(os.fsencode(str(root)), os.fsencode(name)), "w") as fh:
        fh.write(content)


def _scan(root, **kw):
    return run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False, **kw)


@pytest.mark.parametrize("name", NAMES)
def test_a_secret_in_an_oddly_named_untracked_file_is_found(repo, name):
    _write(repo, name)
    res = _scan(repo)
    assert res.decision == "REJECT", name
    assert [f["file"] for f in res.findings["rule_findings"] if f["rule_id"] == "CF001"] == [name]


@pytest.mark.parametrize("name", NAMES)
def test_a_modified_tracked_file_with_such_a_name_is_found_too(repo, name):
    _write(repo, name, "x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "add")
    _write(repo, name, "x = 1\n" + SECRET_LINE)
    res = _scan(repo)
    assert res.decision == "REJECT" and any(f["file"] == name for f in res.findings["rule_findings"] if f["rule_id"] == "CF001")


@pytest.mark.parametrize("name", NAMES)
def test_diff_paths_round_trip_byte_exactly(repo, name):
    _write(repo, name)
    paths = [f.path for f in get_diff(str(repo)).files]
    assert paths == [name]
    assert os.path.exists(os.path.join(os.fsencode(str(repo)), os.fsencode(paths[0])))       # the path names a real file


@pytest.mark.parametrize("name", NAMES)
def test_renames_deletes_and_staged_files_with_such_names(repo, name):
    _write(repo, name, "x = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "add")
    os.rename(os.path.join(os.fsencode(str(repo)), os.fsencode(name)), os.path.join(os.fsencode(str(repo)), os.fsencode("renamed_" + name)))
    _git(repo, "add", "-A")
    d = get_diff(str(repo))
    kinds = {f.change_type: f for f in d.files}
    assert "renamed" in kinds and kinds["renamed"].path == "renamed_" + name and kinds["renamed"].old_path == name


@pytest.mark.parametrize("name", NAMES)
def test_every_output_channel_survives_and_stays_safe(repo, name, tmp_path):
    _write(repo, name)
    res = _scan(repo)
    text = res.render_text()
    assert "REJECT" in text and not any(ord(c) < 32 and c not in "\n\t" for c in text) and not any(0xD800 <= ord(c) <= 0xDFFF for c in text)
    md = render_pr_comment_markdown(res)
    assert not any(ord(c) < 32 and c not in "\n" for c in md) and not any(0xD800 <= ord(c) <= 0xDFFF for c in md)
    payload = json.dumps(res.to_dict())
    json.loads(payload)
    out = tmp_path / "o.sarif"
    write_sarif(str(out), res)
    doc = json.loads(out.read_text())
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in doc["runs"][0]["results"]]
    assert uris and all(u.isascii() and " " not in u for u in uris)


@pytest.mark.parametrize("name", NAMES)
def test_cli_scan_json_sarif_ci_report_do_not_crash(repo, name, tmp_path):
    _write(repo, name)
    sarif = tmp_path / "s.sarif"
    for args in (["scan"], ["scan", "--json"], ["scan", "--sarif", str(sarif)], ["ci"], ["report"], ["status"]):
        r = CliRunner().invoke(main, [*args, "--path", str(repo)])
        assert r.exception is None or isinstance(r.exception, SystemExit), (args, repr(r.exception))
    assert json.loads(sarif.read_text())["runs"][0]["results"]


@pytest.mark.parametrize("name", NAMES)
def test_audit_log_and_permission_hooks_accept_such_names(repo, name):
    from codefence.audit import get_audit_log
    for sub in ("check-read", "check-write"):
        r = subprocess.run(["python", "-c", "from codefence.cli import main; main()", sub, os.fsencode(name), "--path", str(repo)],
                           capture_output=True)
        assert r.returncode in (0, 1, 2) and b"Traceback" not in r.stderr, (sub, r.stderr[-300:])
    assert get_audit_log(CodeFenceConfig.load(str(repo))).all_events() is not None


@pytest.mark.parametrize("name", NAMES)
def test_llm_safe_patch_handles_such_names_without_leaking(repo, name):
    from codefence.confidentiality import ConfidentialityBoundary
    _write(repo, name)
    patch, withheld = build_llm_safe_patch(str(repo), "HEAD", get_diff(str(repo)), ConfidentialityBoundary(block_patterns=[]))
    assert "AKIAIOSFODNN7EXAMPLE" not in patch and "REDACTED" in patch


def test_non_utf8_content_in_tests_output_does_not_crash_the_test_engine(repo):
    (repo / "tests").mkdir()
    (repo / "tests" / "test_bytes.py").write_bytes(b"def test_x():\n    print(b'\\xff'.decode('latin-1'))\n    import sys\n    sys.stdout.buffer.write(b'\\xff\\xfe bad bytes\\n')\n    assert False\n")
    res = _scan(repo)
    assert res.decision in ("REJECT", "REVISE", "APPROVE")


def test_plain_ascii_scans_are_unchanged(repo):
    (repo / "app" / "new_auth.py").write_text("class A:\n    pass\n")
    assert _scan(repo).decision == "APPROVE"
