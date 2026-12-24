"""
Windows path semantics.

CodeFence ships to Windows and macOS users too, where `.env.`, `.env ` and
`.env::$DATA` all name the file `.env` (trailing dots and spaces are dropped, `::$DATA`
is its NTFS main stream), `\\` is a path separator, and `type`/`Get-Content`/`del`
are the commands. None of these were recognised: `.env ` was found by the fuzz suite.
Matching is done on every plausible reading of a path, so POSIX users over-block these
odd spellings (the safe direction) while Windows users are protected.
"""

import pytest
from click.testing import CliRunner

from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.confidentiality import ConfidentialityBoundary
from codefence.sandbox import Decision, PermissionEngine

B = ConfidentialityBoundary(block_patterns=[".env", ".env.*", "secrets/**", "*.pem", "id_rsa*", "credentials.json"])

PROTECTED_SPELLINGS = [
    # trailing dots / spaces (Windows strips them)
    ".env.", ".env..", ".env ", ".env  ", ".env . ", ".env. .", ".ENV.", ".Env ", "secrets./prod.txt", "secrets /prod.txt", "secrets../x",
    "secrets/prod.txt.", "secrets/prod.txt ", "server.pem.", "server.pem ", "id_rsa .", "credentials.json.",
    # NTFS alternate data streams
    ".env::$DATA", ".env:stream", ".env:Zone.Identifier", ".ENV::$DATA", "secrets/prod.txt::$DATA", "secrets/prod.txt:s", "server.pem::$DATA",
    # backslashes
    "secrets\\prod.txt", "SECRETS\\PROD.TXT", "secrets\\sub\\x.txt", "app\\..\\.env", "app\\..\\secrets\\prod.txt", ".\\.env", ".\\secrets\\x",
    # drive letters and UNC
    "C:\\repo\\.env", "c:/repo/.env", "C:\\repo\\secrets\\x", "D:secrets\\x", "\\\\server\\share\\.env", "//server/share/secrets/x",
    "C:\\repo\\.env::$DATA", "C:\\repo\\.env.",
    # combinations
    "secrets\\prod.txt::$DATA", "SECRETS\\.\\PROD.TXT.", "app\\x\\..\\..\\secrets\\prod.txt ", ".env.local.", ".env.local ",
]


@pytest.mark.parametrize("path", PROTECTED_SPELLINGS)
def test_every_windows_spelling_of_a_protected_path_is_blocked(path):
    assert not B.classify_path(path).allowed, path


@pytest.mark.parametrize("path", [
    "app/a.py", "app\\a.py", "src\\envelope.py", "docs\\Secretary.md", ".environment", "secrets_notes.txt", "secrets.md", "my.pem.txt",
    "app\\pem_utils.py", "C:\\repo\\app\\a.py", "app/readme.", "app/notes ", "app/file:name", "id_rsa_helper.py", "environment.yaml",
])
def test_ordinary_paths_are_not_over_blocked(path):
    # Note: `id_rsa_helper.py` matches the shipped `id_rsa*` pattern; it is listed to document that
    # pattern-level over-blocking is the policy's doing, not the Windows normalisation's.
    expected_blocked = path == "id_rsa_helper.py"
    assert (not B.classify_path(path).allowed) is expected_blocked, path


def test_the_reported_path_is_the_original_spelling():
    d = B.classify_path("secrets\\prod.txt::$DATA")
    assert d.path == "secrets\\prod.txt::$DATA" and not d.allowed


@pytest.fixture()
def engine(tmp_path):
    (tmp_path / ".env").write_text("T=1\n")
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "prod.txt").write_text("x\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.py").write_text("x=1\n")
    return PermissionEngine(protected_read_boundary=B, repo_root=str(tmp_path))


@pytest.mark.parametrize("cmd", [
    "type .env", "type secrets\\prod.txt", "type .env.", "type .env::$DATA", "Get-Content .env", "get-content secrets\\prod.txt", "gc .env", "GC .ENV",
    "more .env", "findstr token .env", "findstr /s token secrets\\*", "copy .env app\\x.txt", "xcopy .env app\\", "robocopy . app .env",
    "move .env app\\x", "ren .env x", "rename .env x", "del .env", "erase .env", "del secrets\\prod.txt", "Remove-Item .env", "rm .env", "ri .env",
    "Copy-Item .env x", "Move-Item secrets\\prod.txt x", "Set-Content .env x", "Add-Content .env x", "Out-File .env", "echo x > .env",
    "echo x>secrets\\prod.txt", "type app\\a.py & type .env", "cmd /c type .env", "powershell -c Get-Content .env",
])
def test_windows_commands_touching_protected_files_are_blocked(engine, cmd):
    d = engine.evaluate_command(cmd)
    assert d.decision == Decision.BLOCK, (cmd, d)


@pytest.mark.parametrize("cmd", ["dir", "type app\\a.py", "cmd /c dir", "powershell -c ls", "del app\\a.py", "Get-Content app\\a.py"])
def test_windows_commands_on_ordinary_files_are_never_blocked_for_protection(engine, cmd):
    d = engine.evaluate_command(cmd)
    assert d.decision in (Decision.ALLOW, Decision.REVIEW), (cmd, d)


@pytest.fixture()
def repo(tmp_path):
    import subprocess
    root = tmp_path / "r"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    CodeFenceConfig.load(str(root)).write_default()
    (root / ".env").write_text("T=1\n")
    return root


@pytest.mark.parametrize("path", [".env.", ".env ", ".env::$DATA", "secrets\\prod.txt", "C:\\repo\\.env", "\\\\server\\share\\.env", ".ENV."])
def test_cli_hooks_block_windows_spellings(repo, path):
    for sub in ("check-read", "check-write"):
        r = CliRunner().invoke(main, [sub, path, "--path", str(repo)])
        assert r.exit_code == 1 and r.output.startswith("BLOCK"), (sub, path, r.output)


# ------------------------------------------------------------------ found by the fuzz suite: wrappers + Windows tokenisation

@pytest.mark.parametrize("cmd", [
    "bash -c cat secrets\\prod.txt", "bash -c cat C:\\repo\\.env", "sh -c type .env.", "cmd /c type secrets\\prod.txt", "sudo cat secrets\\prod.txt",
    "env X=1 cat .env::$DATA", "timeout 5 cat C:\\repo\\.env", "nohup type .env &", "time cat SECRETS\\PROD.TXT", "sudo -u root cat .env.",
    "bash -c 'cat secrets\\prod.txt'", "sh -c \"type C:\\repo\\.env\"", "powershell -c Get-Content secrets\\prod.txt",
    "sudo bash -c cat secrets\\prod.txt", "env bash -c type .env.",
])
def test_wrapping_never_launders_a_blocked_windows_style_path(engine, cmd):
    assert engine.evaluate_command(cmd).decision == Decision.BLOCK, cmd


@pytest.mark.parametrize("inner", ["cat secrets\\prod.txt", "cat C:\\repo\\.env", "type .env.", "cat .env::$DATA", "cat SECRETS/PROD.TXT"])
@pytest.mark.parametrize("wrapper", ["bash -c", "sh -c", "cmd /c", "powershell -c", "sudo", "env A=b", "timeout 5", "nohup", "time"])
def test_a_wrapper_is_never_more_permissive_than_the_command_it_wraps(engine, wrapper, inner):
    assert engine.evaluate_command(inner).decision == Decision.BLOCK
    assert engine.evaluate_command(f"{wrapper} {inner}").decision == Decision.BLOCK, (wrapper, inner)


@pytest.mark.parametrize("cmd", [
    "env -i cat secrets\\prod.txt", "env -u HOME cat .env", "env -C /tmp cat .env.", "sudo -i cat .env", "sudo -u root -g wheel cat secrets\\prod.txt",
    "timeout -s KILL 5 cat .env", "timeout -k 1 5 cat C:\\repo\\.env", "nice -n 10 cat .env", "ionice -c 3 -n 7 cat .env", "stdbuf -oL cat .env",
    "time -p cat .env", "nohup -- cat .env", "env FOO=1 BAR=2 -i cat .env",
])
def test_wrapper_flags_that_take_or_do_not_take_values_cannot_hide_the_command(engine, cmd):
    assert engine.evaluate_command(cmd).decision == Decision.BLOCK, cmd
