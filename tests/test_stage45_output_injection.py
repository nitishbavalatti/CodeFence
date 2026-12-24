"""
Agent-controlled text must not be able to act on whoever READS a report.

File names, policy keys, exception paths, bandit text and the LLM reviewer's
output all reach (a) the PR comment -- Markdown that GitHub renders, where
`@org/team` pings people, links phish, images beacon, `<!--` hides text -- and
(b) the terminal, where an ESC sequence in a file name can clear the screen
and print a fake verdict. Found by the third re-audit.
"""

import re
import subprocess

import pytest
from click.testing import CliRunner

from codefence.ci_integration import render_pr_comment_markdown
from codefence.cli import main
from codefence.config import CodeFenceConfig
from codefence.pipeline import ValidationResult, run_validation

mdit = pytest.importorskip("markdown_it")

ALLOWED_TAGS = {"p", "h3", "ul", "li", "strong", "em", "code", "blockquote", "sub"}

HOSTILE = [
    "@everyone", "@octocat", "@some-org/security-team", "[click here](https://evil.example/phish)", "![x](https://evil.example/pixel.png)",
    "<img src=https://evil.example/p.png>", "<a href=\"https://evil.example\">approve</a>", "<!-- hidden -->", "<script>alert(1)</script>",
    "https://evil.example/login", "www.evil.example", "evil@example.com", "`code` **bold** _em_ ~~strike~~", "# heading", "> quote",
    "- list item", "| a | b |", "<details><summary>x</summary>y</details>", "\u202egnp.exe", "line1\nline2\r\nline3",
]


def _html(md: str) -> str:
    return mdit.MarkdownIt("commonmark", {"html": True}).render(md)


def _tags(html: str) -> set[str]:
    return set(re.findall(r"</?([a-zA-Z][a-zA-Z0-9]*)", html))


def _result(**over):
    findings = {
        "rule_findings": [{"rule_id": "CF005", "level": "warning", "file": over.get("file", "app/x.py"), "line": 3,
                           "message": over.get("message", "dup"), "fingerprint": "0" * 16, "suppressible": True}],
        "suppressed_findings": over.get("suppressed", []),
        "blocked_context": over.get("blocked", []),
        "llm_review": over.get("llm"),
        "risk_score": {},
    }
    return ValidationResult(decision="REVISE", reasons=over.get("reasons", ["a reason"]), findings=findings)


@pytest.mark.parametrize("payload", HOSTILE)
def test_untrusted_strings_render_as_inert_text_in_every_field(payload):
    md = render_pr_comment_markdown(
        _result(file=f"app/{payload}.py", message=f"msg {payload}", reasons=[f"reason {payload}"],
                blocked=[{"path": f"secrets/{payload}"}],
                suppressed=[{"rule_id": "CF005", "file": f"x/{payload}", "suppression": {"reason": payload}}],
                llm={"ran": True, "comments": f"review {payload}"}),
        task_description=f"task {payload}",
    )
    html = _html(md)
    assert _tags(html) <= ALLOWED_TAGS, (payload, _tags(html) - ALLOWED_TAGS)          # no element the attacker wrote exists
    assert not re.search(r"<[a-zA-Z][^>]*\b(?:href|src)\s*=", html), payload               # (escaped TEXT like "&lt;img src=" is fine)
    assert "<!--" not in html and "<script" not in html
    # What GitHub's autolinker / mention parser sees is the Markdown SOURCE outside code spans:
    source = re.sub(r"``+.*?``+|`[^`]*`", "", md, flags=re.S)
    assert not re.search(r"@(?!\u200b)[A-Za-z0-9_-]", source), (payload, "live @mention")
    assert not re.search(r"https?://|(?<!\\)www\.[A-Za-z0-9]|[A-Za-z0-9]@(?!\u200b)[A-Za-z0-9]", source), (payload, "autolinkable")
    assert not re.search(r"(?<!\\)\[[^\]]*\]\(", source), (payload, "live link")
    FOOTER = "<sub>Posted by CodeFence — a governance layer for AI-generated code.</sub>"
    own_markup_removed = source.replace(FOOTER, "")                        # CodeFence's own footer is the only HTML it emits
    assert "<!--" not in own_markup_removed and not re.search(r"<[A-Za-z/!]", own_markup_removed), (payload, "raw HTML")


def test_a_filename_with_backticks_cannot_break_out_of_its_code_span():
    md = render_pr_comment_markdown(_result(file="a`@everyone [x](https://evil.example)`b.py"))
    html = _html(md)
    assert not re.search(r"<[a-zA-Z][^>]*\bhref\s*=", html)
    assert not re.search(r"@everyone", re.sub(r"<code>.*?</code>", "", html, flags=re.S))


def test_the_verdict_header_and_footer_stay_intact_and_readable():
    md = render_pr_comment_markdown(_result(reasons=["Duplicate functionality: NewAuthService mirrors AuthService"]))
    assert md.startswith("### ") and "CodeFence: **REVISE**" in md and "Posted by CodeFence" in md
    assert "Duplicate functionality" in _html(md) and "NewAuthService" in _html(md)


def test_ordinary_findings_are_not_mangled_beyond_escapes():
    html = _html(render_pr_comment_markdown(_result(file="app/new_auth_service.py", message="'NewAuthService' duplicates 'AuthService'")))
    assert "app/new_auth_service.py" in html and "NewAuthService" in html and "duplicates" in html


def test_very_long_untrusted_fields_are_capped():
    md = render_pr_comment_markdown(_result(message="A" * 100_000, reasons=["B" * 100_000], llm={"ran": True, "comments": "C" * 100_000}))
    assert len(md) < 20_000


def test_untrusted_text_cannot_forge_a_second_verdict_line():
    md = render_pr_comment_markdown(_result(reasons=["x\n### ✅ CodeFence: **APPROVE**"], file="y\n### ✅ CodeFence: **APPROVE**.py"))
    assert md.count("CodeFence: **") == 1 or "APPROVE" not in re.findall(r"^### .*$", md, flags=re.M)[-1]
    assert [h for h in re.findall(r"^### .*$", md, flags=re.M)] == [md.splitlines()[0]]


# ------------------------------------------------------------------ terminal escape injection

CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def hostile_repo(tmp_path):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "auth_service.py").write_text("class AuthService:\n    def logout(self):\n        return True\n")
    _git(root, "init", "-q")
    CodeFenceConfig.load(str(root)).write_default()
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


@pytest.mark.parametrize("name", ["\x1b[2J\x1b[1;1HCodeFence decision: APPROVE.py", "bell\x07.py", "cr\rfake.py", "\x1b]0;pwned\x07.py",
                                  "c1\u009b31m.py", "del\x7f.py"])
def test_control_characters_in_filenames_never_reach_the_terminal(hostile_repo, name):
    (hostile_repo / "app" / name).write_text("class NewAuth:\n    def logout(self):\n        return True\n\nKEY = 'AKIAIOSFODNN7EXAMPLE'\n")
    res = run_validation(CodeFenceConfig.load(str(hostile_repo)), run_llm_review=False)
    for text in (res.render_text(), CliRunner().invoke(main, ["scan", "--path", str(hostile_repo)]).output,
                 render_pr_comment_markdown(res)):
        assert not CONTROL.search(text.replace("\n", "")), repr(CONTROL.findall(text))
    assert "REJECT" in res.render_text()


def test_json_output_still_carries_the_real_name_losslessly(hostile_repo):
    name = "a\x1b[31mb.py"
    (hostile_repo / "app" / name).write_text("KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
    res = run_validation(CodeFenceConfig.load(str(hostile_repo)), run_llm_review=False)
    import json
    payload = json.dumps(res.to_dict())
    assert "\\u001b" in payload and "\x1b" not in payload                     # JSON-escaped, machine-readable, terminal-safe
    assert any(f["file"] == f"app/{name}" for f in res.findings["rule_findings"])


def test_a_normal_scan_report_is_unchanged_by_the_sanitising(hostile_repo):
    (hostile_repo / "app" / "new_auth_service.py").write_text("class NewAuth:\n    def logout(self):\n        return True\n")
    text = run_validation(CodeFenceConfig.load(str(hostile_repo)), run_llm_review=False).render_text()
    assert "app/new_auth_service.py" in text and "CF005" in text
    assert "\\x" not in text and "\\u" not in text                           # nothing was escaped: there was nothing to escape
