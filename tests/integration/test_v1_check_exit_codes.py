"""The exit codes docs/AGENT_MEDIATION.md section 3 warns about: ALLOW 0, REVIEW 2, BLOCK 1. A change here changes how
agents' hooks interpret CodeFence, so it must be a deliberate decision that also updates that page."""


def test_block_review_allow_exit_codes(h, repo):
    (repo / ".env").write_text("X=1\n")
    block = h.cf("check-read", ".env", "--path", str(repo))
    review = h.cf("check-write", ".github/workflows/x.yml", "--path", str(repo))
    allow = h.cf("check-write", "app/new.py", "--path", str(repo))
    assert (block.code, review.code, allow.code) == (1, 2, 0)
    assert block.stdout.startswith("BLOCK") and review.stdout.startswith("REVIEW") and allow.stdout.startswith("ALLOW")


def test_a_broken_policy_falls_back_to_strict_defaults_and_never_weakens_protection(h, repo):
    (repo / ".env").write_text("X=1\n")
    pol = repo / ".codefence" / "policy.yaml"
    pol.write_text("confidentiality:\n  block_patterns: []\nsecurity: [not, a, mapping\n")   # unparsable AND tries to empty the block list
    h.commit_all(repo, "broken")
    assert h.cf("check-read", ".env", "--path", str(repo)).code == 1                       # still BLOCK
    assert h.cf("check-command", "sudo rm -rf /", "--path", str(repo)).code == 1           # still BLOCK
