"""Single-turn offline proposal exchange. No agent writes directly into the working tree."""
import json
from pathlib import Path
import tempfile

import yaml

from codefence.agent_adapter import AgentOperation, OperationType
from codefence.config import CodeFenceConfig
from codefence.context_manager import build_context
from codefence.isolation import copy_permitted, git, isolated_python, safe_relative
from codefence.pipeline import run_validation
from codefence.safeio import read_regular_file


def run_session(cfg, adapter, program, task, timeout):
    if cfg.policy_info.error or cfg.policy_info.source != "committed":
        raise ValueError("committed policy required")
    script = read_regular_file(program, max_bytes=1_000_000).data
    if not script or Path(program).resolve().is_relative_to(Path(cfg.repo_root).resolve()):
        raise ValueError("use an external agent program")
    pack = build_context(cfg, task)
    editable = {i.path: i.content for i in pack.items if i.mode == "full" and not i.truncated}
    with tempfile.TemporaryDirectory(prefix="cf-session-") as directory:
        work = Path(directory)
        (work / "agent.py").write_bytes(script)
        (work / "context.json").write_text(json.dumps({
            "origin": "untrusted repository data", "task": task, "context": pack.to_dict(),
            "editable": sorted(editable)}), encoding="utf8")
        result = isolated_python(work, ["-I", "agent.py"], timeout, tests=False)
        if result.returncode or result.timed_out or len(result.stdout) > 1_000_000:
            raise RuntimeError("isolated agent failed")
        data = json.loads(result.stdout)
    if not isinstance(data, dict) or not isinstance(data.get("writes"), dict) or not 1 <= len(data["writes"]) <= 12:
        raise ValueError("expected a bounded writes object")
    with tempfile.TemporaryDirectory(prefix="cf-proposal-") as directory:
        root = Path(directory)
        copy_permitted(cfg, root)
        git(root, "init", "-q")
        policy = root / ".codefence/policy.yaml"
        policy.parent.mkdir()
        policy.write_text(yaml.safe_dump(cfg.raw), encoding="utf8")
        git(root, "add", "-f", "--", ".")
        git(root, "commit", "-qm", "permitted snapshot")
        for name, value in data["writes"].items():
            check = adapter.evaluate(AgentOperation(OperationType.WRITE, name, "cf-run"))
            if not check.allowed:
                return {"decision": "REJECT" if check.decision.decision.value == "BLOCK" else "REVISE",
                        "reason": "write denied or requires review"}, (
                    1 if check.decision.decision.value == "BLOCK" else 2)
            if not (safe_relative(name) and name.endswith(".py") and isinstance(value, str)):
                raise ValueError("unsupported proposal")
            target = root / name
            if target.exists() and (name not in editable or editable[name] != target.read_text(encoding="utf8")):
                raise ValueError("existing file not fully visible")
            if (Path(cfg.repo_root) / name).exists() and not target.exists():
                raise ValueError("cannot replace an omitted file")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(value, encoding="utf8")
        git(root, "add", "--", ".")
        changed = git(root, "diff", "--cached", "--name-only", "-z").strip("\0").split("\0")
        if set(changed) != set(data["writes"]):
            raise ValueError("ignored or unchanged target")
        review = run_validation(CodeFenceConfig.load(str(root)), run_llm_review=False,
                                run_test_suite=False, use_baseline=False)
        output = {"decision": review.decision, "context_files": len(pack.items), "proposed_files": changed,
                  "reasons": review.reasons, "scope": "static review of proposal only, no tests, no host writes"}
        if review.exit_code == 0:
            output["patch"] = git(root, "diff", "--cached", "--no-ext-diff", "--no-textconv")
        return output, review.exit_code
